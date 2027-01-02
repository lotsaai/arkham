//! Window-station and desktop isolation for restricted Windows workloads.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::ptr::{null, null_mut};
use std::slice;
use std::sync::PoisonError;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
  ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSID, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Com::CoCreateGuid;
use windows_sys::Win32::System::StationsAndDesktops::{
  CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW, DESKTOP_CREATEWINDOW, DESKTOP_READOBJECTS, DESKTOP_WRITEOBJECTS,
  GetProcessWindowStation, HDESK, HWINSTA, SetProcessWindowStation,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{CWF_CREATE_ONLY, WINSTA_CREATEDESKTOP, WINSTA_READATTRIBUTES};

use windows_sys::core::GUID;

use super::token::UserSid;
use super::{PROCESS_UI_SETUP, WindowsCapability, WindowsRestrictedToken};
use crate::{Error, Result};

const DESKTOP_NAME: &str = "ArkhamSandbox";

/// An isolated desktop and its noninteractive window station.
#[derive(Debug)]
pub struct WindowsDesktop {
  _desktop: DesktopHandle,
  _station: StationHandle,
  name: Vec<u16>,
}

// SAFETY: These handles belong to the process, not its creating thread. No
// local thread is left assigned to either object when construction completes.
unsafe impl Send for WindowsDesktop {}

impl WindowsDesktop {
  /// Create a noninteractive station and a low-integrity desktop within it.
  ///
  /// # Errors
  ///
  /// Returns an error if the service cannot create a fresh station in its
  /// Windows session, create the desktop, or restore its original station.
  pub fn new(token: &WindowsRestrictedToken, private: &WindowsCapability) -> Result<Self> {
    let mut user = UserSid::default();
    user.query(token.as_handle())?;
    let descriptor = desktop_descriptor(user.sid(), private)?;
    let mut name = fresh_station_name()?;
    let mut attrs = SECURITY_ATTRIBUTES {
      nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(|source| Error::CreateDesktop(io::Error::other(source)))?,
      lpSecurityDescriptor: descriptor.0,
      bInheritHandle: 0,
    };
    let mut desktop_name: Vec<u16> = DESKTOP_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let _lock = PROCESS_UI_SETUP.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: This is a borrowed handle to the calling process's station.
    let previous = unsafe { GetProcessWindowStation() };
    if previous.is_null() {
      return Err(Error::CreateWindowStation(io::Error::last_os_error()));
    }

    let access = (WINSTA_CREATEDESKTOP | WINSTA_READATTRIBUTES).cast_unsigned();
    // SAFETY: The station name is terminated and attrs owns its live
    // descriptor. CREATE_ONLY rejects an existing object with the same name.
    let raw = unsafe { CreateWindowStationW(name.as_ptr(), CWF_CREATE_ONLY, access, &raw mut attrs) };
    if raw.is_null() {
      return Err(Error::CreateWindowStation(io::Error::last_os_error()));
    }
    let station = StationHandle(raw);
    // SAFETY: The new station was created in this process's Windows session.
    if unsafe { SetProcessWindowStation(station.0) } == 0 {
      return Err(Error::CreateWindowStation(io::Error::last_os_error()));
    }

    // SAFETY: The station is current, the name and descriptor are live, and
    // reserved device arguments are null. No thread is assigned to the desktop.
    let raw = unsafe {
      CreateDesktopW(
        desktop_name.as_ptr(),
        null(),
        null(),
        0,
        DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS,
        &raw mut attrs,
      )
    };
    let desktop = if raw.is_null() {
      Err(io::Error::last_os_error())
    } else {
      Ok(DesktopHandle(raw))
    };
    // SAFETY: The previous station is still live in the same session. Restore
    // it before inspecting the result, including when creating the desktop failed.
    if unsafe { SetProcessWindowStation(previous) } == 0 {
      return Err(Error::RestoreWindowStation(io::Error::last_os_error()));
    }
    let desktop = desktop.map_err(Error::CreateDesktop)?;

    name.pop();
    name.push(u16::from(b'\\'));
    name.append(&mut desktop_name);
    Ok(Self {
      _desktop: desktop,
      _station: station,
      name,
    })
  }

  pub(super) fn name_mut(&mut self) -> *mut u16 {
    self.name.as_mut_ptr()
  }
}

#[derive(Debug)]
struct DesktopHandle(HDESK);

impl Drop for DesktopHandle {
  fn drop(&mut self) {
    // SAFETY: This owns an open desktop handle and no local thread adopted it.
    unsafe { CloseDesktop(self.0) };
  }
}

#[derive(Debug)]
struct StationHandle(HWINSTA);

impl Drop for StationHandle {
  fn drop(&mut self) {
    // SAFETY: This is the handle returned by CreateWindowStationW.
    unsafe { CloseWindowStation(self.0) };
  }
}

fn fresh_station_name() -> Result<Vec<u16>> {
  let mut guid = GUID::default();
  // SAFETY: The Windows GUID output slot is aligned and writable.
  let status = unsafe { CoCreateGuid(&raw mut guid) };
  if status < 0 {
    return Err(Error::CreateWindowStation(io::Error::from_raw_os_error(status)));
  }
  let tail = u64::from_be_bytes(guid.data4);
  Ok(
    format!("Arkham-{:08x}{:04x}{:04x}{tail:016x}", guid.data1, guid.data2, guid.data3)
      .encode_utf16()
      .chain(std::iter::once(0))
      .collect(),
  )
}

struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
  fn drop(&mut self) {
    // SAFETY: The pointer is null or was allocated by a Windows output API.
    unsafe { LocalFree(self.0) };
  }
}

fn sid_text(input: PSID) -> Result<String> {
  let mut sid = null_mut();
  // SAFETY: The caller supplies a SID backed by a live token or capability.
  if unsafe { ConvertSidToStringSidW(input, &raw mut sid) } == 0 {
    return Err(Error::CreateDesktop(io::Error::last_os_error()));
  }
  let _memory = LocalMemory(sid.cast());
  let mut len = 0;
  // SAFETY: Windows returned a readable, null-terminated SID string.
  unsafe {
    while *sid.add(len) != 0 {
      len = len.saturating_add(1);
    }
    String::from_utf16(slice::from_raw_parts(sid, len))
  }
  .map_err(|source| Error::CreateDesktop(io::Error::other(source)))
}

fn desktop_descriptor(user: PSID, capability: &WindowsCapability) -> Result<LocalMemory> {
  let user = sid_text(user)?;
  let capability = sid_text(capability.as_sid())?;
  let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{user})(A;;GA;;;{capability})S:(ML;;NW;;;LW)");
  let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
  let mut descriptor = null_mut();
  // SAFETY: The SDDL is null terminated and the output slot is valid.
  if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), SDDL_REVISION_1, &raw mut descriptor, null_mut()) } == 0 {
    return Err(Error::CreateDesktop(io::Error::last_os_error()));
  }
  Ok(LocalMemory(descriptor))
}
