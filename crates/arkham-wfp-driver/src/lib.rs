//! Windows network capture and filesystem projection for Arkham workloads.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

mod filter;
mod minifilter;
mod policy;
mod projection;
mod scope;

use arkham_wdk_sys as sys;
use core::{cell::UnsafeCell, ptr, ptr::NonNull};
use sys as w;

type Error = w::NTSTATUS;
type Result<T, E = Error> = core::result::Result<T, E>;

fn check(status: w::NTSTATUS) -> Result<()> {
  if status < 0 { Err(status) } else { Ok(()) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
  // SAFETY: An invariant failure cannot unwind into the kernel.
  unsafe { w::KeBugCheckEx(0xE2, 0, 0, 0, 0) }
}

const fn wide<const N: usize>(text: &[u8; N]) -> [u16; N] {
  let mut units = [0; N];
  let mut i = 0;
  while i < N {
    units[i] = text[i] as u16;
    i += 1;
  }
  units
}

fn unicode<const N: usize>(text: &mut [u16; N]) -> w::UNICODE_STRING {
  w::UNICODE_STRING {
    Length: (N.saturating_sub(1).saturating_mul(2)) as u16,
    MaximumLength: N.saturating_mul(2) as u16,
    Buffer: text.as_mut_ptr(),
  }
}

const DEVICE_NAME: [u16; 18] = wide(b"\\Device\\ArkhamWfp\0");
const DOS_NAME: [u16; 29] = wide(b"\\DosDevices\\Global\\ArkhamWfp\0");
const ACL: [u16; 16] = wide(b"D:P(A;;GA;;;SY)\0");
const DEVICE_CLASS: w::GUID = filter::guid(0x8fc454bf, 0xe7be, 0x49f9, 0xa89c14059606679c);

struct Driver {
  device: Option<NonNull<w::_DEVICE_OBJECT>>,
  filters: filter::Filters,
  link: bool,
}

struct Lifecycle(UnsafeCell<Option<Driver>>);
// SAFETY: Only DriverEntry accesses this slot, once per resident driver image.
// The OS owns final disposal at shutdown; callbacks never access this slot.
unsafe impl Sync for Lifecycle {}
static LIFECYCLE: Lifecycle = Lifecycle(UnsafeCell::new(None));

impl Driver {
  const fn new() -> Self {
    Self {
      device: None,
      filters: filter::Filters::new(),
      link: false,
    }
  }

  /// # Safety
  /// `driver` must be the OS-provided driver object during DriverEntry at PASSIVE_LEVEL.
  unsafe fn start(&mut self, driver: w::PDRIVER_OBJECT) -> Result<NonNull<w::_DEVICE_OBJECT>> {
    let mut device = ptr::null_mut();
    let mut name = DEVICE_NAME;
    let mut dos = DOS_NAME;
    let mut acl = ACL;
    // SAFETY: WDMSEC copies the supplied UTF-16 names and security information.
    unsafe {
      check(w::WdmlibIoCreateDeviceSecure(
        driver,
        0,
        &mut unicode(&mut name),
        policy::DEVICE_TYPE,
        w::FILE_DEVICE_SECURE_OPEN,
        0,
        &unicode(&mut acl),
        &DEVICE_CLASS,
        &mut device,
      ))?;
      let device = NonNull::new(device).ok_or(w::AK_NOT_READY)?;
      self.device = Some(device);
      check(w::IoCreateSymbolicLink(&mut unicode(&mut dos), &mut unicode(&mut name)))?;
      self.link = true;
      self.filters.start(device.as_ptr())?;
      scope::register_notification()?;
      // Publish the control device so CONFIGURE can return the actual Filter
      // Manager startup error. It refuses activation until projection is ready.
      minifilter::start(driver);
      Ok(device)
    }
  }

  /// # Safety
  /// Run only in DriverEntry after failed startup while the device is unpublished.
  unsafe fn rollback(&mut self) -> Result<()> {
    // SAFETY: The device has never accepted a request. Remove its link first,
    // and keep the underlying device if WFP cannot confirm callback removal.
    unsafe {
      if self.link {
        let _ = w::IoDeleteSymbolicLink(&mut unicode(&mut { DOS_NAME }));
        self.link = false;
      }
      self.filters.rollback()?;
      if let Some(device) = self.device.take() {
        w::IoDeleteDevice(device.as_ptr());
      }
    }
    Ok(())
  }
}

/// # Safety
/// The I/O manager supplies this IRP and the device; dispatch owns completion exactly once.
unsafe extern "C" fn dispatch(_device: w::PDEVICE_OBJECT, irp: w::PIRP) -> w::NTSTATUS {
  // SAFETY: The I/O manager initializes the current stack slot before invoking dispatch.
  let stack = unsafe { &*(*irp).Tail.Overlay.__bindgen_anon_2.__bindgen_anon_1.CurrentStackLocation };
  // SAFETY: Only this invocation processes the stack and IRP; completion follows immediately.
  let status = match unsafe { handle_request(irp, stack) } {
    Ok(()) => w::AK_SUCCESS,
    Err(status) => status,
  };
  // SAFETY: The dispatch routine owns IoStatus and transfers the IRP to the IO manager here.
  unsafe {
    (*irp).IoStatus.__bindgen_anon_1.Status = status;
    (*irp).IoStatus.Information = 0;
    w::IofCompleteRequest(irp, 0);
  }
  status
}

/// # Safety
/// `irp` and `stack` must belong to the same live I/O-manager dispatch request.
unsafe fn handle_request(irp: w::PIRP, stack: &w::IO_STACK_LOCATION) -> Result<()> {
  let file = stack.FileObject;
  // SAFETY: The IRP is live until dispatch completes it; the requestor is valid during dispatch.
  let (mode, requestor) = unsafe { ((*irp).RequestorMode, w::IoGetRequestorProcess(irp)) };
  match u32::from(stack.MajorFunction) {
    w::IRP_MJ_CREATE => {
      // SAFETY: Named-device create requests pin the file object through dispatch.
      let valid = unsafe { !file.is_null() && (*file).FileName.Length == 0 && (*file).RelatedFileObject.is_null() };
      if mode != w::AK_USER_MODE as _ || requestor.is_null() || !valid {
        return Err(w::AK_DENIED);
      }
      // SAFETY: Both live objects are supplied and pinned by the create request.
      unsafe { scope::open(file, w::PsGetProcessStartKey(requestor)) };
      Ok(())
    }
    w::IRP_MJ_CLEANUP => {
      // SAFETY: The cleanup IRP pins its file object until completion.
      unsafe { scope::cleanup(file) };
      Ok(())
    }
    w::IRP_MJ_CLOSE => Ok(()),
    w::IRP_MJ_DEVICE_CONTROL => {
      // SAFETY: IOCTL dispatch is synchronous. Check context before accessing the caller's handle table.
      if mode != w::AK_USER_MODE as _
        || requestor.is_null()
        || !unsafe {
          u32::from(w::KeGetCurrentIrql()) == w::PASSIVE_LEVEL
            && w::KeAreAllApcsDisabled() == 0
            && w::IoGetTopLevelIrp().is_null()
            && requestor == w::IoGetCurrentProcess()
        }
      {
        return Err(w::AK_DENIED);
      }
      // SAFETY: This major function initializes the DeviceIoControl union member.
      let io = unsafe { stack.Parameters.DeviceIoControl };
      let len = usize::try_from(io.InputBufferLength).map_err(|_| w::AK_BAD_LENGTH)?;
      let valid_len = match io.IoControlCode {
        policy::CONFIGURE => len == 16,
        policy::REGISTER => len == 24,
        policy::PROJECT => len >= projection::HEADER_LEN,
        policy::PROJECT_DISCARD => len == projection::HEADER_LEN,
        _ => return Err(w::AK_BAD_IOCTL),
      };
      if !valid_len || len > isize::MAX as usize || io.OutputBufferLength != 0 {
        return Err(w::AK_BAD_LENGTH);
      }
      // SAFETY: These IOCTLs use METHOD_BUFFERED; the I/O manager owns the copied input.
      let input = unsafe { (*irp).AssociatedIrp.SystemBuffer };
      if input.is_null() {
        return Err(w::AK_INVALID);
      }
      let request = match io.IoControlCode {
        policy::CONFIGURE => {
          // SAFETY: The buffer has exactly 16 readable bytes; byte arrays have alignment one.
          scope::Request::Configure(policy::Ports::parse(unsafe { input.cast::<[u8; 16]>().read() }).ok_or(w::AK_INVALID)?)
        }
        policy::REGISTER => {
          // SAFETY: The buffer has exactly 24 readable bytes; byte arrays have alignment one.
          scope::Request::Register(policy::Registration::parse(unsafe { input.cast::<[u8; 24]>().read() }).ok_or(w::AK_INVALID)?)
        }
        code => {
          // SAFETY: METHOD_BUFFERED supplies one live, initialized input buffer of `len`
          // bytes until dispatch completes. The buffer is nonnull and `len` fits isize.
          let input = unsafe { core::slice::from_raw_parts(input.cast(), len) };
          let install = projection::Install::parse(input)?;
          if code == policy::PROJECT_DISCARD {
            scope::Request::Discard(install.tag)
          } else {
            scope::Request::Project(install)
          }
        }
      };
      // SAFETY: This dispatch pins both objects and checked the caller address space and IRQL.
      unsafe { scope::ioctl(file, requestor, request) }
    }
    _ => Err(w::AK_BAD_IOCTL),
  }
}

/// WDM entry point called by the Windows I/O manager.
///
/// # Safety
/// The driver object and registry path are supplied by the Windows I/O manager.
#[unsafe(export_name = "DriverEntry")]
unsafe extern "C" fn driver_entry(driver: w::PDRIVER_OBJECT, _: w::PUNICODE_STRING) -> w::NTSTATUS {
  // SAFETY: The driver object is exclusively initialized here, before the device is available.
  unsafe {
    for major in [w::IRP_MJ_CREATE, w::IRP_MJ_CLEANUP, w::IRP_MJ_CLOSE, w::IRP_MJ_DEVICE_CONTROL] {
      if let Some(function) = (*driver).MajorFunction.get_mut(major as usize) {
        *function = Some(dispatch);
      }
    }
    // Dropping the last service handle cannot permit driver unload: registered
    // descendants must remain subject to authorization even after owner exit.
    (*driver).DriverUnload = None;
  }
  // SAFETY: No callback or control-device dispatch is published yet.
  unsafe { scope::initialize() };
  let mut active = Driver::new();
  // SAFETY: DriverEntry runs at PASSIVE_LEVEL with the live driver object.
  let device = match unsafe { active.start(driver) } {
    Ok(device) => device,
    Err(status) => {
      // SAFETY: Startup failed before the device was ever marked initialized.
      if unsafe { active.rollback() }.is_ok() {
        return status;
      }
      // WFP could not confirm callback removal. Returning an error would free
      // executable callbacks. Retain the driver, with no usable control device,
      // until reboot. The service cannot register a sandbox using this image.
      // SAFETY: DriverEntry is the slot's sole writer.
      unsafe { LIFECYCLE.0.get().write(Some(active)) };
      return w::AK_SUCCESS;
    }
  };
  // SAFETY: Startup returned the live device. Publish lifecycle ownership
  // before clearing its initialization flag and permitting any new IRPs.
  unsafe {
    LIFECYCLE.0.get().write(Some(active));
    (*device.as_ptr()).Flags &= !w::DO_DEVICE_INITIALIZING;
  }
  w::AK_SUCCESS
}
