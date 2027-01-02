//! Windows sandbox process lifetime and access tokens.

mod desktop;
mod process;
mod session;
mod token;
mod write_policy;

pub use desktop::WindowsDesktop;
pub use process::{WindowsAgentStdio, WindowsProcessWait, WindowsRunningProcess, WindowsSuspendedProcess};
pub use token::{WindowsCapability, WindowsRestrictedToken};
pub use write_policy::{WindowsPrivateTemp, WindowsWorkspaceWrite, WindowsWritePolicy};

use std::io;
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};
use std::ptr::null;
use std::sync::Mutex;

use windows_sys::Win32::System::JobObjects::{
  AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_LIMIT_INFORMATION,
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
};

use crate::{Error, Result};

// Console allocation and window-station changes both affect the service process.
static PROCESS_UI_SETUP: Mutex<()> = Mutex::new(());

/// Owns a sandbox's process tree. Dropping it terminates the tree, including
/// on process exit if the daemon cannot shut down normally.
///
/// The job is unnamed and its handle is not inheritable. Keep it in the
/// daemon, not in the wrapper or a process the sandbox can control.
#[derive(Debug)]
pub struct WindowsJob(OwnedHandle);

impl WindowsJob {
  /// Create an empty job that does not allow processes to break away.
  ///
  /// # Errors
  ///
  /// Returns an error if Windows cannot create the job or enforce its lifetime.
  pub fn new() -> Result<Self> {
    // SAFETY: Null arguments request an unnamed job with a non-inheritable handle.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
      return Err(Error::CreateJob(io::Error::last_os_error()));
    }
    // SAFETY: The successful creation transferred the unique handle to us.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };

    let limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
      BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
        LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        ..Default::default()
      },
      ..Default::default()
    };
    let size = u32::try_from(size_of_val(&limits)).map_err(|source| Error::ConfigureJob(io::Error::other(source)))?;
    // SAFETY: The handle is live, and the information class, size, and buffer type match.
    let configured = unsafe { SetInformationJobObject(raw, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size) };
    if configured == 0 {
      return Err(Error::ConfigureJob(io::Error::last_os_error()));
    }
    Ok(Self(handle))
  }

  /// Add the authenticated, suspended sandbox root before it can run a command.
  /// Children created by it inherit the job; the job does not allow breakaway.
  ///
  /// # Errors
  ///
  /// Returns an error if Windows does not associate the process with this job.
  pub fn assign(&self, process: BorrowedHandle<'_>) -> Result<()> {
    // SAFETY: Both handles remain open for the call. The kernel checks their
    // object types, access rights, and compatible job membership.
    if unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), process.as_raw_handle()) } == 0 {
      return Err(Error::AssignJob(io::Error::last_os_error()));
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use std::io::{BufRead as _, BufReader, Write as _};
  use std::os::windows::io::AsHandle as _;
  use std::process::{Command, Stdio};
  use std::sync::mpsc;
  use std::time::Duration;

  use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
  use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject};

  use super::*;

  #[test]
  fn closing_the_job_terminates_the_root_and_its_child() {
    let job = WindowsJob::new().unwrap();
    let mut root = Command::new("powershell.exe")
      .args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        concat!(
          "if ($null -eq [Console]::ReadLine()) { exit 1 }; ",
          "$p = Start-Process powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 30' ",
          "-NoNewWindow -PassThru; [Console]::WriteLine($p.Id); $p.WaitForExit()"
        ),
      ])
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .spawn()
      .unwrap();
    job.assign(root.as_handle()).unwrap();

    let stdout = root.stdout.take().unwrap();
    let (send, pid) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
      let mut line = String::new();
      BufReader::new(stdout).read_line(&mut line).unwrap();
      let _ = send.send(line.trim().parse::<u32>());
    });
    root.stdin.as_mut().unwrap().write_all(b"create child\n").unwrap();
    let pid = pid.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
    // SAFETY: OpenProcess returns an owned handle or null. The job still owns
    // the root and child, and the test is the only one that can close it.
    let child = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
    assert!(!child.is_null(), "{}", io::Error::last_os_error());
    // SAFETY: `child` is a non-null handle newly returned by OpenProcess.
    let child = unsafe { OwnedHandle::from_raw_handle(child) };
    // SAFETY: Both process handles are live and support waiting.
    let (before_root, before_child) = unsafe {
      (
        WaitForSingleObject(root.as_raw_handle(), 0),
        WaitForSingleObject(child.as_raw_handle(), 0),
      )
    };
    drop(job);
    // SAFETY: The process handles stay live even when their processes terminate.
    let (after_root, after_child) = unsafe {
      (
        WaitForSingleObject(root.as_raw_handle(), 3_000),
        WaitForSingleObject(child.as_raw_handle(), 3_000),
      )
    };

    if after_child != WAIT_OBJECT_0 {
      // SAFETY: This is the test's child and its handle grants PROCESS_TERMINATE.
      unsafe { TerminateProcess(child.as_raw_handle(), 1) };
    }
    if after_root != WAIT_OBJECT_0 {
      root.kill().unwrap();
    }
    assert_eq!((before_root, before_child), (WAIT_TIMEOUT, WAIT_TIMEOUT));
    assert_eq!((after_root, after_child), (WAIT_OBJECT_0, WAIT_OBJECT_0));
  }
}
