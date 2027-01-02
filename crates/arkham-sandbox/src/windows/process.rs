//! Native suspended process creation and controlled standard handles.

use std::cmp::Ordering;
use std::ffi::OsStr;
use std::io::{self, PipeReader, PipeWriter};
use std::marker::PhantomData;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{AsHandle, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;

use arkham_launch_plan::LaunchPlan;
use windows_sys::Win32::Foundation::{
  DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Globalization::CompareStringOrdinal;
use windows_sys::Win32::System::Threading::{
  CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
  GetCurrentProcess, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
  PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
  PROCESS_SYNCHRONIZE, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::session::Impersonation;
use super::{WindowsDesktop, WindowsJob, WindowsRestrictedToken};
use crate::{Error, Result};

mod console;

/// The wrapper's ends of the anonymous pipes connected to the workload.
#[derive(Debug)]
pub struct WindowsAgentStdio {
  /// Forward terminal input to this end.
  pub input: PipeWriter,
  /// Read the workload's standard output from this end.
  pub output: PipeReader,
  /// Read the workload's standard error from this end.
  pub error: PipeReader,
}

/// A process created without running its first thread. Dropping this value
/// before resuming the process terminates it.
#[derive(Debug)]
pub struct WindowsSuspendedProcess {
  process: JobProcess,
  initial_thread: OwnedHandle,
}

impl AsHandle for WindowsSuspendedProcess {
  fn as_handle(&self) -> BorrowedHandle<'_> {
    self.process.handle.as_handle()
  }
}

/// A running admitted workload. Dropping it terminates its process tree.
#[derive(Debug)]
pub struct WindowsRunningProcess(JobProcess);

impl AsHandle for WindowsRunningProcess {
  fn as_handle(&self) -> BorrowedHandle<'_> {
    self.0.handle.as_handle()
  }
}

impl WindowsRunningProcess {
  /// Get a wait-only handle without retaining the job or keeping the workload alive.
  ///
  /// # Errors
  ///
  /// Returns an error if Windows cannot duplicate the process handle.
  pub fn waiter(&self) -> Result<WindowsProcessWait> {
    let mut handle = null_mut();
    // SAFETY: The workload handle is live, and the output slot is writable.
    // The fresh handle is not inheritable and only permits waiting and querying.
    let copied = unsafe {
      let current = GetCurrentProcess();
      DuplicateHandle(
        current,
        self.as_handle().as_raw_handle(),
        current,
        &raw mut handle,
        PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
        0,
        0,
      )
    };
    if copied == 0 {
      return Err(Error::WaitAgent(io::Error::last_os_error()));
    }
    // SAFETY: The successful duplication transferred a fresh owned handle.
    Ok(WindowsProcessWait(unsafe { OwnedHandle::from_raw_handle(handle) }))
  }
}

/// A wait-only handle to the root process. Dropping the daemon's job is
/// independent of any thread waiting with this handle.
#[derive(Debug)]
pub struct WindowsProcessWait(OwnedHandle);

impl WindowsProcessWait {
  /// Wait for the root to exit and return its exact Windows exit code.
  ///
  /// Call from a blocking worker, not an async executor thread.
  ///
  /// # Errors
  ///
  /// Returns an error if the wait or the exit-code query fails.
  pub fn wait(self) -> Result<u32> {
    self
      .wait_millis(INFINITE)?
      .ok_or_else(|| Error::WaitAgent(io::Error::other("an infinite process wait timed out")))
  }

  /// Wait up to `timeout`; `None` means the root is still alive.
  ///
  /// # Errors
  ///
  /// Returns an error if the timeout is too large for Windows, the wait
  /// fails, or the exit code cannot be queried.
  pub fn wait_for(&self, timeout: Duration) -> Result<Option<u32>> {
    let millis = u32::try_from(timeout.as_millis())
      .ok()
      .filter(|&value| value < INFINITE)
      .ok_or_else(|| Error::WaitAgent(io::Error::new(io::ErrorKind::InvalidInput, "process wait timeout is too large")))?;
    self.wait_millis(millis)
  }

  fn wait_millis(&self, millis: u32) -> Result<Option<u32>> {
    // SAFETY: The handle was duplicated from a live process with both waiting
    // and query rights. The code output is writable and read only on success.
    unsafe {
      match WaitForSingleObject(self.0.as_raw_handle(), millis) {
        WAIT_OBJECT_0 => {
          let mut code = 0;
          if GetExitCodeProcess(self.0.as_raw_handle(), &raw mut code) == 0 {
            return Err(Error::WaitAgent(io::Error::last_os_error()));
          }
          Ok(Some(code))
        }
        WAIT_TIMEOUT => Ok(None),
        WAIT_FAILED => Err(Error::WaitAgent(io::Error::last_os_error())),
        _ => Err(Error::WaitAgent(io::Error::other("unexpected process wait result"))),
      }
    }
  }
}

#[derive(Debug)]
struct JobProcess {
  // Close the kill-on-close job before releasing the process and desktop.
  _job: WindowsJob,
  handle: OwnedHandle,
  _desktop: WindowsDesktop,
}

impl WindowsSuspendedProcess {
  /// Release the initial thread after the daemon has confirmed both filesystem
  /// and WFP policy and taken ownership of the workload's job.
  ///
  /// # Errors
  ///
  /// Returns an error if Windows cannot resume the initial thread exactly once.
  pub fn resume(self) -> Result<WindowsRunningProcess> {
    // SAFETY: This is the live initial thread handle from CreateProcessAsUserW.
    let prior = unsafe { ResumeThread(self.initial_thread.as_raw_handle()) };
    if prior == u32::MAX {
      return Err(Error::ResumeAgent(io::Error::last_os_error()));
    }
    if prior != 1 {
      return Err(Error::ResumeAgent(io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected suspended thread count",
      )));
    }
    Ok(WindowsRunningProcess(self.process))
  }
}

impl WindowsRestrictedToken {
  /// Start an executable suspended, taking ownership of its kill-on-close job.
  ///
  /// `executable` is an absolute executable path; `args` excludes the executable.
  /// Only freshly created standard-stream pipes are inherited. The process
  /// never gets handles to the operator's files or desktop.
  ///
  /// # Errors
  ///
  /// Returns an error if the command, explicit environment, working directory,
  /// desktop, standard handles, or restricted process cannot be prepared.
  pub fn suspend(
    &self,
    executable: &Path,
    args: &[&OsStr],
    plan: &LaunchPlan,
    mut desktop: WindowsDesktop,
    job: WindowsJob,
  ) -> Result<(WindowsSuspendedProcess, WindowsAgentStdio)> {
    if !executable.is_absolute() || !plan.workdir.is_absolute() {
      return Err(Error::StartAgent(io::Error::new(
        io::ErrorKind::InvalidInput,
        "Windows launch requires an absolute executable and working directory",
      )));
    }
    let executable_name = utf16z(executable.as_os_str())?;
    // cmd.exe treats even verbatim drive paths as UNC working directories.
    let directory = utf16z(dunce::simplified(&plan.workdir).as_os_str())?;
    let mut command = command_line(executable.as_os_str(), args)?;
    let env = environment_block(&plan.env)?;

    let (child_input, input) = io::pipe().map_err(Error::StartAgent)?;
    let (output, child_output) = io::pipe().map_err(Error::StartAgent)?;
    let (error, child_error) = io::pipe().map_err(Error::StartAgent)?;
    let child_input = inheritable(child_input.as_handle())?;
    let child_output = inheritable(child_output.as_handle())?;
    let child_error = inheritable(child_error.as_handle())?;
    let mut handles = [
      child_input.as_raw_handle(),
      child_output.as_raw_handle(),
      child_error.as_raw_handle(),
    ];
    let mut jobs = [job.0.as_raw_handle()];
    let mut attrs = LaunchAttributes::new(&mut handles, &mut jobs)?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = u32::try_from(size_of_val(&startup)).map_err(|source| Error::StartAgent(io::Error::other(source)))?;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.lpDesktop = desktop.name_mut();
    startup.StartupInfo.hStdInput = child_input.as_raw_handle();
    startup.StartupInfo.hStdOutput = child_output.as_raw_handle();
    startup.StartupInfo.hStdError = child_error.as_raw_handle();
    startup.lpAttributeList = attrs.ptr();

    let (process, thread) = console::with_private_console(|| {
      let mut info = PROCESS_INFORMATION::default();
      // Open the image and working directory as the workload, not LocalSystem.
      let _identity = Impersonation::for_user(self.as_handle()).map_err(Error::StartAgent)?;
      // SAFETY: The token, attribute list, pipe handles, Windows strings,
      // environment block, and output record stay valid through the call.
      let created = unsafe {
        CreateProcessAsUserW(
          self.as_handle().as_raw_handle(),
          executable_name.as_ptr(),
          command.as_mut_ptr(),
          null(),
          null(),
          1,
          CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
          env.as_ptr().cast(),
          directory.as_ptr(),
          &raw const startup.StartupInfo,
          &raw mut info,
        )
      };
      if created == 0 {
        return Err(Error::StartAgent(io::Error::last_os_error()));
      }
      // SAFETY: Successful creation transfers two independent handles.
      Ok(unsafe {
        (
          OwnedHandle::from_raw_handle(info.hProcess),
          OwnedHandle::from_raw_handle(info.hThread),
        )
      })
    })?;
    Ok((
      WindowsSuspendedProcess {
        process: JobProcess {
          _job: job,
          handle: process,
          _desktop: desktop,
        },
        initial_thread: thread,
      },
      WindowsAgentStdio { input, output, error },
    ))
  }
}

fn utf16z(value: &OsStr) -> Result<Vec<u16>> {
  let mut out: Vec<_> = value.encode_wide().collect();
  if out.contains(&0) {
    return Err(Error::StartAgent(io::Error::new(
      io::ErrorKind::InvalidInput,
      "null byte in a Windows launch argument",
    )));
  }
  out.push(0);
  Ok(out)
}

fn command_line(exe: &OsStr, args: &[&OsStr]) -> Result<Vec<u16>> {
  const SPACE: u16 = b' ' as u16;
  const QUOTE: u16 = b'"' as u16;
  const SLASH: u16 = b'\\' as u16;
  let mut out = Vec::new();
  for arg in std::iter::once(exe).chain(args.iter().copied()) {
    let first = out.is_empty();
    if !first {
      out.push(SPACE);
    }
    let quote = first || arg.is_empty() || arg.encode_wide().any(|unit| matches!(unit, SPACE | 9));
    if quote {
      out.push(QUOTE);
    }
    let mut slashes = 0usize;
    for unit in arg.encode_wide() {
      if unit == 0 {
        return Err(Error::StartAgent(io::Error::new(
          io::ErrorKind::InvalidInput,
          "null byte in a Windows argument",
        )));
      }
      if unit == SLASH {
        slashes = slashes.saturating_add(1);
        continue;
      }
      if unit == QUOTE {
        out.extend(std::iter::repeat_n(SLASH, slashes.saturating_add(1)));
      }
      out.extend(std::iter::repeat_n(SLASH, slashes));
      slashes = 0;
      out.push(unit);
    }
    out.extend(std::iter::repeat_n(SLASH, if quote { slashes.saturating_mul(2) } else { slashes }));
    if quote {
      out.push(QUOTE);
    }
  }
  out.push(0);
  Ok(out)
}

fn environment_block(env: &[(String, String)]) -> Result<Vec<u16>> {
  let mut entries = Vec::with_capacity(env.len());
  for (name, value) in env {
    if name.is_empty() || name.contains(['\0', '=']) || value.contains('\0') {
      return Err(Error::StartAgent(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid Windows environment entry",
      )));
    }
    let name: Vec<_> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut lower = 0;
    let mut upper = entries.len();
    while lower < upper {
      let middle = usize::midpoint(lower, upper);
      let (existing, _): &(Vec<u16>, &str) = entries
        .get(middle)
        .ok_or_else(|| Error::StartAgent(io::Error::other("invalid environment insertion point")))?;
      match compare_names(&name, existing)? {
        Ordering::Less => upper = middle,
        Ordering::Greater => lower = middle.saturating_add(1),
        Ordering::Equal => {
          return Err(Error::StartAgent(io::Error::new(
            io::ErrorKind::InvalidInput,
            "duplicate Windows environment name",
          )));
        }
      }
    }
    entries.insert(lower, (name, value.as_str()));
  }

  let mut block = Vec::new();
  for (mut name, value) in entries {
    name.pop();
    block.extend(name);
    block.push(u16::from(b'='));
    block.extend(value.encode_utf16());
    block.push(0);
  }
  if block.is_empty() {
    block.push(0);
  }
  block.push(0);
  Ok(block)
}

fn compare_names(left: &[u16], right: &[u16]) -> Result<Ordering> {
  // SAFETY: Both inputs are owned, null-terminated UTF-16 names encoded above.
  match unsafe { CompareStringOrdinal(left.as_ptr(), -1, right.as_ptr(), -1, 1) } {
    1 => Ok(Ordering::Less),
    2 => Ok(Ordering::Equal),
    3 => Ok(Ordering::Greater),
    _ => Err(Error::StartAgent(io::Error::last_os_error())),
  }
}

fn inheritable(handle: BorrowedHandle<'_>) -> Result<OwnedHandle> {
  let mut duplicate = null_mut();
  // SAFETY: Both pseudo-handles represent the current process. The borrowed
  // handle is valid and the duplicated handle is written to a live output slot.
  let success = unsafe {
    let this = GetCurrentProcess();
    DuplicateHandle(this, handle.as_raw_handle(), this, &raw mut duplicate, 0, 1, DUPLICATE_SAME_ACCESS)
  };
  if success == 0 {
    return Err(Error::StartAgent(io::Error::last_os_error()));
  }
  // SAFETY: DuplicateHandle transferred ownership to the caller.
  Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

struct LaunchAttributes<'a> {
  storage: Vec<usize>,
  _attributes: PhantomData<&'a mut [HANDLE]>,
}

impl<'a> LaunchAttributes<'a> {
  fn new(handles: &'a mut [HANDLE; 3], jobs: &'a mut [HANDLE; 1]) -> Result<Self> {
    const ATTRIBUTE_COUNT: u32 = 2;
    let mut bytes = 0;
    // SAFETY: A null list requests the required buffer size.
    unsafe { InitializeProcThreadAttributeList(null_mut(), ATTRIBUTE_COUNT, 0, &raw mut bytes) };
    if io::Error::last_os_error().raw_os_error().map(i32::cast_unsigned) != Some(ERROR_INSUFFICIENT_BUFFER) {
      return Err(Error::StartAgent(io::Error::last_os_error()));
    }
    let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    // SAFETY: The pointer-aligned buffer has at least the number of bytes Windows requested.
    if unsafe { InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), ATTRIBUTE_COUNT, 0, &raw mut bytes) } == 0 {
      return Err(Error::StartAgent(io::Error::last_os_error()));
    }
    let mut list = Self {
      storage,
      _attributes: PhantomData,
    };
    list.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles)?;
    list.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs)?;
    Ok(list)
  }

  fn set(&mut self, attribute: u32, handles: &'a mut [HANDLE]) -> Result<()> {
    // SAFETY: The list has space for two distinct attributes. The corresponding
    // handles and the array storing them outlive the list.
    let updated = unsafe {
      UpdateProcThreadAttribute(
        self.ptr(),
        0,
        attribute as usize,
        handles.as_mut_ptr().cast(),
        size_of_val(handles),
        null_mut(),
        null_mut(),
      )
    };
    if updated == 0 {
      return Err(Error::StartAgent(io::Error::last_os_error()));
    }
    Ok(())
  }

  fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
    self.storage.as_mut_ptr().cast()
  }
}

impl Drop for LaunchAttributes<'_> {
  fn drop(&mut self) {
    // SAFETY: This value owns one initialized attribute list.
    unsafe { DeleteProcThreadAttributeList(self.ptr()) };
  }
}

#[cfg(test)]
mod tests;
