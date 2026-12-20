//! Transfer only the wrapper ends of a workload's standard streams.

use std::io::{self, PipeReader, PipeWriter};
use std::num::NonZeroU64;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, RawHandle};
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::WindowsPeer;
use crate::{Error, Result};

/// Non-inheritable handles the daemon created in the authenticated wrapper.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsStdioHandles {
  input: NonZeroU64,
  output: NonZeroU64,
  error: NonZeroU64,
}

impl WindowsStdioHandles {
  fn into_parts(self) -> [NonZeroU64; 3] {
    [self.input, self.output, self.error]
  }
}

/// The wrapper's streams. These are never sent back through the control pipe.
#[derive(Debug)]
pub struct WindowsStdio {
  /// Input written by the wrapper.
  pub input: PipeWriter,
  /// Output read by the wrapper.
  pub output: PipeReader,
  /// Errors read by the wrapper.
  pub error: PipeReader,
}

impl WindowsStdio {
  /// Take ownership of the three handles after receiving the daemon's reply.
  ///
  /// # Safety
  ///
  /// The caller must have authenticated the daemon and received these handles
  /// in this session's admission response. Each handle must still be live in
  /// the current process and must not already have a Rust owner.
  ///
  /// # Errors
  ///
  /// Rejects duplicate handle numbers and pseudo-handles.
  pub unsafe fn take_handles(handles: WindowsStdioHandles) -> Result<Self> {
    let [input, output, error] = handles.into_parts();
    if input == output || input == error || output == error {
      return Err(invalid_handle());
    }
    let input = local_handle(input)?;
    let output = local_handle(output)?;
    let error = local_handle(error)?;
    // SAFETY: The caller guarantees the live, uniquely owned pipe ends came
    // from the authenticated daemon. None of the numbers are pseudo-handles.
    Ok(unsafe {
      Self {
        input: PipeWriter::from_raw_handle(input),
        output: PipeReader::from_raw_handle(output),
        error: PipeReader::from_raw_handle(error),
      }
    })
  }
}

impl WindowsPeer {
  /// Give the authenticated wrapper only the three daemon-created pipe ends.
  ///
  /// # Errors
  ///
  /// Returns an error when a pipe cannot be transferred to the pinned process.
  /// If a later transfer fails, earlier pipe ends cannot be used by the
  /// daemon and Windows closes them when that wrapper exits.
  pub fn duplicate_stdio(&self, input: &PipeWriter, output: &PipeReader, error: &PipeReader) -> Result<WindowsStdioHandles> {
    let process = self.process();
    Ok(WindowsStdioHandles {
      input: duplicate_pipe(process, input.as_handle())?,
      output: duplicate_pipe(process, output.as_handle())?,
      error: duplicate_pipe(process, error.as_handle())?,
    })
  }
}

fn duplicate_pipe(process: BorrowedHandle<'_>, pipe: BorrowedHandle<'_>) -> Result<NonZeroU64> {
  let mut remote = null_mut();
  // SAFETY: The process is pinned and grants handle duplication, the local
  // pipe is live, and remote points to writable storage. The result belongs
  // to the remote handle table and must not be closed in the daemon.
  let copied = unsafe {
    DuplicateHandle(
      GetCurrentProcess(),
      pipe.as_raw_handle(),
      process.as_raw_handle(),
      &raw mut remote,
      0,
      0,
      DUPLICATE_SAME_ACCESS,
    )
  };
  if copied == 0 {
    return Err(Error::WindowsStdio(io::Error::last_os_error()));
  }
  let handle = u64::try_from(remote as usize).map_err(|source| Error::WindowsStdio(io::Error::other(source)))?;
  NonZeroU64::new(handle).ok_or_else(invalid_handle)
}

fn local_handle(value: NonZeroU64) -> Result<RawHandle> {
  let value = isize::try_from(value.get()).map_err(|source| Error::WindowsStdio(io::Error::other(source)))?;
  Ok(value as RawHandle)
}

fn invalid_handle() -> Error {
  Error::WindowsStdio(io::ErrorKind::InvalidData.into())
}
