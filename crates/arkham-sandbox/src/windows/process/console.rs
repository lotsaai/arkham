//! Give each suspended workload a console without asking its restricted token to create one.

use std::io;
use std::sync::PoisonError;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
  AllocConsole, FreeConsole, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
};

use super::super::PROCESS_UI_SETUP;
use crate::{Error, Result};

const STANDARD: [u32; 3] = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];

pub(super) fn with_private_console<T>(launch: impl FnOnce() -> Result<T>) -> Result<T> {
  let _lock = PROCESS_UI_SETUP.lock().unwrap_or_else(PoisonError::into_inner);
  let mut console = Console::allocate().map_err(Error::StartAgent)?;
  let result = console.restore_standard().map_err(Error::StartAgent).and_then(|()| launch());
  // The root is still suspended. The service must be detached before the
  // workload can use the console, even if setting up the launch failed.
  let detached = console.detach().map_err(Error::StartAgent);
  let child = result?;
  detached?;
  Ok(child)
}

struct Console {
  standard: [HANDLE; 3],
  attached: bool,
}

impl Console {
  fn allocate() -> io::Result<Self> {
    let mut standard = [std::ptr::null_mut(); 3];
    for (slot, id) in standard.iter_mut().zip(STANDARD) {
      // SAFETY: The selector is valid. Null is allowed for a missing stream.
      *slot = unsafe { GetStdHandle(id) };
      if *slot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
      }
    }
    // SAFETY: Console creation is serialized. If a console was already
    // attached, Windows rejects the request rather than replacing it.
    if unsafe { AllocConsole() } == 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(Self { standard, attached: true })
  }

  fn restore_standard(&self) -> io::Result<()> {
    let mut result = Ok(());
    for (id, handle) in STANDARD.into_iter().zip(self.standard) {
      // SAFETY: Restore the previously observed handle for this selector.
      // AllocConsole may replace the slot but does not own the old handle.
      if unsafe { SetStdHandle(id, handle) } == 0 && result.is_ok() {
        result = Err(io::Error::last_os_error());
      }
    }
    result
  }

  fn detach(&mut self) -> io::Result<()> {
    // SAFETY: This guard is responsible for the service's current console.
    let detached = if unsafe { FreeConsole() } == 0 {
      Err(io::Error::last_os_error())
    } else {
      self.attached = false;
      Ok(())
    };
    detached.and(self.restore_standard())
  }
}

impl Drop for Console {
  fn drop(&mut self) {
    if self.attached {
      let _ = self.detach();
    }
  }
}
