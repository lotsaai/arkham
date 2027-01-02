//! Transfer opaque WFP redirect records between the guest and upstream sockets.

use std::fmt;
use std::io::{self, ErrorKind};
use std::os::windows::io::AsRawSocket;
use std::ptr::{null, null_mut};
use std::sync::Arc;

use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::Networking::WinSock::{
  SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS, SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS, SOCKET_ERROR, WSAGetLastError, WSAIoctl,
};

// Start with the size suggested by Microsoft, then use the required size from Winsock.
const INITIAL_RECORD_BYTES: usize = 1024;

/// Opaque WFP redirect records copied from an accepted TCP socket.
#[derive(Clone)]
pub struct RedirectRecords(Arc<[u8]>);

impl fmt::Debug for RedirectRecords {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RedirectRecords").finish_non_exhaustive()
  }
}

impl RedirectRecords {
  /// Retrieve the WFP redirect records from an accepted socket.
  ///
  /// # Errors
  ///
  /// Returns an error on Winsock failure, failed allocation, or an invalid or
  /// empty response.
  pub fn query(socket: &impl AsRawSocket) -> io::Result<Self> {
    let mut initial = [0; INITIAL_RECORD_BYTES];
    let mut returned = 0;
    match Self::query_into(socket, &mut initial, &mut returned) {
      Ok(()) => Self::from_output(&initial, returned),
      Err(err) if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER.cast_signed()) => {
        let required = returned as usize;
        if required <= initial.len() {
          return Err(err);
        }
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(required).map_err(io::Error::other)?;
        buffer.resize(required, 0);
        returned = 0;
        Self::query_into(socket, &mut buffer, &mut returned)?;
        Self::from_output(&buffer, returned)
      }
      Err(err) => Err(err),
    }
  }

  fn from_output(buffer: &[u8], returned: u32) -> io::Result<Self> {
    let bytes = buffer
      .get(..returned as usize)
      .filter(|bytes| !bytes.is_empty())
      .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid WFP redirect record length"))?;
    Ok(Self(Arc::from(bytes)))
  }

  fn query_into(socket: &impl AsRawSocket, buffer: &mut [u8], returned: &mut u32) -> io::Result<()> {
    let raw = raw_socket(socket)?;
    let size = buffer_size(buffer)?;
    // SAFETY: Winsock receives a writable slice of the stated size and an
    // exclusive byte count. Null overlapped and completion arguments make the
    // call synchronous, so neither borrow can outlive the call.
    let status = unsafe {
      WSAIoctl(
        raw,
        SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
        null(),
        0,
        buffer.as_mut_ptr().cast(),
        size,
        &raw mut *returned,
        null_mut(),
        None,
      )
    };
    winsock_result(status)
  }

  pub(super) fn apply(&self, socket: &impl AsRawSocket) -> io::Result<()> {
    let raw = raw_socket(socket)?;
    let size = buffer_size(&self.0)?;
    let mut returned = 0;
    // SAFETY: The immutable bytes are a Winsock input buffer and `returned`
    // is writable. This call is synchronous and the buffers live until it returns.
    let status = unsafe {
      WSAIoctl(
        raw,
        SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS,
        self.0.as_ptr().cast(),
        size,
        null_mut(),
        0,
        &raw mut returned,
        null_mut(),
        None,
      )
    };
    winsock_result(status)
  }
}

fn raw_socket(socket: &impl AsRawSocket) -> io::Result<usize> {
  usize::try_from(socket.as_raw_socket()).map_err(|source| io::Error::new(ErrorKind::InvalidInput, source))
}

fn buffer_size(buffer: &[u8]) -> io::Result<u32> {
  u32::try_from(buffer.len()).map_err(|source| io::Error::new(ErrorKind::InvalidInput, source))
}

fn winsock_result(status: i32) -> io::Result<()> {
  if status == SOCKET_ERROR {
    // SAFETY: Winsock exposes the calling thread's last error without pointers.
    return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::RedirectRecords;
  use tokio::net::{TcpListener, TcpStream};

  #[tokio::test]
  async fn ordinary_tcp_accept_has_no_redirect_records() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    RedirectRecords::query(&accepted).expect_err("an ordinary connection has no WFP redirect records");
    drop(client);
  }
}
