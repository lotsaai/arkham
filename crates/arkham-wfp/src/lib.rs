//! Windows Filtering Platform capture and kernel-attributed TCP handoff.

#![cfg(windows)]

use std::fs::{File, OpenOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU64;
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};
use std::ptr::null_mut;
use std::sync::Mutex;

use arkham_proxy::{RamaTcpListener, bind_explicit};
use rama::error::BoxError;
use rama::extensions::Extension;
use rama::net::client::ConnectorTarget;
use rama::net::socket::windows::{ConnectorTargetFromWfpContextLayer, WfpContextDecoder};
use rama::tcp::stream::TcpStream;
use rama::{Layer, Service};
use tokio::task::JoinSet;
use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::System::IO::DeviceIoControl;

const DEVICE_PATH: &str = r"\\.\ArkhamWfp";
const IOCTL_CONFIGURE: u32 = 0xa120_a000;
const IOCTL_REGISTER: u32 = 0xa120_a004;
const IOCTL_PROJECT: u32 = 0xa120_a008;
const IOCTL_PROJECT_DISCARD: u32 = 0xa120_a00c;
const PROTOCOL_VERSION: u8 = 2;

/// Errors from starting or running Windows capture.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// The signed driver must be installed, running, and accessible.
  #[error("opening the Arkham WFP driver device")]
  Device(#[source] io::Error),
  /// The driver rejected activation of capture and filesystem enforcement.
  #[error("activating Arkham Windows capture and filesystem enforcement")]
  Configure(#[source] io::Error),
  /// A prior registration transaction did not complete.
  #[error("sandbox registration transaction was interrupted")]
  RegistrationInterrupted,
  /// The driver rejected a sandbox process registration.
  #[error("registering an Arkham WFP sandbox process")]
  Register(#[source] io::Error),
  /// The project file policy could not be encoded for the driver.
  #[error("encoding the Arkham filesystem projection: {0}")]
  ProjectionRequest(#[source] io::Error),
  /// The driver rejected the filesystem projection.
  #[error("registering the Arkham filesystem projection ({files} files): {source}")]
  Projection {
    /// Number of protected files in the request.
    files: usize,
    /// Windows driver error.
    #[source]
    source: io::Error,
  },
  /// The failed registration left a file policy that the driver could not discard.
  #[error("registering the sandbox process and discarding its staged file policy: {cleanup}")]
  RegistrationCleanup {
    /// The cause of the failed process registration.
    #[source]
    source: io::Error,
    /// The independent cleanup failure.
    cleanup: io::Error,
  },
  /// Could not obtain a loopback listener.
  #[error("binding a WFP redirect listener")]
  Bind(#[from] arkham_proxy::Error),
  /// Could not identify a listener's assigned port.
  #[error("reading a WFP redirect listener address")]
  ListenerAddress(#[source] io::Error),
  /// A redirect listener could not accept another connection.
  #[error("accepting a WFP redirect")]
  Accept(#[source] io::Error),
}

/// Result of a WFP capture operation.
pub type Result<T> = std::result::Result<T, Error>;

/// A protected existing file and the permitted response to opening it.
///
/// Open all handles with read data and read attributes, sharing only reads.
/// The kernel pins these identities for the lifetime of the sandbox.
#[derive(Debug, Clone, Copy)]
pub enum ProtectedFile<'a> {
  /// Do not allow the sandbox to open the original by any alias.
  Deny {
    /// The pinned original.
    original: &'a File,
  },
  /// Redirect the registered path to the decoy and deny other aliases.
  Project {
    /// The pinned original.
    original: &'a File,
    /// The pinned decoy file.
    forged: &'a File,
  },
}

/// A TCP connection attributed by the WFP driver, before any payload is read.
#[derive(Debug)]
pub struct CapturedTcp {
  stream: TcpStream,
  destination: Destination,
}

impl CapturedTcp {
  /// Extract the original socket, registered project tag, and destination.
  #[must_use]
  pub fn into_parts(self) -> (TcpStream, NonZeroU64, SocketAddr) {
    (self.stream, self.destination.project, self.destination.original)
  }
}

/// Owns the loopback listeners and their exclusive registration with WFP.
#[derive(Debug)]
pub struct Capture {
  device: File,
  registration: Mutex<()>,
  v4: RamaTcpListener,
  v6: RamaTcpListener,
}

impl Capture {
  /// Bind the redirect endpoints and activate them in the running driver.
  ///
  /// # Errors
  ///
  /// Returns an error unless both listeners are bound and the driver accepts
  /// this process as capture owner with the filesystem filter attached.
  pub async fn start() -> Result<Self> {
    let v4 = bind_explicit(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let v6 = bind_explicit(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await?;
    let port_v4 = v4.local_addr().map_err(Error::ListenerAddress)?.port();
    let port_v6 = v6.local_addr().map_err(Error::ListenerAddress)?.port();

    let device = OpenOptions::new().write(true).open(DEVICE_PATH).map_err(Error::Device)?;
    let mut request = [0; 16];
    request[..4].copy_from_slice(&u32::from(PROTOCOL_VERSION).to_le_bytes());
    request[4..6].copy_from_slice(&port_v4.to_le_bytes());
    request[6..8].copy_from_slice(&port_v6.to_le_bytes());
    ioctl(&device, IOCTL_CONFIGURE, &request).map_err(Error::Configure)?;

    Ok(Self {
      device,
      registration: Mutex::new(()),
      v4,
      v6,
    })
  }

  /// Install the project file policy and register a suspended sandbox root.
  ///
  /// The caller must not let the root execute before both registrations succeed.
  /// The driver references the process object, not its numeric process ID.
  ///
  /// # Errors
  ///
  /// Returns an error if the policy cannot be encoded, the previous transaction
  /// panicked, or either enforcement layer rejects the registration.
  pub fn register(&self, process: BorrowedHandle<'_>, project: NonZeroU64, files: &[ProtectedFile<'_>]) -> Result<()> {
    // The controller owns the sole pending projection until registration or discard.
    // A poisoned lock cannot establish whether that projection was consumed.
    let Ok(_registration) = self.registration.lock() else {
      return Err(Error::RegistrationInterrupted);
    };
    let file_policy = encode_file_policy(project, files).map_err(Error::ProjectionRequest)?;
    ioctl(&self.device, IOCTL_PROJECT, &file_policy).map_err(|source| Error::Projection {
      files: files.len(),
      source,
    })?;

    let mut request = [0; 24];
    request[..4].copy_from_slice(&u32::from(PROTOCOL_VERSION).to_le_bytes());
    request[8..16].copy_from_slice(&(process.as_raw_handle() as usize as u64).to_le_bytes());
    request[16..].copy_from_slice(&project.get().to_le_bytes());

    if let Err(source) = ioctl(&self.device, IOCTL_REGISTER, &request) {
      let discard = file_policy_header(project, 0);
      match ioctl(&self.device, IOCTL_PROJECT_DISCARD, &discard) {
        Ok(()) => {}
        Err(error) if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NOT_FOUND) => {
          // The failed request already consumed and released its staged policy.
        }
        Err(cleanup) => return Err(Error::RegistrationCleanup { source, cleanup }),
      }
      return Err(Error::Register(source));
    }
    Ok(())
  }

  /// Pass only kernel-attributed TCP streams to the daemon's project router.
  /// Dropping the serving future also cancels every active relay task.
  ///
  /// # Errors
  ///
  /// Returns an error if an active listener stops.
  pub async fn serve<F, Fut>(&self, route: F) -> Result<()>
  where
    F: Clone + Fn(CapturedTcp) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::result::Result<(), BoxError>> + Send + 'static,
  {
    let service = ConnectorTargetFromWfpContextLayer::new(Decode).layer(Relay(route));
    let mut guests = JoinSet::new();
    loop {
      let incoming = tokio::select! {
        incoming = self.v4.accept() => incoming,
        incoming = self.v6.accept() => incoming,
        _ = guests.join_next(), if !guests.is_empty() => continue,
      };
      let (guest, _) = incoming.map_err(Error::Accept)?;
      let service = service.clone();
      guests.spawn(async move { service.serve(guest).await });
    }
  }
}

fn file_policy_header(project: NonZeroU64, count: u32) -> [u8; 16] {
  let mut header = [0; 16];
  header[..4].copy_from_slice(&u32::from(PROTOCOL_VERSION).to_le_bytes());
  header[4..8].copy_from_slice(&count.to_le_bytes());
  header[8..].copy_from_slice(&project.get().to_le_bytes());
  header
}

fn file_policy_len(count: u32) -> io::Result<usize> {
  // DeviceIoControl takes the total length as a DWORD, not just the entry count.
  let len = count
    .checked_mul(16)
    .and_then(|size| size.checked_add(16))
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "filesystem projection request is too large"))?;
  usize::try_from(len).map_err(io::Error::other)
}

fn encode_file_policy(project: NonZeroU64, files: &[ProtectedFile<'_>]) -> io::Result<Vec<u8>> {
  let count = u32::try_from(files.len()).map_err(io::Error::other)?;
  let len = file_policy_len(count)?;
  let header = file_policy_header(project, count);
  let mut bytes = Vec::new();
  bytes.try_reserve_exact(len).map_err(io::Error::other)?;
  bytes.extend_from_slice(&header);
  for file in files {
    let (original, forged) = match *file {
      ProtectedFile::Deny { original } => (original, 0),
      ProtectedFile::Project { original, forged } => (original, forged.as_raw_handle() as usize as u64),
    };
    bytes.extend_from_slice(&(original.as_raw_handle() as usize as u64).to_le_bytes());
    bytes.extend_from_slice(&forged.to_le_bytes());
  }
  Ok(bytes)
}

fn ioctl(device: &File, code: u32, input: &[u8]) -> io::Result<()> {
  let mut written = 0;
  let len = u32::try_from(input.len()).map_err(io::Error::other)?;
  // SAFETY: `device` is synchronous, `input` is borrowed for the call, and
  // neither IOCTL returns bytes. Windows copies the input before dispatching.
  let ok = unsafe {
    DeviceIoControl(
      device.as_raw_handle(),
      code,
      input.as_ptr().cast(),
      len,
      null_mut(),
      0,
      &raw mut written,
      null_mut(),
    )
  };
  if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[derive(Debug, Clone, Copy, Extension)]
struct Destination {
  original: SocketAddr,
  project: NonZeroU64,
}

#[derive(Clone, Copy)]
struct Decode;

impl WfpContextDecoder for Decode {
  type Context = Destination;
  type Error = io::Error;

  fn decode(&self, bytes: &[u8]) -> io::Result<(Destination, ConnectorTarget)> {
    let Some(([b'A', b'K', b'H', b'M', PROTOCOL_VERSION, family, low, high, tag @ ..], address)) = bytes.split_first_chunk::<16>() else {
      return Err(invalid_context());
    };
    let port = u16::from_le_bytes([*low, *high]);
    let project = NonZeroU64::new(u64::from_le_bytes(*tag)).ok_or_else(invalid_context)?;
    if port == 0 {
      return Err(invalid_context());
    }

    let address: &[u8; 16] = address
      .try_into()
      .map_err(|source| io::Error::new(io::ErrorKind::InvalidData, source))?;
    let ip = match (*family, address) {
      (4, [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]) => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
      (6, _) => IpAddr::V6(Ipv6Addr::from(*address)),
      _ => return Err(invalid_context()),
    };
    let original = SocketAddr::new(ip, port);
    Ok((Destination { original, project }, ConnectorTarget::from(original)))
  }
}

fn invalid_context() -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, "invalid Arkham WFP redirect context")
}

#[derive(Clone)]
struct Relay<F>(F);

impl<F, Fut> Service<TcpStream> for Relay<F>
where
  F: Fn(CapturedTcp) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = std::result::Result<(), BoxError>> + Send + 'static,
{
  type Output = ();
  type Error = BoxError;

  async fn serve(&self, input: TcpStream) -> std::result::Result<(), BoxError> {
    // An ordinary loopback connection has no kernel redirect context.
    let destination = *input.extensions.get_ref::<Destination>().ok_or_else(invalid_context)?;
    (self.0)(CapturedTcp {
      stream: input,
      destination,
    })
    .await
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const V4: [u8; 32] = *b"AKHM\x02\x04\xbb\x01\x08\x07\x06\x05\x04\x03\x02\x01\xc0\x00\x02\x01\0\0\0\0\0\0\0\0\0\0\0\0";

  #[test]
  fn file_policy_length_includes_the_header_in_the_ioctl_limit() {
    assert_eq!(file_policy_len(0x0fff_fffe).unwrap(), 0xffff_fff0);
    assert_eq!(file_policy_len(0x0fff_ffff).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  }

  #[test]
  fn preserves_the_project_and_destination_from_each_redirect() {
    let mut bytes = V4;
    let first = Decode.decode(&bytes).unwrap().0;
    assert_eq!(first.original, "192.0.2.1:443".parse::<SocketAddr>().unwrap());
    assert_eq!(first.project.get(), 0x0102_0304_0506_0708);

    bytes[5] = 6;
    bytes[8..16].copy_from_slice(&89u64.to_le_bytes());
    bytes[16..].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
    let second = Decode.decode(&bytes).unwrap().0;
    assert_eq!(second.original, "[2001:db8::1]:443".parse::<SocketAddr>().unwrap());
    assert_eq!(second.project.get(), 89);
  }

  #[test]
  fn invalid_context_never_produces_a_route() {
    Decode.decode(&V4[..31]).expect_err("truncated context");
    let mut bytes = V4;
    bytes[4] = 1;
    Decode.decode(&bytes).expect_err("old context version");
    bytes[4] = PROTOCOL_VERSION;
    bytes[20] = 1;
    Decode.decode(&bytes).expect_err("nonzero IPv4 padding");
    bytes[20] = 0;
    bytes[8..16].fill(0);
    Decode.decode(&bytes).expect_err("no project ID");
  }
}
