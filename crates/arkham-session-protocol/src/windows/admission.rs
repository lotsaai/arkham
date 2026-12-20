//! Admission on the authenticated Windows pipe, before starting a workload.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;

use arkham_config::WriteProfile;
use arkham_launch_plan::LaunchPlan;
use secrecy::zeroize::{Zeroize as _, Zeroizing};
use secrecy::{ExposeSecret as _, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use super::{WindowsControlPipe, WindowsPeer, WindowsProjectionFiles, WindowsProjectionHandles, WindowsStdioHandles};
use crate::{Error, Result, read_line};

const INITIAL_PAYLOAD_CAPACITY: usize = 8 * 1024;

/// Initial message sent by the operator's builder, before any project data.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsAdmissionHello {
  /// Canonical working directory chosen by the builder.
  pub cwd: PathBuf,
  /// Write policy requested for the workload.
  pub profile: WriteProfile,
}

/// A builder request during preparation, before it sends the launch plan.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum WindowsBuilderRequest {
  /// Mint a client-only certificate for a guest tool. The CA key stays put.
  ClientIdentity {
    /// Label passed to the client-identity issuer.
    name: String,
  },
  /// Preparation finished. The launch request and prepared credentials follow.
  Commit,
}

/// Client identity issued during preparation, with its private key redacted in debug output.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsClientIdentity {
  /// Client certificate chain in PEM format.
  pub certificate: String,
  /// Guest private key in PKCS8 PEM format.
  #[serde(serialize_with = "serialize_guest_key")]
  pub private_key: SecretString,
}

fn serialize_guest_key<S: Serializer>(key: &SecretString, serializer: S) -> std::result::Result<S::Ok, S::Error> {
  serializer.serialize_str(key.expose_secret())
}

/// Launch inputs the operator has already prepared, independent of credentials.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsLaunchRequest {
  /// Absolute executable path; the service does not search as `LocalSystem`.
  pub executable: PathBuf,
  /// Command arguments excluding the executable name.
  pub args: Vec<OsString>,
  /// Workload environment and confinement policy. It holds only decoys.
  pub plan: Box<LaunchPlan>,
  /// Projections opened by the authenticated builder until the service pins them.
  pub projection: Vec<WindowsProjectionHandles>,
}

/// Replies over the same pipe while the service owns the job.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum WindowsAdmissionReply {
  /// The builder may prepare files and credentials in its own account.
  Prepare {
    /// The daemon's public trust anchor, without any key material.
    ca_pem: Vec<u8>,
  },
  /// The suspended job has confinement and capture; the wrapper must acknowledge its streams.
  Ready {
    /// Pipe handles created in the wrapper process.
    stdio: WindowsStdioHandles,
  },
  /// Admission or the running session failed. No workload remains active.
  Rejected {
    /// Safe explanation for the operator.
    error: String,
  },
  /// The root exited and the service is closing its job.
  Exited {
    /// Windows process exit code.
    status: u32,
  },
}

/// Acknowledgement sent by the wrapper only after taking and forwarding its streams.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WindowsReadyAck {
  /// Standard streams are ready and the suspended workload may be resumed.
  StdioReady,
}

/// A launch and the file objects pinned from its authenticated builder.
#[derive(Debug)]
pub struct WindowsPinnedLaunch {
  /// Initial request kept for project selection.
  pub hello: WindowsAdmissionHello,
  /// Absolute executable to start under the builder-derived identity.
  pub executable: PathBuf,
  /// Arguments excluding the executable name.
  pub args: Vec<OsString>,
  /// Prepared decoy environment and confinement policy.
  pub plan: Box<LaunchPlan>,
  /// Original and forged file objects used by the driver.
  pub projection: Vec<WindowsProjectionFiles>,
}

/// Start builder preparation on its authenticated control connection.
///
/// Only the public CA and client-authentication identities are available
/// during preparation. The builder's launch and credential frames remain on
/// the same connection and use its pinned process handle.
///
/// # Errors
///
/// Returns an error if the hello is malformed or the authenticated connection
/// cannot complete preparation.
pub async fn accept_windows_launch(
  stream: &mut WindowsControlPipe,
  peer: &WindowsPeer,
  ca_pem: Vec<u8>,
  mut issue_client: impl FnMut(&str) -> Result<WindowsClientIdentity> + Send,
) -> Result<WindowsPinnedLaunch> {
  let data = read_line(stream).await?;
  let hello: WindowsAdmissionHello = serde_json::from_slice(&data).map_err(|source| Error::WindowsAdmissionMessage(source.classify()))?;
  write_windows_message(stream, &WindowsAdmissionReply::Prepare { ca_pem }).await?;
  while let WindowsBuilderRequest::ClientIdentity { name } = read_windows_message(stream).await? {
    let identity = issue_client(&name)?;
    write_windows_message(stream, &identity).await?;
  }
  let request: WindowsLaunchRequest = read_windows_message(stream).await?;
  if request.plan.profile != hello.profile {
    return Err(Error::WindowsAdmissionProfile);
  }
  let projection = request
    .projection
    .into_iter()
    .map(|rule| peer.pin_projection(rule))
    .collect::<Result<_>>()?;
  Ok(WindowsPinnedLaunch {
    hello,
    executable: request.executable,
    args: request.args,
    plan: request.plan,
    projection,
  })
}

/// Receive one typed message after authenticating both pipe endpoints.
///
/// The receive buffer is erased when decoding ends, including on error.
///
/// # Errors
///
/// Returns the framing error or a sanitized error for invalid JSON.
pub async fn read_windows_message<T: DeserializeOwned>(stream: &mut (impl AsyncRead + Unpin)) -> Result<T> {
  let mut data = Zeroizing::new(Vec::new());
  read_windows_payload(stream, &mut data).await?;
  serde_json::from_slice(&data).map_err(|source| Error::WindowsAdmissionMessage(source.classify()))
}

/// Send one typed message to the authenticated peer.
///
/// # Errors
///
/// Returns the framing error or a sanitized error if JSON encoding fails.
pub async fn write_windows_message<T: Serialize>(stream: &mut (impl AsyncWrite + Unpin), message: &T) -> Result<()> {
  let mut data = Zeroizing::new(Vec::new());
  serde_json::to_writer(&mut *data, message).map_err(|source| Error::WindowsAdmissionMessage(source.classify()))?;
  write_windows_payload(stream, &data).await
}

/// Read a little-endian `u32` length followed by exactly that many bytes.
///
/// Unlike the initial newline frame, this is used only after authentication.
/// After reading the header, this replaces the buffer contents and grows it
/// incrementally. The caller must zeroize the buffer when it carries secrets.
///
/// # Errors
///
/// Returns an I/O error on transport failure or early EOF, or
/// [`Error::WindowsAdmissionFrameAllocation`] if the receive buffer cannot grow.
/// A payload read failure can leave partial data in the buffer.
pub async fn read_windows_payload(stream: &mut (impl AsyncRead + Unpin), data: &mut Vec<u8>) -> Result<()> {
  let size = stream.read_u32_le().await?;
  let mut payload = stream.take(u64::from(size));
  data.zeroize();
  while payload.limit() != 0 {
    if data.len() == data.capacity() {
      let capacity = data.capacity().saturating_mul(2).max(INITIAL_PAYLOAD_CAPACITY).min(size as usize);
      let mut grown = Vec::new();
      grown.try_reserve_exact(capacity).map_err(Error::WindowsAdmissionFrameAllocation)?;
      grown.extend_from_slice(data);
      // A realloc would release the old secret bytes without clearing them.
      data.zeroize();
      *data = grown;
    }
    if payload.read_buf(data).await? == 0 {
      return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
  }
  Ok(())
}

/// Write one binary frame with a little-endian `u32` length after authentication.
///
/// # Errors
///
/// Returns [`Error::WindowsAdmissionFrameSize`] before writing if the payload exceeds
/// `u32::MAX` bytes, or returns the transport error.
pub async fn write_windows_payload(stream: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<()> {
  let size = u32::try_from(data.len()).map_err(Error::WindowsAdmissionFrameSize)?;
  stream.write_u32_le(size).await?;
  stream.write_all(data).await?;
  stream.flush().await?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn binary_payloads_preserve_newlines_and_the_next_frame() {
    let (mut sender, mut receiver) = tokio::io::duplex(64);
    write_windows_payload(&mut sender, b"first\n\0").await.unwrap();
    write_windows_payload(&mut sender, b"next").await.unwrap();
    let mut bytes = Vec::new();
    read_windows_payload(&mut receiver, &mut bytes).await.unwrap();
    assert_eq!(bytes, b"first\n\0");
    read_windows_payload(&mut receiver, &mut bytes).await.unwrap();
    assert_eq!(bytes, b"next");
  }

  #[tokio::test]
  async fn binary_payload_larger_than_one_mib_round_trips() {
    let mut payload = vec![0x5a; 1024 * 1024];
    payload.push(0xa5);
    let mut wire = Vec::new();
    write_windows_payload(&mut wire, &payload).await.unwrap();
    assert_eq!(wire[..4], [1, 0, 16, 0]);

    let mut bytes = Vec::new();
    read_windows_payload(&mut wire.as_slice(), &mut bytes).await.unwrap();
    assert!(bytes == payload, "decoded frame differs from the original payload");
  }

  #[tokio::test]
  async fn truncated_binary_payload_does_not_reserve_the_claimed_length() {
    const CLAIMED_SIZE: u32 = 8 * 1024 * 1024;
    let header = CLAIMED_SIZE.to_le_bytes();
    let mut wire = header.as_slice().chain(b"partial".as_slice());
    let mut bytes = Vec::new();
    assert!(matches!(
      read_windows_payload(&mut wire, &mut bytes).await,
      Err(Error::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
    ));
    assert!(bytes.capacity() < CLAIMED_SIZE as usize);
  }
}
