//! Line-delimited JSON between the daemon and its control clients: the
//! wrapper requesting admission to a sandbox, and `arkham approve` asking for a reload.
//!
//! The daemon selects the sandbox from the canonical working directory and
//! authenticates the wrapper through the kernel's peer credentials.

use std::collections::BTreeMap;
use std::path::PathBuf;

use arkham_config::WriteProfile;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

mod error;
#[cfg(target_os = "linux")]
mod socket;
#[cfg(windows)]
mod windows;

use arkham_launch_plan::LaunchPlan;
pub use error::{Error, Result};
#[cfg(target_os = "linux")]
pub use socket::{connect_daemon, ensure_socket_dir, trusted_socket};
#[cfg(windows)]
pub use windows::{
  WindowsAdmissionHello, WindowsAdmissionReply, WindowsBuilderRequest, WindowsClientIdentity, WindowsControlListener, WindowsControlPipe,
  WindowsLaunchRequest, WindowsPeer, WindowsPendingControl, WindowsPinnedLaunch, WindowsProjectionFiles, WindowsProjectionHandles,
  WindowsReadyAck, WindowsStdio, WindowsStdioHandles, accept_windows_launch, connect_windows_daemon, read_windows_message,
  read_windows_payload, write_windows_message, write_windows_payload,
};

/// Largest control message accepted.
const CONTROL_CAP: usize = 1024 * 1024;

/// The first line a control client sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ControlRequest {
  /// Find or open a sandbox and register its agent.
  Register(RegisterRequest),
  /// Prepare the live sandboxes `scope` covers again from their config.
  Reload {
    /// Which sandboxes.
    scope: ReloadScope,
  },
}

/// The sandboxes a reload covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ReloadScope {
  /// Every sandbox containing the project at `root`.
  Project {
    /// Project root, as the sandbox's record holds it.
    root: PathBuf,
  },
  /// Every sandbox.
  Global,
}

/// What the wrapper sends. `cwd` selects a project. It does not authorize one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRequest {
  /// Directory the wrapper was started in.
  pub cwd: PathBuf,
  /// Write profile for this launch.
  pub profile: WriteProfile,
  /// Environment of the agent process. The daemon copies the plan from this
  /// map and never from its own process environment.
  pub env: BTreeMap<String, String>,
}

/// The daemon's response at each step of session activation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum RegisterResponse {
  /// The wrapper must join this cgroup before requesting activation.
  Join {
    /// Project leaf the wrapper must join.
    cgroup: PathBuf,
  },
  /// The peer is placed and capture is active.
  Ready {
    /// Launch plan.
    plan: Box<LaunchPlan>,
  },
  /// Registration, activation or a reload was rejected.
  Rejected {
    /// Safe explanation for the client.
    error: String,
  },
  /// A reload prepared every sandbox it covers again.
  Reloaded {
    /// How many sandboxes it prepared again.
    sandboxes: usize,
  },
}

/// Path of the daemon socket, `$XDG_RUNTIME_DIR/arkham/daemon.sock`.
///
/// A missing or empty runtime directory is an error, so a pre-created
/// `/tmp/arkham-<uid>` cannot capture the socket.
///
/// # Errors
///
/// Returns [`Error::RuntimeDir`] when `XDG_RUNTIME_DIR` is unset or empty.
pub fn daemon_socket_path() -> Result<PathBuf> {
  let Some(base) = std::env::var_os("XDG_RUNTIME_DIR").filter(|value| !value.is_empty()) else {
    return Err(Error::RuntimeDir);
  };
  Ok(PathBuf::from(base).join("arkham").join("daemon.sock"))
}

/// Encode one control request.
///
/// # Errors
///
/// Returns [`Error::ControlMessage`] when the request cannot be encoded.
pub fn encode_request(request: &ControlRequest) -> Result<Vec<u8>> {
  serde_json::to_vec(request).map_err(|source| Error::ControlMessage { source })
}

/// Decode one control request.
///
/// # Errors
///
/// Returns [`Error::ControlMessage`] when `bytes` is not the request JSON.
pub fn decode_request(bytes: &[u8]) -> Result<ControlRequest> {
  serde_json::from_slice(bytes).map_err(|source| Error::ControlMessage { source })
}

/// Encode one daemon response.
///
/// # Errors
///
/// Returns [`Error::ControlMessage`] when the response cannot be encoded.
pub fn encode_response(response: &RegisterResponse) -> Result<Vec<u8>> {
  serde_json::to_vec(response).map_err(|source| Error::ControlMessage { source })
}

/// Decode one daemon response.
///
/// # Errors
///
/// Returns [`Error::ControlMessage`] when `bytes` is not the response JSON.
pub fn decode_response(bytes: &[u8]) -> Result<RegisterResponse> {
  serde_json::from_slice(bytes).map_err(|source| Error::ControlMessage { source })
}

/// Read one line, capped at 1 MiB.
///
/// # Errors
///
/// Returns [`Error::ControlLimit`] when the peer closes early or the line
/// exceeds the cap.
pub async fn read_line(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
  let mut buf = Vec::new();
  let mut byte = [0u8; 1];
  loop {
    let n = stream.read(&mut byte).await?;
    if n == 0 {
      return Err(Error::ControlLimit);
    }
    if byte[0] == b'\n' {
      return Ok(buf);
    }
    if buf.len() == CONTROL_CAP {
      return Err(Error::ControlLimit);
    }
    buf.push(byte[0]);
  }
}

/// Write `bytes` and a newline.
///
/// # Errors
///
/// Returns an error when the write fails.
pub async fn write_line(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
  stream.write_all(bytes).await?;
  stream.write_all(b"\n").await?;
  stream.flush().await?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn rejection_wire_format_and_safe_errors_are_preserved() {
    let response = RegisterResponse::Rejected { error: "denied".into() };
    assert_eq!(encode_response(&response).unwrap(), br#"{"type":"rejected","error":"denied"}"#);
    let err = decode_request(br#"{"secret":"MARKER_SECRET"}"#).unwrap_err();
    assert_eq!(err.registration_detail(), "registration failed");
    assert!(!err.registration_detail().contains("MARKER_SECRET"));
    assert_eq!(Error::RuntimeDir.registration_detail(), "XDG_RUNTIME_DIR is unset or not private");
  }

  #[test]
  fn register_and_reload_round_trip_and_an_untagged_register_line_is_refused() {
    let requests = [
      ControlRequest::Register(RegisterRequest {
        cwd: PathBuf::from("/work"),
        profile: WriteProfile::ReadOnly,
        env: BTreeMap::from([("TERM".to_string(), "xterm".to_string())]),
      }),
      ControlRequest::Reload {
        scope: ReloadScope::Project {
          root: PathBuf::from("/work"),
        },
      },
      ControlRequest::Reload {
        scope: ReloadScope::Global,
      },
    ];
    for request in requests {
      assert_eq!(decode_request(&encode_request(&request).unwrap()).unwrap(), request);
    }
    assert_eq!(
      encode_request(&ControlRequest::Reload {
        scope: ReloadScope::Global
      })
      .unwrap(),
      br#"{"type":"reload","scope":{"kind":"global"}}"#
    );
    let untagged = br#"{"cwd":"/work","profile":"read-only","env":{}}"#;
    assert!(matches!(decode_request(untagged), Err(Error::ControlMessage { .. })));
    let reloaded = RegisterResponse::Reloaded { sandboxes: 2 };
    assert!(matches!(
      decode_response(&encode_response(&reloaded).unwrap()).unwrap(),
      RegisterResponse::Reloaded { sandboxes: 2 }
    ));
  }

  #[tokio::test]
  async fn line_framing_rejects_early_close() {
    let (mut reader, mut writer) = tokio::io::duplex(64);
    write_line(&mut writer, b"hello").await.unwrap();
    assert_eq!(read_line(&mut reader).await.unwrap(), b"hello");
    drop(writer);
    assert!(matches!(read_line(&mut reader).await, Err(Error::ControlLimit)));
  }
}
