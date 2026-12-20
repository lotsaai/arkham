/// Errors in session registration and socket ownership checks.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// An I/O failure with no extra context.
  #[error(transparent)]
  Io(#[from] std::io::Error),
  /// The host wrapper found no daemon socket.
  #[error("no host daemon is running")]
  NoDaemon,
  /// A socket path or a directory created for it is not owned by this user.
  #[error("daemon socket is not owned by this user")]
  SocketOwner,
  /// The control pipe is not owned by `LocalSystem`.
  #[cfg(windows)]
  #[error("daemon pipe is not owned by LocalSystem")]
  WindowsPipeOwner,
  /// The pipe client's token and process could not be accepted as an operator.
  #[cfg(windows)]
  #[error("control pipe peer is not an authenticated operator")]
  WindowsPeer,
  /// A Windows admission message did not have the expected shape.
  #[cfg(windows)]
  #[error("invalid Windows admission message ({0:?})")]
  WindowsAdmissionMessage(serde_json::error::Category),
  /// The payload length cannot be encoded in the Windows admission header.
  #[cfg(windows)]
  #[error("Windows admission payload exceeds the 32-bit frame length")]
  WindowsAdmissionFrameSize(#[source] std::num::TryFromIntError),
  /// The receive buffer could not grow for the bytes received.
  #[cfg(windows)]
  #[error("could not allocate the Windows admission receive buffer")]
  WindowsAdmissionFrameAllocation(#[source] std::collections::TryReserveError),
  /// The builder's launch plan did not match its requested profile.
  #[cfg(windows)]
  #[error("the Windows launch plan does not match the requested write profile")]
  WindowsAdmissionProfile,
  /// A workload pipe could not cross the authenticated wrapper boundary.
  #[cfg(windows)]
  #[error("could not transfer Windows workload standard streams")]
  WindowsStdio(#[source] std::io::Error),
  /// A builder-supplied projection handle could not be pinned as a file.
  #[cfg(windows)]
  #[error("invalid Windows sandbox projection handle")]
  WindowsProjectionFile(#[source] std::io::Error),
  /// The client did not send its initial control frame in time.
  #[cfg(windows)]
  #[error("control pipe client did not send its initial frame in time")]
  WindowsControlTimeout(#[source] tokio::time::error::Elapsed),
  /// The runtime directory is unset, missing, or not private to this user.
  #[error("XDG_RUNTIME_DIR is unset or not private")]
  RuntimeDir,
  /// A control message was not valid JSON.
  #[error("control message is not valid")]
  ControlMessage {
    /// Why the message was rejected.
    #[source]
    source: serde_json::Error,
  },
  /// A control message exceeded the cap or ended early.
  #[error("control message exceeds 1 MiB or ended early")]
  ControlLimit,
}

/// Result of a protocol operation.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
  /// Return a safe registration error without exposing source details.
  #[must_use]
  pub fn registration_detail(&self) -> String {
    match self {
      Self::RuntimeDir | Self::SocketOwner | Self::NoDaemon => self.to_string(),
      Self::Io(_) => "session files could not be prepared".to_string(),
      Self::ControlMessage { .. } | Self::ControlLimit => "registration failed".to_string(),
      #[cfg(windows)]
      Self::WindowsPipeOwner
      | Self::WindowsPeer
      | Self::WindowsControlTimeout(_)
      | Self::WindowsProjectionFile(_)
      | Self::WindowsAdmissionMessage(_)
      | Self::WindowsAdmissionFrameSize(_)
      | Self::WindowsAdmissionFrameAllocation(_)
      | Self::WindowsAdmissionProfile
      | Self::WindowsStdio(_) => self.to_string(),
    }
  }
}
