//! Crate error type: every fallible API returns `Result<T, Error>`.

use std::io::Error as IoError;
use std::result::Result as StdResult;

use arkham_config::Material;
use russh::Error as RusshError;

/// Every way SSH configuration adaptation and the SSH legs can fail.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// Shared tool configuration failure.
  #[error(transparent)]
  Shared(#[from] arkham_tool_config::Error),
  /// SSH key generation, encoding, or host key load failure.
  #[error(transparent)]
  Pki(#[from] arkham_pki::Error),
  /// An ssh leg protocol failure.
  #[error(transparent)]
  Russh(#[from] RusshError),
  /// No ssh host key path is set or derivable for a granted ssh leg.
  #[error("ssh host key path is unset")]
  HostKeyUnset,
  /// An ssh leg key does not load.
  #[error("ssh key {material}: {source}")]
  Read {
    /// The key material.
    material: Material,
    /// Underlying read failure.
    #[source]
    source: IoError,
  },
}

impl Error {
  /// Return a safe registration failure category.
  #[must_use]
  pub fn registration_summary(&self) -> &'static str {
    match self {
      Self::Shared(source) => source.registration_summary(),
      Self::Pki(_) => "configuration could not be read",
      Self::Russh(_) | Self::HostKeyUnset | Self::Read { .. } => "registration failed",
    }
  }
}

/// Result of this crate's fallible APIs.
pub type Result<T, E = Error> = StdResult<T, E>;
