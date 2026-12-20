//! Daemon-side session preparation.

mod ambient;
mod error;
mod format;
mod material;
mod prepare;
mod rewrites;

pub use arkham_projection::CaKeySource;
pub use error::Error;
#[cfg(windows)]
pub use prepare::{PinnedWindowsFile, pin_windows_projection, uncovered_windows_material};
pub use prepare::{
  PreparedSession, ProjectLaunch, Registration, ScopedProject, SessionCa, prepare_process, prepare_registration, prepare_scoped,
  prepare_session, scoped_source,
};

/// Result of session preparation.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod files_model;

#[cfg(test)]
mod requirement_gaps;
