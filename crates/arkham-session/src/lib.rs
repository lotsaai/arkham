//! Daemon-side session preparation.

mod ambient;
mod error;
mod format;
mod material;
mod prepare;
mod rewrites;

pub use error::Error;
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
