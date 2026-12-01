//! One `ssh://` allow entry served: the guest leg terminates here against a
//! decoy key, the upstream leg presents the real key. Keys are cached per
//! key triple; only the dial target assembles per connection.

use std::fmt::{self, Debug, Formatter};
use std::path::PathBuf;

use arkham_config::{Material, SshScope, config_dir};
use arkham_transport::{Conn, Error as TransportError, GuestStream, Prefixed, splice};
use dashmap::DashMap;
use tokio::io::AsyncReadExt as _;
use tokio::time::{Instant, timeout};

use crate::legs::{LegKeys, SshLegs, SshLegsFiles, Upstream};
use crate::{Error, Result};

/// One ssh scope plus the host key and `known_hosts` paths the proxy config
/// names.
pub(crate) struct SshRoute {
  /// The allow entry and its key material.
  pub(crate) scope: SshScope,
  /// Guest-leg host key path; the config dir default when unset.
  pub(crate) host_key: Option<PathBuf>,
  /// Arkham's own upstream `known_hosts`; the config dir default when unset.
  pub(crate) known_hosts: Option<PathBuf>,
  /// Keys, loaded once per key triple.
  pub(crate) keys: DashMap<(PathBuf, Material, Material), LegKeys>,
}

impl Debug for SshRoute {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    f.debug_struct("SshRoute").field("scope", &self.scope).finish_non_exhaustive()
  }
}

impl SshRoute {
  /// Legs for one connection: cached keys over fresh dial state.
  fn legs(&self, files: SshLegsFiles<'_>, upstream: Upstream) -> Result<SshLegs> {
    let key = (files.host_key.to_path_buf(), files.identity.clone(), files.guest_key.clone());
    if let Some(cached) = self.keys.get(&key) {
      return Ok(SshLegs::from_keys(&cached, files.known_hosts, upstream));
    }
    let legs = SshLegs::load(files, upstream)?;
    self.keys.insert(key, legs.keys());
    Ok(legs)
  }

  /// Only a banner announcing SSH-2.0 enters the leg; anything else on the
  /// port splices verbatim, because the scope does not own those bytes.
  pub(crate) async fn serve_stream(&self, mut guest: Box<dyn GuestStream>, conn: Conn<'_>) -> Result<(), TransportError> {
    // The transparent capture arrives with nothing read yet; the banner
    // is the first bytes every ssh client sends, so the prefix decides leg
    // versus splice — an empty initial must not splice.
    let mut banner = conn.initial.to_vec();
    let deadline = Instant::now()
      .checked_add(conn.budget)
      .ok_or(TransportError::DeadlineOverflow { budget: conn.budget })?;
    // The banner arrives in one segment in practice, but TCP does not
    // promise that: loop until the prefix is decided, not for one read.
    // Eight bytes settle it either way — a longer wait is a drip, not ssh.
    while banner.len() < 8 && b"SSH-2.0-".starts_with(&banner) {
      let remaining = deadline.saturating_duration_since(Instant::now());
      if remaining.is_zero() {
        return Ok(());
      }
      let mut buf = [0u8; 256];
      match timeout(remaining, guest.read(&mut buf)).await {
        Ok(Ok(0)) | Err(_) => return Ok(()),
        Ok(Err(source)) => return Err(source.into()),
        Ok(Ok(read)) => banner.extend_from_slice(buf.get(..read).unwrap_or_default()),
      }
    }
    if !banner.starts_with(b"SSH-2.0-") {
      return splice(guest, conn.dial_host, conn.port, conn.fwmark, conn.resolve, &banner).await;
    }
    self.bridge(guest, banner, conn).await.map_err(|source| TransportError::Protocol {
      protocol: "ssh",
      source: Box::new(source),
    })
  }

  /// Terminate the guest's session and bridge it to the dialed destination.
  async fn bridge(&self, guest: Box<dyn GuestStream>, banner: Vec<u8>, conn: Conn<'_>) -> Result<()> {
    let name = conn.host.unwrap_or(conn.dial_host).to_string();
    let dir = config_dir();
    let host_key = self
      .host_key
      .clone()
      .or_else(|| dir.as_ref().map(|dir| dir.join("ssh_host_ed25519")))
      .ok_or(Error::HostKeyUnset)?;
    let known_hosts = self
      .known_hosts
      .clone()
      .or_else(|| dir.map(|dir| dir.join("ssh_known_hosts")))
      .ok_or(Error::HostKeyUnset)?;
    let legs = self.legs(
      SshLegsFiles {
        host_key: &host_key,
        identity: &self.scope.identity,
        guest_key: &self.scope.guest_key,
        known_hosts: &known_hosts,
      },
      Upstream {
        host: conn.dial_host.to_string(),
        port: conn.port,
        name,
        fwmark: conn.fwmark,
        resolve: conn.resolve.clone(),
      },
    )?;
    legs.serve(Prefixed::new(banner, guest), conn.budget).await
  }
}
