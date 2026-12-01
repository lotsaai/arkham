//! The decoy table of one sandbox: every piece of decoy material the
//! sandbox holds, generated on first use and kept, so every consumer and
//! every start of the daemon reads the same decoy for a secret.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{OpenOptions, create_dir_all, metadata, read_to_string, remove_file, rename};
use std::io::{Error as IoError, ErrorKind, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use rand::random;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::config::{DEFAULT_PATTERN, fit_template, render_template};

/// Name to decoy material: decoy strings by env name, and the decoy keys,
/// seeds and guest client pairs the adapters name. The agent holds every
/// entry, so the table is not secret and lives in a plain file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Decoys(BTreeMap<String, String>);

impl Decoys {
  /// The table stored at `path`; an empty table when no file exists yet.
  pub(crate) fn read(path: &Path) -> Result<Self, Error> {
    match read_to_string(path) {
      Ok(text) => toml::from_str(&text).map_err(|source| Error::ParseFile {
        path: path.to_path_buf(),
        source: Box::new(source),
      }),
      Err(err) if err.kind() == ErrorKind::NotFound => Ok(Self::default()),
      Err(source) => Err(Error::ReadFile {
        path: path.to_path_buf(),
        source,
      }),
    }
  }

  /// Store the table at `path`, replacing the file in one rename.
  pub(crate) fn write(&self, path: &Path) -> Result<(), Error> {
    let text = toml::to_string(self).map_err(|source| Error::RenderDecoys { source })?;
    write_atomic(path, text.as_bytes()).map_err(|source| Error::WriteFile {
      path: path.to_path_buf(),
      source,
    })
  }

  /// The entry stored under `name`, if any.
  #[must_use]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.0.get(name).map(String::as_str)
  }

  /// The decoy for `env`: the stored one when its length is `len` (any
  /// length when `len` is `None`), else a fresh random one rendered from
  /// `template` at `len`, stored and returned. A length change means the
  /// real value was replaced, which is a new secret with a new decoy.
  pub fn decoy(&mut self, env: &str, template: &str, len: Option<usize>) -> String {
    if let Some(stored) = self.0.get(env)
      && len.is_none_or(|len| stored.len() == len)
    {
      return stored.clone();
    }
    let fresh = random_decoy(template, len);
    self.0.insert(env.to_string(), fresh.clone());
    fresh
  }

  /// The entry stored under `name`, or the one `generate` makes, stored and
  /// returned: an adapter's decoy key, seed or other material, kept so
  /// preparing the sandbox again hands it the same bytes.
  ///
  /// # Errors
  ///
  /// Returns `generate`'s error.
  pub fn material<E>(&mut self, name: &str, generate: impl FnOnce() -> Result<String, E>) -> Result<String, E> {
    if let Some(stored) = self.0.get(name) {
      return Ok(stored.clone());
    }
    let fresh = generate()?;
    self.0.insert(name.to_string(), fresh.clone());
    Ok(fresh)
  }

  /// The certificate and key stored for `name`, or the pair `generate`
  /// makes, stored and returned: a guest client identity, kept as one
  /// unit so the two halves always belong together.
  ///
  /// # Errors
  ///
  /// Returns `generate`'s error.
  pub fn pair<E>(&mut self, name: &str, generate: impl FnOnce() -> Result<(String, String), E>) -> Result<(String, String), E> {
    let (cert_name, key_name) = (format!("{name}.cert"), format!("{name}.key"));
    if let (Some(cert), Some(key)) = (self.0.get(&cert_name), self.0.get(&key_name)) {
      return Ok((cert.clone(), key.clone()));
    }
    let (cert, key) = generate()?;
    self.0.insert(cert_name, cert.clone());
    self.0.insert(key_name, key.clone());
    Ok((cert, key))
  }

  /// Store `decoy` for `env`: a credential that is another secret's real
  /// value carries that secret's decoy under its own name too.
  pub fn share(&mut self, env: &str, decoy: &str) {
    self.0.insert(env.to_string(), decoy.to_string());
  }
}

/// A random decoy rendered from `template` (the default pattern when empty),
/// its last encoded segment resized so the decoy is `len` bytes long. A
/// template that cannot reach `len` renders as hex of it.
#[must_use]
pub fn random_decoy(template: &str, len: Option<usize>) -> String {
  let template = if template.is_empty() { DEFAULT_PATTERN } else { template };
  let seed = hex::encode(random::<[u8; 32]>());
  let shaped = render_template(template, &seed);
  let Some(len) = len.filter(|len| *len != 0 && *len != shaped.len()) else {
    return shaped;
  };
  let fitted = fit_template(template, shaped.len(), len).unwrap_or_else(|| format!("{{hex:{len}}}"));
  render_template(&fitted, &seed)
}

/// Write `bytes` to a temporary file beside `path`, then rename it over
/// `path`, so a reader never sees a partial file. The directory is created
/// when missing, and a file being replaced keeps its permission bits.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), IoError> {
  if let Some(dir) = path.parent() {
    create_dir_all(dir)?;
  }
  let mut name = OsString::from(".");
  name.push(path.file_name().ok_or_else(|| IoError::from(ErrorKind::InvalidInput))?);
  name.push(".tmp");
  let temp = path.with_file_name(name);
  let mode = match metadata(path) {
    Ok(existing) => existing.permissions().mode(),
    Err(err) if err.kind() == ErrorKind::NotFound => 0o666,
    Err(err) => return Err(err),
  };
  // Created with the final mode, so content never sits in a wider file; a
  // temporary left by an interrupted write would keep its own mode.
  match remove_file(&temp) {
    Ok(()) => {}
    Err(err) if err.kind() == ErrorKind::NotFound => {}
    Err(err) => return Err(err),
  }
  let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&temp)?;
  file.write_all(bytes)?;
  file.sync_all()?;
  rename(&temp, path)
}

#[cfg(test)]
mod tests {
  use std::convert::Infallible;

  use pretty_assertions::assert_eq;
  use tempfile::tempdir;

  use super::*;

  #[test]
  fn one_table_returns_one_decoy_per_name() {
    let mut decoys = Decoys::default();
    let first = decoys.decoy("GH_TOKEN", "ghp_{hex:40}", None);
    assert!(first.starts_with("ghp_"), "{first}");
    assert_eq!(first.len(), 44);
    assert_eq!(decoys.decoy("GH_TOKEN", "ghp_{hex:40}", None), first);
    assert_eq!(decoys.decoy("GH_TOKEN", "ghp_{hex:40}", Some(44)), first);
    assert_ne!(decoys.decoy("GH_OTHER", "ghp_{hex:40}", None), first);
  }

  #[test]
  fn two_tables_give_one_name_different_decoys() {
    let one = Decoys::default().decoy("GH_TOKEN", "ghp_{hex:40}", None);
    let two = Decoys::default().decoy("GH_TOKEN", "ghp_{hex:40}", None);
    assert_ne!(one, two);
  }

  #[test]
  fn a_length_change_gives_a_fresh_decoy_of_the_new_length() {
    let mut decoys = Decoys::default();
    let first = decoys.decoy("SERVICE_KEY", "sk-live-{hex:8}", Some(20));
    assert_eq!(first.len(), 20);
    let second = decoys.decoy("SERVICE_KEY", "sk-live-{hex:8}", Some(24));
    assert_eq!(second.len(), 24);
    assert!(second.starts_with("sk-live-"), "{second}");
    assert_eq!(decoys.get("SERVICE_KEY"), Some(second.as_str()));
  }

  #[test]
  fn read_and_write_keep_every_entry() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("decoys.toml");
    assert!(Decoys::read(&path).unwrap().get("GH_TOKEN").is_none());
    let mut decoys = Decoys::default();
    let first = decoys.decoy("GH_TOKEN", "ghp_{hex:40}", Some(44));
    let key = decoys.material("ssh-key", || Ok::<_, Infallible>("KEY".to_string())).unwrap();
    let pair = decoys
      .pair("guest", || Ok::<_, Infallible>(("CERT".to_string(), "PRIVATE".to_string())))
      .unwrap();
    decoys.write(&path).unwrap();
    let mut back = Decoys::read(&path).unwrap();
    assert_eq!(back.decoy("GH_TOKEN", "ghp_{hex:40}", Some(44)), first);
    let never = || -> Result<String, &str> { Err("generated again") };
    assert_eq!(back.material("ssh-key", never).unwrap(), key);
    let never_pair = || -> Result<(String, String), &str> { Err("generated again") };
    assert_eq!(back.pair("guest", never_pair).unwrap(), pair);
  }

  #[test]
  fn a_replaced_file_keeps_its_permission_bits() {
    use std::fs::{Permissions, set_permissions};
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.toml");
    write_atomic(&path, b"first").unwrap();
    set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    write_atomic(&path, b"second").unwrap();
    assert_eq!(metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(read_to_string(&path).unwrap(), "second");
  }
}
