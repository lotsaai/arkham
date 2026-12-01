//! Key and certificate material a rule names: a file the operator's config
//! points at, or bytes an adapter read from the operator's own source and
//! holds in memory. Held material is never written anywhere.

use std::borrow::Cow;
use std::fmt;
use std::fs::read;
use std::hash::{Hash, Hasher};
use std::io::Error as IoError;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use secrecy::{ExposeSecret as _, SecretBox};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Key or certificate material for one grant.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Material {
  /// A file the operator's config names, read when the material is used.
  File(PathBuf),
  /// Bytes held in memory under a name unique within one snapshot.
  Held(Held),
}

/// Material an adapter holds in memory. Equality and hashing go by name,
/// which is unique within one snapshot; the bytes never print.
#[derive(Clone, Debug)]
pub struct Held {
  name: String,
  bytes: Arc<SecretBox<[u8]>>,
}

impl Held {
  /// Hold `bytes` under `name`.
  #[must_use]
  pub fn new(name: impl Into<String>, bytes: Vec<u8>) -> Self {
    Self {
      name: name.into(),
      bytes: Arc::new(SecretBox::new(bytes.into_boxed_slice())),
    }
  }

  /// The name the material is held under.
  #[must_use]
  pub fn name(&self) -> &str {
    &self.name
  }
}

impl PartialEq for Held {
  fn eq(&self, other: &Self) -> bool {
    self.name == other.name
  }
}

impl Eq for Held {}

impl Hash for Held {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.name.hash(state);
  }
}

impl Material {
  /// The material's bytes: the file's contents, or the held bytes.
  ///
  /// # Errors
  ///
  /// Returns an error when a file cannot be read.
  pub fn read(&self) -> Result<Cow<'_, [u8]>, IoError> {
    match self {
      Self::File(path) => read(path).map(Cow::Owned),
      Self::Held(held) => Ok(Cow::Borrowed(held.bytes.expose_secret())),
    }
  }

  /// The file this material is, when it is one.
  #[must_use]
  pub fn path(&self) -> Option<&Path> {
    match self {
      Self::File(path) => Some(path),
      Self::Held(_) => None,
    }
  }
}

impl fmt::Display for Material {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::File(path) => write!(f, "{}", path.display()),
      Self::Held(held) => write!(f, "held material `{}`", held.name),
    }
  }
}

impl fmt::Debug for Material {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::File(path) => f.debug_tuple("File").field(path).finish(),
      Self::Held(held) => f.debug_tuple("Held").field(&held.name).finish(),
    }
  }
}

impl From<PathBuf> for Material {
  fn from(path: PathBuf) -> Self {
    Self::File(path)
  }
}

impl<'de> Deserialize<'de> for Material {
  fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    PathBuf::deserialize(deserializer).map(Self::File)
  }
}

impl Serialize for Material {
  fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(self)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn held_material_reads_its_bytes_and_never_prints_them() {
    let held = Material::Held(Held::new("kube-admin.key", b"REAL-KEY".to_vec()));
    assert_eq!(held.read().unwrap().as_ref(), b"REAL-KEY");
    assert!(!format!("{held:?} {held}").contains("REAL-KEY"));
    assert_eq!(held.path(), None);
  }
}
