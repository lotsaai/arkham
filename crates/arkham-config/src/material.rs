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

/// Whether a file read for a proxy project may remain visible to its workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaterialAccess {
  /// Material the workload may already use, such as a public trust anchor.
  Public,
  /// Operator-only material, such as an upstream private key.
  Private,
}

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

#[cfg(any(windows, test))]
pub(crate) mod snapshot {
  use std::borrow::Cow;
  use std::collections::{HashMap, HashSet};
  use std::io;
  use std::path::Path;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicU64, Ordering};

  use secrecy::{ExposeSecret as _, SecretSlice};
  use serde::{Deserialize, Deserializer, Serialize, Serializer};

  use crate::{Error, Held, Material, MaterialAccess};

  static NEXT_SNAPSHOT: AtomicU64 = AtomicU64::new(0);

  /// A reference to held bytes within one snapshot. The wire has no file variant.
  #[derive(Clone, Copy, Deserialize, Serialize)]
  #[serde(transparent)]
  pub(crate) struct MaterialId(usize);

  impl MaterialId {
    pub(crate) fn resolve(self, materials: &[Held]) -> Result<Material, Error> {
      materials
        .get(self.0)
        .cloned()
        .map(Material::Held)
        .ok_or(Error::GrantSnapshotMaterial { index: self.0 })
    }
  }

  /// Material contents, borrowing operator-held bytes when encoding.
  pub(crate) struct MaterialBytes<'src>(Cow<'src, SecretSlice<u8>>);

  impl MaterialBytes<'_> {
    pub(crate) fn into_held(bytes: Vec<Self>) -> Vec<Held> {
      if bytes.is_empty() {
        return Vec::new();
      }
      // Distinct snapshots must not use equal cache keys solely because an index is reused.
      let namespace = NEXT_SNAPSHOT.fetch_add(1, Ordering::Relaxed);
      bytes
        .into_iter()
        .enumerate()
        .map(|(index, material)| Held {
          name: format!("ipc-material-{namespace}-{index}"),
          bytes: Arc::new(material.0.into_owned()),
        })
        .collect()
    }
  }

  impl Serialize for MaterialBytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.serialize_bytes(self.0.expose_secret())
    }
  }

  impl<'de> Deserialize<'de> for MaterialBytes<'_> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      Vec::<u8>::deserialize(deserializer).map(|bytes| Self(Cow::Owned(bytes.into())))
    }
  }

  /// Assign an index at each use site, then read each file once with its strongest access policy.
  #[derive(Default)]
  pub(crate) struct MaterialEncoder<'src> {
    ids: HashMap<&'src Material, MaterialId>,
    sources: Vec<&'src Material>,
    private: HashSet<&'src Path>,
  }

  impl<'src> MaterialEncoder<'src> {
    pub(crate) fn add(&mut self, material: &'src Material, access: MaterialAccess) -> MaterialId {
      if let (MaterialAccess::Private, Material::File(path)) = (access, material) {
        self.private.insert(path);
      }
      *self.ids.entry(material).or_insert_with(|| {
        let id = MaterialId(self.sources.len());
        self.sources.push(material);
        id
      })
    }

    pub(crate) fn optional(&mut self, material: Option<&'src Material>, access: MaterialAccess) -> Option<MaterialId> {
      material.map(|value| self.add(value, access))
    }

    pub(crate) fn read(
      self,
      mut reader: impl FnMut(&Path, MaterialAccess) -> io::Result<Vec<u8>>,
    ) -> Result<Vec<MaterialBytes<'src>>, Error> {
      self
        .sources
        .into_iter()
        .map(|material| {
          let bytes = match material {
            Material::File(path) => {
              let access = if self.private.contains(path.as_path()) {
                MaterialAccess::Private
              } else {
                MaterialAccess::Public
              };
              let bytes = reader(path, access).map_err(|source| Error::ReadFile {
                path: path.clone(),
                source,
              })?;
              Cow::Owned(bytes.into())
            }
            Material::Held(held) => Cow::Borrowed(held.bytes.as_ref()),
          };
          Ok(MaterialBytes(bytes))
        })
        .collect()
    }
  }

  pub(crate) fn optional(id: Option<MaterialId>, materials: &[Held]) -> Result<Option<Material>, Error> {
    id.map(|id| id.resolve(materials)).transpose()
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
