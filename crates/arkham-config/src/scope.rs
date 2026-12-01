//! Where a rule's secret is declared, and which projects may use it.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::Error;

/// Where a rule's secret is declared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Origin {
  /// Deserialized and not yet attributed; computing its scope is an error.
  #[default]
  Unassigned,
  /// Declared in `file`.
  Declared {
    /// The file that declares the secret.
    file: PathBuf,
    /// The canonical directory of every configuration level that read
    /// `file`: the file's own directory when loaded directly, the importing
    /// directory when imported. Never empty.
    loaded_by: Vec<PathBuf>,
  },
}

/// Who may use a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
  /// Every project of the sandbox.
  Global,
  /// Only the project with this canonical root.
  Project(PathBuf),
}

impl Origin {
  /// Origin of a file a configuration level reads directly: the file, read
  /// by its own canonical directory. A bare file name is read by the
  /// working directory.
  ///
  /// # Errors
  ///
  /// Returns [`Error::OriginWithoutLoader`] when `file` has no directory, and
  /// [`Error::OriginDir`] when its directory does not resolve.
  pub fn direct(file: &Path) -> Result<Self, Error> {
    let parent = file
      .parent()
      .ok_or_else(|| Error::OriginWithoutLoader { file: file.to_path_buf() })?;
    let dir = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    let loader = fs::canonicalize(dir).map_err(|source| Error::OriginDir {
      dir: dir.to_path_buf(),
      source,
    })?;
    Ok(Self::Declared {
      file: file.to_path_buf(),
      loaded_by: vec![loader],
    })
  }

  /// Who may use the secret, given the canonical project roots of the
  /// sandbox. Each loading directory belongs to the deepest root that
  /// contains it, or to no project. The secret is Global when any loader
  /// belongs to no project or the loaders belong to two or more projects;
  /// otherwise it belongs to the one project its loaders share.
  ///
  /// # Errors
  ///
  /// Returns [`Error::OriginUnassigned`] for an origin never attributed, and
  /// [`Error::OriginWithoutLoader`] when no directory loaded the file.
  pub fn scope(&self, roots: &[PathBuf]) -> Result<Scope, Error> {
    let Self::Declared { file, loaded_by } = self else {
      return Err(Error::OriginUnassigned);
    };
    let Some((first, rest)) = loaded_by.split_first() else {
      return Err(Error::OriginWithoutLoader { file: file.clone() });
    };
    let Some(root) = owner(first, roots) else {
      return Ok(Scope::Global);
    };
    if rest.iter().all(|dir| owner(dir, roots) == Some(root)) {
      Ok(Scope::Project(root.clone()))
    } else {
      Ok(Scope::Global)
    }
  }
}

/// The deepest root that contains `dir`.
fn owner<'a>(dir: &Path, roots: &'a [PathBuf]) -> Option<&'a PathBuf> {
  roots
    .iter()
    .filter(|root| dir.starts_with(root))
    .max_by_key(|root| root.components().count())
}

#[cfg(test)]
mod tests {
  use pretty_assertions::assert_eq;

  use super::*;

  fn declared(file: &str, loaded_by: &[&str]) -> Origin {
    Origin::Declared {
      file: PathBuf::from(file),
      loaded_by: loaded_by.iter().map(PathBuf::from).collect(),
    }
  }

  fn roots(paths: &[&str]) -> Vec<PathBuf> {
    paths.iter().map(PathBuf::from).collect()
  }

  #[test]
  fn a_file_under_a_project_belongs_to_it() {
    let origin = declared("/w/p1/fnox.toml", &["/w/p1"]);
    assert_eq!(
      origin.scope(&roots(&["/w/p1", "/w/p2"])).unwrap(),
      Scope::Project(PathBuf::from("/w/p1"))
    );
  }

  #[test]
  fn a_nested_project_owns_its_own_files() {
    let origin = declared("/w/p1/sub/p2/fnox.toml", &["/w/p1/sub/p2"]);
    assert_eq!(
      origin.scope(&roots(&["/w/p1", "/w/p1/sub/p2"])).unwrap(),
      Scope::Project(PathBuf::from("/w/p1/sub/p2"))
    );
  }

  #[test]
  fn a_file_outside_every_project_is_global() {
    let origin = declared("/w/fnox.toml", &["/w"]);
    assert_eq!(origin.scope(&roots(&["/w/p1", "/w/p2"])).unwrap(), Scope::Global);
  }

  #[test]
  fn an_import_belongs_to_its_only_importer() {
    let origin = declared("/shared/team.toml", &["/w/p1"]);
    assert_eq!(
      origin.scope(&roots(&["/w/p1", "/w/p2"])).unwrap(),
      Scope::Project(PathBuf::from("/w/p1"))
    );
  }

  #[test]
  fn an_import_a_global_level_also_reads_is_global() {
    let origin = declared("/shared/team.toml", &["/w/p1", "/home/u/.config/fnox"]);
    assert_eq!(origin.scope(&roots(&["/w/p1", "/w/p2"])).unwrap(), Scope::Global);
  }

  #[test]
  fn an_import_two_projects_read_is_global() {
    let origin = declared("/shared/team.toml", &["/w/p1", "/w/p2"]);
    assert_eq!(origin.scope(&roots(&["/w/p1", "/w/p2"])).unwrap(), Scope::Global);
  }

  #[test]
  fn an_unassigned_origin_has_no_scope() {
    let err = Origin::Unassigned.scope(&roots(&["/w/p1"])).unwrap_err();
    assert!(matches!(err, Error::OriginUnassigned), "{err:?}");
  }

  #[test]
  fn a_bare_file_name_is_read_by_the_working_directory() {
    let origin = Origin::direct(Path::new("arkham.toml")).unwrap();
    assert_eq!(
      origin,
      Origin::Declared {
        file: PathBuf::from("arkham.toml"),
        loaded_by: vec![fs::canonicalize(std::env::current_dir().unwrap()).unwrap()],
      }
    );
  }
}
