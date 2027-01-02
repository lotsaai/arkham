//! Project discovery and the pure checks the control plane applies.
//!
//! The cwd names a project. It does not authorize one. A session's project
//! is fixed at registration.

use std::path::{Path, PathBuf};

use arkham_config::workspace_root;
use arkham_launch_plan::PRIVATE_SESSION_ROOT;
use arkham_paths::canonicalize_dir;

use crate::Result;

/// Resolve the project root for a wrapper that started in `start`.
///
/// `start` is canonicalized before the walk, so a directory symlink is the
/// target tree. The project is the code-workspace root that contains that
/// path. A registered root is the ceiling and the fallback when no marker
/// is found. A fnox file does not choose the root. The result contains the
/// canonical path and is never the filesystem root. When it is the user's home
/// directory, nothing from home is enlisted and the result is the private
/// session directory.
#[must_use]
pub fn project_root(start: &Path, registered: &[PathBuf]) -> Option<PathBuf> {
  let canonical = canonicalize_dir(start).ok()?;
  canonical.parent()?;
  let registered = canonical_roots(registered);
  let ceiling = nearest_registered(&canonical, &registered);
  let project = workspace_root(&canonical).and_then(|root| root_containing(root, &canonical, ceiling.as_deref()));
  let chosen = project
    .or(ceiling)
    .and_then(|chosen| root_containing(chosen, &canonical, None))
    .or_else(|| root_containing(canonical.clone(), &canonical, None))?;
  if canonical_home().as_deref() == Some(chosen.as_path()) {
    return Some(PathBuf::from(PRIVATE_SESSION_ROOT));
  }
  Some(chosen)
}

/// Discover workspace roots at and up to four directory levels below `scope`.
/// The operator's home and directory symlinks are not enlisted as projects.
///
/// # Errors
///
/// Returns an error when a directory in the search cannot be read.
pub fn discover_projects(scope: &Path) -> Result<Vec<PathBuf>> {
  const MAX_DEPTH: u8 = 4;
  fn visit(dir: &Path, depth: u8, home: Option<&Path>, roots: &mut Vec<PathBuf>) -> Result<()> {
    if home != Some(dir) && workspace_root(dir).as_deref() == Some(dir) {
      roots.push(dir.to_path_buf());
    }
    if depth != 0 {
      for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
          visit(&entry.path(), depth.saturating_sub(1), home, roots)?;
        }
      }
    }
    Ok(())
  }

  let mut roots = Vec::new();
  visit(scope, MAX_DEPTH, canonical_home().as_deref(), &mut roots)?;
  roots.sort_unstable();
  Ok(roots)
}

fn canonical_home() -> Option<PathBuf> {
  // The Windows Known Folder lookup ignores IsolatedHome's profile override.
  let home = if cfg!(all(test, windows)) {
    std::env::home_dir()
  } else {
    dirs::home_dir()
  };
  home.and_then(|home| std::fs::canonicalize(home).ok())
}

fn canonical_roots(registered: &[PathBuf]) -> Vec<PathBuf> {
  registered
    .iter()
    .filter_map(|root| canonicalize_dir(root).ok())
    .filter(|root| root.parent().is_some())
    .collect()
}

fn root_containing(candidate: PathBuf, canonical: &Path, ceiling: Option<&Path>) -> Option<PathBuf> {
  let resolved = canonicalize_dir(&candidate).unwrap_or(candidate);
  if resolved.parent().is_none() || ceiling.is_some_and(|limit| !resolved.starts_with(limit)) {
    return None;
  }
  canonical.starts_with(&resolved).then_some(resolved)
}

fn nearest_registered(start: &Path, registered: &[PathBuf]) -> Option<PathBuf> {
  registered
    .iter()
    .filter(|root| start.starts_with(root))
    .max_by_key(|root| root.components().count())
    .cloned()
}

#[cfg(test)]
mod tests {
  #[cfg(unix)]
  use std::os::unix::fs::symlink as symlink_dir;
  #[cfg(windows)]
  use std::os::windows::fs::symlink_dir;

  use arkham_test_support::IsolatedHome;
  use test_context::test_context;

  use super::*;

  #[test]
  fn discovery_includes_workspace_roots_at_depth_zero_through_four() {
    let base = tempfile::tempdir().unwrap();
    let scope = base.path().canonicalize().unwrap();
    let mut path = scope.clone();
    let mut expected = Vec::new();
    for depth in 0..=5 {
      std::fs::create_dir(path.join(".git")).unwrap();
      if depth < 5 {
        expected.push(path.clone());
        path = path.join("nested");
        std::fs::create_dir(&path).unwrap();
      }
    }
    assert_eq!(discover_projects(&scope).unwrap(), expected);
  }

  #[test]
  fn discovery_uses_the_project_marker_then_a_registered_root() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let project = root_path.join("work");
    let nested = project.join("crate").join("src");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir(project.join(".git")).unwrap();
    assert_eq!(project_root(&nested, &[]), Some(project.clone()));

    let cargo = root_path.join("cargo");
    let member = cargo.join("member");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::write(cargo.join("Cargo.toml"), "[workspace]\nmembers = [\"member\"]\n").unwrap();
    assert_eq!(project_root(&member, &[]), Some(cargo));

    let other = root_path.join("other");
    std::fs::create_dir_all(other.join("nested")).unwrap();
    let registered = vec![other.clone()];
    assert_eq!(project_root(&other.join("nested"), &registered), Some(other));
  }

  #[test]
  fn a_fnox_file_does_not_move_the_project_root() {
    let base = tempfile::tempdir().unwrap();
    let base = base.path().canonicalize().unwrap();
    let project = base.join("repo");
    let nested = project.join("crate").join("src");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir(project.join(".git")).unwrap();
    std::fs::write(project.join("crate").join("fnox.toml"), "[providers]\n").unwrap();
    std::fs::write(base.join("fnox.toml"), "[providers]\n").unwrap();
    assert_eq!(project_root(&nested, &[]), Some(project.clone()));

    let outer = base.join("outer");
    let inner = outer.join("proj").join("src");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::create_dir(outer.join("proj").join(".git")).unwrap();
    std::fs::write(outer.join("fnox.toml"), "[providers]\n").unwrap();
    assert_eq!(project_root(&inner, &[]), Some(outer.join("proj")));

    let parent = base.join("app");
    let child = parent.join("src");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::write(parent.join("fnox.toml"), "[providers]\n").unwrap();
    assert_eq!(project_root(&child, &[]), Some(child));
  }

  #[test]
  fn a_fnox_file_above_the_registered_root_does_not_move_the_project() {
    let base = tempfile::tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let project = base_path.join("project");
    let nested = project.join("sub");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir(project.join(".git")).unwrap();
    std::fs::write(base_path.join("fnox.toml"), "secret = true\n").unwrap();
    assert_eq!(project_root(&nested, std::slice::from_ref(&project)), Some(project));
  }

  #[test]
  fn a_registered_root_does_not_pull_a_symlink_back_to_its_lexical_parent() {
    let base = tempfile::tempdir().unwrap();
    let base = base.path().canonicalize().unwrap();
    let project = base.join("project");
    let outside = base.join("outside");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir(project.join(".git")).unwrap();
    std::fs::write(project.join("fnox.toml"), "[providers]\n").unwrap();
    let link = project.join("link");
    symlink_dir(&outside, &link).unwrap();
    let found = project_root(&link, std::slice::from_ref(&project)).unwrap();
    assert_eq!(found, outside);
    assert!(!found.starts_with(&project));
    assert_eq!(project_root(&link, &[]), Some(outside));
  }

  #[test]
  fn the_filesystem_root_is_not_a_project() {
    assert!(project_root(std::path::Path::new("/"), &[]).is_none());
  }

  #[test]
  fn a_directory_symlink_with_fnox_in_the_target_enlists_the_target() {
    let base = tempfile::tempdir().unwrap();
    let base = base.path().canonicalize().unwrap();
    let parent = base.join("home");
    let target = base.join("proj");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir(parent.join(".git")).unwrap();
    std::fs::create_dir(target.join(".git")).unwrap();
    std::fs::write(parent.join("fnox.toml"), "[providers]\n").unwrap();
    std::fs::write(parent.join("credentials"), "host-only\n").unwrap();
    let link = parent.join("work");
    symlink_dir(&target, &link).unwrap();

    let found = project_root(&link, &[]).unwrap();
    assert_eq!(found, target);
    assert!(!found.starts_with(&parent), "enlisted {found:?} widens over {parent:?}");
  }

  #[test]
  fn a_directory_without_a_marker_enlists_itself() {
    let base = tempfile::tempdir().unwrap();
    let base = base.path().canonicalize().unwrap();
    let project = base.join("plain");
    std::fs::create_dir(&project).unwrap();
    assert_eq!(project_root(&project, &[]), Some(project));
  }

  #[test]
  fn a_symlink_with_no_project_marker_does_not_enlist_its_parent() {
    let base = tempfile::tempdir().unwrap();
    let base = base.path().canonicalize().unwrap();
    let parent = base.join("home");
    let target = base.join("empty");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    let link = parent.join("work");
    symlink_dir(&target, &link).unwrap();

    let found = project_root(&link, &[]).unwrap();
    assert_eq!(found, target);
    assert!(!found.starts_with(&parent), "enlisted {found:?} widens over {parent:?}");
  }

  #[test]
  fn a_dangling_directory_symlink_does_not_enlist_its_parent() {
    let base = tempfile::tempdir().unwrap();
    let base = base.path().canonicalize().unwrap();
    let parent = base.join("home");
    std::fs::create_dir_all(&parent).unwrap();
    let link = parent.join("work");
    symlink_dir(base.join("missing"), &link).unwrap();

    assert_eq!(project_root(&link, &[]), None);
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn downward_discovery_excludes_the_canonical_home_but_keeps_nested_projects(_ctx: &mut IsolatedHome) {
    let base = tempfile::tempdir().unwrap();
    let scope = base.path().canonicalize().unwrap();
    let home = scope.join("operator");
    let child = home.join("app");
    std::fs::create_dir_all(home.join(".git")).unwrap();
    std::fs::create_dir_all(child.join(".git")).unwrap();
    let link = scope.join("home");
    symlink_dir(&home, &link).unwrap();
    set_home(&link);
    assert_eq!(discover_projects(&scope).unwrap(), vec![child]);
  }

  /// A start at the home directory, including through a symlink, enlists
  /// nothing from that directory. The session workspace is the private `/tmp`.
  #[test_context(IsolatedHome)]
  #[test]
  fn a_home_directory_is_not_enlisted_and_uses_the_private_tmp(_ctx: &mut IsolatedHome) {
    let real = tempfile::tempdir().unwrap();
    let real = real.path().canonicalize().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let elsewhere = elsewhere.path().canonicalize().unwrap();
    let link = elsewhere.join("home");
    symlink_dir(&real, &link).unwrap();
    let private_tmp = PathBuf::from("/tmp");

    set_home(&real);
    let from_home = project_root(&real, &[]).unwrap();
    let from_link = project_root(&link, &[]).unwrap();
    assert_eq!(from_home, private_tmp);
    assert_eq!(from_link, private_tmp);
    assert_ne!(from_home, real);

    set_home(&link);
    assert_eq!(project_root(&real, &[]).unwrap(), private_tmp);

    std::fs::create_dir(real.join(".git")).unwrap();
    let child = real.join("notes");
    std::fs::create_dir(&child).unwrap();
    set_home(&real);
    assert_eq!(project_root(&real, &[]).unwrap(), private_tmp);
    assert_eq!(project_root(&child, std::slice::from_ref(&real)).unwrap(), private_tmp);
  }

  /// A project whose own marker sits under home stays that project.
  #[test_context(IsolatedHome)]
  #[test]
  fn a_project_under_home_stays_that_project(_ctx: &mut IsolatedHome) {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let project = home.join("app");
    let nested = project.join("src");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir(project.join(".git")).unwrap();
    set_home(&home);
    assert_eq!(project_root(&nested, &[]), Some(project.clone()));
    assert_eq!(project_root(&nested, std::slice::from_ref(&home)), Some(project));
  }

  /// Point home discovery at `path`; `IsolatedHome` restores the environment.
  fn set_home(path: &Path) {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    // SAFETY: test-only mutation, serialized by `IsolatedHome`.
    unsafe { std::env::set_var(name, path) };
  }
}
