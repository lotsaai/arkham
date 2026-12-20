//! What an agent asks the operator for, and how the operator applies it.
//!
//! The agent writes one TOML file per request into its sandbox's requests
//! directory. Everything in that directory is agent-controlled bytes, so the
//! host reads it through [`pending`] and its one strict parser, and never
//! applies a file that fails it.

use std::fmt;
use std::fs::{File, OpenOptions, canonicalize, read_dir, read_to_string};
use std::io::{ErrorKind, Read as _};
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle as _;
use std::path::{Path, PathBuf};
use std::str::from_utf8;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use libc::{O_NOFOLLOW, O_NONBLOCK};
use rand::random;
use serde::{Deserialize, Serialize};
use toml_edit::{Array, DocumentMut, Item, Table, value};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
  FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_TYPE_DISK, GetFileType, SECURITY_ANONYMOUS,
};

use crate::Error;
use crate::config::{project_config_file, project_config_write_path};
#[cfg(windows)]
use crate::decoys::replace_config_atomic;
use crate::decoys::write_atomic;
#[cfg(unix)]
use crate::decoys::write_atomic as replace_config_atomic;

/// Most requests one sandbox may hold pending.
pub const PENDING_CAP: usize = 16;

/// Largest request file the host reads.
const FILE_CAP: u16 = 4096;

/// Longest reason, in characters.
const REASON_CAP: usize = 500;

/// Why a request file is not a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestFault {
  /// The file is larger than the cap.
  TooLarge,
  /// The entry is not a regular file, or cannot be read.
  Unreadable,
  /// The file is not TOML holding exactly `kind`, `name`, `addresses` and
  /// `reason`.
  Malformed,
  /// `name` is not a DNS hostname.
  BadName,
  /// `addresses` is empty.
  NoAddresses,
  /// `reason` is too long or holds control characters.
  BadReason,
}

impl fmt::Display for RequestFault {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::TooLarge => "larger than 4 KiB",
      Self::Unreadable => "not a readable regular file",
      Self::Malformed => "not TOML holding exactly kind, name, addresses and reason",
      Self::BadName => "name is not a DNS hostname",
      Self::NoAddresses => "names no address",
      Self::BadReason => "reason is longer than 500 characters or holds control characters",
    })
  }
}

/// A request to resolve `name` to `addresses` for arkham's own upstream
/// dials. Only [`ResolveRequest::new`] and the file parser build one, so a
/// value always passed the request checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveRequest {
  name: String,
  addresses: Vec<IpAddr>,
  reason: String,
}

/// The request file's shape.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestFile {
  kind: RequestKind,
  name: String,
  addresses: Vec<IpAddr>,
  reason: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RequestKind {
  Resolve,
}

/// One entry of a requests directory.
#[derive(Debug)]
pub struct Pending {
  /// The entry's id within its sandbox: the file name without `.toml`,
  /// escaped to printable ASCII.
  pub id: String,
  /// The entry's path.
  pub path: PathBuf,
  /// The request, or why the entry is not one.
  pub request: Result<ResolveRequest, RequestFault>,
}

impl ResolveRequest {
  /// A request for `name` to resolve to `addresses`, because of `reason`.
  /// The name is kept lowercase.
  ///
  /// # Errors
  ///
  /// Returns [`Error::BadRequest`] when `name` is not a DNS hostname,
  /// `addresses` is empty, or `reason` is longer than 500 characters or
  /// holds control characters.
  pub fn new(name: &str, addresses: Vec<IpAddr>, reason: &str) -> Result<Self, Error> {
    check(name, addresses, reason).map_err(|fault| Error::BadRequest { fault })
  }

  /// The hostname, lowercase.
  #[must_use]
  pub fn name(&self) -> &str {
    &self.name
  }

  /// The addresses the name should resolve to.
  #[must_use]
  pub fn addresses(&self) -> &[IpAddr] {
    &self.addresses
  }

  /// Why the agent asks.
  #[must_use]
  pub fn reason(&self) -> &str {
    &self.reason
  }

  /// Write the request into the requests directory `dir` as
  /// `<unix-millis>-<random>.toml`, in one rename, and return its id.
  ///
  /// # Errors
  ///
  /// Returns [`Error::ListRequests`] when `dir` cannot be listed,
  /// [`Error::TooManyRequests`] when it already holds [`PENDING_CAP`]
  /// requests, and [`Error::WriteFile`] when the file cannot be written.
  pub fn submit(&self, dir: &Path) -> Result<String, Error> {
    let entries = read_dir(dir).map_err(|source| Error::ListRequests {
      path: dir.to_path_buf(),
      source,
    })?;
    let held = entries
      .filter_map(Result::ok)
      .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
      .count();
    if held >= PENDING_CAP {
      return Err(Error::TooManyRequests { dir: dir.to_path_buf() });
    }
    // The clock only orders the names; the random part keeps them apart.
    let millis = SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map_or(0, |elapsed| elapsed.as_millis());
    let id = format!("{millis}-{:08x}", random::<u32>());
    let path = dir.join(format!("{id}.toml"));
    let file = RequestFile {
      kind: RequestKind::Resolve,
      name: self.name.clone(),
      addresses: self.addresses.clone(),
      reason: self.reason.clone(),
    };
    let text = toml::to_string(&file).map_err(|source| Error::RenderRequest { source })?;
    write_atomic(&path, text.as_bytes()).map_err(|source| Error::WriteFile { path, source })?;
    Ok(id)
  }

  /// Set `[proxy.resolve]."<name>"` to the request's addresses in the
  /// config file at `path`, keeping its comments and formatting, and
  /// creating it when missing. Returns the value it replaced, as written.
  ///
  /// # Errors
  ///
  /// Returns an error when the file cannot be read, does not parse, holds
  /// `proxy` or `proxy.resolve` as something other than a table, or cannot
  /// be written.
  pub fn apply(&self, path: &Path) -> Result<Option<String>, Error> {
    // A config linked in from elsewhere (dotfiles) is edited where it lives.
    let resolved = match canonicalize(path) {
      Ok(target) => target,
      Err(err) if err.kind() == ErrorKind::NotFound => path.to_path_buf(),
      Err(source) => {
        return Err(Error::ReadFile {
          path: path.to_path_buf(),
          source,
        });
      }
    };
    let path = resolved.as_path();
    let (text, replace) = match read_to_string(path) {
      Ok(text) => (text, true),
      Err(err) if err.kind() == ErrorKind::NotFound => (String::new(), false),
      Err(source) => {
        return Err(Error::ReadFile {
          path: path.to_path_buf(),
          source,
        });
      }
    };
    let mut doc: DocumentMut = text.parse().map_err(|source| Error::EditConfig {
      path: path.to_path_buf(),
      source: Box::new(source),
    })?;
    let proxy = doc
      .entry("proxy")
      .or_insert_with(|| {
        let mut table = Table::new();
        table.set_implicit(true);
        Item::Table(table)
      })
      .as_table_mut()
      .ok_or_else(|| Error::NotATable {
        path: path.to_path_buf(),
        key: "proxy",
      })?;
    let resolve = proxy
      .entry("resolve")
      .or_insert_with(|| Item::Table(Table::new()))
      .as_table_like_mut()
      .ok_or_else(|| Error::NotATable {
        path: path.to_path_buf(),
        key: "proxy.resolve",
      })?;
    let addresses: Array = self.addresses.iter().map(ToString::to_string).collect();
    let previous = resolve.insert(&self.name, value(addresses));
    let updated = doc.to_string();
    let written = if replace {
      replace_config_atomic(path, updated.as_bytes())
    } else {
      write_atomic(path, updated.as_bytes())
    };
    written.map_err(|source| Error::WriteFile {
      path: path.to_path_buf(),
      source,
    })?;
    Ok(previous.map(|item| item.to_string().trim().to_string()))
  }
}

/// The config file an approval for the project at `root` edits: its
/// project config when one exists, else the unified project path.
#[must_use]
pub fn project_target(root: &Path) -> PathBuf {
  project_config_file(root).unwrap_or_else(|| project_config_write_path(root))
}

/// Every entry of the requests directory `dir`, by id; none when the
/// directory does not exist. Hidden entries are an atomic write in flight.
///
/// # Errors
///
/// Returns [`Error::ListRequests`] when the directory cannot be listed.
pub fn pending(dir: &Path) -> Result<Vec<Pending>, Error> {
  let entries = match read_dir(dir) {
    Ok(entries) => entries,
    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
    Err(source) => {
      return Err(Error::ListRequests {
        path: dir.to_path_buf(),
        source,
      });
    }
  };
  let mut found = Vec::new();
  for entry in entries {
    let entry = entry.map_err(|source| Error::ListRequests {
      path: dir.to_path_buf(),
      source,
    })?;
    let name = entry.file_name().to_string_lossy().into_owned();
    if name.starts_with('.') {
      continue;
    }
    let path = entry.path();
    found.push(Pending {
      id: name.strip_suffix(".toml").unwrap_or(&name).escape_default().to_string(),
      request: read_request(&path),
      path,
    });
  }
  found.sort_by(|left, right| left.id.cmp(&right.id));
  Ok(found)
}

/// Read one request file without following a link or reading a non-file
/// the agent put in its place.
fn read_request(path: &Path) -> Result<ResolveRequest, RequestFault> {
  let file = open_request(path)?;
  let mut bytes = Vec::new();
  file
    .take(u64::from(FILE_CAP).saturating_add(1))
    .read_to_end(&mut bytes)
    .map_err(|_err| RequestFault::Unreadable)?;
  parse(&bytes)
}

#[cfg(unix)]
fn open_request(path: &Path) -> Result<File, RequestFault> {
  let file = OpenOptions::new()
    .read(true)
    .custom_flags(O_NOFOLLOW | O_NONBLOCK)
    .open(path)
    .map_err(|_err| RequestFault::Unreadable)?;
  if !file.metadata().map_err(|_err| RequestFault::Unreadable)?.is_file() {
    return Err(RequestFault::Unreadable);
  }
  Ok(file)
}

#[cfg(windows)]
fn open_request(path: &Path) -> Result<File, RequestFault> {
  let file = OpenOptions::new()
    .read(true)
    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
    // Opening a named pipe must not let its server impersonate the operator.
    .security_qos_flags(SECURITY_ANONYMOUS)
    .open(path)
    .map_err(|_err| RequestFault::Unreadable)?;
  // SAFETY: The file keeps the borrowed Windows handle open.
  if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
    return Err(RequestFault::Unreadable);
  }
  let meta = file.metadata().map_err(|_err| RequestFault::Unreadable)?;
  if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
    return Err(RequestFault::Unreadable);
  }
  Ok(file)
}

/// The one parser for request bytes.
fn parse(bytes: &[u8]) -> Result<ResolveRequest, RequestFault> {
  if bytes.len() > usize::from(FILE_CAP) {
    return Err(RequestFault::TooLarge);
  }
  let text = from_utf8(bytes).map_err(|_err| RequestFault::Malformed)?;
  let file: RequestFile = toml::from_str(text).map_err(|_err| RequestFault::Malformed)?;
  let RequestKind::Resolve = file.kind;
  check(&file.name, file.addresses, &file.reason)
}

fn check(name: &str, addresses: Vec<IpAddr>, reason: &str) -> Result<ResolveRequest, RequestFault> {
  if !is_hostname(name) {
    return Err(RequestFault::BadName);
  }
  if addresses.is_empty() {
    return Err(RequestFault::NoAddresses);
  }
  if reason.chars().count() > REASON_CAP || reason.chars().any(char::is_control) {
    return Err(RequestFault::BadReason);
  }
  Ok(ResolveRequest {
    name: name.to_ascii_lowercase(),
    addresses,
    reason: reason.to_string(),
  })
}

/// A DNS hostname: dot-separated labels of letters, digits and inner
/// hyphens, each 1 to 63 bytes, 253 bytes in all, whose last label is not
/// all digits, so an IPv4 address is not one.
fn is_hostname(name: &str) -> bool {
  let label_ok = |label: &str| {
    (1..=63).contains(&label.len())
      && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
      && !label.starts_with('-')
      && !label.ends_with('-')
  };
  (1..=253).contains(&name.len())
    && name.split('.').all(label_ok)
    && name
      .rsplit('.')
      .next()
      .is_some_and(|last| !last.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
  use std::fs::{create_dir_all, write};
  #[cfg(unix)]
  use std::os::unix::fs::symlink;
  #[cfg(windows)]
  use std::os::windows::fs::symlink_file as symlink;

  use toml::Table as Parsed;

  use arkham_test_support::IsolatedHome;
  use pretty_assertions::assert_eq;
  use tempfile::tempdir;
  use test_context::test_context;

  use super::*;
  use crate::config::global_config_path;

  fn valid() -> String {
    "kind = \"resolve\"\nname = \"Api.Example.test\"\naddresses = [\"127.0.0.1\", \"::1\"]\nreason = \"mock server\"\n".to_string()
  }

  #[test]
  fn a_valid_request_file_parses_with_the_name_lowercased() {
    let request = parse(valid().as_bytes()).unwrap();
    assert_eq!(request.name(), "api.example.test");
    assert_eq!(
      request.addresses(),
      ["127.0.0.1".parse::<IpAddr>().unwrap(), "::1".parse().unwrap()]
    );
    assert_eq!(request.reason(), "mock server");
  }

  #[test]
  fn a_file_that_breaks_any_check_is_refused() {
    let oversize = format!("{}# {}\n", valid(), "x".repeat(4096));
    assert_eq!(parse(oversize.as_bytes()), Err(RequestFault::TooLarge));
    let unknown = format!("{}extra = true\n", valid());
    assert_eq!(parse(unknown.as_bytes()), Err(RequestFault::Malformed));
    let no_kind = valid().replace("kind = \"resolve\"\n", "");
    assert_eq!(parse(no_kind.as_bytes()), Err(RequestFault::Malformed));
    for name in ["bad_host.test", "-lead.test", "1.2.3.4", "", "a..b"] {
      let text = valid().replace("Api.Example.test", name);
      assert_eq!(parse(text.as_bytes()), Err(RequestFault::BadName), "{name}");
    }
    let bad_ip = valid().replace("::1", "not-an-ip");
    assert_eq!(parse(bad_ip.as_bytes()), Err(RequestFault::Malformed));
    let empty = valid().replace("[\"127.0.0.1\", \"::1\"]", "[]");
    assert_eq!(parse(empty.as_bytes()), Err(RequestFault::NoAddresses));
    let long = valid().replace("mock server", &"r".repeat(501));
    assert_eq!(parse(long.as_bytes()), Err(RequestFault::BadReason));
    let escape = valid().replace("mock server", "\\u001b[2J");
    assert_eq!(parse(escape.as_bytes()), Err(RequestFault::BadReason));
  }

  #[test]
  fn a_submitted_request_lists_as_pending_and_the_seventeenth_is_refused() {
    let dir = tempdir().unwrap();
    let request = ResolveRequest::new("api.example.test", vec!["10.0.0.7".parse().unwrap()], "mock").unwrap();
    let first = request.submit(dir.path()).unwrap();
    let listed = pending(dir.path()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, first);
    assert_eq!(listed[0].request, Ok(request.clone()));
    for _ in 1..PENDING_CAP {
      request.submit(dir.path()).unwrap();
    }
    let err = request.submit(dir.path()).unwrap_err();
    assert!(matches!(err, Error::TooManyRequests { .. }), "{err}");
    assert_eq!(pending(dir.path()).unwrap().len(), PENDING_CAP);
  }

  #[test]
  fn a_link_in_the_requests_directory_is_listed_invalid_and_not_followed() {
    let dir = tempdir().unwrap();
    let target = dir.path().join(".target");
    write(&target, valid()).unwrap();
    symlink(&target, dir.path().join("link.toml")).unwrap();
    let listed = pending(dir.path()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, "link");
    assert_eq!(listed[0].request, Err(RequestFault::Unreadable));
  }

  #[test]
  fn a_directory_in_the_requests_directory_is_unreadable() {
    let dir = tempdir().unwrap();
    create_dir_all(dir.path().join("directory.toml")).unwrap();

    let listed = pending(dir.path()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].request, Err(RequestFault::Unreadable));
  }

  fn request() -> ResolveRequest {
    ResolveRequest::new("api.example.test", vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()], "").unwrap()
  }

  #[test]
  fn approving_keeps_the_comments_and_keys_already_in_the_config() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let before = "# project config\n[proxy]\n# loopback only\nlisten = \"127.0.0.1:9000\"\n\n[rules.gh]\nenv = \"GH_TOKEN\"\n";
    write(&path, before).unwrap();
    assert_eq!(request().apply(&path).unwrap(), None);
    let after = read_to_string(&path).unwrap();
    for line in before.lines() {
      assert!(after.contains(line), "{line} is gone: {after}");
    }
    assert!(
      after.contains("[proxy.resolve]\n\"api.example.test\" = [\"127.0.0.1\", \"::1\"]\n"),
      "{after}"
    );
    let parsed: Parsed = toml::from_str(&after).unwrap();
    assert_eq!(parsed["proxy"]["listen"].as_str(), Some("127.0.0.1:9000"));
  }

  #[test]
  fn approving_replaces_an_entry_for_the_name_and_reports_the_old_value() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.toml");
    write(
      &path,
      "[proxy.resolve]\n\"api.example.test\" = [\"10.0.0.1\"]\n\"other.test\" = [\"10.0.0.2\"]\n",
    )
    .unwrap();
    assert_eq!(request().apply(&path).unwrap(), Some("[\"10.0.0.1\"]".to_string()));
    assert_eq!(
      read_to_string(&path).unwrap(),
      "[proxy.resolve]\n\"api.example.test\" = [\"127.0.0.1\", \"::1\"]\n\"other.test\" = [\"10.0.0.2\"]\n"
    );
  }

  #[test]
  fn a_project_without_a_config_gets_one_at_the_unified_path() {
    let root = tempdir().unwrap();
    let target = project_target(root.path());
    assert_eq!(target, project_config_write_path(root.path()));
    request().apply(&target).unwrap();
    let written: Parsed = toml::from_str(&read_to_string(&target).unwrap()).unwrap();
    assert_eq!(written["proxy"]["resolve"]["api.example.test"].as_array().map(Vec::len), Some(2));
    let legacy = tempdir().unwrap();
    create_dir_all(legacy.path().join(".config")).unwrap();
    write(legacy.path().join(".config").join("arkham.toml"), "").unwrap();
    assert_eq!(project_target(legacy.path()), legacy.path().join(".config").join("arkham.toml"));
  }

  #[test_context(IsolatedHome)]
  #[test]
  fn a_global_approval_writes_the_global_config(ctx: &mut IsolatedHome) {
    assert_eq!(
      global_config_path().unwrap(),
      dirs::config_dir().unwrap().join("arkham").join("config.toml")
    );
    // Windows known folders do not use the fixture's HOME override.
    if cfg!(windows) {
      // SAFETY: The IsolatedHome fixture serializes and restores this variable.
      unsafe { std::env::set_var("ARKHAM_CONFIG", ctx.path().join("config.toml")) };
    }
    let global = global_config_path().unwrap();
    assert!(global.starts_with(ctx.path()), "{}", global.display());
    request().apply(&global).unwrap();
    let written: Parsed = toml::from_str(&read_to_string(&global).unwrap()).unwrap();
    assert!(written["proxy"]["resolve"].get("api.example.test").is_some(), "{written:?}");
  }

  #[test]
  fn approving_through_a_linked_config_edits_the_target_and_keeps_the_link() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("dotfiles-config.toml");
    write(&target, "[proxy]\n").unwrap();
    let link = dir.path().join("config.toml");
    symlink(&target, &link).unwrap();
    request().apply(&link).unwrap();
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    assert!(read_to_string(&target).unwrap().contains("[proxy.resolve]"));
  }
}
