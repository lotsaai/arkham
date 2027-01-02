//! Prepare a workload environment without copying managed host values.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use arkham_config::WriteProfile;
use arkham_launch_plan::LaunchPlan;

use crate::Result;

#[cfg(windows)]
pub(super) fn set_env(env: &mut Vec<(String, String)>, key: impl AsRef<str> + Into<String>, value: String) -> io::Result<()> {
  if !is_proxy_override(key.as_ref()) {
    let mut existing = None;
    for (index, (name, _)) in env.iter().enumerate() {
      if windows_env_eq(name, key.as_ref())? {
        existing = Some(index);
        break;
      }
    }
    replace_or_append(env, existing, key, value);
  }
  Ok(())
}

#[cfg(not(windows))]
pub(super) fn set_env(env: &mut Vec<(String, String)>, key: impl AsRef<str> + Into<String>, value: String) {
  if !is_proxy_override(key.as_ref()) {
    let existing = env.iter().position(|(name, _)| name == key.as_ref());
    replace_or_append(env, existing, key, value);
  }
}

fn is_proxy_override(key: &str) -> bool {
  ["http_proxy", "https_proxy", "all_proxy"]
    .iter()
    .any(|name| key.eq_ignore_ascii_case(name))
}

fn replace_or_append(env: &mut Vec<(String, String)>, existing: Option<usize>, key: impl Into<String>, value: String) {
  if let Some((_, current)) = existing.and_then(|index| env.get_mut(index)) {
    *current = value;
  } else {
    env.push((key.into(), value));
  }
}

pub(super) fn set_agent_env(
  plan: &mut LaunchPlan,
  caller: &BTreeMap<String, String>,
  passthrough: &[String],
  profile: WriteProfile,
  managed: impl Fn(&str) -> io::Result<bool>,
) -> Result<()> {
  let ca = plan
    .ca_dest
    .to_str()
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "CA path is not Unicode"))?;
  let mut env = caller_basics(caller, passthrough, managed)?;
  for (key, value) in plan.env.drain(..) {
    #[cfg(windows)]
    set_env(&mut env, key, value)?;
    #[cfg(not(windows))]
    set_env(&mut env, key, value);
  }
  #[cfg(not(windows))]
  if profile == WriteProfile::WorkspaceWrite {
    set_env(&mut env, "TMPDIR", "/tmp".to_string());
  }
  for name in ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"] {
    #[cfg(windows)]
    set_env(&mut env, name, ca.to_owned())?;
    #[cfg(not(windows))]
    set_env(&mut env, name, ca.to_owned());
  }
  plan.profile = profile;
  plan.env = env;
  Ok(())
}

fn caller_basics(
  caller: &BTreeMap<String, String>,
  passthrough: &[String],
  managed: impl Fn(&str) -> io::Result<bool>,
) -> io::Result<Vec<(String, String)>> {
  let mut env = Vec::new();
  #[cfg(windows)]
  let basics = [
    "PATH",
    "USERPROFILE",
    "USERNAME",
    "USERDOMAIN",
    "SYSTEMROOT",
    "COMSPEC",
    "APPDATA",
    "LOCALAPPDATA",
    "TERM",
    "LANG",
  ];
  #[cfg(not(windows))]
  let basics = ["PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "LC_ALL", "LC_CTYPE"];
  for name in basics.into_iter().chain(passthrough.iter().map(String::as_str)) {
    if managed(name)? {
      continue;
    }
    #[cfg(windows)]
    let value = windows_value(caller, name)?;
    #[cfg(not(windows))]
    let value = caller.get(name);
    if let Some(value) = value {
      #[cfg(windows)]
      set_env(&mut env, name, value.clone())?;
      #[cfg(not(windows))]
      set_env(&mut env, name, value.clone());
    }
  }
  Ok(env)
}

pub(super) fn env_contains(names: &BTreeSet<String>, key: &str) -> io::Result<bool> {
  if key.is_empty() || key.contains(['\0', '=']) {
    return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid passthrough environment name"));
  }
  if names.contains(key) {
    return Ok(true);
  }
  #[cfg(windows)]
  for name in names {
    if windows_env_eq(name, key)? {
      return Ok(true);
    }
  }
  Ok(false)
}

#[cfg(windows)]
fn windows_value<'a>(entries: &'a BTreeMap<String, String>, name: &str) -> io::Result<Option<&'a String>> {
  let mut item = None;
  for (key, value) in entries {
    if windows_env_eq(key, name)? && item.replace(value).is_some() {
      return Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "duplicate Windows caller environment name",
      ));
    }
  }
  Ok(item)
}

#[cfg(windows)]
fn windows_env_eq(left: &str, right: &str) -> io::Result<bool> {
  use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};

  if left.is_ascii() && right.is_ascii() {
    return Ok(left.eq_ignore_ascii_case(right));
  }
  let left: Vec<_> = left.encode_utf16().collect();
  let right: Vec<_> = right.encode_utf16().collect();
  let left_len = i32::try_from(left.len()).map_err(io::Error::other)?;
  let right_len = i32::try_from(right.len()).map_err(io::Error::other)?;
  // SAFETY: Both pointers designate live UTF-16 buffers of the supplied lengths.
  let order = unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) };
  if order == 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(order == CSTR_EQUAL)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn prepared_workload_values_take_precedence_under_platform_name_matching() {
    let mut plan = LaunchPlan {
      profile: WriteProfile::ReadOnly,
      workspace: "workspace".into(),
      binds: Vec::new(),
      protected: Vec::new(),
      ca_host: "session-ca.pem".into(),
      ca_dest: "session-ca.pem".into(),
      requests: "requests".into(),
      env: vec![("Path".to_owned(), "prepared-path".to_owned())],
      workdir: "workspace".into(),
      shell: "shell".to_owned(),
    };
    let caller = BTreeMap::from([
      ("PATH".to_owned(), "caller-path".to_owned()),
      ("ssl_cert_file".to_owned(), "caller-ca.pem".to_owned()),
    ]);
    let passthrough = ["ssl_cert_file".to_owned()];

    set_agent_env(&mut plan, &caller, &passthrough, WriteProfile::ReadOnly, |_| Ok(false)).unwrap();

    let values = |key: &str| {
      plan
        .env
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>()
    };
    #[cfg(windows)]
    {
      assert_eq!(values("PATH"), ["prepared-path"]);
      assert_eq!(values("SSL_CERT_FILE"), ["session-ca.pem"]);
    }
    #[cfg(not(windows))]
    {
      assert_eq!(values("PATH"), ["caller-path", "prepared-path"]);
      assert_eq!(values("SSL_CERT_FILE"), ["caller-ca.pem", "session-ca.pem"]);
    }
  }

  #[cfg(windows)]
  #[test]
  fn the_windows_workload_keeps_system_paths_but_not_managed_value_aliases() {
    let caller = BTreeMap::from([
      ("SystemRoot".to_owned(), r"C:\Windows".to_owned()),
      ("Path".to_owned(), r"C:\Windows\System32".to_owned()),
      ("local_token".to_owned(), "host-value".to_owned()),
      ("clé".to_owned(), "other-host-value".to_owned()),
    ]);
    let managed = BTreeSet::from(["LOCAL_TOKEN".to_owned(), "CLÉ".to_owned()]);
    let requested = ["Path".to_owned(), "local_token".to_owned(), "clé".to_owned()];
    let env = caller_basics(&caller, &requested, |name| env_contains(&managed, name)).unwrap();
    assert_eq!(
      env.iter().filter(|(name, _)| name.eq_ignore_ascii_case("PATH")).count(),
      1,
      "passthrough must not add a second PATH entry",
    );
    let env: BTreeMap<_, _> = env.into_iter().collect();
    assert_eq!(env.get("SYSTEMROOT").map(String::as_str), Some(r"C:\Windows"));
    assert_eq!(env.get("PATH").map(String::as_str), Some(r"C:\Windows\System32"));
    assert!(!env.contains_key("local_token"));
    assert!(!env.contains_key("clé"));
  }

  #[cfg(windows)]
  #[test]
  fn the_windows_workload_does_not_select_between_conflicting_path_values() {
    let caller = BTreeMap::from([("Path".to_owned(), "first".to_owned()), ("PATH".to_owned(), "second".to_owned())]);
    let error = caller_basics(&caller, &[], |_| Ok(false)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
  }
}
