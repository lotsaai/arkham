//! Ambient-source pass: the authentication sources every workspace carries —
//! gitconfig, jj, ssh, nats, kubectl, talosctl — mapped onto grants plus the
//! agent's decoy twin at each tool's default path.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::rewrites::{RewriteCollector, RewriteOutputs, managed_decoys};
use arkham_config::FileRewrite;
use arkham_config::Registry;
use arkham_config::SandboxDecoys;
use arkham_config::user_config_dirs;
use arkham_nats as nats;
use arkham_paths::expand;
#[cfg(test)]
use arkham_pki::CertAuthority;
use arkham_pki::ClientCertificateIssuer;
use arkham_ssh as ssh;
use arkham_tool_config::Decoy;
use arkham_tool_git as git;
use arkham_tool_jj as jj;
use arkham_tool_kube as kube;
use arkham_tool_talos as talos;
use arkham_workspace::expand_path;
use xpanda::Xpanda;

/// Inputs for [`derive_sources`]: the generation context the ambient
/// sources read.
pub(crate) struct DeriveInputs<'a> {
  /// State directory the decoy twins land in.
  pub(crate) files_dir: &'a Path,
  /// Workspace root git resolution starts from.
  pub(crate) root: &'a Path,
  /// Host-known registry joining forge hosts to env names.
  pub(crate) registry: &'a Registry,
  /// Selected decoys supplying the replacement values.
  pub(crate) decoys: &'a [Decoy],
  /// Resolved real values keyed by env name.
  pub(crate) env: &'a HashMap<String, String>,
  /// Xpanda expander for comparing declared sources.
  pub(crate) expander: &'a Xpanda,
  /// Container home the twins mount under.
  pub(crate) home: &'a str,
  /// Host home the default source paths live under.
  pub(crate) host_home: Option<&'a Path>,
  /// Declared rewrites: an explicitly-declared source stays with its
  /// declaration, not the ambient default.
  pub(crate) rewrites: &'a [FileRewrite],
  /// The CA the kube, talos and nats adapters mint guest identities from.
  pub(crate) ca: &'a dyn ClientCertificateIssuer,
  /// The sandbox's decoy table the adapters read.
  pub(crate) table: &'a mut SandboxDecoys,
}

/// Read the ambient authentication sources every workspace carries — no
/// declaration, like fnox's own chain — and map each onto grants plus the
/// agent's decoy twin at the tool's default path. The gitconfig resolves
/// from the workspace root the way `git` there resolves it; jj reads its
/// user chain; the ssh, nats, kubectl, and talosctl configs come from their
/// default paths. An absent source derives nothing; a present one that
/// does not map fails closed naming the file.
///
/// # Errors
///
/// Returns an error naming the source when it cannot be read or does not
/// map, or when an output cannot be written.
///
/// ponytail: no opt-out exists yet; none has been asked for.
/// `KUBECONFIG`/`TALOSCONFIG` honor a single path — a list warns and falls
/// back to the default.
pub(crate) async fn derive_sources(inputs: DeriveInputs<'_>) -> Result<RewriteOutputs, Error> {
  let DeriveInputs {
    files_dir,
    root,
    registry,
    decoys,
    env,
    expander,
    home,
    host_home,
    rewrites,
    ca,
    table,
  } = inputs;
  let Some(host_home) = host_home else {
    return Ok(RewriteOutputs {
      mounts: Vec::new(),
      grants: Vec::new(),
      #[cfg(windows)]
      originals: Vec::new(),
      #[cfg(windows)]
      env: Vec::new(),
    });
  };
  let declared = rewrites
    .iter()
    .map(|rewrite| {
      let expanded = PathBuf::from(expand_path(expander, &rewrite.source.to_string_lossy())?);
      Ok(expand(&expanded, root, Some(host_home)))
    })
    .collect::<Result<Vec<_>, Error>>()?;
  let mut deriver = AmbientDeriver {
    root,
    registry,
    decoys,
    home,
    host_home,
    declared,
    ca,
    table,
    managed: managed_decoys(env, decoys),
    collector: RewriteCollector::new(files_dir)?,
  };
  deriver.git()?;
  deriver.jj()?;
  deriver.ssh()?;
  deriver.nats()?;
  deriver.kube_and_talos().await?;
  Ok(deriver.collector.outputs())
}

/// One workspace's ambient-source pass: the authentication sources every
/// workspace carries — gitconfig, jj, ssh, nats, kubectl, talosctl — map onto
/// grants plus the agent's decoy twin at the tool's default path. A source
/// the workspace declared explicitly stays with its declaration; a present
/// source that does not map warns.
struct AmbientDeriver<'a> {
  /// Workspace root git resolution starts from.
  root: &'a Path,
  /// Host-known registry joining forge hosts to env names.
  registry: &'a Registry,
  /// Selected decoys supplying the replacement values.
  decoys: &'a [Decoy],
  /// Container home the twins mount under.
  home: &'a str,
  /// Host home the default source paths live under.
  host_home: &'a Path,
  /// Sources the workspace declared explicitly; the ambient pass leaves
  /// them to their declarations.
  declared: Vec<PathBuf>,
  /// The CA the kube, talos and nats adapters mint guest identities from.
  ca: &'a dyn ClientCertificateIssuer,
  /// The sandbox's decoy table the adapters read.
  table: &'a mut SandboxDecoys,
  /// Real value to decoy of every managed secret.
  managed: BTreeMap<&'a str, &'a Decoy>,
  /// Grants and decoy mounts collected along the way.
  collector: RewriteCollector,
}

impl AmbientDeriver<'_> {
  /// The gitconfig chain `git` at the workspace root resolves.
  ///
  /// # Errors
  ///
  /// Returns an error when the twin output cannot be written.
  fn git(&mut self) -> Result<(), Error> {
    let mut git_sources = vec![self.host_home.join(".gitconfig")];
    git_sources.extend(user_config_dirs().into_iter().map(|dir| dir.join("git").join("config")));
    if let Some(path) = env::var_os("GIT_CONFIG_GLOBAL") {
      git_sources.push(PathBuf::from(path));
    }
    if git_sources.iter().any(|path| self.declared.contains(path)) {
      return Ok(());
    }
    let first = &git_sources[0];
    match git::adapt(first, self.root, self.registry, self.decoys, self.home, self.host_home, self.table) {
      Ok(adapted) => self.collector.twin(adapted, "gitconfig", &format!("{}/.gitconfig", self.home)),
      Err(err) => {
        tracing::warn!(source = %first.display(), %err, "gitconfig source skipped");
        Ok(())
      }
    }
  }

  /// The jj user chain, written as a decoy twin. The real config directory
  /// is not mounted.
  ///
  /// # Errors
  ///
  /// Returns an error when the twin output cannot be written.
  fn jj(&mut self) -> Result<(), Error> {
    if jj::chain_paths().iter().any(|path| self.declared.contains(path)) {
      return Ok(());
    }
    let host_jj = jj::config_path().parent().map_or_default(Path::to_path_buf);
    if !host_jj.as_os_str().is_empty() && self.declared.iter().any(|path| path == &host_jj || path.starts_with(&host_jj)) {
      return Ok(());
    }
    let Some(adapted) = jj::adapt(self.root) else {
      return Ok(());
    };
    #[cfg(not(windows))]
    let dest = format!("{}/.config/jj/config.toml", self.home);
    #[cfg(windows)]
    let dest = {
      let original = adapted.primary.canonicalize()?;
      for path in adapted.additional_sources {
        self.collector.protect_original(path, &original)?;
      }
      let config = env::join_paths([&original]).map_err(std::io::Error::other)?;
      let unicode_error = |_| std::io::Error::new(std::io::ErrorKind::InvalidData, "jj source path is not Unicode");
      self.collector.set_env("JJ_CONFIG", config.into_string().map_err(unicode_error)?);
      original.into_os_string().into_string().map_err(unicode_error)?
    };
    self.collector.twin(vec![adapted.rewrite], "jj-config", &dest)
  }

  /// The ssh config at its default path.
  ///
  /// # Errors
  ///
  /// Returns an error when the config cannot be read or the twin output
  /// cannot be written.
  fn ssh(&mut self) -> Result<(), Error> {
    let ssh_config = self.host_home.join(".ssh").join("config");
    if self.declared.contains(&ssh_config) || !ssh_config.is_file() {
      return Ok(());
    }
    let content = fs::read(&ssh_config).map_err(|source| Error::ReadFile {
      path: ssh_config.clone(),
      source,
    })?;
    let dest = format!("{}/.ssh/config", self.home);
    match ssh::adapt(&ssh_config, &content, self.home, self.host_home, self.table) {
      Ok(adapted) => self.collector.twin(adapted, "ssh-config", &dest),
      Err(err) => {
        tracing::warn!(source = %ssh_config.display(), %err, "ssh source skipped");
        Ok(())
      }
    }
  }

  /// Every NATS CLI context under `~/.config/nats`, each its own decoy twin.
  ///
  /// # Errors
  ///
  /// Returns an error when a context cannot be rewritten or a twin output
  /// cannot be written.
  fn nats(&mut self) -> Result<(), Error> {
    let root = self.host_home.join(".config").join("nats");
    if self.declared.iter().any(|path| path == &root || path.starts_with(&root)) || !root.join("context").is_dir() {
      return Ok(());
    }
    let contexts = nats::adapt(&root, self.home, self.host_home, self.ca, self.table)?;
    for context in contexts {
      self
        .collector
        .twin(vec![context.adapted], &context.twin_name, &context.context_dest)?;
    }
    Ok(())
  }

  /// The kubeconfig and talosconfig at their default paths, honoring a
  /// single-path `KUBECONFIG`/`TALOSCONFIG` override.
  ///
  /// # Errors
  ///
  /// Returns an error when a twin output cannot be written.
  async fn kube_and_talos(&mut self) -> Result<(), Error> {
    for (name, env_name, default, twin_name, twin_dest) in [
      ("kubeconfig", "KUBECONFIG", ".kube/config", "kube-config", ".kube/config"),
      ("talosconfig", "TALOSCONFIG", ".talos/config", "talos-config", ".talos/config"),
    ] {
      let path = env_source(env_name, default, self.host_home);
      if self.declared.contains(&path) || !path.is_file() {
        continue;
      }
      let Ok(content) = fs::read(&path) else {
        tracing::warn!(source = %path.display(), "{name} source skipped: it cannot be read");
        continue;
      };
      let (adapted, writable) = match name {
        "kubeconfig" => (
          kube::adapt(&path, &content, self.ca, self.table, &self.managed)
            .await
            .ok()
            .flatten()
            .map_or_default(|adapted| vec![adapted]),
          false,
        ),
        _ => match talos::adapt(&path, &content, self.ca, self.table) {
          Ok(grants) => (grants, true),
          Err(err) => {
            tracing::warn!(source = %path.display(), %err, "talosconfig source skipped");
            continue;
          }
        },
      };
      if adapted.is_empty() {
        tracing::warn!(source = %path.display(), "{name} source skipped: it does not map onto a grant");
        continue;
      }
      let dest = format!("{}/{twin_dest}", self.home);
      #[cfg(windows)]
      self.collector.protect_original(path, Path::new(&dest))?;
      if writable {
        self.collector.twin_mode(adapted, twin_name, &dest, false)?;
      } else {
        self.collector.twin(adapted, twin_name, &dest)?;
      }
    }
    Ok(())
  }
}

/// The source path one `KUBECONFIG`-style override names, or the default
/// under the host home.
fn env_source(env_name: &str, default: &str, host_home: &Path) -> PathBuf {
  let Some(value) = env::var_os(env_name) else {
    return host_home.join(default);
  };
  if value.to_str().is_some_and(|value| value.trim().is_empty()) {
    return host_home.join(default);
  }
  single_config_path(&value).unwrap_or_else(|| {
    tracing::warn!(env_name, "names multiple paths; using the default location instead");
    host_home.join(default)
  })
}

fn single_config_path(value: &OsStr) -> Option<PathBuf> {
  let mut paths = env::split_paths(value);
  let path = paths.next()?;
  paths.next().is_none().then_some(path)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::*;
  use arkham_pki::SshKey;
  use arkham_workspace::*;
  use base64::Engine as _;
  use std::ffi::OsString;
  use std::slice::from_ref;
  use tempfile::tempdir;

  /// The automatic pass maps the default-path sources onto decoy twins at
  /// their default container paths and mints grants, with no declaration.
  #[tokio::test]
  async fn derive_sources_maps_default_paths_to_twins_and_grants() {
    let host = tempdir().unwrap();
    let gitconfig = host.path().join(".gitconfig");
    fs::write(&gitconfig, "[credential \"https://github.com\"]\n\tusername = casualjim\n").unwrap();
    let key = SshKey::generate().unwrap().to_openssh().unwrap();
    fs::create_dir_all(host.path().join(".ssh")).unwrap();
    fs::write(host.path().join(".ssh").join("forge"), key).unwrap();
    fs::write(
      host.path().join(".ssh").join("config"),
      "Host git.internal\n\tIdentityFile ~/.ssh/forge\n",
    )
    .unwrap();
    let work = tempdir().unwrap();
    let git = work.path().join(".git");
    fs::create_dir_all(git.join("objects")).unwrap();
    fs::create_dir_all(git.join("refs").join("heads")).unwrap();
    fs::write(git.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
      git.join("config"),
      "[remote \"origin\"]\n\turl = https://github.com/casualjim/arkham.git\n[remote \"internal\"]\n\turl = git@git.internal:org/repo.git\n",
    )
    .unwrap();
    let empty_xdg = tempdir().unwrap();
    let saved: Vec<(&str, Option<OsString>)> = [
      "KUBECONFIG",
      "TALOSCONFIG",
      "GIT_CONFIG_GLOBAL",
      "GIT_CONFIG_NOSYSTEM",
      "HOME",
      "XDG_CONFIG_HOME",
      "JJ_CONFIG",
    ]
    .map(|name| (name, env::var_os(name)))
    .to_vec();
    unset_env("KUBECONFIG");
    unset_env("TALOSCONFIG");
    unset_env("JJ_CONFIG");
    set_env("GIT_CONFIG_GLOBAL", &gitconfig);
    set_env("GIT_CONFIG_NOSYSTEM", "1");
    set_env("HOME", host.path());
    set_env("XDG_CONFIG_HOME", empty_xdg.path());
    let files = work.path().join("files");
    let decoys = vec![Decoy {
      env: "GITHUB_TOKEN".to_string(),
      value: "ghp_decoy_decoy_decoy_decoy_decoy".to_string(),
    }];
    let outputs = derive_sources(DeriveInputs {
      files_dir: &files,
      root: work.path(),
      registry: &Registry::load(None).unwrap(),
      decoys: &decoys,
      expander: &build_expander(HashMap::new()),
      home: "/home/eng",
      host_home: Some(host.path()),
      rewrites: &[],
      env: &HashMap::new(),
      ca: &CertAuthority::generate().unwrap(),
      table: &mut SandboxDecoys::new("/fixture".into()),
    })
    .await
    .unwrap();
    for (name, value) in saved {
      match value {
        Some(value) => set_env(name, value),
        None => unset_env(name),
      }
    }
    let containers: Vec<String> = outputs.mounts.iter().map(|mount| mount.container.display().to_string()).collect();
    for expected in [
      "/home/eng/.gitconfig",
      "/home/eng/.ssh/config",
      "/home/eng/.ssh/forge",
      "/home/eng/.ssh/known_hosts",
    ] {
      assert!(containers.contains(&expected.to_string()), "{expected} missing from {containers:?}");
    }
    assert!(
      !containers.iter().any(|path| path.ends_with(".config/jj/config.toml")),
      "no jj chain, no jj twin"
    );
    let gitconfig_mount = outputs
      .mounts
      .iter()
      .find(|mount| mount.container == Path::new("/home/eng/.gitconfig"))
      .unwrap();
    let twin = fs::read_to_string(&gitconfig_mount.host).unwrap();
    assert!(
      twin.contains("helper = !sh /home/eng/.config/arkham/git-credential-arkham"),
      "{twin}"
    );
    assert!(twin.contains("casualjim"), "{twin}");
    assert!(
      grants_hold(&outputs.grants, "ssh://git.internal"),
      "the ssh config source minted the identity grant: {:?}",
      outputs
        .grants
        .iter()
        .flat_map(|grant| &grant.rules)
        .map(|(label, _)| label)
        .collect::<Vec<_>>()
    );
  }

  #[tokio::test]
  async fn a_jj_config_directory_is_a_decoy_twin() {
    let host = tempdir().unwrap();
    let xdg = tempdir().unwrap();
    let jj_dir = xdg.path().join("jj");
    fs::create_dir_all(&jj_dir).unwrap();
    let marker = "JJ_REAL_TOKEN_9f3a";
    fs::write(jj_dir.join("config.toml"), format!("[user]\nname = '{marker}'\n")).unwrap();
    let work = tempdir().unwrap();
    let saved: Vec<(&str, Option<OsString>)> = ["HOME", "XDG_CONFIG_HOME", "JJ_CONFIG"]
      .map(|name| (name, env::var_os(name)))
      .to_vec();
    #[cfg(not(windows))]
    unset_env("JJ_CONFIG");
    #[cfg(windows)]
    let chain = {
      let extra = xdg.path().join("other.toml");
      fs::write(&extra, "[ui]\ncolor = 'never'\n").unwrap();
      env::join_paths([jj_dir.join("config.toml"), extra]).unwrap()
    };
    #[cfg(windows)]
    set_env("JJ_CONFIG", &chain);
    set_env("HOME", host.path());
    set_env("XDG_CONFIG_HOME", xdg.path());
    let files = work.path().join("files");
    let outputs = derive_sources(DeriveInputs {
      files_dir: &files,
      root: work.path(),
      registry: &Registry::load(None).unwrap(),
      decoys: &[],
      expander: &build_expander(HashMap::new()),
      home: "/home/eng",
      host_home: Some(host.path()),
      rewrites: &[],
      env: &HashMap::new(),
      ca: &CertAuthority::generate().unwrap(),
      table: &mut SandboxDecoys::new("/fixture".into()),
    })
    .await
    .unwrap();
    for (name, value) in saved {
      match value {
        Some(value) => set_env(name, value),
        None => unset_env(name),
      }
    }
    assert!(
      outputs
        .mounts
        .iter()
        .all(|mount| mount.host != jj_dir && !mount.host.starts_with(&jj_dir)),
      "real jj dir mounted: {:?}",
      outputs
        .mounts
        .iter()
        .map(|mount| mount.host.display().to_string())
        .collect::<Vec<_>>()
    );
    #[cfg(not(windows))]
    let dest = PathBuf::from("/home/eng/.config/jj/config.toml");
    #[cfg(windows)]
    let dest = {
      let dest = jj_dir.join("config.toml").canonicalize().unwrap();
      assert_eq!(outputs.env, [("JJ_CONFIG", dest.to_str().unwrap().to_owned())]);
      assert!(outputs.originals.contains(&xdg.path().join("other.toml")));
      dest
    };
    let twin = outputs.mounts.iter().find(|mount| mount.container == dest).unwrap();
    assert!(twin.host.starts_with(&files), "{}", twin.host.display());
    let text = fs::read_to_string(&twin.host).unwrap();
    assert!(text.contains(marker), "{text}");
    #[cfg(windows)]
    assert!(text.contains("color = \"never\""), "{text}");
  }

  /// An nkey context mounts a decoy seed. The real seed stays in the grant.
  #[tokio::test]
  async fn derive_sources_mounts_a_decoy_nkey() {
    let host = tempdir().unwrap();
    let nats = host.path().join(".config").join("nats");
    fs::create_dir_all(nats.join("context")).unwrap();
    let seed = nkeys::KeyPair::new_user().seed().unwrap();
    let nkey = nats.join("user.nk");
    fs::write(&nkey, format!("{seed}\n")).unwrap();
    fs::write(nats.join("context.txt"), "demo\n").unwrap();
    fs::write(
      nats.join("context").join("demo.json"),
      serde_json::to_vec(&serde_json::json!({ "url": "nats://nats.internal:4222", "nkey": nkey })).unwrap(),
    )
    .unwrap();
    let derived = derive_home(host.path()).await;
    let guest = mounted_text(&derived.outputs, "/.config/nats/user.nk");
    assert!(!guest.contains(&seed), "{guest}");
    nkeys::KeyPair::from_seed(guest.trim()).expect("decoy seed");
    assert!(grants_hold(&derived.outputs.grants, &seed));
    assert!(!mounted_text(&derived.outputs, "context/demo.json").contains(&seed));
  }

  /// A creds context mounts a decoy file. The real seed and JWT stay in the grant.
  #[tokio::test]
  async fn derive_sources_mounts_a_decoy_creds_file() {
    let host = tempdir().unwrap();
    let nats = host.path().join(".config").join("nats");
    let creds_dir = nats.join("creds");
    fs::create_dir_all(creds_dir).unwrap();
    fs::create_dir_all(nats.join("context")).unwrap();
    let seed = nkeys::KeyPair::new_user().seed().unwrap();
    let public = nkeys::KeyPair::from_seed(&seed).unwrap().public_key();
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{public}"}}"#).as_bytes());
    let jwt = format!(
      "{header}.{payload}.{}",
      base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"sig")
    );
    let creds = nats.join("creds").join("user.creds");
    fs::write(
      &creds,
      format!("-----BEGIN NATS USER JWT-----\n{jwt}\n------END NATS USER JWT------\n\n-----BEGIN USER NKEY SEED-----\n{seed}\n------END USER NKEY SEED------\n"),
    )
    .unwrap();
    fs::write(nats.join("context.txt"), "demo\n").unwrap();
    fs::write(
      nats.join("context").join("demo.json"),
      r#"{"url":"nats://nats.internal:4222","creds":"creds/user.creds"}"#,
    )
    .unwrap();
    let derived = derive_home(host.path()).await;
    let guest = mounted_text(&derived.outputs, "/.config/nats/creds/user.creds");
    assert!(!guest.contains(&seed), "{guest}");
    assert!(!guest.contains(&jwt), "{guest}");
    let grant = derived
      .outputs
      .grants
      .iter()
      .find(|grant| grants_hold(from_ref(*grant), &seed))
      .expect("grant holds the real seed");
    assert!(grants_hold(from_ref(grant), &jwt));
    assert!(!mounted_text(&derived.outputs, "context/demo.json").contains(&seed));
  }

  /// Every `~/.config/nats` context becomes its own decoy twin and grant,
  /// beside the selection.
  #[tokio::test]
  async fn derive_sources_mounts_every_nats_context() {
    let host = tempdir().unwrap();
    token_context(host.path());
    let work = tempdir().unwrap();
    let empty_xdg = tempdir().unwrap();
    let _env = AmbientEnv::isolate(host.path(), empty_xdg.path());
    let outputs = derive_sources(DeriveInputs {
      files_dir: &work.path().join("files"),
      root: work.path(),
      registry: &Registry::load(None).unwrap(),
      decoys: &[],
      expander: &build_expander(HashMap::new()),
      home: "/home/eng",
      host_home: Some(host.path()),
      rewrites: &[],
      env: &HashMap::new(),
      ca: &CertAuthority::generate().unwrap(),
      table: &mut SandboxDecoys::new("/fixture".into()),
    })
    .await
    .unwrap();
    let containers: Vec<String> = outputs.mounts.iter().map(|mount| mount.container.display().to_string()).collect();
    for expected in [
      "/home/eng/.config/nats/context.txt",
      "/home/eng/.config/nats/context/demo.json",
      "/home/eng/.config/nats/context/other.json",
    ] {
      assert!(containers.contains(&expected.to_string()), "{expected} missing from {containers:?}");
    }
    let context = outputs
      .mounts
      .iter()
      .find(|mount| mount.container == Path::new("/home/eng/.config/nats/context/demo.json"))
      .unwrap();
    let twin = fs::read_to_string(&context.host).unwrap();
    assert!(twin.contains("app"), "{twin}");
    assert!(!twin.contains("real-token"), "{twin}");
    for real in ["real-token", "other-real"] {
      assert!(grants_hold(&outputs.grants, real), "{real}");
    }
  }

  /// A declared path under `~/.config/nats` stays with that declaration.
  #[tokio::test]
  async fn declared_nats_context_is_not_derived_again() {
    let host = tempdir().unwrap();
    let nats = token_context(host.path());
    let work = tempdir().unwrap();
    let empty_xdg = tempdir().unwrap();
    let _env = AmbientEnv::isolate(host.path(), empty_xdg.path());
    let declared = [FileRewrite {
      source: nats.join("context.txt"),
      dest: "{home}/.config/nats/context.txt".to_string(),
      envs: Vec::new(),
      format: None,
    }];
    let skipped = derive_sources(DeriveInputs {
      files_dir: &work.path().join("files"),
      root: work.path(),
      registry: &Registry::load(None).unwrap(),
      decoys: &[],
      expander: &build_expander(HashMap::new()),
      home: "/home/eng",
      host_home: Some(host.path()),
      rewrites: &declared,
      env: &HashMap::new(),
      ca: &CertAuthority::generate().unwrap(),
      table: &mut SandboxDecoys::new("/fixture".into()),
    })
    .await
    .unwrap();
    assert!(!skipped.mounts.iter().any(|mount| mount.container.ends_with("context/demo.json")));
  }

  /// Broken ambient sources warn and skip; the healthy ones still map.
  #[tokio::test]
  async fn broken_ambient_sources_skip_without_failing() {
    let host = tempdir().unwrap();
    let gitconfig = host.path().join(".gitconfig");
    fs::write(&gitconfig, "[credential \"https://github.com\"]\n\tusername = casualjim\n").unwrap();
    fs::create_dir_all(host.path().join(".ssh")).unwrap();
    fs::write(host.path().join(".ssh").join("config"), "Include work-stuff\nMatch final all\n").unwrap();
    fs::create_dir_all(host.path().join(".kube")).unwrap();
    fs::write(host.path().join(".kube").join("config"), "not: [valid: yaml\n").unwrap();
    let work = tempdir().unwrap();
    let git = work.path().join(".git");
    fs::create_dir_all(git.join("objects")).unwrap();
    fs::create_dir_all(git.join("refs").join("heads")).unwrap();
    fs::write(git.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
      git.join("config"),
      "[remote \"origin\"]\n\turl = https://github.com/casualjim/arkham.git\n",
    )
    .unwrap();
    let empty_xdg = tempdir().unwrap();
    let saved: Vec<(&str, Option<OsString>)> = [
      "KUBECONFIG",
      "TALOSCONFIG",
      "GIT_CONFIG_GLOBAL",
      "GIT_CONFIG_NOSYSTEM",
      "HOME",
      "XDG_CONFIG_HOME",
      "JJ_CONFIG",
    ]
    .map(|name| (name, env::var_os(name)))
    .to_vec();
    unset_env("KUBECONFIG");
    unset_env("TALOSCONFIG");
    unset_env("JJ_CONFIG");
    set_env("GIT_CONFIG_GLOBAL", &gitconfig);
    set_env("GIT_CONFIG_NOSYSTEM", "1");
    set_env("HOME", host.path());
    set_env("XDG_CONFIG_HOME", empty_xdg.path());
    let outputs = derive_sources(DeriveInputs {
      files_dir: &work.path().join("files"),
      root: work.path(),
      registry: &Registry::load(None).unwrap(),
      decoys: &[Decoy {
        env: "GITHUB_TOKEN".to_string(),
        value: "ghp_decoy_decoy_decoy_decoy_decoy".to_string(),
      }],
      expander: &build_expander(HashMap::new()),
      home: "/home/eng",
      host_home: Some(host.path()),
      rewrites: &[],
      env: &HashMap::new(),
      ca: &CertAuthority::generate().unwrap(),
      table: &mut SandboxDecoys::new("/fixture".into()),
    })
    .await
    .unwrap();
    for (name, value) in saved {
      match value {
        Some(value) => set_env(name, value),
        None => unset_env(name),
      }
    }
    let containers: Vec<String> = outputs.mounts.iter().map(|mount| mount.container.display().to_string()).collect();
    assert!(
      containers.contains(&"/home/eng/.gitconfig".to_string()),
      "the healthy source still maps: {containers:?}"
    );
    assert!(
      !containers.contains(&"/home/eng/.ssh/config".to_string()),
      "the Include-only ssh config derives nothing: {containers:?}"
    );
    assert!(
      !containers.contains(&"/home/eng/.kube/config".to_string()),
      "the broken kubeconfig derives nothing: {containers:?}"
    );
  }

  #[cfg(windows)]
  #[test]
  fn a_drive_prefix_is_not_a_config_list_separator() {
    assert_eq!(
      single_config_path(OsStr::new(r"C:\profiles\kube.yaml")),
      Some(PathBuf::from(r"C:\profiles\kube.yaml"))
    );
    assert!(single_config_path(OsStr::new(r"C:\profiles\a.yaml;D:\profiles\b.yaml")).is_none());
  }

  /// An empty `TALOSCONFIG` is unset: the default path under the host home.
  #[test]
  fn empty_talosconfig_uses_the_default_path() {
    let host = tempdir().unwrap();
    let saved = std::env::var_os("TALOSCONFIG");
    set_env("TALOSCONFIG", "   ");
    let path = env_source("TALOSCONFIG", ".talos/config", host.path());
    assert_eq!(path, host.path().join(".talos/config"));
    set_env("TALOSCONFIG", "");
    let path = env_source("TALOSCONFIG", ".talos/config", host.path());
    assert_eq!(path, host.path().join(".talos/config"));
    match saved {
      Some(value) => set_env("TALOSCONFIG", value),
      None => unset_env("TALOSCONFIG"),
    }
  }
}
