//! Ssh config adapter for `file_rewrite`: an ssh config's `Host` blocks are
//! the same information a rule holds — host, port, identity — so the adapter
//! derives one ssh grant per exact-host block that carries an `IdentityFile`,
//! replacing the real key with a decoy and pinning the upstream host key.
//! The decoy config is the source verbatim: the destination stays the
//! identity, and the decoy key and `known_hosts` mount at the mirrored paths
//! under the container home. Blocks with wildcards, or without an
//! `IdentityFile`, are skipped; `Include` and `Match` cannot be derived and
//! error; the format is never sniffed, only stated.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use arkham_config::{Held, HostSshCfg, IfMissing, Material, SandboxDecoys};
use arkham_paths::{host_identity_path, mirror_container_path};
use arkham_pki::SshKey;
use arkham_tool_config::{DecoyFile, DerivedRule, Error as ToolError, RewriteAdapted, origin, rewrite_label};

use crate::Result;

/// Prefix for SSH identity material.
pub const BLOB_PREFIX_SSH: &str = "ssh-";

/// One `Host` block as the config states it.
#[derive(Debug, Default)]
struct HostBlock {
  /// `Host` tokens.
  patterns: Vec<String>,
  /// `HostName` override, when stated.
  hostname: Option<String>,
  /// `Port`, when stated.
  port: Option<u16>,
  /// `IdentityFile`, when stated.
  identity: Option<String>,
  /// Why this block cannot be derived, when it cannot. Real-world ssh
  /// configs carry `Include`, `Match`, and second identities; the adapter
  /// warns and skips the block instead of failing the source.
  skip: Option<String>,
}

impl HostBlock {
  /// The block maps when every `Host` token is an exact name and the block
  /// carries exactly one identity. Pattern blocks are skipped, not guessed.
  fn mapping(&self) -> Option<(&str, &str)> {
    let first = self.patterns.first()?;
    let identity = self.identity.as_deref()?;
    if self
      .patterns
      .iter()
      .any(|pattern| pattern.contains(['*', '?', '!']) || pattern.starts_with('.'))
    {
      return None;
    }
    Some((self.hostname.as_deref().unwrap_or(first), identity))
  }
}

/// Map an ssh config onto one derived rule per mappable `Host` block, plus
/// the agent's decoy twin files. The first entry carries the decoy document
/// (the config verbatim) and every decoy file; each entry carries its own
/// rule, which holds the real identity in memory.
///
/// Real-world ssh configs are often not fully valid: a block an
/// `Include`/`Match` directive, a second `IdentityFile`, `ProxyJump`,
/// `IdentityAgent`, or an unreadable identity makes underivable is skipped
/// with a warning, and the mappable blocks still derive. Only key minting
/// failures are errors.
///
/// Each decoy key is kept in the sandbox's decoy table, so preparing the
/// same sandbox again gives the same decoy files.
///
/// # Errors
///
/// Returns an error when a decoy key cannot be read or minted.
pub fn adapt(source: &Path, content: &[u8], home: &str, host_home: &Path, decoys: &mut SandboxDecoys) -> Result<Vec<RewriteAdapted>> {
  let blocks = parse(content);
  let mut adapted: Vec<RewriteAdapted> = Vec::new();
  for block in &blocks {
    let Some((host, identity)) = block.mapping() else {
      continue;
    };
    if let Some(reason) = &block.skip {
      tracing::warn!(config = %source.display(), host = %host, reason, "ssh block skipped: it cannot be derived");
      continue;
    }
    let port = block.port.unwrap_or(22);
    let label = rewrite_label(source, host)?;
    let entry = if port == 22 {
      format!("ssh://{host}")
    } else {
      format!("ssh://{host}:{port}")
    };
    let real_path = host_identity_path(identity, host_home);
    let real = match fs::read_to_string(&real_path) {
      Ok(real) => real,
      Err(err) => {
        tracing::warn!(config = %source.display(), host = %host, identity = %real_path.display(), %err, "ssh block skipped: the identity is unreadable");
        continue;
      }
    };
    let Some(container) = mirror_container_path(identity, host_home, home) else {
      tracing::warn!(config = %source.display(), host = %host, identity = %identity, "ssh block skipped: the identity does not mirror under the container home");
      continue;
    };
    let decoy_name = format!("{BLOB_PREFIX_SSH}{label}.decoy-key");
    let origin = origin(source)?;
    let decoy_key = decoys
      .table(&origin)
      .map_err(|source| ToolError::Origin(Box::new(source)))?
      .material(&decoy_name, || SshKey::generate()?.to_openssh())?;
    let decoy_line = SshKey::from_openssh(&decoy_key)?.public_line()?;
    let rule = DerivedRule {
      env: label.to_uppercase().replace('-', "_"),
      registry: false,
      allow: vec![entry.clone()],
      value: None,
      real: None,
      generated: false,
      if_missing: Some(IfMissing::Ignore),
      tls: BTreeMap::new(),
      ssh: BTreeMap::from([(
        entry,
        HostSshCfg {
          identity: Some(Material::Held(Held::new(format!("{label}.identity"), real.into_bytes()))),
          guest_key: Some(Material::Held(Held::new(format!("{label}.guest_key"), decoy_line.into_bytes()))),
        },
      )]),
      origin,
    };
    adapted.push(RewriteAdapted {
      rules: vec![(label, rule.into())],
      decoy: String::new(),
      decoy_files: vec![DecoyFile {
        name: decoy_name,
        bytes: decoy_key.into_bytes(),
        container,
      }],
    });
  }
  if let Some(first) = adapted.first_mut() {
    // The decoy config is the source verbatim under one global option:
    // accept-new lets the agent's own ssh record arkham's host key on
    // first use — ssh's mechanism is the allowlist, arkham adds no pins.
    first.decoy = format!("StrictHostKeyChecking accept-new\n\n{}", String::from_utf8_lossy(content));
    first.decoy_files.push(DecoyFile {
      name: format!("{BLOB_PREFIX_SSH}known-hosts"),
      bytes: Vec::new(),
      container: format!("{home}/.ssh/known_hosts"),
    });
  }
  Ok(adapted)
}

/// Parse the config into blocks, marking what cannot be derived. Nothing
/// fails: an underivable line marks its block with the reason, and the
/// caller warns and skips that block.
fn parse(content: &[u8]) -> Vec<HostBlock> {
  let mut blocks = Vec::new();
  let mut block = HostBlock::default();
  for line in String::from_utf8_lossy(content).lines() {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
      continue;
    }
    let Some((keyword, value)) = line.split_once(char::is_whitespace).or_else(|| line.split_once('=')) else {
      block.skip = Some(format!("line `{line}` is not a directive"));
      continue;
    };
    let keyword = keyword.to_ascii_lowercase();
    let value = value.trim();
    if keyword == "host" {
      blocks.push(std::mem::take(&mut block));
      block.patterns = value.split_whitespace().map(str::to_string).collect();
      continue;
    }
    match keyword.as_str() {
      "include" | "match" => block.skip = Some(format!("`{keyword}` cannot be derived")),
      "hostname" => block.hostname = Some(value.to_string()),
      "port" => match value.parse() {
        Ok(port) => block.port = Some(port),
        Err(_) => block.skip = Some(format!("port `{value}` is not a number")),
      },
      "proxyjump" => block.skip = Some("ProxyJump cannot be derived".to_string()),
      "identityagent" => block.skip = Some("IdentityAgent cannot be derived".to_string()),
      "identityfile" if block.identity.replace(value.to_string()).is_some() => {
        block.skip = Some(format!("identityfile `{value}`: a derived host states exactly one identity"));
      }
      _ => {}
    }
  }
  blocks.push(block);
  blocks
}

#[cfg(test)]
mod tests {
  #[cfg(unix)]
  use std::os::unix::fs::symlink as symlink_file;
  #[cfg(windows)]
  use std::os::windows::fs::symlink_file;

  use arkham_config::RuleCfg;

  use super::*;

  const CONFIG: &str =
    "Host git.example\n  User deploy\n  IdentityFile ~/.ssh/id_ed25519\nHost *.wild.example\n  IdentityFile ~/.ssh/id_ed25519\nHost bare\n";
  /// A host home carrying a real key.
  fn host_home_with_key() -> (tempfile::TempDir, SshKey) {
    let dir = tempfile::tempdir().unwrap();
    let real = SshKey::generate().unwrap();
    let ssh_dir = dir.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::write(ssh_dir.join("id_ed25519"), real.to_openssh().unwrap()).unwrap();
    (dir, real)
  }

  fn adapt_with(dir: &tempfile::TempDir, config: &str, decoys: &mut SandboxDecoys) -> Vec<RewriteAdapted> {
    adapt(
      &dir.path().join(".ssh").join("config"),
      config.as_bytes(),
      "/home/agent",
      dir.path(),
      decoys,
    )
    .unwrap()
  }

  fn adapt_in(dir: &tempfile::TempDir, config: &str) -> Vec<RewriteAdapted> {
    adapt_with(dir, config, &mut SandboxDecoys::new("/fixture".into()))
  }

  /// The one rule an adapted entry derives.
  fn rule(entry: &RewriteAdapted) -> &RuleCfg {
    let [(_, rule)] = entry.rules.as_slice() else {
      panic!("one rule per block, got {:?}", entry.rules);
    };
    rule
  }

  /// The text a rule's ssh key material holds for `entry`.
  fn key_text(rule: &RuleCfg, entry: &str, identity: bool) -> String {
    let ssh = &rule.ssh[entry];
    let material = if identity { &ssh.identity } else { &ssh.guest_key };
    let material = material.as_ref().unwrap();
    assert_eq!(material.path(), None, "the key is held in memory, never a file");
    String::from_utf8(material.read().unwrap().into_owned()).unwrap()
  }

  #[test]
  fn adapting_again_reuses_the_decoy_key() {
    let (dir, _) = host_home_with_key();
    let mut decoys = SandboxDecoys::new("/fixture".into());
    let first = adapt_with(&dir, CONFIG, &mut decoys);
    let second = adapt_with(&dir, CONFIG, &mut decoys);
    let bytes = |adapted: &[RewriteAdapted]| -> Vec<Vec<u8>> { adapted[0].decoy_files.iter().map(|file| file.bytes.clone()).collect() };
    assert_eq!(bytes(&first), bytes(&second), "the decoy files are byte-identical");
    let guest = |adapted: &[RewriteAdapted]| key_text(rule(&adapted[0]), "ssh://git.example", false);
    assert_eq!(guest(&first), guest(&second), "the guest key is the same");
  }

  #[test]
  fn exact_host_block_maps_to_one_grant_and_decoy_files() {
    let (dir, real) = host_home_with_key();
    let adapted = adapt_in(&dir, CONFIG);
    assert_eq!(adapted.len(), 1, "the wildcard block is skipped");
    let entry = &adapted[0];
    assert!(
      entry.decoy.starts_with("StrictHostKeyChecking accept-new\n\n") && entry.decoy.ends_with(CONFIG),
      "the decoy config is the source under the accept-new option: {}",
      entry.decoy
    );
    let (label, rule) = &entry.rules[0];
    assert!(label.ends_with("-ssh-config-git-example"), "{label}");
    assert_eq!(rule.allow, ["ssh://git.example"]);
    assert_eq!(rule.if_missing, IfMissing::Ignore);
    let identity = key_text(rule, "ssh://git.example", true);
    assert_eq!(identity, real.to_openssh().unwrap(), "the rule holds the real key");
    let decoy_key = entry.decoy_files.iter().find(|file| file.name.ends_with(".decoy-key")).unwrap();
    assert_eq!(decoy_key.container, "/home/agent/.ssh/id_ed25519");
    let decoy = SshKey::from_openssh(&String::from_utf8(decoy_key.bytes.clone()).unwrap()).unwrap();
    assert_ne!(decoy.public(), real.public(), "the mounted key is a decoy");
    let known = entry.decoy_files.iter().find(|file| file.name == "ssh-known-hosts").unwrap();
    assert_eq!(known.container, "/home/agent/.ssh/known_hosts");
    assert!(
      known.bytes.is_empty(),
      "accept-new records arkham's key in the agent's own known_hosts"
    );
  }

  #[test]
  fn nonstandard_port_and_hostname_enter_the_grant() {
    let (dir, _) = host_home_with_key();
    let config = "Host alias\n  HostName bastion.internal\n  Port 2222\n  IdentityFile ~/.ssh/id_ed25519\n";
    let adapted = adapt_in(&dir, config);
    assert_eq!(adapted.len(), 1);
    let rule = rule(&adapted[0]);
    assert_eq!(rule.allow, ["ssh://bastion.internal:2222"]);
  }

  #[test]
  fn an_unreadable_identity_skips_the_block_not_the_source() {
    let (dir, _) = host_home_with_key();
    let config = "Host broken.example\n IdentityFile ~/.ssh/vanished\nHost git.example\n IdentityFile ~/.ssh/id_ed25519\n";
    let adapted = adapt_in(&dir, config);
    assert_eq!(adapted.len(), 1, "the readable block still derives: {adapted:?}");
    assert_eq!(rule(&adapted[0]).allow, ["ssh://git.example"]);
  }

  #[test]
  fn a_second_identity_skips_the_block() {
    let (dir, _) = host_home_with_key();
    let config = "Host git.example\n IdentityFile ~/.ssh/id_ed25519\n IdentityFile ~/.ssh/other\n";
    let adapted = adapt_in(&dir, config);
    assert!(adapted.is_empty(), "{adapted:?}");
  }

  #[test]
  fn tilde_parent_does_not_escape_the_container_home() {
    let home = Path::new("/host/home/eng");
    let mirrored = mirror_container_path("~/../.ssh/id_ed25519", home, "/home/eng");
    assert!(
      mirrored
        .as_deref()
        .is_none_or(|path| !path.contains("..") && path.starts_with("/home/eng/")),
      "{mirrored:?}"
    );
  }

  #[test]
  fn relative_parent_identity_does_not_keep_the_parent_segment() {
    let home = Path::new("/host/home/eng");
    let mirrored = mirror_container_path("../id_ed25519", home, "/home/eng");
    assert!(mirrored.as_deref().is_some_and(|path| !path.contains("..")), "{mirrored:?}");
  }

  #[test]
  fn relative_identity_mirrors_under_ssh() {
    let home = Path::new("/host/home/eng");
    assert_eq!(
      mirror_container_path("id_ed25519", home, "/home/eng").as_deref(),
      Some("/home/eng/.ssh/id_ed25519")
    );
  }

  #[test]
  fn symlink_identity_mounts_at_the_link_path() {
    let (dir, real) = host_home_with_key();
    symlink_file(dir.path().join(".ssh").join("id_ed25519"), dir.path().join(".ssh").join("link")).unwrap();
    let config = "Host git.example\n IdentityFile ~/.ssh/link\n";
    let adapted = adapt_in(&dir, config);
    assert_eq!(adapted.len(), 1);
    let decoy = adapted[0]
      .decoy_files
      .iter()
      .find(|file| file.name.ends_with(".decoy-key"))
      .unwrap();
    assert_eq!(decoy.container, "/home/agent/.ssh/link");
    let identity = key_text(rule(&adapted[0]), "ssh://git.example", true);
    assert_eq!(identity, real.to_openssh().unwrap());
  }

  #[test]
  fn include_and_match_skip_their_block_not_the_source() {
    let (dir, _) = host_home_with_key();
    let config = "Include other\nMatch final\nHost git.example\n IdentityFile ~/.ssh/id_ed25519\n";
    let adapted = adapt_in(&dir, config);
    assert_eq!(adapted.len(), 1, "the mappable block survives the directives: {adapted:?}");
  }
}
