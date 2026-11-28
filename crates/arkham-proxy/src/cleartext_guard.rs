use std::fs;
use std::path::PathBuf;

#[test]
fn cleartext_swaps_like_tls() {
  let banned = [
    concat!("Cleartext", "Mtls"),
    concat!("Postgres", "GuestPlaintext"),
    concat!("Nats", "GuestPlaintext"),
    concat!("Nats", "TlsRequired"),
    concat!("Nats", "InfoUnreadable"),
    concat!("TLS opening on a ", "cleartext"),
    concat!("forwards the ", "decoy"),
    concat!("keeps the ", "decoy"),
  ];
  let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
  let mut pending: Vec<PathBuf> = fs::read_dir(&crates)
    .unwrap_or_else(|err| panic!("read {}: {err}", crates.display()))
    .map(|entry| entry.unwrap().path().join("src"))
    .filter(|src| src.is_dir())
    .collect();
  let mut hits = Vec::new();
  while let Some(dir) = pending.pop() {
    for entry in fs::read_dir(&dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display())) {
      let path = entry.unwrap().path();
      if path.is_dir() {
        pending.push(path);
        continue;
      }
      if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
        continue;
      }
      let text = fs::read_to_string(&path).unwrap();
      for needle in banned {
        if text.contains(needle) {
          hits.push(format!("{} contains {needle}", path.display()));
        }
      }
    }
  }
  assert!(
    hits.is_empty(),
    "cleartext must swap the real credential the way TLS does; see AGENTS.md:\n{}",
    hits.join("\n")
  );
}
