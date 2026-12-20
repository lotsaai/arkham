//! Export host-prepared mounts for the container-backed protocol fixture.
//!
//! Its decoys land under the process's own sandbox and project in `scratch`.
//! Run `arkham serve` with `ARKHAM_STATE_DIR` set to it and `ARKHAM_CA_FILE`
//! naming the same CA to use the same decoys.

use std::collections::BTreeMap;
use std::env::args_os;
use std::fs::{create_dir_all, write};
use std::path::PathBuf;

use arkham_config::{SandboxStore, WriteProfile};
use arkham_pki::load_or_generate;
use arkham_session::{CaKeySource, SessionCa, prepare_session};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let mut args = args_os().skip(1);
  let root = PathBuf::from(args.next().ok_or("missing workspace")?);
  let scratch = PathBuf::from(args.next().ok_or("missing scratch directory")?);
  let ca_file = PathBuf::from(args.next().ok_or("missing CA file")?);
  create_dir_all(&scratch)?;
  let authority = load_or_generate(&ca_file)?;
  let cert = scratch.join("ca.pem");
  write(&cert, authority.cert_pem())?;
  let session = prepare_session(
    &root,
    &scratch,
    &SandboxStore::at(&scratch).process_project()?,
    WriteProfile::WorkspaceWrite,
    SessionCa {
      authority: &authority,
      cert: &cert,
      source: CaKeySource::File(&ca_file),
    },
    &BTreeMap::new(),
    // The fixtures read the plan's mounts; no rule reaches a proxy here.
    &[],
  )
  .await?;
  write(scratch.join("plan.json"), serde_json::to_vec(&session.plan)?)?;
  Ok(())
}
