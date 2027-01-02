//! Proves decoy authentication and host-key pinning through the native SSH capture path.

use std::env;
use std::fs;
use std::future::ready;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use arkham_pki::{append_known_host, pinned_host_keys};
use russh::client::{self, Handler};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::sync::oneshot;

const USAGE: &str = "usage: windows-protocol-ssh <ip:port> <decoy-key> <upstream-public-key> <known_hosts>";

type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;

enum HostCheck {
  AcceptNew {
    upstream: PublicKey,
    observed: Option<oneshot::Sender<PublicKey>>,
  },
  Pinned(PublicKey),
}

impl Handler for HostCheck {
  type Error = russh::Error;

  fn check_server_key(&mut self, server_public_key: &PublicKeyOrCertificate) -> impl Future<Output = Result<bool, Self::Error>> {
    let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
      return ready(Ok(false));
    };
    match self {
      Self::AcceptNew { upstream, observed } => {
        if upstream.key_data() == key.key_data() {
          return ready(Ok(false));
        }
        let accepted = observed.take().is_some_and(|sender| sender.send(key.clone()).is_ok());
        if accepted {
          *self = Self::Pinned(key.clone());
        }
        ready(Ok(accepted))
      }
      Self::Pinned(pinned) => ready(Ok(pinned.key_data() == key.key_data())),
    }
  }
}

async fn prove_command(endpoint: SocketAddr, identity: Arc<PrivateKey>, host_check: HostCheck) -> Result<()> {
  let mut session = client::connect(Arc::new(client::Config::default()), endpoint, host_check).await?;
  let hash = session.best_supported_rsa_hash().await?.flatten();
  let auth = PrivateKeyWithHashAlg::new(identity, hash);
  if !session.authenticate_publickey("agent", auth).await?.success() {
    return Err("SSH server rejected the decoy identity".into());
  }

  let mut channel = session.channel_open_session().await?;
  channel.exec(true, "echo ssh-ok").await?;
  let mut remaining_stdout = b"ssh-ok\n".as_slice();
  let mut exited = false;
  loop {
    match channel.wait().await.ok_or("SSH command channel ended without closing")? {
      ChannelMsg::Data { data } => {
        remaining_stdout = remaining_stdout
          .strip_prefix(data.as_ref())
          .ok_or("SSH command returned unexpected stdout")?;
      }
      ChannelMsg::ExitStatus { exit_status: 0 } if !exited => exited = true,
      ChannelMsg::ExitStatus { .. } | ChannelMsg::ExitSignal { .. } => {
        return Err("SSH command did not report a single successful exit".into());
      }
      ChannelMsg::Failure => return Err("SSH server refused to execute the command".into()),
      ChannelMsg::Close => break,
      _ => {}
    }
  }
  if !exited || !remaining_stdout.is_empty() {
    return Err("SSH command did not prove exact stdout and a zero exit status".into());
  }
  session.disconnect(Disconnect::ByApplication, "", "").await?;
  Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
  let mut args = env::args_os().skip(1);
  let (Some(endpoint), Some(decoy_path), Some(upstream_path), Some(known_hosts), None) =
    (args.next(), args.next(), args.next(), args.next(), args.next())
  else {
    return Err(USAGE.into());
  };
  let endpoint: SocketAddr = endpoint.to_str().ok_or(USAGE)?.parse()?;
  let identity = Arc::new(load_secret_key(decoy_path, None)?);
  let upstream = PublicKey::from_openssh(fs::read_to_string(upstream_path)?.trim())?;

  let known_hosts = Path::new(&known_hosts);
  match fs::metadata(known_hosts) {
    Ok(metadata) if metadata.is_file() && metadata.len() == 0 => {}
    Err(error) if error.kind() == ErrorKind::NotFound => {}
    Ok(_) => return Err("known_hosts must start empty".into()),
    Err(error) => return Err(error.into()),
  }

  let (observed, mut received) = oneshot::channel();
  let accept_new = HostCheck::AcceptNew {
    upstream,
    observed: Some(observed),
  };
  prove_command(endpoint, Arc::clone(&identity), accept_new).await?;
  let advertised = received.try_recv()?;
  let host = endpoint.ip().to_string();
  let port = endpoint.port();
  append_known_host(&host, port, &advertised, known_hosts)?;
  let mut pins = pinned_host_keys(&host, port, known_hosts)?;
  let Some((_, pinned)) = pins.pop() else {
    return Err("known_hosts did not persist a pin for the SSH endpoint".into());
  };
  if !pins.is_empty() || pinned.key_data() != advertised.key_data() {
    return Err("persisted host key does not match the first handshake".into());
  }

  prove_command(endpoint, identity, HostCheck::Pinned(pinned)).await?;
  println!("ssh-ok");
  Ok(())
}
