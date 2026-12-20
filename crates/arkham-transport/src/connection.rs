//! Connection layer: the upstream dial, the replay-prefixed guest stream, the
//! client identity loader, and the guest TLS opening. Knows bytes and TLS;
//! nothing of wire formats.

use std::collections::BTreeMap;
use std::io::{Error as IoError, ErrorKind, Result as IoResult};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arkham_config::Material;
#[cfg(target_os = "linux")]
use rama::net::socket::SocketOptions;
#[cfg(target_os = "linux")]
use rama::tcp::client::TcpStreamConnector;
#[cfg(target_os = "linux")]
use rama::tcp::stream::TokioTcpStream;
use rama::tls::client::{ClientAuth, ClientAuthData};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
#[cfg(windows)]
use tokio::net::TcpSocket;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, timeout};

use crate::hello::{Hello, read_client_hello};
use crate::mint::MintBucket;
#[cfg(windows)]
use crate::wfp::RedirectRecords;
use crate::{Error, Result};

/// Load an upstream client identity (mTLS) from the entry's material: the
/// certificate chain and its key, ready for the relay's egress. Only the
/// entry names this identity; nothing invents one.
///
/// # Errors
///
/// Returns an error when either material cannot be read or parsed, or when
/// the certificate holds no certificates.
pub fn client_identity(cert: &Material, key: &Material) -> Result<ClientAuth, Error> {
  let cert_bytes = cert.read().map_err(|source| Error::ReadMaterial {
    material: cert.clone(),
    source,
  })?;
  let key_bytes = key.read().map_err(|source| Error::ReadMaterial {
    material: key.clone(),
    source,
  })?;
  let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
    .collect::<Result<Vec<_>, _>>()
    .map_err(|err| Error::GuestCertificate {
      material: cert.clone(),
      source: err.into(),
    })?;
  if chain.is_empty() {
    return Err(Error::EmptyChain { material: cert.clone() });
  }
  let private = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|err| Error::ClientKey {
    material: key.clone(),
    source: err.into(),
  })?;
  Ok(ClientAuth::Single(ClientAuthData {
    cert_chain: chain,
    private_key: private,
  }))
}

/// Upstream dialing policy for a single guest connection.
#[derive(Debug, Clone, Copy)]
pub struct Dial<'a> {
  fwmark: Option<u32>,
  resolve: &'a BTreeMap<String, Vec<IpAddr>>,
  #[cfg(windows)]
  redirect_records: Option<&'a RedirectRecords>,
}

impl<'a> Dial<'a> {
  /// Use the given host overrides and, on Linux, socket mark for upstream dialing.
  #[must_use]
  pub fn new(fwmark: Option<u32>, resolve: &'a BTreeMap<String, Vec<IpAddr>>) -> Self {
    Self {
      fwmark,
      resolve,
      #[cfg(windows)]
      redirect_records: None,
    }
  }

  /// Carry the accepted connection's WFP records to every upstream socket.
  #[cfg(windows)]
  #[must_use]
  pub fn with_redirect_records(mut self, records: &'a RedirectRecords) -> Self {
    self.redirect_records = Some(records);
    self
  }

  /// Retain this policy independently of the guest connection's borrows.
  #[must_use]
  pub fn into_owned(self) -> OwnedDial {
    OwnedDial {
      fwmark: self.fwmark,
      resolve: self.resolve.clone(),
      #[cfg(windows)]
      redirect_records: self.redirect_records.cloned(),
    }
  }

  /// Dial upstream within a single budget for name resolution and address attempts.
  ///
  /// A host listed in the overrides uses those addresses instead of DNS.
  ///
  /// # Errors
  ///
  /// Returns an error if resolution fails or no upstream address can be connected
  /// within the budget with the requested socket options.
  pub async fn connect(self, host: &str, port: u16) -> IoResult<TcpStream> {
    const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
    let deadline = Instant::now()
      .checked_add(DIAL_TIMEOUT)
      .ok_or_else(|| IoError::new(ErrorKind::InvalidInput, "dial deadline overflows the clock"))?;
    if let Some((_, ips)) = self.resolve.iter().find(|(name, _)| name.eq_ignore_ascii_case(host)) {
      return self.connect_addrs(ips.iter().map(|ip| SocketAddr::new(*ip, port)), deadline).await;
    }
    let addrs = timeout(DIAL_TIMEOUT, lookup_host((host, port)))
      .await
      .map_err(|_elapsed| IoError::new(ErrorKind::TimedOut, "DNS lookup timed out"))??;
    self.connect_addrs(addrs, deadline).await
  }

  async fn connect_addrs(self, addrs: impl Iterator<Item = SocketAddr>, deadline: Instant) -> IoResult<TcpStream> {
    let mut last_err = IoError::new(ErrorKind::NotFound, "DNS returned no addresses");
    for addr in addrs {
      let remaining = deadline.saturating_duration_since(Instant::now());
      if remaining.is_zero() {
        return Err(IoError::new(ErrorKind::TimedOut, "dial budget exhausted"));
      }
      match timeout(remaining, self.connect_one(addr)).await {
        Ok(Ok(stream)) => return Ok(stream),
        Ok(Err(err)) => last_err = err,
        Err(_) => last_err = IoError::new(ErrorKind::TimedOut, "TCP dial timed out"),
      }
    }
    Err(last_err)
  }

  async fn connect_one(self, addr: SocketAddr) -> IoResult<TcpStream> {
    if self.fwmark.is_some() {
      #[cfg(target_os = "linux")]
      {
        let opts = Arc::new(SocketOptions {
          mark: self.fwmark,
          ..SocketOptions::default_tcp()
        });
        // The mark lives on the fd, so the Tokio stream converts losslessly.
        return opts.connect(addr).await.map(TokioTcpStream::from).map_err(IoError::other);
      }
      #[cfg(not(target_os = "linux"))]
      return Err(IoError::new(ErrorKind::Unsupported, "fwmark requires Linux"));
    }

    #[cfg(windows)]
    if let Some(records) = self.redirect_records {
      let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
      } else {
        TcpSocket::new_v6()?
      };
      records.apply(&socket)?;
      return socket.connect(addr).await;
    }

    TcpStream::connect(addr).await
  }

  /// Copy bytes unchanged, replaying any bytes already read from the guest.
  ///
  /// # Errors
  ///
  /// Returns an error when the dial fails or either side of the copy fails.
  pub async fn splice<G>(self, mut guest: G, host: &str, port: u16, read: &[u8]) -> Result<()>
  where
    G: AsyncRead + AsyncWrite + Unpin,
  {
    let mut upstream = self.connect(host, port).await?;
    if !read.is_empty() {
      upstream.write_all(read).await?;
    }
    tokio::io::copy_bidirectional(&mut guest, &mut upstream).await?;
    Ok(())
  }
}

/// Upstream dialing policy retained by a connection handler.
#[derive(Debug)]
pub struct OwnedDial {
  fwmark: Option<u32>,
  resolve: BTreeMap<String, Vec<IpAddr>>,
  #[cfg(windows)]
  redirect_records: Option<RedirectRecords>,
}

impl OwnedDial {
  /// Borrow the retained policy for an upstream dial.
  #[must_use]
  pub fn as_dial(&self) -> Dial<'_> {
    Dial {
      fwmark: self.fwmark,
      resolve: &self.resolve,
      #[cfg(windows)]
      redirect_records: self.redirect_records.as_ref(),
    }
  }
}

/// A stream prefixed with already-read bytes (replays `initial_buf` first).
#[derive(Debug)]
pub struct Prefixed<S> {
  prefix: Vec<u8>,
  pos: usize,
  inner: S,
}

impl<S> Prefixed<S> {
  /// Wrap `inner` so its first reads return `prefix`.
  #[must_use]
  pub fn new(prefix: Vec<u8>, inner: S) -> Self {
    Self { prefix, pos: 0, inner }
  }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
  fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
    if self.pos < self.prefix.len() {
      let remaining = &self.prefix[self.pos..];
      let n = remaining.len().min(buf.remaining());
      buf.put_slice(&remaining[..n]);
      self.pos += n;
      return Poll::Ready(Ok(()));
    }
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
  fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<IoResult<usize>> {
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
    Pin::new(&mut self.inner).poll_shutdown(cx)
  }
}

/// Read a guest `ClientHello` under the budget, enforce the authority/SNI
/// match, and mint-gate the leaf. The protocol verticals share this
/// opening; the tuple is `(hello bytes, mint identity, server name)`.
///
/// `None` closes the connection: no hello, a mismatched SNI, no name to
/// mint for, or the burst guard tripping as an error.
///
/// # Errors
///
/// Returns an error when the guest stream fails to read or the burst guard
/// trips.
pub async fn guest_tls_opening<G>(
  guest: &mut G,
  initial: &[u8],
  budget: Duration,
  host: Option<&str>,
  mint: &MintBucket,
) -> Result<Option<(Vec<u8>, String, String)>, Error>
where
  G: AsyncRead + AsyncWrite + Unpin,
{
  let Some(read) = read_client_hello(guest, initial, budget).await? else {
    return Ok(None);
  };
  let (hello_buf, sni) = match read {
    Hello::Named { buf, sni, .. } => (buf, Some(sni)),
    Hello::Unnamed { buf, .. } => (buf, None),
  };
  if let (Some(authority), Some(sni)) = (host, sni.as_deref())
    && !sni.eq_ignore_ascii_case(authority)
  {
    tracing::debug!(authority, sni, "CONNECT authority differs from SNI; closing");
    return Ok(None);
  }
  let mut server_name = host.map(ToString::to_string);
  server_name = server_name.or_else(|| sni.clone());
  // The leaf has to carry the name the guest verified, so the guest's own
  // SNI wins and the authority is the fallback for a hello without one.
  let Some(identity) = sni.or_else(|| server_name.clone()) else {
    tracing::debug!("guest TLS with no name to mint for; closing");
    return Ok(None);
  };
  if !mint.allow(&identity) {
    return Err(Error::BurstExceeded {
      identity: identity.clone(),
    });
  }
  Ok(Some((hello_buf, identity, server_name.unwrap_or_default())))
}

#[cfg(test)]
mod tests {
  use arkham_config::Held;
  use arkham_pki::{CertAuthority, client_pair_pem};
  use base64::Engine as _;

  use super::*;

  fn pem_block(label: &str, der: &[u8]) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
  }

  fn identity(key_pem: &str) -> (Material, Material) {
    let ca = CertAuthority::generate().expect("ca");
    let (cert, _) = client_pair_pem(&ca, "client").expect("pair");
    (
      Material::Held(Held::new("client.pem", cert.into_bytes())),
      Material::Held(Held::new("client.key", key_pem.as_bytes().to_vec())),
    )
  }

  #[test]
  fn unknown_private_key_label_stays_an_error() {
    let (cert, key) = identity(&pem_block("OPENSSH PRIVATE KEY", b"not-a-key"));
    let err = client_identity(&cert, &key).expect_err("unknown label");
    assert!(
      matches!(err, Error::ClientKey { .. }),
      "an unrecognized label stays a key parse error"
    );
  }
}
