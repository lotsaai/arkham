//! Destinations no scope covers. Nothing is swapped toward the server, but an
//! HTTP response is still redacted of every known secret, so the guest's TLS
//! is terminated and a cleartext HTTP request is framed. Other bytes, and a
//! protocol whose server speaks first, are copied unchanged.

use std::time::Duration;

use arkham_transport::{dial_marked, relay_guarded};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

use super::{PairCtx, ServeStream, Transport, http_pair};
use crate::Error;
use crate::identity::{CandidateParams, http_head_host};
use crate::transports::MAX_HEAD;

/// The first byte of a TLS handshake record.
const TLS_HANDSHAKE: u8 = 0x16;

/// The arm for a destination no scope covers.
#[derive(Debug, Default)]
pub struct UnscopedTransport;

impl Transport for UnscopedTransport {
  /// Dial first, then let whichever side speaks first decide: a guest
  /// opening TLS is terminated, a guest opening an HTTP request is framed,
  /// and anything else is copied.
  async fn serve<G>(&self, ServeStream { mut guest, params }: ServeStream<'_, G>) -> Result<(), Error>
  where
    G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
  {
    let state = params.state;
    let upstream = dial_marked(params.dial_host, params.port, state.fwmark, &params.snapshot.proxy.resolve).await?;
    let mut opening = params.initial.to_vec();
    if opening.is_empty() {
      let mut chunk = [0u8; 4096];
      tokio::select! {
        read = guest.read(&mut chunk) => {
          let n = read?;
          opening.extend_from_slice(chunk.get(..n).unwrap_or_default());
        }
        ready = upstream.readable() => ready?,
      }
    }
    match opening.first() {
      Some(&TLS_HANDSHAKE) => {
        let params = CandidateParams {
          initial: &opening,
          ..params
        };
        state.https.terminate(guest, params, Some(upstream)).await
      }
      Some(_) if request_line_started(&opening) => serve_http(guest, upstream, opening, params).await,
      _ => copy(guest, upstream, &opening).await,
    }
  }
}

/// Whether `buf` opens an HTTP request: its method token is complete.
fn request_line_started(buf: &[u8]) -> bool {
  let mut headers = [httparse::EMPTY_HEADER; 32];
  let mut request = httparse::Request::new(&mut headers);
  request.parse(buf).is_ok() && request.method.is_some()
}

/// Whether `buf` can still become an HTTP request head.
fn request_prefix(buf: &[u8]) -> bool {
  let mut headers = [httparse::EMPTY_HEADER; 32];
  httparse::Request::new(&mut headers).parse(buf).is_ok()
}

/// Frame a cleartext request once its head names the host; bytes that stop
/// looking like a request, or never complete a head in time, are copied.
async fn serve_http<G>(mut guest: G, upstream: TcpStream, mut buf: Vec<u8>, params: CandidateParams<'_>) -> Result<(), Error>
where
  G: AsyncRead + AsyncWrite + Unpin + Send,
{
  let budget = Duration::from_secs(params.snapshot.proxy.handshake_timeout_secs);
  let deadline = Instant::now().checked_add(budget).unwrap_or_else(Instant::now);
  let mut chunk = [0u8; 4096];
  loop {
    if let Some((host, port)) = http_head_host(&buf, params.port) {
      let ctx = PairCtx {
        port,
        ..PairCtx::new(&params, &host)
      };
      let (mut downstream_machine, mut upstream_machine) = http_pair(&ctx);
      relay_guarded(guest, upstream, &mut downstream_machine, &mut upstream_machine, &buf, &[]).await?;
      return Ok(());
    }
    let complete = buf.windows(4).any(|window| window == b"\r\n\r\n");
    let remaining = deadline.saturating_duration_since(Instant::now());
    if complete || buf.len() > MAX_HEAD || !request_prefix(&buf) || remaining.is_zero() {
      return copy(guest, upstream, &buf).await;
    }
    let Ok(read) = timeout(remaining, guest.read(&mut chunk)).await else {
      return copy(guest, upstream, &buf).await;
    };
    let n = read?;
    if n == 0 {
      return copy(guest, upstream, &buf).await;
    }
    buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
  }
}

/// Copy both directions unchanged, `opening` first toward the server.
async fn copy<G>(mut guest: G, mut upstream: TcpStream, opening: &[u8]) -> Result<(), Error>
where
  G: AsyncRead + AsyncWrite + Unpin,
{
  if !opening.is_empty() {
    upstream.write_all(opening).await?;
  }
  copy_bidirectional(&mut guest, &mut upstream).await?;
  Ok(())
}
