//! Reading a guest `ClientHello` off a stream, through rama's parser.

use std::time::Duration;

use rama::tls::client::{ClientHello, ClientHelloHandshakePrefix, parse_client_hello_handshake_prefix};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::time::{Instant, timeout};

use crate::{Error, Result};

/// Hard cap for a single `ClientHello` (RFC 8446 §5.1: a record payload is at
/// most 2^14 bytes, plus the 5-byte record header).
const MAX_HELLO: usize = 16 * 1024 + 5;

/// A complete TLS `ClientHello`, with the SNI when it carries one.
#[derive(Debug)]
pub enum Hello {
  /// Complete hello naming its host.
  Named {
    /// Every byte read so far, replayed into the relay.
    buf: Vec<u8>,
    /// The server name the hello names.
    sni: String,
    /// The parsed hello, handed to the TLS terminator.
    hello: ClientHello,
  },
  /// A hello that yields no SNI. The ingress authority, when there is one, is
  /// the only identity available.
  Unnamed {
    /// Every byte read so far, replayed into the relay.
    buf: Vec<u8>,
    /// The parsed hello, when the bytes completed one. Callers mirror it
    /// instead of re-parsing the buffer they were just handed.
    hello: Option<ClientHello>,
  },
}

/// An SNI-less TLS opening: the buffer plus its parsed hello when the bytes
/// completed one. `None` when the bytes never opened as a TLS record.
fn unnamed(buf: Vec<u8>) -> Option<Hello> {
  let hello = hello_complete(&buf);
  buf
    .first()
    .is_some_and(|byte| *byte == 0x16)
    .then_some(Hello::Unnamed { buf, hello })
}

/// Read until a `ClientHello` completes. None when the bytes are not TLS, or
/// the hello never completes inside the pre-auth budget and the size cap.
///
/// # Errors
///
/// Returns an error when the guest stream fails to read.
pub async fn read_client_hello<G: AsyncRead + Unpin>(guest: &mut G, initial: &[u8], budget: Duration) -> Result<Option<Hello>, Error> {
  let mut buf = initial.to_vec();
  let mut chunk = [0u8; 4096];
  // Total pre-auth budget: per-read timeouts re-arm, so a dripping client
  // could otherwise hold this task indefinitely one byte at a time.
  let deadline = Instant::now().checked_add(budget).ok_or(Error::DeadlineOverflow { budget })?;
  loop {
    // SNI first: a hello completing exactly at the size cutoff still counts.
    if let Some((sni, hello)) = hello_sni(&buf) {
      return Ok(Some(Hello::Named { buf, sni, hello }));
    }
    // A complete hello without SNI is final: IP-literal clients never send
    // one, so waiting out the budget would stall every such handshake.
    if hello_complete(&buf).is_some() {
      return Ok(unnamed(buf));
    }
    let over_cap = buf.len() > MAX_HELLO;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if over_cap || remaining.is_zero() {
      // Bytes that opened as a TLS record but never completed: no SNI to
      // name the peer with, so the caller falls back to its authority.
      return Ok(unnamed(buf));
    }
    let read = timeout(remaining, guest.read(&mut chunk)).await;
    let Ok(n) = read else {
      return Ok(unnamed(buf));
    };
    let n = n?;
    if n == 0 {
      return Ok(unnamed(buf));
    }
    buf.extend_from_slice(&chunk[..n]);
    if buf.first() != Some(&0x16) {
      // Not a TLS record, so no ClientHello is coming.
      return Ok(None);
    }
  }
}

/// A complete `ClientHello` in `buf`, via rama's parser. None while the
/// hello is still incomplete or invalid. Carries no SNI verdict: an
/// IP-literal client sends a complete hello with none, and its ALPN and
/// fingerprint are still worth mirroring upstream.
#[must_use]
pub fn hello_complete(buf: &[u8]) -> Option<ClientHello> {
  match parse_client_hello_handshake_prefix(buf) {
    ClientHelloHandshakePrefix::Complete(hello) => Some(hello),
    _ => None,
  }
}

/// SNI plus hello of a complete `ClientHello` in `buf`, via rama's parser.
/// None while the hello is still incomplete, invalid, or carries no SNI, so
/// the caller keeps accumulating.
#[must_use]
pub fn hello_sni(buf: &[u8]) -> Option<(String, ClientHello)> {
  let hello = hello_complete(buf)?;
  let sni = hello.ext_server_name().map(ToString::to_string)?;
  Some((sni, hello))
}

#[cfg(test)]
mod tests {
  use std::time::Instant as StdInstant;

  use super::*;

  #[tokio::test]
  async fn a_complete_hello_without_sni_returns_unnamed_at_once() {
    // Minimal TLS 1.3 ClientHello with no SNI extension, as an IP-literal
    // client (kubectl against 127.0.0.1) sends: holding out for an SNI
    // that never comes burns the whole pre-auth budget and stalls the
    // handshake past the client's own timeout.
    let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x36, 0x01, 0x00, 0x00, 0x32, 0x03, 0x03];
    hello.extend_from_slice(&[0xAA; 32]);
    hello.extend_from_slice(&[
      0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x07, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04,
    ]);
    let start = StdInstant::now();
    let read = read_client_hello(&mut &*hello, &[], Duration::from_secs(30)).await.unwrap();
    assert!(matches!(read, Some(Hello::Unnamed { .. })), "an SNI-less hello resolves unnamed");
    assert!(start.elapsed() < Duration::from_secs(5), "no budget burn: {:?}", start.elapsed());
  }
}
