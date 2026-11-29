//! Cleartext SMTP opening, then the shared relay.
//!
//! The greeting, `EHLO` / `HELO`, `HELP` / `VRFY` / `EXPN`, an `AUTH` that
//! still precedes `STARTTLS`, and `STARTTLS` plus its acceptance run
//! lockstep. Reply bytes are redacted as they arrive. The hold-back flushes
//! on newline or EOF. A read that passes the final newline returns those
//! bytes to the next server reader. A non-`220` answer to `STARTTLS`
//! returns to that loop. After the upgrade, or when the guest sends anything
//! else, both sockets go to [`relay_guarded`]. Implicit guest TLS skips the
//! opening. A session that never upgrades relays with swapping on, because
//! cleartext swaps the real credential the same way TLS does.

use std::io::{Error as IoError, ErrorKind, Result as IoResult};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use arkham_transport::{Error as TransportError, Prefixed, Rewritten, TlsHalves, Wire, log_hits, relay_guarded, within};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;

use crate::Error;
use crate::config::SmtpScope;
use crate::machine::{MAX_COMMAND, SmtpWire, is_opening_command, is_starttls};
use crate::transport::SmtpTransport;

/// Upstream socket the opening starts from.
pub(crate) enum ServerLeg {
  /// Bytes still in the clear.
  Plain(TcpStream),
  /// TLS to the real server from the first byte.
  Tls(Box<ClientTlsStream<TcpStream>>),
}

impl ServerLeg {
  fn is_plain(&self) -> bool {
    matches!(self, Self::Plain(_))
  }
}

impl AsyncRead for ServerLeg {
  fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
    match self.get_mut() {
      Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
      Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
    }
  }
}

impl AsyncWrite for ServerLeg {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<IoResult<usize>> {
    match self.get_mut() {
      Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
      Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
    }
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
    match self.get_mut() {
      Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
      Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
    }
  }

  fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
    match self.get_mut() {
      Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
      Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
    }
  }
}

/// One SMTP dialogue's fixed facts: the TLS halves, the rule, the host a
/// mid-stream guest handshake mints its leaf for, and the handshake budget.
#[derive(Clone, Copy)]
pub(crate) struct Dialogue<'a> {
  /// TLS halves that mint the guest leaf and handshake upstream.
  pub(crate) legs: &'a SmtpTransport<'a>,
  /// Both legs of the matched rule.
  pub(crate) scope: &'a SmtpScope,
  /// Rule label, for hits.
  pub(crate) label: &'a str,
  /// Host the guest leaf is minted for.
  pub(crate) leaf: &'a str,
  /// Budget for a mid-stream TLS handshake.
  pub(crate) budget: Duration,
}

impl Dialogue<'_> {
  /// The guest leg is already TLS: both machines run on the relay.
  ///
  /// # Errors
  ///
  /// Returns an error when either socket fails mid-relay.
  pub(crate) async fn relay<G, S>(self, guest: G, server: S) -> Result<(), TransportError>
  where
    G: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
  {
    let (mut down, mut up) = SmtpWire::pair(self.scope, self.label);
    relay_guarded(guest, server, &mut down, &mut up, &[], &[]).await
  }

  /// A cleartext guest reads the opening, then relays.
  ///
  /// # Errors
  ///
  /// Returns an error when a leg cannot be read, written, or upgraded. A
  /// framing machine that closes, or a peer that hangs up, ends quietly.
  pub(crate) async fn open<G>(self, guest: G, server: ServerLeg) -> Result<(), TransportError>
  where
    G: AsyncRead + AsyncWrite + Unpin,
  {
    let (mut down, mut up) = SmtpWire::pair(self.scope, self.label);
    Opening {
      dialogue: self,
      guest,
      server,
      down: &mut down,
      up: &mut up,
    }
    .run()
    .await
  }

  async fn upgrade_guest<G>(self, guest: G) -> Result<ServerTlsStream<G>, TransportError>
  where
    G: AsyncRead + AsyncWrite + Unpin,
  {
    within("smtp", self.budget, self.legs.accept_guest(self.leaf, guest, self.scope.guest_tls)).await
  }

  /// `rest` is what the acceptance read took past its final newline: the
  /// start of the server's handshake.
  async fn upgrade_server(self, server: TcpStream, rest: Vec<u8>) -> Result<ClientTlsStream<Prefixed<TcpStream>>, TransportError> {
    let name = self.scope.upstream.host.as_str();
    within(
      "smtp",
      self.budget,
      self.legs.connect_server(self.scope, name, Prefixed::new(rest, server)),
    )
    .await
  }
}

/// Cleartext guest, the upstream socket, and the machines they hand to the relay.
struct Opening<'a, G> {
  dialogue: Dialogue<'a>,
  guest: G,
  server: ServerLeg,
  down: &'a mut SmtpWire,
  up: &'a mut SmtpWire,
}

impl<G> Opening<'_, G>
where
  G: AsyncRead + AsyncWrite + Unpin,
{
  /// Greeting, then pre-transaction commands, until `STARTTLS` or a command
  /// the relay should own. `AUTH` stays here so a refusal before the upgrade
  /// can still be followed by `STARTTLS` on the same sockets.
  async fn run(mut self) -> Result<(), TransportError> {
    let mut lead = Vec::new();
    let greeting = acceptance_reply(&mut self.server, self.up, &mut self.guest, &lead).await?;
    if greeting.code.is_none() {
      return Ok(());
    }
    lead = greeting.rest;
    loop {
      let Some(line) = guest_line(&mut self.guest)
        .await
        .map_err(|source| TransportError::GuestRead { source })?
      else {
        return Ok(());
      };
      if is_starttls(&line) {
        match self.forward_starttls(&line, &lead).await? {
          StarttlsStep::Continue(rest) => {
            lead = rest;
            continue;
          }
          StarttlsStep::Closed => return Ok(()),
          StarttlsStep::Upgrade(rest) => {
            let ServerLeg::Plain(plain) = self.server else {
              return Err(TransportError::Protocol {
                protocol: "smtp",
                source: Box::new(Error::LegAlreadyTls),
              });
            };
            let guest = self.dialogue.upgrade_guest(self.guest).await?;
            let server = self.dialogue.upgrade_server(plain, rest).await?;
            return relay_guarded(guest, server, self.down, self.up, &[], &[]).await;
          }
          StarttlsStep::Local => {
            self.down.queue_starttls_ready();
            if let Some(reply) = self.down.take_reply() {
              write_guest(&mut self.guest, &reply).await?;
              flush_guest(&mut self.guest).await?;
            }
            let guest = self.dialogue.upgrade_guest(self.guest).await?;
            return relay_guarded(guest, self.server, self.down, self.up, &[], &lead).await;
          }
          StarttlsStep::Relay(rest) => {
            return relay_guarded(self.guest, self.server, self.down, self.up, &[], &rest).await;
          }
        }
      }
      if self.down.awaiting_auth_payload() || is_opening_command(&line) {
        match forward_down(self.down, &mut self.server, &line).await? {
          Forwarded::Stop => return Ok(()),
          Forwarded::Held => return relay_guarded(self.guest, self.server, self.down, self.up, &[], &lead).await,
          Forwarded::Sent => {}
        }
        let reply = acceptance_reply(&mut self.server, self.up, &mut self.guest, &lead).await?;
        if reply.code.is_none() {
          return Ok(());
        }
        lead = reply.rest;
        continue;
      }
      return relay_guarded(self.guest, self.server, self.down, self.up, &line, &lead).await;
    }
  }

  /// Forward `STARTTLS` when the upstream leg is still clear. A non-`220`
  /// reply leaves the opening loop in place so a later `STARTTLS` can
  /// upgrade. A `220`, or an upstream leg that is already TLS, ends the
  /// opening.
  async fn forward_starttls(&mut self, line: &[u8], lead: &[u8]) -> Result<StarttlsStep, TransportError> {
    if !self.server.is_plain() {
      return Ok(StarttlsStep::Local);
    }
    match forward_down(self.down, &mut self.server, line).await? {
      Forwarded::Stop => return Ok(StarttlsStep::Closed),
      Forwarded::Held => return Ok(StarttlsStep::Relay(lead.to_vec())),
      Forwarded::Sent => {}
    }
    let reply = acceptance_reply(&mut self.server, self.up, &mut self.guest, lead).await?;
    let Some(code) = reply.code else {
      return Ok(StarttlsStep::Closed);
    };
    if is_220(code) {
      Ok(StarttlsStep::Upgrade(reply.rest))
    } else {
      Ok(StarttlsStep::Continue(reply.rest))
    }
  }
}

/// What `STARTTLS` did to the opening loop. A carried suffix is the bytes
/// past the final newline, handed to the next server reader.
enum StarttlsStep {
  /// The server refused. The next guest command is still an opening command.
  Continue(Vec<u8>),
  /// The peer closed before the upgrade.
  Closed,
  /// Cleartext upstream accepted. Upgrade both legs, then relay.
  Upgrade(Vec<u8>),
  /// Upstream is already TLS. Answer locally and upgrade the guest.
  Local,
  /// Hand the sockets to the relay without an upgrade.
  Relay(Vec<u8>),
}

/// What one downstream feed did with a complete opening line.
enum Forwarded {
  /// The line was written upstream.
  Sent,
  /// The machine kept the line. The relay continues from there.
  Held,
  /// The machine closed the connection.
  Stop,
}

async fn forward_down(down: &mut SmtpWire, server: &mut ServerLeg, line: &[u8]) -> Result<Forwarded, TransportError> {
  let (rewritten, hits) = down.feed(line).await;
  log_hits(&hits);
  match rewritten {
    Rewritten::Close => Ok(Forwarded::Stop),
    Rewritten::Hold => Ok(Forwarded::Held),
    Rewritten::Emit(bytes) => {
      if !bytes.is_empty() {
        write_server(server, &bytes).await?;
      }
      Ok(Forwarded::Sent)
    }
  }
}

async fn write_server(server: &mut ServerLeg, bytes: &[u8]) -> Result<(), TransportError> {
  server
    .write_all(bytes)
    .await
    .map_err(|source| TransportError::RequestChunkToUpstream { source })?;
  server
    .flush()
    .await
    .map_err(|source| TransportError::RequestChunkToUpstream { source })
}

/// One guest command, stopping at the newline so the following payload or
/// handshake stays unread. A line that reaches the AUTH cap is returned
/// as-is; the machine closes if it is still incomplete.
async fn guest_line<R>(reader: &mut R) -> IoResult<Option<Vec<u8>>>
where
  R: AsyncRead + Unpin,
{
  let mut line = Vec::new();
  let mut byte = [0u8; 1];
  loop {
    match reader.read(&mut byte).await {
      Ok(0) => return Ok((!line.is_empty()).then_some(line)),
      Ok(_) => {
        let Some(next) = byte.first().copied() else {
          return Err(IoError::other("empty read"));
        };
        line.push(next);
        if next == b'\n' || line.len() >= MAX_COMMAND {
          return Ok(Some(line));
        }
      }
      Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok((!line.is_empty()).then_some(line)),
      Err(err) => return Err(err),
    }
  }
}

/// Stack buffer for one reply read. A longer line continues in the next
/// read. Nothing from a previous read is kept here.
const REPLY_READ: usize = 8192;

/// One opening reply. `rest` is the bytes of this read that follow the
/// final newline. The caller gives them to the next server reader.
pub(crate) struct Acceptance {
  /// Final line status. `None` when the peer closed before a final line.
  pub(crate) code: Option<[u8; 3]>,
  /// Suffix after the final newline. Empty when the read ended on it.
  pub(crate) rest: Vec<u8>,
}

/// One SMTP reply, including a multiline (`250-` … `250 `) continuation.
/// Each read is fed to the upstream machine. What it emits is collected
/// into one buffer for that read and written before the next read.
/// `feed(&[])` runs on newline or EOF, so a password split across reads
/// stays inside the needle hold-back, and the guest is flushed there too.
/// The first four bytes decide whether the line is final. The line itself
/// is not kept. Bytes after the final newline are `Acceptance::rest`.
///
/// `lead` is a suffix returned by the previous call. It is scanned before
/// the next read and is not appended to later reads.
///
/// # Errors
///
/// Returns an error when the guest write fails or a read fails.
pub(crate) async fn acceptance_reply<R, W>(
  reader: &mut R,
  up: &mut SmtpWire,
  guest: &mut W,
  lead: &[u8],
) -> Result<Acceptance, TransportError>
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
{
  let mut reply = ReplyHead::default();
  let mut saw = !lead.is_empty();
  let mut buf = [0u8; REPLY_READ];
  // One chunk's emit. Cleared after the write, so the next read starts empty.
  // `Raw` is what keeps a needle prefix across reads.
  let mut emit = Vec::with_capacity(REPLY_READ);
  if !lead.is_empty()
    && let Some(rest) = finish_chunk(up, guest, &mut reply, &mut emit, lead).await?
  {
    return Ok(Acceptance {
      code: Some(reply.code),
      rest,
    });
  }
  loop {
    let n = match reader.read(&mut buf).await {
      Ok(n) => n,
      Err(err) if err.kind() == ErrorKind::UnexpectedEof => 0,
      Err(source) => return Err(TransportError::UpstreamRead { source }),
    };
    if n == 0 {
      if !saw {
        return Ok(Acceptance {
          code: None,
          rest: Vec::new(),
        });
      }
      append_fed(up, &mut emit, &[]).await;
      write_emit(guest, &mut emit).await?;
      flush_guest(guest).await?;
      let code = reply.is_final().then_some(reply.code);
      return Ok(Acceptance { code, rest: Vec::new() });
    }
    saw = true;
    let bytes = buf.get(..n).ok_or_else(read_past_chunk)?;
    if let Some(rest) = finish_chunk(up, guest, &mut reply, &mut emit, bytes).await? {
      return Ok(Acceptance {
        code: Some(reply.code),
        rest,
      });
    }
  }
}

fn read_past_chunk() -> TransportError {
  TransportError::UpstreamRead {
    source: IoError::other("reply read past the chunk"),
  }
}

/// Feed `bytes` through the final newline, write what that produced, and
/// return the suffix after that newline. `None` means the chunk has no
/// final newline yet.
async fn finish_chunk<W>(
  up: &mut SmtpWire,
  guest: &mut W,
  reply: &mut ReplyHead,
  emit: &mut Vec<u8>,
  bytes: &[u8],
) -> Result<Option<Vec<u8>>, TransportError>
where
  W: AsyncWrite + Unpin,
{
  let mut start = 0usize;
  let mut i = 0usize;
  let mut saw_newline = false;
  while i < bytes.len() {
    let Some(&byte) = bytes.get(i) else {
      return Err(read_past_chunk());
    };
    i = i.saturating_add(1);
    if byte != b'\n' {
      reply.observe(byte);
      continue;
    }
    saw_newline = true;
    let line = bytes.get(start..i).ok_or_else(read_past_chunk)?;
    append_fed(up, emit, line).await;
    append_fed(up, emit, &[]).await;
    if reply.ends_reply() {
      write_emit(guest, emit).await?;
      flush_guest(guest).await?;
      return Ok(Some(bytes.get(i..).unwrap_or(&[]).to_vec()));
    }
    *reply = ReplyHead::default();
    start = i;
  }
  if let Some(tail) = bytes.get(start..)
    && !tail.is_empty()
  {
    append_fed(up, emit, tail).await;
  }
  write_emit(guest, emit).await?;
  if saw_newline {
    flush_guest(guest).await?;
  }
  Ok(None)
}

/// Status and separator of the reply line being read. Four bytes decide
/// the line. Nothing here retains the text.
#[derive(Default)]
struct ReplyHead {
  /// `0..3` collect the status code. `3` is the separator. `4` is the rest.
  at: u8,
  code: [u8; 3],
  /// The separator was `-`, so another line follows.
  continues: bool,
}

impl ReplyHead {
  fn observe(&mut self, byte: u8) {
    if self.at >= 4 {
      return;
    }
    if self.at < 3 {
      if let Some(slot) = self.code.get_mut(usize::from(self.at)) {
        *slot = byte;
      }
    } else {
      self.continues = byte == b'-';
    }
    self.at = self.at.saturating_add(1);
  }

  /// Newline or EOF ended a line that is not a continuation.
  fn is_final(&self) -> bool {
    self.at > 0 && !self.continues
  }

  /// A newline ended the reply. A bare `\n` leaves `at` at 0 and is final too.
  fn ends_reply(&self) -> bool {
    self.at == 0 || self.is_final()
  }
}

/// Append what one feed emits. An empty chunk flushes the hold-back. The
/// caller does that on newline or EOF, then writes `emit` once.
async fn append_fed(up: &mut SmtpWire, emit: &mut Vec<u8>, bytes: &[u8]) {
  let (rewritten, hits) = up.feed(bytes).await;
  log_hits(&hits);
  if let Rewritten::Emit(part) = rewritten {
    emit.extend_from_slice(&part);
  }
}

/// One guest write for the chunk just fed. `emit` is empty afterwards.
async fn write_emit<W>(guest: &mut W, emit: &mut Vec<u8>) -> Result<(), TransportError>
where
  W: AsyncWrite + Unpin,
{
  if emit.is_empty() {
    return Ok(());
  }
  write_guest(guest, emit).await?;
  emit.clear();
  emit.shrink_to(REPLY_READ);
  Ok(())
}

/// Write without flushing. The caller flushes on newline or EOF.
async fn write_guest<W>(guest: &mut W, bytes: &[u8]) -> Result<(), TransportError>
where
  W: AsyncWrite + Unpin,
{
  guest
    .write_all(bytes)
    .await
    .map_err(|source| TransportError::ResponseChunkToGuest { source })
}

async fn flush_guest<W>(guest: &mut W) -> Result<(), TransportError>
where
  W: AsyncWrite + Unpin,
{
  guest
    .flush()
    .await
    .map_err(|source| TransportError::ResponseChunkToGuest { source })
}

fn is_220(code: [u8; 3]) -> bool {
  code == *b"220"
}

#[cfg(test)]
mod tests {
  use std::io::{Cursor, Result as IoResult};
  use std::pin::{Pin, pin};
  use std::sync::{Arc, Mutex, PoisonError};
  use std::task::{Context, Poll, Waker};

  use arkham_transport::{Rewritten, Wire};
  use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

  use super::{REPLY_READ, acceptance_reply, is_220};
  use crate::fixture::scope;
  use crate::machine::{MAX_COMMAND, SmtpWire};

  const USER: &str = "agent@demo.test";
  const FAKE_PASS: &str = "fake-smtp-pass"; // betterleaks:allow
  const REAL_PASS: &str = "real-smtp-pass"; // betterleaks:allow
  const LONG_REAL: &str = "real-smtp-pass-extended"; // betterleaks:allow

  #[derive(Default)]
  struct WriteLog {
    buf: Vec<u8>,
    writes: Vec<usize>,
  }

  impl AsyncWrite for WriteLog {
    fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<IoResult<usize>> {
      self.writes.push(buf.len());
      self.buf.extend_from_slice(buf);
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<IoResult<()>> {
      Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<IoResult<()>> {
      Poll::Ready(Ok(()))
    }
  }

  #[derive(Clone, Default)]
  struct SharedLog {
    buf: Arc<Mutex<Vec<u8>>>,
    writes: Arc<Mutex<Vec<usize>>>,
    flushes: Arc<Mutex<u32>>,
  }

  impl AsyncWrite for SharedLog {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<IoResult<usize>> {
      self.buf.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buf);
      self.writes.lock().unwrap_or_else(PoisonError::into_inner).push(buf.len());
      Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<IoResult<()>> {
      *self.flushes.lock().unwrap_or_else(PoisonError::into_inner) += 1;
      Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<IoResult<()>> {
      Poll::Ready(Ok(()))
    }
  }

  /// Yields `data`, then stays pending. It never reports EOF.
  struct PendAfter {
    data: Vec<u8>,
    at: usize,
  }

  impl AsyncRead for PendAfter {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
      let Some(rest) = self.data.get(self.at..) else {
        return Poll::Pending;
      };
      let n = rest.len().min(buf.remaining());
      if n == 0 {
        return Poll::Pending;
      }
      buf.put_slice(&rest[..n]);
      self.at += n;
      Poll::Ready(Ok(()))
    }
  }

  /// Yields `first`, parks once, then yields `second` and EOF.
  struct PauseReader {
    first: Vec<u8>,
    second: Vec<u8>,
    at: usize,
    parked: bool,
  }

  impl PauseReader {
    fn new(first: &[u8], second: &[u8]) -> Self {
      Self {
        first: first.to_vec(),
        second: second.to_vec(),
        at: 0,
        parked: false,
      }
    }
  }

  impl AsyncRead for PauseReader {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
      let this = &mut *self;
      let source = if this.parked { &this.second } else { &this.first };
      let rest = source.get(this.at..).unwrap_or(&[]);
      let n = rest.len().min(buf.remaining());
      if n == 0 {
        if this.parked {
          return Poll::Ready(Ok(()));
        }
        this.parked = true;
        this.at = 0;
        return Poll::Pending;
      }
      buf.put_slice(&rest[..n]);
      this.at += n;
      Poll::Ready(Ok(()))
    }
  }

  fn drive<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..8 {
      if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
        return out;
      }
    }
    panic!("acceptance_reply stayed pending");
  }

  fn upstream_with(real: &str) -> SmtpWire {
    SmtpWire::pair(&scope(USER, USER, FAKE_PASS, real), "smtp").1
  }

  fn upstream() -> SmtpWire {
    upstream_with(REAL_PASS)
  }

  /// Feed one complete reply and flush the hold-back, the way a newline does.
  async fn redact_reply(up: &mut SmtpWire, reply: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in [reply, &[]] {
      if let (Rewritten::Emit(bytes), _) = up.feed(chunk).await {
        out.extend_from_slice(&bytes);
      }
    }
    out
  }

  /// The opening writes the machine's output, so a reply that echoes the
  /// real password reaches the guest as the decoy.
  #[tokio::test]
  async fn opening_reply_redacts_the_real_password() {
    let reply = format!("535 5.7.8 authentication failed for {REAL_PASS}\r\n");
    let out = redact_reply(&mut upstream(), reply.as_bytes()).await;
    assert_eq!(out, format!("535 5.7.8 authentication failed for {FAKE_PASS}\r\n").into_bytes());
  }

  /// The handshake record is the suffix after the final line.
  #[tokio::test]
  async fn acceptance_line_leaves_the_handshake_bytes() {
    let banner = b"220-wait\r\n220 2.0.0 Ready to start TLS\r\n";
    let mut payload = banner.to_vec();
    payload.extend_from_slice(&[0x16, 0x03, 0x01]);
    let payload_len = payload.len();
    let mut cursor = Cursor::new(payload);
    let mut guest = Cursor::new(Vec::new());
    let done = acceptance_reply(&mut cursor, &mut upstream(), &mut guest, &[]).await.unwrap();
    let reply = done.code.unwrap();
    assert_eq!(reply, *b"220");
    assert!(is_220(reply));
    assert_eq!(done.rest, [0x16, 0x03, 0x01]);
    assert_eq!(guest.into_inner(), banner);
    let at = usize::try_from(cursor.position()).unwrap();
    assert_eq!(at, payload_len, "the chunk includes the bytes after the final line");
  }

  /// A bare newline is a final line. The handshake that follows it is the suffix.
  #[tokio::test]
  async fn bare_newline_is_final_and_leaves_the_handshake() {
    let mut cursor = Cursor::new(vec![b'\n', 0x16, 0x03, 0x01]);
    let mut guest = WriteLog::default();
    let done = acceptance_reply(&mut cursor, &mut upstream(), &mut guest, &[]).await.unwrap();
    assert!(!is_220(done.code.unwrap()));
    assert_eq!(done.rest, [0x16, 0x03, 0x01]);
    assert_eq!(guest.buf, b"\n");
  }

  /// Bytes already read reach the guest while the line is still open.
  /// The reader then pends and never sends EOF, so a per-line buffer
  /// would still be holding them.
  #[tokio::test]
  async fn long_line_reaches_the_guest_before_it_ends() {
    let data = vec![b'q'; 20_000];
    let mut reader = PendAfter { data: data.clone(), at: 0 };
    let mut guest = SharedLog::default();
    let log = guest.clone();
    let mut up = upstream();
    let mut task = pin!(acceptance_reply(&mut reader, &mut up, &mut guest, &[]));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
      matches!(task.as_mut().poll(&mut cx), Poll::Pending),
      "the line has no newline and the reader has not closed"
    );
    let got = log.buf.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(got, data, "guest holds {} bytes while the line is still open", got.len());
    let writes = log.writes.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(writes.len() > 1, "one write would be the whole line: {writes:?}");
    assert!(
      writes.iter().all(|len| *len <= REPLY_READ),
      "a write grew past one read: {writes:?}"
    );
    assert_eq!(writes.iter().sum::<usize>(), data.len());
    assert_eq!(*log.flushes.lock().unwrap_or_else(PoisonError::into_inner), 0);
  }

  /// The data and the following EOF are two reads, so the hold-back flush
  /// is the EOF read's write. The guest still receives every byte.
  #[tokio::test]
  async fn eof_holdback_is_the_eof_reads_write() {
    let line = format!("535 {REAL_PASS}");
    let bytes = line.as_bytes()[..line.len() - 4].to_vec();
    let mut cursor = Cursor::new(bytes.clone());
    let mut guest = WriteLog::default();
    let reply = acceptance_reply(&mut cursor, &mut upstream(), &mut guest, &[]).await.unwrap();
    assert_eq!(reply.code, Some(*b"535"));
    assert_eq!(guest.writes.len(), 2, "{:?}", guest.writes);
    assert_eq!(guest.buf, bytes);
  }

  /// A needle prefix still in the hold-back is written when the peer
  /// closes. Dropping it would shorten the reply.
  #[test]
  fn held_prefix_is_flushed_at_eof() {
    let line = format!("535 {REAL_PASS}");
    let first = &line.as_bytes()[..line.len() - 4];
    let mut reader = PauseReader::new(first, &[]);
    let mut guest = WriteLog::default();
    let reply = drive(acceptance_reply(&mut reader, &mut upstream(), &mut guest, &[])).unwrap();
    assert_eq!(reply.code, Some(*b"535"));
    assert_eq!(guest.buf, first);
  }

  /// A password split across two reads is still the decoy, with or
  /// without the closing `\r\n`. EOF flushes the hold-back.
  #[test]
  fn password_split_across_reads_redacts() {
    for ending in ["\r\n", ""] {
      let line = format!("535 {REAL_PASS}{ending}");
      let cut = line.find(REAL_PASS).unwrap() + 4;
      let mut reader = PauseReader::new(&line.as_bytes()[..cut], &line.as_bytes()[cut..]);
      let mut guest = WriteLog::default();
      let reply = drive(acceptance_reply(&mut reader, &mut upstream(), &mut guest, &[])).unwrap();
      assert_eq!(reply.code, Some(*b"535"));
      let text = String::from_utf8(guest.buf).unwrap();
      assert_eq!(text, format!("535 {FAKE_PASS}{ending}"));
      if ending.is_empty() {
        assert_eq!(guest.writes.len(), 2, "{:?}", guest.writes);
      }
    }
  }

  /// Each read chunk is one guest write. A line longer than the read is
  /// several writes. A write per byte fills the capture path's outbound
  /// queue before `STARTTLS` can handshake.
  #[tokio::test]
  async fn reply_lines_are_one_guest_write() {
    let banner = b"220-wait\r\n220 2.0.0 Ready to start TLS\r\n";
    let mut guest = WriteLog::default();
    let reply = acceptance_reply(&mut Cursor::new(banner.to_vec()), &mut upstream(), &mut guest, &[])
      .await
      .unwrap();
    assert_eq!(reply.code, Some(*b"220"));
    // One `read` returns both lines. One guest write covers that chunk.
    assert_eq!(guest.writes, vec![banner.len()]);
    assert_eq!(guest.buf, banner);

    let mut payload = vec![b'q'; REPLY_READ + 50];
    payload.extend_from_slice(b"\r\n");
    let reply_len = payload.len();
    payload.extend_from_slice(&[0x16, 0x03, 0x01]);
    let mut cursor = Cursor::new(payload);
    let mut guest = WriteLog::default();
    let done = acceptance_reply(&mut cursor, &mut upstream(), &mut guest, &[]).await.unwrap();
    assert_eq!(done.code, Some(*b"qqq"));
    assert_eq!(done.rest, [0x16, 0x03, 0x01]);
    assert_eq!(guest.writes, vec![REPLY_READ, 50 + 2]);
    assert_eq!(usize::try_from(cursor.position()).unwrap(), reply_len + 3);
  }

  /// A reply that echoes a real password longer than the decoy is written
  /// with the decoy. The status code stays the server's.
  #[tokio::test]
  async fn opening_reply_redacts_a_longer_real_password() {
    let reply = format!("535 5.7.8 authentication failed for {LONG_REAL}\r\n");
    let out = redact_reply(&mut upstream_with(LONG_REAL), reply.as_bytes()).await;
    assert_eq!(out, format!("535 5.7.8 authentication failed for {FAKE_PASS}\r\n").into_bytes());
  }

  /// A reply longer than one command redacts the password. The handshake
  /// is the suffix after the newline.
  #[tokio::test]
  async fn long_reply_redacts_the_password() {
    let mut line = b"535 ".to_vec();
    line.resize(MAX_COMMAND - 4, b'x');
    line.extend_from_slice(LONG_REAL.as_bytes());
    line.extend_from_slice(b"\r\n");
    let reply_len = line.len();
    let mut payload = line;
    payload.extend_from_slice(&[0x16, 0x03, 0x01]);
    let mut cursor = Cursor::new(payload);
    let mut guest = Cursor::new(Vec::new());
    let done = acceptance_reply(&mut cursor, &mut upstream_with(LONG_REAL), &mut guest, &[])
      .await
      .unwrap();
    assert_eq!(done.code, Some(*b"535"));
    assert_eq!(done.rest, [0x16, 0x03, 0x01]);
    let text = String::from_utf8(guest.into_inner()).unwrap();
    assert!(text.starts_with("535 "), "{text}");
    assert!(text.ends_with(&format!("{FAKE_PASS}\r\n")), "{text}");
    assert!(!text.contains(LONG_REAL), "{text}");
    assert_eq!(usize::try_from(cursor.position()).unwrap(), reply_len + 3);
  }
}
