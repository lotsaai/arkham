//! Shared property-test harness for the wire machines.
//!
//! [`block_on`] runs one feed on a current-thread runtime for the synchronous
//! properties. [`feed_parts`] awaits the same cuts, including the empty EOF
//! flush `feed(&[])`, on the caller's runtime, for properties that run under
//! `#[tokio::test]`. [`CutPend`] is a reply stream that pends at each cut.

use std::io::{Error as IoError, Result as IoResult};
use std::iter::once;
use std::pin::Pin;
use std::task::{Context, Poll};

use arkham_transport::{Rewritten, Wire};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::runtime::{Builder, Runtime};

fn emit_bytes(rewritten: Rewritten<'_>) -> Vec<u8> {
  match rewritten {
    Rewritten::Emit(bytes) => bytes.into_owned(),
    Rewritten::Hold | Rewritten::Close => Vec::new(),
  }
}

/// Run `fut` to completion on this thread's current-thread runtime.
///
/// # Panics
///
/// Panics when the runtime cannot be built.
pub fn block_on<F: Future>(fut: F) -> F::Output {
  thread_local! {
    static RT: Runtime = Builder::new_current_thread().build().expect("test runtime");
  }
  RT.with(|rt| rt.block_on(fut))
}

/// Drain a machine over `splits` (ascending cuts into `data`, implied
/// final cut at `data.len()`), then one empty EOF flush. Concatenated
/// output, total hit count.
#[must_use]
pub fn run_split<M: Wire>(m: &mut M, data: &[u8], splits: &[usize]) -> (Vec<u8>, usize) {
  let (out, hits, _) = run_split_parts(m, data, splits);
  (out, hits)
}

/// [`run_split`] plus whether any feed returned [`Rewritten::Close`].
#[must_use]
pub fn run_split_parts<M: Wire>(m: &mut M, data: &[u8], splits: &[usize]) -> (Vec<u8>, usize, bool) {
  block_on(feed_parts(m, data, splits))
}

/// [`run_split_parts`] on the caller's runtime. The last feed is `feed(&[])`.
pub async fn feed_parts<M: Wire>(m: &mut M, data: &[u8], splits: &[usize]) -> (Vec<u8>, usize, bool) {
  let mut out = Vec::new();
  let mut hits = 0;
  let mut prev = 0;
  let mut closed = false;
  for &cut in splits.iter().chain(once(&data.len())) {
    // A relay only calls with non-empty chunks; an empty call is the
    // EOF flush. Skip cuts that would produce an interior empty call.
    if cut > prev {
      let (rewritten, chunk_hits) = m.feed(&data[prev..cut]).await;
      closed |= matches!(rewritten, Rewritten::Close);
      out.extend_from_slice(&emit_bytes(rewritten));
      hits += chunk_hits.len();
      prev = cut;
    }
  }
  if prev < data.len() {
    let (rewritten, chunk_hits) = m.feed(&data[prev..]).await;
    closed |= matches!(rewritten, Rewritten::Close);
    out.extend_from_slice(&emit_bytes(rewritten));
    hits += chunk_hits.len();
  }
  let (rewritten, chunk_hits) = m.feed(&[]).await;
  closed |= matches!(rewritten, Rewritten::Close);
  out.extend_from_slice(&emit_bytes(rewritten));
  hits += chunk_hits.len();
  (out, hits, closed)
}

/// Drain an H2 machine the same way.
#[must_use]
pub fn run_split_h2<M: Wire>(m: &mut M, data: &[u8], splits: &[usize]) -> (Vec<u8>, usize) {
  run_split(m, data, splits)
}

/// One reply stream. Each poll yields bytes up to the next cut, then
/// pends once before the following poll. The waker is woken so the
/// runtime resumes.
#[derive(Debug)]
pub struct CutPend {
  /// The whole reply.
  pub data: Vec<u8>,
  /// Interior cuts, ascending and deduplicated.
  pub cuts: Vec<usize>,
  /// Bytes already yielded.
  pub at: usize,
  /// Reads that yielded bytes.
  pub reads: usize,
  /// Polls that pended at a cut.
  pub pends: usize,
  arm_pend: bool,
}

impl CutPend {
  /// A stream over `data` that pends at each interior cut.
  #[must_use]
  pub fn new(data: Vec<u8>, cuts: &[usize]) -> Self {
    let mut cuts: Vec<usize> = cuts.iter().copied().filter(|cut| *cut > 0 && *cut < data.len()).collect();
    cuts.sort_unstable();
    cuts.dedup();
    Self {
      data,
      cuts,
      at: 0,
      reads: 0,
      pends: 0,
      arm_pend: false,
    }
  }
}

impl AsyncRead for CutPend {
  fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<IoResult<()>> {
    if self.arm_pend {
      self.arm_pend = false;
      self.pends = self.pends.saturating_add(1);
      cx.waker().wake_by_ref();
      return Poll::Pending;
    }
    if buf.remaining() == 0 {
      return Poll::Ready(Ok(()));
    }
    let Some(rest) = self.data.get(self.at..) else {
      return Poll::Ready(Ok(()));
    };
    if rest.is_empty() {
      return Poll::Ready(Ok(()));
    }
    let end = self.cuts.iter().copied().find(|cut| *cut > self.at).unwrap_or(self.data.len());
    let n = end.saturating_sub(self.at).min(buf.remaining());
    if n == 0 {
      return Poll::Ready(Err(IoError::other("reply cut produced an empty read")));
    }
    let Some(chunk) = rest.get(..n) else {
      return Poll::Ready(Ok(()));
    };
    buf.put_slice(chunk);
    self.at = self.at.saturating_add(n);
    self.reads = self.reads.saturating_add(1);
    self.arm_pend = self.at < self.data.len();
    Poll::Ready(Ok(()))
  }
}
