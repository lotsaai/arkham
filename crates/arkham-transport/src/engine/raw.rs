//! Raw wire: no format. [`Raw::new`] is the request leg of a `tcp://`
//! connection and keeps equal-length pairs so the stream is never reframed.
//! [`Raw::from_pairs`] keeps the pairs a caller chose, at any length. In
//! both, every byte of every occurrence of a
//! needle is replaced. A needle that starts at the current byte is
//! substituted whole, the longest where several start there, before an
//! earlier overlapping occurrence that covers the byte is considered. A byte
//! covered only by an earlier overlapping occurrence is written as that
//! occurrence's replacement byte at the same offset, or dropped when the
//! replacement is shorter. Only bytes whose fate more input can change are
//! held back.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use arkham_config::{Grant, Scheme};
use secrecy::{ExposeSecret as _, SecretString};

use super::{CredentialPair, Hit, Location, Rewritten, Wire, eligible_pairs};

/// Byte substitution over one direction.
pub struct Raw {
  pairs: Vec<CredentialPair>,
  close: CloseNeedles,
  window: Window,
}

/// The streaming state of one substitution: the input held back because
/// more bytes could still complete a needle, and the input of the last
/// replaced run, which an overlapping occurrence may still cover. A framing
/// machine keeps one per body and passes its pairs on every call.
#[derive(Default)]
pub struct Window {
  held: Vec<u8>,
  replaced_input_tail: Vec<u8>,
  guard: CloseWindow,
}

/// The pairs of one call and how far back an overlapping occurrence can
/// start.
struct Needles<'p> {
  pairs: &'p [CredentialPair],
  lookbehind: usize,
}

struct Cover {
  pair: usize,
  written: Option<u8>,
}

impl fmt::Debug for Raw {
  /// Sizes only: the pairs and held bytes are secret material.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Raw")
      .field("pairs", &self.pairs.len())
      .field("held", &self.window.held.len())
      .finish_non_exhaustive()
  }
}

impl fmt::Debug for Window {
  /// Sizes only: the held bytes are secret material.
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Window").field("held", &self.held.len()).finish_non_exhaustive()
  }
}

/// Real values for which the response has no replacement.
#[derive(Clone, Debug, Default)]
pub struct CloseNeedles(Vec<Arc<SecretString>>);

impl CloseNeedles {
  /// Build from values without retaining any decoy material.
  #[must_use]
  pub fn new(values: Vec<Arc<SecretString>>) -> Self {
    Self(values)
  }

  /// Keep only values that cannot be replaced by a live pair.
  #[must_use]
  pub fn without_pairs(&self, pairs: &[CredentialPair]) -> Self {
    Self(
      self
        .0
        .iter()
        .filter(|value| !pairs.iter().any(|pair| pair.needle == value.expose_secret().as_bytes()))
        .cloned()
        .collect(),
    )
  }

  /// Whether any value requires inspection.
  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  /// Whether a complete field contains a value requiring closure.
  #[must_use]
  pub fn matches(&self, data: &[u8]) -> bool {
    self.bytes().any(|needle| data.windows(needle.len()).any(|part| part == needle))
  }

  fn bytes(&self) -> impl Iterator<Item = &[u8]> {
    self
      .0
      .iter()
      .map(|value| value.expose_secret().as_bytes())
      .filter(|value| !value.is_empty())
  }
}

/// Holds a split close-on-match needle until it matches or can be forwarded.
#[derive(Default)]
pub struct CloseWindow {
  held: Vec<u8>,
}

impl fmt::Debug for CloseWindow {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("CloseWindow").field("held", &self.held.len()).finish()
  }
}

impl CloseWindow {
  /// Close on a complete match; otherwise emit everything except a possible
  /// needle prefix. At the end of a region even an incomplete prefix emits.
  pub fn guard<'a>(&mut self, needles: &CloseNeedles, data: Cow<'a, [u8]>, end: bool) -> Rewritten<'a> {
    let mut data = if self.held.is_empty() {
      data
    } else {
      let mut held = std::mem::take(&mut self.held);
      held.extend_from_slice(&data);
      Cow::Owned(held)
    };
    if needles.matches(&data) {
      return Rewritten::Close;
    }
    if !end {
      let keep = needles
        .bytes()
        .map(|needle| {
          let max = needle.len().saturating_sub(1).min(data.len());
          (1..=max)
            .rev()
            .find(|&len| needle.get(..len).is_some_and(|prefix| data.ends_with(prefix)))
            .unwrap_or_default()
        })
        .max()
        .unwrap_or_default();
      if keep > 0 {
        let at = data.len().saturating_sub(keep);
        match &mut data {
          Cow::Owned(bytes) => self.held = bytes.split_off(at),
          Cow::Borrowed(bytes) => {
            if let Some((head, tail)) = bytes.split_at_checked(at) {
              self.held.extend_from_slice(tail);
              *bytes = head;
            }
          }
        }
      }
    }
    if data.is_empty() { Rewritten::Hold } else { Rewritten::Emit(data) }
  }
}

impl Raw {
  /// Request leg for the grants a `tcp://` endpoint matched: decoy to real.
  #[must_use]
  pub fn new(grants: &[Grant], scheme: Scheme, host: &str, port: u16) -> Self {
    Self::equal_length(eligible_pairs(grants, scheme, host, port))
  }

  /// Only equal-length pairs apply: this machine rewrites a chunk in place,
  /// so a pair whose replacement differs in length is skipped rather than
  /// corrupting the stream.
  fn equal_length(pairs: Vec<CredentialPair>) -> Self {
    Self::from_pairs(
      pairs
        .into_iter()
        .filter(|pair| pair.needle.len() == pair.replacement.len())
        .collect(),
    )
  }

  /// Build from pairs the caller already chose. Their order does not matter.
  #[must_use]
  pub fn from_pairs(pairs: Vec<CredentialPair>) -> Self {
    Self {
      pairs,
      close: CloseNeedles::default(),
      window: Window::default(),
    }
  }

  /// Inspect unframed bytes and close on any of these values.
  #[must_use]
  pub fn closing(needles: CloseNeedles) -> Self {
    Self {
      close: needles,
      ..Self::from_pairs(Vec::new())
    }
  }
}

impl<'p> Needles<'p> {
  fn new(pairs: &'p [CredentialPair]) -> Self {
    let longest = pairs.iter().map(|pair| pair.needle.len()).max().unwrap_or_default();
    Self {
      pairs,
      lookbehind: longest.saturating_sub(1),
    }
  }

  fn longest_at(&self, rest: &[u8]) -> Option<(usize, &'p CredentialPair)> {
    self
      .pairs
      .iter()
      .enumerate()
      .filter(|(_, pair)| !pair.needle.is_empty() && rest.starts_with(&pair.needle))
      .max_by_key(|(_, pair)| pair.needle.len())
  }

  fn may_grow(&self, rest: &[u8]) -> bool {
    self
      .pairs
      .iter()
      .any(|pair| pair.needle.len() > rest.len() && pair.needle.starts_with(rest))
  }

  fn grows_into(&self, buf: &[u8], earliest_start: usize, at: usize) -> bool {
    (earliest_start..at).any(|start| buf.get(start..).is_some_and(|rest| self.may_grow(rest)))
  }

  fn cover_at(&self, buf: &[u8], earliest_start: usize, at: usize) -> Option<Cover> {
    (earliest_start..at).find_map(|start| {
      let rest = buf.get(start..)?;
      let offset = at.saturating_sub(start);
      self
        .pairs
        .iter()
        .enumerate()
        .filter(|(_, pair)| pair.needle.len() > offset && rest.starts_with(&pair.needle))
        .max_by_key(|(_, pair)| pair.needle.len())
        .map(|(index, pair)| Cover {
          pair: index,
          written: pair.replacement.get(offset).copied(),
        })
    })
  }

  fn earliest_overlap_start(&self, replaced_run_start: usize, at: usize) -> usize {
    replaced_run_start.max(at.saturating_sub(self.lookbehind))
  }
}

impl Window {
  /// Rewrite `chunk` with `pairs`, holding back only the bytes whose fate
  /// more input can change. At `end` nothing is held, and the window starts
  /// over for the next message. Each pair that matched gives one hit at
  /// `location`.
  pub fn rewrite<'a>(&mut self, pairs: &[CredentialPair], chunk: &'a [u8], end: bool, location: Location) -> (Cow<'a, [u8]>, Vec<Hit>) {
    let needles = Needles::new(pairs);
    let first_unwritten = self.replaced_input_tail.len();
    let buf: Cow<'a, [u8]> = if self.replaced_input_tail.is_empty() && self.held.is_empty() {
      Cow::Borrowed(chunk)
    } else {
      let mut joined = std::mem::take(&mut self.replaced_input_tail);
      joined.append(&mut self.held);
      joined.extend_from_slice(chunk);
      Cow::Owned(joined)
    };
    let mut out = Vec::new();
    let mut matched = Vec::new();
    let mut copied = first_unwritten;
    let mut at = first_unwritten;
    let mut replaced_run_start = 0;
    while let Some(rest) = buf.get(at..).filter(|rest| !rest.is_empty()) {
      if !end && needles.may_grow(rest) {
        break;
      }
      if let Some((index, pair)) = needles.longest_at(rest) {
        out.extend_from_slice(buf.get(copied..at).unwrap_or_default());
        out.extend_from_slice(&pair.replacement);
        at = at.saturating_add(pair.needle.len());
        copied = at;
        if !matched.contains(&index) {
          matched.push(index);
        }
        continue;
      }
      let earliest_start = needles.earliest_overlap_start(replaced_run_start, at);
      if !end && needles.grows_into(&buf, earliest_start, at) {
        break;
      }
      if let Some(cover) = needles.cover_at(&buf, earliest_start, at) {
        out.extend_from_slice(buf.get(copied..at).unwrap_or_default());
        out.extend(cover.written);
        at = at.saturating_add(1);
        copied = at;
        if !matched.contains(&cover.pair) {
          matched.push(cover.pair);
        }
        continue;
      }
      at = at.saturating_add(1);
      replaced_run_start = at;
    }
    let hits = pairs
      .iter()
      .enumerate()
      .filter(|(index, _)| matched.contains(index))
      .map(|(_, pair)| Hit {
        label: pair.label.clone(),
        location,
      })
      .collect();
    let replaced_input_tail = if end {
      Vec::new()
    } else {
      let keep_from = needles.earliest_overlap_start(replaced_run_start, at);
      buf.get(keep_from..at).unwrap_or_default().to_vec()
    };
    let emitted = if matched.is_empty() {
      match buf {
        Cow::Borrowed(bytes) => {
          let (emit, hold) = bytes.split_at_checked(at).unwrap_or((bytes, &[]));
          self.held = hold.to_vec();
          Cow::Borrowed(emit)
        }
        Cow::Owned(mut bytes) => {
          self.held = bytes.split_off(at.min(bytes.len()));
          if first_unwritten == 0 {
            Cow::Owned(bytes)
          } else {
            Cow::Owned(bytes.get(first_unwritten..).unwrap_or_default().to_vec())
          }
        }
      }
    } else {
      out.extend_from_slice(buf.get(copied..at).unwrap_or_default());
      self.held = buf.get(at..).unwrap_or_default().to_vec();
      Cow::Owned(out)
    };
    self.replaced_input_tail = replaced_input_tail;
    (emitted, hits)
  }

  /// Check incoming bytes for unreplaceable values before substituting.
  pub fn rewrite_guarded<'a>(
    &mut self,
    pairs: &[CredentialPair],
    close: &CloseNeedles,
    chunk: &'a [u8],
    end: bool,
    location: Location,
  ) -> (Rewritten<'a>, Vec<Hit>) {
    let (bytes, hits) = match self.guard.guard(close, Cow::Borrowed(chunk), end) {
      Rewritten::Close => return (Rewritten::Close, Vec::new()),
      Rewritten::Hold => self.rewrite(pairs, &[], end, location),
      Rewritten::Emit(Cow::Borrowed(bytes)) => self.rewrite(pairs, bytes, end, location),
      Rewritten::Emit(Cow::Owned(bytes)) => {
        let (out, hits) = self.rewrite(pairs, &bytes, end, location);
        (Cow::Owned(out.into_owned()), hits)
      }
    };
    (Rewritten::Emit(bytes), hits)
  }

  /// True when nothing is held and no replaced run is still open.
  #[must_use]
  pub fn is_empty(&self) -> bool {
    self.held.is_empty() && self.replaced_input_tail.is_empty() && self.guard.held.is_empty()
  }

  /// Input bytes held back until more arrive.
  #[must_use]
  pub fn held_len(&self) -> usize {
    self.held.len().saturating_add(self.guard.held.len())
  }
}

impl Wire for Raw {
  fn feed<'a>(&mut self, chunk: &'a [u8]) -> impl Future<Output = (Rewritten<'a>, Vec<Hit>)> {
    std::future::ready(
      self
        .window
        .rewrite_guarded(&self.pairs, &self.close, chunk, chunk.is_empty(), Location::Body),
    )
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use arkham_config::Credential;

  const FAKE: &str = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const VALUE: &str = "ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

  #[tokio::test]
  async fn raw_closes_on_a_value_split_across_writes() {
    let mut raw = Raw::closing(CloseNeedles::new(vec![Arc::new(SecretString::from("retired-value"))]));
    let (first, _) = raw.feed(b"safe retired-").await;
    assert!(matches!(first, Rewritten::Emit(bytes) if bytes.as_ref() == b"safe "));
    let (second, _) = raw.feed(b"value and more").await;
    assert!(matches!(second, Rewritten::Close));
  }

  #[tokio::test]
  async fn raw_mode_replaces_equal_length_across_writes() {
    let grants = vec![Grant::Token {
      credential: Credential {
        label: "db".into(),
        fake: "FAKE1234".into(),
        value: secrecy::SecretString::from("REAL5678"),
      },
      allow: vec!["tcp://10.0.0.8:5432".parse().unwrap()],
      pattern: None,
      oauth2: None,
    }];
    let mut raw = Raw::new(&grants, Scheme::Tcp, "10.0.0.8", 5432);
    let (out1, _) = {
      match raw.feed(b"xxFAKE").await {
        (Rewritten::Emit(bytes), hits) => (bytes, hits),
        _ => unreachable!("expected emit"),
      }
    };
    let out1 = out1.into_owned();
    let (out2, _) = {
      match raw.feed(b"1234yy").await {
        (Rewritten::Emit(bytes), hits) => (bytes, hits),
        _ => unreachable!("expected emit"),
      }
    };
    let out2 = out2.into_owned();
    let (flush, _) = {
      match raw.feed(&[]).await {
        (Rewritten::Emit(bytes), hits) => (bytes, hits),
        _ => unreachable!("expected emit"),
      }
    };
    let flush = flush.into_owned();
    let mut full = out1;
    full.extend_from_slice(&out2);
    full.extend_from_slice(&flush);
    assert_eq!(full, b"xxREAL5678yy");
  }

  #[tokio::test]
  async fn raw_needle_ending_in_hold_window_not_sliced() {
    // The needle ends flush with the chunk end and its last byte is also a
    // needle prefix: a prefix-only hold-back would emit the needle minus
    // its last byte raw. It must be substituted whole, now.
    let grants = vec![Grant::Token {
      credential: Credential {
        label: "t".into(),
        fake: FAKE.into(),
        value: secrecy::SecretString::from(VALUE),
      },
      allow: vec!["tcp://10.0.0.8:5432".parse().unwrap()],
      pattern: None,
      oauth2: None,
    }];
    let mut raw = Raw::new(&grants, Scheme::Tcp, "10.0.0.8", 5432);
    let chunk = format!("x{FAKE}");
    let (out, _) = {
      match raw.feed(chunk.as_bytes()).await {
        (Rewritten::Emit(bytes), hits) => (bytes, hits),
        _ => unreachable!("expected emit"),
      }
    };
    let out = out.into_owned();
    let (flush, _) = {
      match raw.feed(b"z").await {
        (Rewritten::Emit(bytes), hits) => (bytes, hits),
        _ => unreachable!("expected emit"),
      }
    };
    let mut full = out;
    full.extend_from_slice(&flush);
    let text = String::from_utf8(full).unwrap();
    assert!(text.contains(&format!("x{VALUE}z")), "{text}");
    assert!(!text.contains(&FAKE[..FAKE.len() - 1]), "{text}");
  }
  #[tokio::test]
  async fn raw_mode_skips_unequal_length() {
    let grants = vec![Grant::Token {
      credential: Credential {
        label: "u".into(),
        fake: "SHORT".into(),
        value: secrecy::SecretString::from("A-MUCH-LONGER-VALUE"),
      },
      allow: vec!["tcp://10.0.0.8:5432".parse().unwrap()],
      pattern: None,
      oauth2: None,
    }];
    let mut raw = Raw::new(&grants, Scheme::Tcp, "10.0.0.8", 5432);
    let (out, hits) = {
      match raw.feed(b"xxSHORTyy").await {
        (Rewritten::Emit(bytes), hits) => (bytes, hits),
        _ => unreachable!("expected emit"),
      }
    };
    let out = out.into_owned();
    let (flush, _) = {
      match raw.feed(&[]).await {
        (Rewritten::Emit(bytes), hits) => (bytes, hits),
        _ => unreachable!("expected emit"),
      }
    };
    let flush = flush.into_owned();
    let mut full = out;
    full.extend_from_slice(&flush);
    assert_eq!(full, b"xxSHORTyy");
    assert_eq!(hits, [] as [Hit; 0]);
  }

  #[tokio::test]
  async fn raw_mode_flushes_complete_line_without_more_input() {
    // Lockstep protocols send one line and wait for the reply: the fully
    // substituted line must leave the machine before any further chunk.
    let grants = vec![Grant::Token {
      credential: Credential {
        label: "db".into(),
        fake: "FAKE1234".into(),
        value: secrecy::SecretString::from("REAL5678"),
      },
      allow: vec!["tcp://10.0.0.8:5432".parse().unwrap()],
      pattern: None,
      oauth2: None,
    }];
    let mut raw = Raw::new(&grants, Scheme::Tcp, "10.0.0.8", 5432);
    let (out, hits) = {
      match raw.feed(b"auth FAKE1234\n").await {
        (Rewritten::Emit(bytes), hits) => (bytes, hits),
        _ => unreachable!("expected emit"),
      }
    };
    assert_eq!(out.as_ref(), b"auth REAL5678\n");
    assert_eq!(hits.len(), 1);
  }

  /// A chunk that ends on a needle prefix holds those bytes. The next
  /// chunk, which does not complete the needle, must emit them. The
  /// hold-back stays a suffix no longer than the needle minus one.
  #[tokio::test]
  async fn held_prefix_is_emitted_when_the_next_chunk_misses() {
    const NEEDLE: &str = "real-smtp-pass-extended"; // betterleaks:allow
    const REPLACEMENT: &str = "fake-smtp-pass"; // betterleaks:allow
    let mut raw = Raw::from_pairs(vec![CredentialPair {
      needle: NEEDLE.as_bytes().to_vec(),
      replacement: REPLACEMENT.as_bytes().to_vec(),
      label: "smtp".into(),
    }]);
    let first = format!("535 {}", &NEEDLE[..5]);
    let second = format!(" missed {}", &NEEDLE[..2]);
    let (head, head_hits) = match raw.feed(first.as_bytes()).await {
      (Rewritten::Emit(bytes), hits) => (bytes.into_owned(), hits),
      _ => unreachable!("expected emit"),
    };
    let (tail, tail_hits) = match raw.feed(second.as_bytes()).await {
      (Rewritten::Emit(bytes), hits) => (bytes.into_owned(), hits),
      _ => unreachable!("expected emit"),
    };
    let (flush, _) = match raw.feed(&[]).await {
      (Rewritten::Emit(bytes), hits) => (bytes.into_owned(), hits),
      _ => unreachable!("expected emit"),
    };
    assert_eq!(head, b"535 ");
    assert_eq!(tail, b"real- missed ");
    assert_eq!(flush, b"re");
    assert!(head_hits.is_empty(), "an unfinished prefix is not a hit");
    assert!(tail_hits.is_empty(), "a miss must not consume the held prefix");
    assert!(flush.len() <= NEEDLE.len().saturating_sub(1));
  }

  #[tokio::test]
  async fn overlapped_needle_is_written_as_its_own_replacement() {
    for chunks in [vec![&b"xabcdefx"[..]], vec![&b"xabcd"[..], &b"e"[..], &b"fx"[..]]] {
      let mut raw = Raw::from_pairs(vec![
        CredentialPair {
          needle: b"abcd".to_vec(),
          replacement: b"WXYZ".to_vec(),
          label: "first".into(),
        },
        CredentialPair {
          needle: b"cdef".to_vec(),
          replacement: b"1234".to_vec(),
          label: "second".into(),
        },
      ]);
      let mut full = Vec::new();
      let mut labels = Vec::new();
      for chunk in chunks.into_iter().chain([&b""[..]]) {
        let (Rewritten::Emit(bytes), hits) = raw.feed(chunk).await else {
          unreachable!("expected emit")
        };
        full.extend_from_slice(&bytes);
        labels.extend(hits.into_iter().map(|hit| hit.label));
      }
      assert_eq!(full, b"xWXYZ34x");
      assert!(labels.iter().any(|label| label == "second"), "the overlapped needle is a hit");
    }
  }
}
