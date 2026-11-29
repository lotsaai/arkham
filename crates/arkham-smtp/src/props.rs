//! SMTP properties over the shared split harness: a session survives every
//! arrival split with the real password hidden from the guest, and a reply
//! cut at any offset keeps the opening in sync.

use std::io::Cursor;
use std::iter::once;

use arkham_test_support::{CutPend, block_on, run_split_parts};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use proptest::prelude::*;

use crate::fixture::scope;
use crate::machine::{MAX_COMMAND, SmtpWire};
use crate::session::acceptance_reply;

const FAKE_USER: &str = "guest@demo.test";
const REAL_USER: &str = "owner@demo.test";

#[derive(Clone, Copy, Debug)]
enum Mech {
  Plain,
  Login,
  Xoauth2,
  Bearer,
}

enum Step {
  Down(Vec<u8>),
  Up(Vec<u8>),
}

struct Session {
  steps: Vec<Step>,
  real: String,
  fake: String,
  /// Bytes the swapped AUTH must place on the upstream wire.
  swapped: Vec<u8>,
  /// AUTH line planted in the DATA body. It must pass unchanged.
  body_line: Vec<u8>,
  bdat: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Arrival<'a> {
  Whole,
  Cuts(&'a [usize]),
  Bytes,
}

fn b64(raw: &[u8]) -> String {
  STANDARD.encode(raw)
}

fn plain_token(user: &str, pass: &str) -> String {
  b64(format!("\0{user}\0{pass}").as_bytes())
}

fn xoauth_token(user: &str, pass: &str) -> String {
  b64(format!("user={user}\u{1}auth=Bearer {pass}\u{1}\u{1}").as_bytes())
}

fn bearer_token(user: &str, pass: &str) -> String {
  b64(format!("n,a={user},\u{1}host=mail\u{1}auth=Bearer {pass}\u{1}\u{1}").as_bytes())
}

fn line(text: &str) -> Vec<u8> {
  format!("{text}\r\n").into_bytes()
}

fn machines(fake_pass: &str, real_pass: &str) -> (SmtpWire, SmtpWire) {
  SmtpWire::pair(&scope(FAKE_USER, REAL_USER, fake_pass, real_pass), "smtp")
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
  if needle.is_empty() || hay.len() < needle.len() {
    return 0;
  }
  hay.windows(needle.len()).filter(|window| *window == needle).count()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
  count(hay, needle) > 0
}

/// `q…` is the decoy and `z…` is the real password, so neither collides with SMTP verbs.
fn tagged(prefix: char, chars: &[char]) -> String {
  once(prefix).chain(chars.iter().copied()).collect()
}

fn session(
  mech: Mech,
  inline: bool,
  fake_chars: &[char],
  real_chars: &[char],
  body_len: usize,
  bdat_len: usize,
  multiline_354: bool,
) -> Session {
  let fake = tagged('q', fake_chars);
  let real = tagged('z', real_chars);
  let mut steps = vec![
    Step::Down(line("EHLO mail.example")),
    Step::Up(line(&format!("250-{real}"))),
    Step::Up(line("250 mail")),
  ];
  let swapped = auth_steps(&mut steps, mech, inline, &fake, &real);
  steps.push(Step::Up(line(&format!("535 5.7.8 {real}"))));
  steps.push(Step::Down(line("DATA")));
  if multiline_354 {
    steps.push(Step::Up(line("354-go")));
  }
  steps.push(Step::Up(line("354 go")));
  let body_line = line(&format!("AUTH PLAIN {}", plain_token(FAKE_USER, &fake)));
  let mut body = vec![b'n'; body_len];
  body.extend_from_slice(&body_line);
  body.extend_from_slice(b".\r\n");
  steps.push(Step::Down(body));
  steps.push(Step::Up(line("250 queued")));
  let bdat = vec![0x7f; bdat_len];
  let mut bdat_step = line(&format!("BDAT {bdat_len}"));
  bdat_step.extend_from_slice(&bdat);
  bdat_step.extend_from_slice(&line("NOOP"));
  steps.push(Step::Down(bdat_step));
  Session {
    steps,
    real,
    fake,
    swapped,
    body_line,
    bdat,
  }
}

fn auth_steps(steps: &mut Vec<Step>, mech: Mech, inline: bool, fake: &str, real: &str) -> Vec<u8> {
  let user_b64 = b64(FAKE_USER.as_bytes());
  let pass_b64 = b64(fake.as_bytes());
  let real_login = format!("{}\r\n{}", b64(REAL_USER.as_bytes()), b64(real.as_bytes())).into_bytes();
  let (verb, token, swapped) = match mech {
    Mech::Plain => ("PLAIN", plain_token(FAKE_USER, fake), plain_token(REAL_USER, real).into_bytes()),
    Mech::Xoauth2 => ("XOAUTH2", xoauth_token(FAKE_USER, fake), xoauth_token(REAL_USER, real).into_bytes()),
    Mech::Bearer => (
      "OAUTHBEARER",
      bearer_token(FAKE_USER, fake),
      bearer_token(REAL_USER, real).into_bytes(),
    ),
    Mech::Login => {
      if inline {
        steps.push(Step::Down(line(&format!("AUTH LOGIN {user_b64}"))));
      } else {
        steps.push(Step::Down(line("AUTH LOGIN")));
        steps.push(Step::Up(line("334 go")));
        steps.push(Step::Down(line(&user_b64)));
      }
      steps.push(Step::Up(line("334 go")));
      steps.push(Step::Down(line(&pass_b64)));
      return real_login;
    }
  };
  if inline {
    steps.push(Step::Down(line(&format!("AUTH {verb} {token}"))));
  } else {
    steps.push(Step::Down(line(&format!("AUTH {verb}"))));
    steps.push(Step::Up(line("334 go")));
    steps.push(Step::Down(line(&token)));
  }
  swapped
}

struct Emitted {
  down: Vec<u8>,
  up: Vec<u8>,
  closed: bool,
}

fn drive(session: &Session, arrival: Arrival<'_>) -> Emitted {
  let (mut down, mut up) = machines(&session.fake, &session.real);
  let mut emitted = Emitted {
    down: Vec::new(),
    up: Vec::new(),
    closed: false,
  };
  for step in &session.steps {
    let (machine, out, data) = match step {
      Step::Down(data) => (&mut down, &mut emitted.down, data),
      Step::Up(data) => (&mut up, &mut emitted.up, data),
    };
    let (bytes, _, closed) = run_split_parts(machine, data, &splits(data, arrival));
    out.extend_from_slice(&bytes);
    emitted.closed |= closed;
    if emitted.closed {
      break;
    }
  }
  emitted
}

fn splits(data: &[u8], arrival: Arrival<'_>) -> Vec<usize> {
  match arrival {
    Arrival::Whole => Vec::new(),
    Arrival::Cuts(cuts) => {
      let mut points: Vec<usize> = cuts.iter().copied().filter(|cut| *cut > 0 && *cut < data.len()).collect();
      points.sort_unstable();
      points.dedup();
      points
    }
    Arrival::Bytes => (1..data.len()).collect(),
  }
}

fn first_diff(left: &[u8], right: &[u8]) -> Option<usize> {
  let shared = left.len().min(right.len());
  left[..shared]
    .iter()
    .zip(&right[..shared])
    .position(|(lhs, rhs)| lhs != rhs)
    .or_else(|| (left.len() != right.len()).then_some(shared))
}

/// Greeting bytes and the index where `pass` starts.
/// `at` is an offset in the final line. `MAX_COMMAND - 4` places the
/// password after a command-sized prefix.
fn greeting(continuations: u8, at: usize, pass: &str) -> (Vec<u8>, usize) {
  let mut out = Vec::new();
  for _ in 0..continuations {
    out.extend_from_slice(b"220-wait\r\n");
  }
  let mut final_line = b"220 ".to_vec();
  if final_line.len() < at {
    final_line.resize(at, b'x');
  }
  let pass_at = out.len() + final_line.len();
  final_line.extend_from_slice(pass.as_bytes());
  final_line.extend_from_slice(b"\r\n");
  out.extend_from_slice(&final_line);
  (out, pass_at)
}

struct Opening {
  code: Option<[u8; 3]>,
  guest: Vec<u8>,
  rest: Vec<u8>,
}

fn read_opening(up: &mut SmtpWire, reader: &mut CutPend, lead: &[u8]) -> Opening {
  block_on(async {
    let mut guest = Cursor::new(Vec::new());
    let done = acceptance_reply(reader, up, &mut guest, lead).await.expect("opening reply");
    Opening {
      code: done.code,
      guest: guest.into_inner(),
      rest: done.rest,
    }
  })
}

fn feed_reply(fake: &str, real: &str, greet: &[u8], arrival: Arrival<'_>) -> (Vec<u8>, bool) {
  let (_, mut up) = machines(fake, real);
  let (out, _, closed) = run_split_parts(&mut up, greet, &splits(greet, arrival));
  (out, closed)
}

fn distinct(fake: &[char], real: &[char]) -> bool {
  let fake = tagged('q', fake);
  let real = tagged('z', real);
  fake != real && !fake.contains(real.as_str()) && !real.contains(fake.as_str())
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(256))]

  /// AUTH, a multiline reply, DATA, and BDAT survive every arrival split.
  /// The real password is absent from guest-bound bytes. It may be shorter
  /// or longer than the decoy.
  #[test]
  fn prop_session_chunks_match_and_hide_the_real_password(
    mech in prop_oneof![Just(Mech::Plain), Just(Mech::Login), Just(Mech::Xoauth2), Just(Mech::Bearer)],
    inline in any::<bool>(),
    fake_chars in proptest::collection::vec(prop::char::range('a', 'z'), 6..12),
    real_chars in prop_oneof![
      proptest::collection::vec(prop::char::range('a', 'z'), 3..6),
      proptest::collection::vec(prop::char::range('a', 'z'), 16..28),
    ],
    body_len in 0usize..12,
    bdat_len in 0usize..12,
    multiline_354 in any::<bool>(),
    cuts in proptest::collection::vec(0usize..480, 0..5),
  ) {
    prop_assume!(distinct(&fake_chars, &real_chars));
    let session = session(mech, inline, &fake_chars, &real_chars, body_len, bdat_len, multiline_354);
    let whole = drive(&session, Arrival::Whole);
    let split = drive(&session, Arrival::Cuts(&cuts));
    let bytes = drive(&session, Arrival::Bytes);
    prop_assert!(!whole.closed && !split.closed && !bytes.closed, "a generated session closed the machine");
    for other in [&split, &bytes] {
      prop_assert_eq!(first_diff(&whole.down, &other.down), None, "downstream diverged, lens {} {}", whole.down.len(), other.down.len());
      prop_assert_eq!(first_diff(&whole.up, &other.up), None, "upstream diverged, lens {} {}", whole.up.len(), other.up.len());
    }
    let real = session.real.as_bytes();
    for run in [&whole, &split, &bytes] {
      prop_assert!(!contains(&run.up, real), "real password reached the guest");
    }
    prop_assert_eq!(count(&whole.up, session.fake.as_bytes()), 2, "both reply copies of the password should become the decoy");
    prop_assert!(contains(&whole.down, &session.swapped), "AUTH did not swap onto the upstream wire");
    prop_assert!(contains(&whole.down, &session.body_line), "DATA body was rewritten");
    prop_assert!(session.bdat.is_empty() || contains(&whole.down, &session.bdat), "BDAT octets were dropped");
  }

  /// A reply cut at any offset is still one opening reply. The reader
  /// splits at those cuts and pends between them. Bytes after the final
  /// newline are the next read.
  #[test]
  fn prop_reply_cut_keeps_the_opening_in_sync(
    fake_chars in proptest::collection::vec(prop::char::range('a', 'z'), 6..10),
    real_chars in prop_oneof![
      proptest::collection::vec(prop::char::range('a', 'z'), 3..6),
      proptest::collection::vec(prop::char::range('a', 'z'), 16..24),
    ],
    continuations in 0u8..3,
    small_pad in 0usize..24,
    straddling in any::<bool>(),
    cuts in proptest::collection::vec(0usize..20_000, 0..4),
  ) {
    prop_assume!(distinct(&fake_chars, &real_chars));
    let fake = tagged('q', &fake_chars);
    let real = tagged('z', &real_chars);
    let at = if straddling { MAX_COMMAND - 4 } else { 4 + small_pad };
    let (greet, pass_at) = greeting(continuations, at, &real);
    prop_assume!(pass_at < greet.len());
    let mut cuts = cuts;
    cuts.extend([pass_at - at + MAX_COMMAND, pass_at, pass_at + 1]);

    let (whole, whole_closed) = feed_reply(&fake, &real, &greet, Arrival::Whole);
    let (split, split_closed) = feed_reply(&fake, &real, &greet, Arrival::Cuts(&cuts));
    let (bytes, bytes_closed) = feed_reply(&fake, &real, &greet, Arrival::Bytes);
    prop_assert!(!whole_closed && !split_closed && !bytes_closed, "the reply closed the upstream machine");
    prop_assert_eq!(first_diff(&whole, &split), None, "reply split diverged at the cut");
    prop_assert_eq!(first_diff(&whole, &bytes), None, "reply bytes diverged");
    for out in [&whole, &split, &bytes] {
      prop_assert!(!contains(out, real.as_bytes()), "real password survived a reply");
    }
    prop_assert!(contains(&whole, fake.as_bytes()), "the decoy did not replace the password");

    let (mut down, mut up) = machines(&fake, &real);
    let mut stream = greet.clone();
    stream.extend_from_slice(b"250 ok\r\n");
    let mut reader = CutPend::new(stream, &cuts);
    let first = read_opening(&mut up, &mut reader, &[]);
    prop_assert!(!reader.cuts.is_empty(), "the greeting had no interior cut");
    prop_assert!(reader.pends >= 1, "reply reader pends {}, reads {}", reader.pends, reader.reads);
    prop_assert_eq!(first.code, Some(*b"220"), "the final line decides the opening");
    prop_assert!(!contains(&first.guest, b"250 ok"), "the next reply was written with the greeting");
    prop_assert!(!contains(&first.guest, real.as_bytes()), "guest saw the real password");
    prop_assert_eq!(&first.guest, &whole, "reader chunks diverged from one feed");
    let second = read_opening(&mut up, &mut reader, &first.rest);
    prop_assert_eq!(second.code, Some(*b"250"), "the following reply was no longer in sync");
    prop_assert!(contains(&second.guest, b"250 ok"), "the following reply was dropped");

    let (_, _, data_closed) = run_split_parts(&mut down, b"DATA\r\n", &[]);
    let (_, _, reply_closed) = run_split_parts(&mut up, b"354 go\r\n", &[]);
    let body_marker = plain_token(FAKE_USER, &fake);
    let body = format!("AUTH PLAIN {body_marker}\r\n.\r\n");
    let (data_out, _, body_closed) = run_split_parts(&mut down, body.as_bytes(), &[]);
    prop_assert!(!(data_closed || reply_closed || body_closed), "DATA after the opening closed the machine");
    prop_assert!(contains(&data_out, body_marker.as_bytes()), "DATA after the opening was parsed as AUTH");
  }
}
