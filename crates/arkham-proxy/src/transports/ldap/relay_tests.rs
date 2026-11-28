//! The relay's upgrade handoff, driven through `relay_stop` with the LDAP
//! machines: `StartTLS` is refused while an operation is outstanding and
//! hands off once the stream is between messages.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use arkham_config::grants::{Credential, Grant, LdapScope};
use arkham_transport::engine::Direction;
use arkham_transport::{RelayEnd, relay_stop};
use rasn_ldap::{ExtendedRequest, LdapMessage, ProtocolOp, ResultCode};
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf, duplex};

use crate::transports::engine::Ldap;

const FAKE_PW: &str = "arkham_fake_ldap_pass"; // betterleaks:allow
const REAL_PW: &str = "arkham_real_ldap_pass_01"; // betterleaks:allow

fn grants() -> Vec<Grant> {
  let scope = LdapScope::from_strings(
    &format!("ldap://cn%3Ddir:{FAKE_PW}@ldap:389"),
    &format!("ldap://cn%3Ddir:{REAL_PW}@ldap:389"),
  )
  .unwrap();
  vec![Grant::Ldap {
    credential: Credential {
      label: "ldap".into(),
      fake: FAKE_PW.into(),
      value: SecretString::from(REAL_PW),
    },
    scope: Box::new(scope),
  }]
}

fn pair() -> (Ldap, Ldap) {
  let grants = grants();
  (
    Ldap::new(&grants, "ldap", 389, Direction::Downstream, true),
    Ldap::new(&grants, "ldap", 389, Direction::Upstream, false),
  )
}

fn bind_and_starttls() -> Vec<u8> {
  let bind = LdapMessage::new(
    1,
    ProtocolOp::BindRequest(rasn_ldap::BindRequest::new(
      3,
      rasn_ldap::LdapString::from("cn=dir"),
      rasn_ldap::AuthenticationChoice::Simple(rasn::prelude::OctetString::from(FAKE_PW.as_bytes())),
    )),
  );
  let start = LdapMessage::new(
    2,
    ProtocolOp::ExtendedReq(ExtendedRequest {
      request_name: rasn::prelude::OctetString::from_static(b"1.3.6.1.4.1.1466.20037"),
      request_value: None,
    }),
  );
  let mut bytes = rasn::ber::encode(&bind).unwrap();
  bytes.extend(rasn::ber::encode(&start).unwrap());
  bytes
}

#[tokio::test]
async fn open_bind_refuses_starttls_before_any_bind_result() {
  let (mut down, mut up) = pair();
  down.hold_starttls();
  let (guest_relay, mut guest) = duplex(4096);
  let (server_relay, _server) = duplex(4096);
  let relay = tokio::spawn(async move { relay_stop(guest_relay, server_relay, &mut down, &mut up, &[], &[]).await });
  guest.write_all(&bind_and_starttls()).await.unwrap();
  let mut buf = [0u8; 512];
  let read = tokio::time::timeout(Duration::from_millis(500), guest.read(&mut buf)).await;
  relay.abort();
  let n = read.expect("operationsError before the bind result").unwrap();
  let message: LdapMessage = rasn::ber::decode(&buf[..n]).unwrap();
  let ProtocolOp::ExtendedResp(body) = message.protocol_op else {
    panic!("starttls response");
  };
  assert_eq!(message.message_id, 2);
  assert_eq!(body.result_code, ResultCode::OperationsError);
}

fn starttls(id: u32) -> Vec<u8> {
  let start = LdapMessage::new(
    id,
    ProtocolOp::ExtendedReq(ExtendedRequest {
      request_name: rasn::prelude::OctetString::from_static(b"1.3.6.1.4.1.1466.20037"),
      request_value: None,
    }),
  );
  rasn::ber::encode(&start).unwrap()
}

#[tokio::test]
async fn held_starttls_hands_off_when_nothing_is_outstanding() {
  let (mut down, mut up) = pair();
  down.hold_starttls();
  let (guest_relay, mut guest) = duplex(4096);
  let (server_relay, _server) = duplex(4096);
  let relay = tokio::spawn(async move { relay_stop(guest_relay, server_relay, &mut down, &mut up, &[], &[]).await });
  guest.write_all(&starttls(7)).await.unwrap();
  let end = tokio::time::timeout(Duration::from_secs(1), relay)
    .await
    .expect("handoff")
    .unwrap()
    .unwrap();
  let RelayEnd::Upgrade(upgrade) = end else {
    panic!("upgrade");
  };
  assert!(upgrade.local);
  assert_eq!(upgrade.id, 7);
}

#[tokio::test]
async fn split_entry_gets_operations_error_after_the_whole_entry() {
  let (entry, split) = big_entry();
  let (mut down, mut up) = pair();
  down.hold_starttls();
  let (guest_relay, mut guest) = duplex(64 * 1024);
  let (server_relay, mut server) = duplex(64 * 1024);
  let relay = tokio::spawn(async move { relay_stop(guest_relay, server_relay, &mut down, &mut up, &[], &[]).await });
  guest.write_all(&search_bytes(1)).await.unwrap();
  server.write_all(&entry[..split]).await.unwrap();
  let mut first = vec![0u8; split];
  tokio::time::timeout(Duration::from_secs(1), guest.read_exact(&mut first))
    .await
    .expect("entry prefix")
    .unwrap();
  assert_eq!(first, entry[..split]);
  guest.write_all(&starttls(2)).await.unwrap();
  let mut early = [0u8; 64];
  let early = tokio::time::timeout(Duration::from_millis(200), guest.read(&mut early)).await;
  assert!(early.is_err(), "operationsError landed inside the entry");
  server.write_all(&entry[split..]).await.unwrap();
  let mut rest = vec![0u8; entry.len() - split + 256];
  let n = tokio::time::timeout(Duration::from_secs(1), guest.read(&mut rest))
    .await
    .expect("entry tail")
    .unwrap();
  relay.abort();
  let mut stream = entry[..split].to_vec();
  stream.extend_from_slice(&rest[..n]);
  let (decoded, after) = decode_one(&stream);
  assert_eq!(decoded, rasn::ber::decode(&entry).unwrap());
  let (refusal, leftover) = decode_one(after);
  assert_eq!(leftover, &b""[..]);
  let ProtocolOp::ExtendedResp(body) = refusal.protocol_op else {
    panic!("starttls response");
  };
  assert_eq!(refusal.message_id, 2);
  assert_eq!(body.result_code, ResultCode::OperationsError);
}

#[tokio::test]
async fn split_entry_delays_the_upgrade_until_its_last_byte() {
  let (entry, split) = big_entry();
  let (mut down, mut up) = pair();
  down.hold_starttls();
  let (guest_relay, mut guest) = duplex(64 * 1024);
  let (server_relay, mut server) = duplex(64 * 1024);
  let mut relay = tokio::spawn(async move { relay_stop(guest_relay, server_relay, &mut down, &mut up, &[], &[]).await });
  guest.write_all(&search_bytes(1)).await.unwrap();
  server.write_all(&entry[..split]).await.unwrap();
  let mut first = vec![0u8; split];
  tokio::time::timeout(Duration::from_secs(1), guest.read_exact(&mut first))
    .await
    .expect("entry prefix")
    .unwrap();
  let mut abandon = rasn::ber::encode(&LdapMessage::new(2, ProtocolOp::AbandonRequest(rasn_ldap::AbandonRequest(1)))).unwrap();
  abandon.extend(starttls(3));
  guest.write_all(&abandon).await.unwrap();
  let early = tokio::time::timeout(Duration::from_millis(200), &mut relay).await;
  assert!(early.is_err(), "upgraded inside the entry");
  server.write_all(&entry[split..]).await.unwrap();
  let end = tokio::time::timeout(Duration::from_secs(1), relay)
    .await
    .expect("upgrade after the entry")
    .unwrap()
    .unwrap();
  let RelayEnd::Upgrade(upgrade) = end else {
    panic!("upgrade");
  };
  assert!(upgrade.local);
  assert_eq!(upgrade.id, 3);
  let mut got = vec![0u8; entry.len() - split];
  tokio::time::timeout(Duration::from_secs(1), guest.read_exact(&mut got))
    .await
    .expect("entry tail")
    .unwrap();
  assert_eq!(got, entry[split..]);
}

#[tokio::test]
async fn backpressured_prefix_still_upgrades() {
  let (mut down, mut up) = pair();
  down.hold_starttls();
  let (guest_relay, mut guest) = duplex(4096);
  let (server_relay, mut server) = duplex(4096);
  let released = Arc::new(AtomicBool::new(false));
  let stalled = Arc::new(AtomicBool::new(false));
  let slot = Arc::new(Mutex::new(None));
  let stalled_server = StallWrite {
    inner: server_relay,
    released: Arc::clone(&released),
    stalled: Arc::clone(&stalled),
    slot: Arc::clone(&slot),
  };
  let relay = tokio::spawn(async move { relay_stop(guest_relay, stalled_server, &mut down, &mut up, &[], &[]).await });
  let release = tokio::spawn(async move {
    while !stalled.load(Ordering::SeqCst) {
      tokio::task::yield_now().await;
    }
    for _ in 0..8 {
      tokio::task::yield_now().await;
    }
    released.store(true, Ordering::SeqCst);
    if let Some(waker) = slot.lock().unwrap().take() {
      waker.wake();
    }
  });
  let mut bytes = search_bytes(1);
  bytes.extend(rasn::ber::encode(&LdapMessage::new(2, ProtocolOp::AbandonRequest(rasn_ldap::AbandonRequest(1)))).unwrap());
  bytes.extend(starttls(3));
  guest.write_all(&bytes).await.unwrap();
  let end = tokio::time::timeout(Duration::from_secs(2), relay)
    .await
    .expect("upgrade")
    .unwrap()
    .unwrap();
  release.abort();
  let RelayEnd::Upgrade(upgrade) = end else {
    panic!("upgrade");
  };
  assert!(upgrade.local);
  assert_eq!(upgrade.id, 3);
  let mut got = [0u8; 64];
  let n = tokio::time::timeout(Duration::from_secs(1), server.read(&mut got))
    .await
    .expect("prefix written")
    .unwrap();
  assert!(n > 0);
}

fn search_bytes(id: u32) -> Vec<u8> {
  rasn::ber::encode(&LdapMessage::new(
    id,
    ProtocolOp::SearchRequest(rasn_ldap::SearchRequest::new(
      rasn_ldap::LdapString::from(""),
      rasn_ldap::SearchRequestScope::BaseObject,
      rasn_ldap::SearchRequestDerefAliases::NeverDerefAliases,
      0,
      0,
      false,
      rasn_ldap::Filter::Present(rasn_ldap::LdapString::from("objectClass")),
      Vec::new(),
    )),
  ))
  .unwrap()
}

fn big_entry() -> (Vec<u8>, usize) {
  let entry = rasn_ldap::SearchResultEntry::new(
    rasn_ldap::LdapString::from("cn=a"),
    vec![rasn_ldap::PartialAttribute::new(
      rasn_ldap::LdapString::from("cn"),
      vec![rasn::prelude::OctetString::from(vec![b'x'; 2048])].into(),
    )],
  );
  let bytes = rasn::ber::encode(&LdapMessage::new(1, ProtocolOp::SearchResEntry(entry))).unwrap();
  (bytes, 64)
}

fn decode_one(bytes: &[u8]) -> (LdapMessage, &[u8]) {
  let message: LdapMessage = rasn::ber::decode(bytes).unwrap();
  let encoded = rasn::ber::encode(&message).unwrap();
  (message, bytes.get(encoded.len()..).unwrap_or_default())
}

struct StallWrite<T> {
  inner: T,
  released: Arc<AtomicBool>,
  stalled: Arc<AtomicBool>,
  slot: Arc<Mutex<Option<Waker>>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for StallWrite<T> {
  fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
  }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StallWrite<T> {
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
    let this = self.get_mut();
    if !this.released.load(Ordering::SeqCst) {
      this.stalled.store(true, Ordering::SeqCst);
      *this.slot.lock().unwrap() = Some(cx.waker().clone());
      return Poll::Pending;
    }
    Pin::new(&mut this.inner).poll_write(cx, buf)
  }

  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_flush(cx)
  }

  fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
  }
}

#[tokio::test]
async fn abandon_lets_the_following_starttls_hand_off() {
  let (mut down, mut up) = pair();
  down.hold_starttls();
  let (guest_relay, mut guest) = duplex(4096);
  let (server_relay, _server) = duplex(4096);
  let relay = tokio::spawn(async move { relay_stop(guest_relay, server_relay, &mut down, &mut up, &[], &[]).await });
  let abandon = LdapMessage::new(2, ProtocolOp::AbandonRequest(rasn_ldap::AbandonRequest(1)));
  let mut bytes = search_bytes(1);
  bytes.extend(rasn::ber::encode(&abandon).unwrap());
  bytes.extend(starttls(3));
  guest.write_all(&bytes).await.unwrap();
  let end = tokio::time::timeout(Duration::from_secs(1), relay)
    .await
    .expect("handoff after abandon")
    .unwrap()
    .unwrap();
  let RelayEnd::Upgrade(upgrade) = end else {
    panic!("upgrade");
  };
  assert!(upgrade.local);
  assert_eq!(upgrade.id, 3);
}
