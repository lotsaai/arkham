//! Both legs on the shared TLS leg, then the pgwire machines. The guest
//! states its own leg's transport by what it opens with; the real string's
//! `sslmode` states the upstream leg, so both settle here and the machines
//! work on plaintext whichever way either arrived.

use std::sync::Arc;
use std::time::Duration;

use arkham_config::{GuestTlsMode, Material, RootCert};
use arkham_transport::Direction;
use arkham_transport::{
  Conn, Error as TransportError, FlaggedOpen, GuestStream, TlsCache, TlsHalves, cached_roots, guest_tls_opening, relay_guarded,
  relay_settled,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{WantsClientCert, verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, ConfigBuilder, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::auth::{Prelude, settle};
use crate::config::{PostgresRoute, PostgresScope, SslMode, SslNegotiation};
use crate::machine::{GuestOpening, Postgres, read_guest_opening, request_upstream_tls};

/// ALPN identifier for direct Postgres TLS.
const POSTGRESQL_ALPN: &[u8] = b"postgresql";

/// TLS halves for one connection: guest leaves under the `postgresql` ALPN,
/// upstream handshakes under libpq's `sslmode` law.
struct PostgresLegs<'a> {
  tls: &'a TlsCache,
  provider: Arc<CryptoProvider>,
}

impl<'a> PostgresLegs<'a> {
  /// Share the proxy TLS cache. The crypto provider is the process default.
  fn new(tls: &'a TlsCache) -> Self {
    Self {
      tls,
      provider: CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider())),
    }
  }
}

impl TlsHalves for PostgresLegs<'_> {
  type Scope = PostgresScope;

  fn tls(&self) -> &TlsCache {
    self.tls
  }

  fn tls_label(&self) -> &'static str {
    "postgres"
  }

  fn guest_alpn(&self) -> Option<&'static [u8]> {
    // A real server offers this identifier, and a direct-TLS client looks for
    // it (PostgreSQL 17). Classic clients offer no ALPN and see none.
    Some(POSTGRESQL_ALPN)
  }

  fn server_alpn(&self, scope: &PostgresScope) -> Option<&'static [u8]> {
    // Direct TLS is defined by this identifier, on both ends (RFC 9113 does
    // the same for `h2`). A negotiated-shape client offers nothing.
    (scope.negotiation == SslNegotiation::Direct).then_some(POSTGRESQL_ALPN)
  }

  fn root_cert<'a>(&self, scope: &'a PostgresScope) -> Option<&'a RootCert> {
    scope.root_cert.as_ref()
  }

  fn client_materials<'a>(&self, scope: &'a PostgresScope) -> Option<(&'a Material, &'a Material)> {
    scope.client_cert.as_ref().zip(scope.client_key.as_ref())
  }

  fn guest_tls(&self, scope: &PostgresScope) -> GuestTlsMode {
    scope.guest_tls
  }

  fn upstream_host<'a>(&self, scope: &'a PostgresScope) -> &'a str {
    scope.upstream.host.as_str()
  }

  fn client_builder(&self, scope: &PostgresScope) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, TransportError> {
    let roots = match self.root_cert(scope) {
      Some(root) => Some(cached_roots(self.tls().roots(), root)?),
      None => None,
    };
    let verifier = EgressCertVerifier {
      roots,
      check_name: scope.ssl == SslMode::VerifyFull,
      provider: Arc::clone(&self.provider),
    };
    Ok(
      ClientConfig::builder_with_provider(Arc::clone(&self.provider))
        .with_safe_default_protocol_versions()
        .map_err(|source| TransportError::TlsVersions { source })?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier)),
    )
  }
}

impl PostgresRoute {
  /// Settle both legs of one guest stream, then relay it through the
  /// pgwire machines. The guest states its own transport, and the real
  /// string's `sslmode` states the far side's.
  ///
  /// # Errors
  ///
  /// Returns an error when a leg cannot be settled; malformed guest traffic
  /// closes quietly instead.
  pub(crate) async fn serve_stream(&self, mut guest: Box<dyn GuestStream>, conn: Conn<'_>) -> Result<(), TransportError> {
    let scope = &self.scope;
    let Some(opening) = read_guest_opening(&mut guest, conn.initial, conn.budget).await? else {
      return Ok(());
    };
    // Guest leg: everything already read past the opening, plus the name to
    // mint for when the guest asked for TLS. Those bytes were consumed from
    // the guest stream, so they are replayed into whichever leg follows.
    let (guest_head, guest_tls) = match opening {
      GuestOpening::Cleartext(buf) => (buf, None),
      GuestOpening::Tls(buf) => {
        let authority = conn.host.or(Some(scope.downstream.host.as_str()));
        let Some((hello_buf, identity, _)) = guest_tls_opening(&mut guest, &buf, conn.budget, authority, conn.mint).await? else {
          return Ok(());
        };
        (Vec::new(), Some((hello_buf, identity)))
      }
    };

    // The real string states the far end: the dial follows its host and
    // port, not the destination the guest aimed at.
    let mut upstream = conn.dial.connect(&scope.upstream.host, scope.upstream.port).await?;
    // `disable` never asks. `allow` mimics libpq statelessly: the guest's
    // own escalation decides the upstream leg. A cleartext guest gets
    // cleartext upstream — a hostssl-only refusal is relayed honestly, and
    // it is the guest's libpq that reconnects with an SSLRequest — while a
    // guest that asked for TLS escalates the upstream to TLS too.
    let asks_tls = match scope.ssl {
      SslMode::Disable => false,
      SslMode::Allow => guest_tls.is_some(),
      SslMode::Prefer | SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull => true,
    };
    let accepted = asks_tls && request_upstream_tls(&mut upstream, scope.negotiation, conn.budget).await?;
    let needed = matches!(scope.ssl, SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull);
    if needed && !accepted {
      tracing::debug!(host = %scope.upstream.host, "server refused TLS on a string that requires it; closing");
      return Ok(());
    }

    // `upstream_tls` is the negotiated result, not the string's ssl mode.
    // The upstream handshake verifies the real string's host.
    let settled = PostgresLegs::new(conn.tls)
      .settle(
        scope,
        FlaggedOpen {
          guest,
          guest_head,
          guest_tls,
          server_name: None,
          upstream,
          upstream_tls: accepted,
        },
        None,
      )
      .await?;
    relay_settled!(settled, relay, self, conn.budget)
  }
}

/// Pump one settled pair: both legs are plaintext by the time this runs,
/// whichever transports carried them there.
async fn relay<G, S>(mut guest: G, mut server: S, route: &PostgresRoute, budget: Duration) -> Result<(), TransportError>
where
  G: AsyncRead + AsyncWrite + Unpin,
  S: AsyncRead + AsyncWrite + Unpin,
{
  let mut downstream = Postgres::new(&route.scope, &route.label, Direction::Downstream);
  let mut upstream = Postgres::new(&route.scope, &route.label, Direction::Upstream);
  let Prelude::Relay(tail) = settle(&mut guest, &mut server, &mut downstream, &route.scope, budget).await? else {
    return Ok(());
  };
  relay_guarded(guest, server, &mut downstream, &mut upstream, &[], &tail).await
}

/// Egress server verification shaped by the real string rather than by this
/// proxy.
///
/// libpq verifies nothing when no trust anchor is named, which is what makes
/// `require` usable against a private server; it verifies the chain once one
/// is; and it checks the host name only for `verify-full`. Inventing an anchor
/// here would fail the servers those modes exist to reach.
#[derive(Debug)]
struct EgressCertVerifier {
  roots: Option<Arc<RootCertStore>>,
  check_name: bool,
  provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for EgressCertVerifier {
  fn verify_server_cert(
    &self,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
    _ocsp_response: &[u8],
    now: UnixTime,
  ) -> Result<ServerCertVerified, RustlsError> {
    let Some(roots) = self.roots.as_ref() else {
      return Ok(ServerCertVerified::assertion());
    };
    let cert = ParsedCertificate::try_from(end_entity)?;
    verify_server_cert_signed_by_trust_anchor(
      &cert,
      roots,
      intermediates,
      now,
      self.provider.signature_verification_algorithms.all,
    )?;
    if self.check_name {
      verify_server_name(&cert, server_name)?;
    }
    Ok(ServerCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, RustlsError> {
    verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, RustlsError> {
    verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.provider.signature_verification_algorithms.supported_schemes()
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use arkham_config::GuestTlsMode;
  use arkham_pki::{CertAuthority, install_crypto_provider};
  use arkham_transport::{Conn, MintBucket, TlsCache};
  use bytes::BytesMut;
  use pgwire::messages::Message;
  use pgwire::messages::cancel::CancelRequest;
  use pgwire::messages::startup::{GssEncRequest, SecretKey, SslRequest};
  use secrecy::SecretString;
  use tokio::io::{AsyncReadExt as _, duplex};
  use tokio::net::TcpListener;
  use tokio::time::{sleep, timeout};

  use crate::Leg;
  use crate::config::{PostgresRoute, PostgresScope, PostgresUrl};

  const FAKE: &str = "arkham_fake_pg_pass"; // betterleaks:allow
  const VALUE: &str = "arkham_real_pg_pass_01"; // betterleaks:allow

  fn startup() -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    body.extend_from_slice(b"user\0app\0database\0stubdb\0\0");
    let mut msg = u32::try_from(body.len() + 4).unwrap().to_be_bytes().to_vec();
    msg.extend(body);
    msg
  }

  fn wire(message: &impl Message) -> Vec<u8> {
    let mut buf = BytesMut::new();
    message.encode(&mut buf).unwrap();
    buf.to_vec()
  }

  async fn assert_mtls_opening(initial: Vec<u8>, close: OpeningClose) {
    install_crypto_provider();
    let ca = CertAuthority::generate().unwrap();
    let spy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = spy.local_addr().unwrap();
    let port = addr.port();
    let resolve = BTreeMap::from([("localhost".into(), vec![addr.ip()])]);
    let bytes = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::clone(&bytes);
    let spy_task = tokio::spawn(async move {
      let Ok(Ok((mut conn, _))) = timeout(Duration::from_secs(2), spy.accept()).await else {
        return;
      };
      let mut buf = [0u8; 64];
      if let Ok(Ok(n)) = timeout(Duration::from_secs(2), conn.read(&mut buf)).await {
        recorded.store(n, Ordering::Relaxed);
      }
    });
    let mut scope = PostgresScope::from_urls(
      &PostgresUrl::new(
        Leg::Fake,
        SecretString::from(format!("postgres://app:{FAKE}@localhost:{port}/stubdb")),
      ),
      &PostgresUrl::new(
        Leg::Real,
        SecretString::from(format!("postgres://app:{VALUE}@localhost:{port}/stubdb?sslmode=require")),
      ),
    )
    .unwrap();
    scope.guest_tls = GuestTlsMode::Mtls;
    let route = PostgresRoute { label: "pg".into(), scope };
    let tls = TlsCache::new(&ca).unwrap();
    let mint = MintBucket::new();
    let (guest, _peer) = duplex(64);
    let result = route
      .serve_stream(
        Box::new(guest),
        Conn {
          host: Some("localhost"),
          dial_host: "localhost",
          port: 5432,
          initial: &initial,
          budget: Duration::from_secs(1),
          mint: &mint,
          dial: arkham_transport::Dial::new(None, &resolve),
          tls: &tls,
        },
      )
      .await;
    sleep(Duration::from_millis(100)).await;
    let sent = bytes.load(Ordering::Relaxed);
    spy_task.abort();
    match close {
      OpeningClose::Plaintext => {
        assert!(sent > 0, "plaintext mtls guest sent nothing upstream: {result:?}");
      }
      OpeningClose::Quiet => {
        result.expect("sslrequest then non-tls bytes closes before the dial");
        assert_eq!(sent, 0, "a bad hello reached the upstream");
      }
    }
  }

  enum OpeningClose {
    Plaintext,
    Quiet,
  }

  #[tokio::test]
  async fn postgres_mtls_plaintext_guest_reaches_the_upstream() {
    assert_mtls_opening(startup(), OpeningClose::Plaintext).await;
  }

  #[tokio::test]
  async fn postgres_mtls_gssenc_then_startup_reaches_the_upstream() {
    let mut opening = wire(&GssEncRequest::new());
    opening.extend(startup());
    assert_mtls_opening(opening, OpeningClose::Plaintext).await;
  }

  #[tokio::test]
  async fn postgres_mtls_cancel_request_reaches_the_upstream() {
    let cancel = CancelRequest::new(7, SecretKey::I32(11));
    assert_mtls_opening(wire(&cancel), OpeningClose::Plaintext).await;
  }

  #[tokio::test]
  async fn postgres_mtls_sslrequest_then_plaintext_sends_nothing_upstream() {
    let mut opening = wire(&SslRequest::new());
    opening.extend(startup());
    assert_mtls_opening(opening, OpeningClose::Quiet).await;
  }
}
