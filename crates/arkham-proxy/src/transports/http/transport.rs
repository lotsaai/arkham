use std::sync::Arc;
use std::time::Duration;

use rama::Service;
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::io::BridgeIo;
use rama::tls::boring::TlsStream;
use rama::tls::boring::proxy::TlsMitmRelayService;
use rama::tls::client::NegotiatedTlsParameters;
use rama::tls::server::InputWithClientHello;
use tokio::io::{AsyncRead, AsyncWrite};

use arkham_config::{ResolvedConfig, Scheme};
use arkham_fnox::Leases;

use arkham_plugin::Direction as HookDirection;
use rama::net::tls::ApplicationProtocol;

use super::super::PairCtx;
use super::super::{ServeStream, Transport};
use crate::Error;
use crate::connection::{GuestIo, client_auth_policy};
use crate::identity::{CandidateParams, read_http_head};
use crate::into_box_error;
use crate::projects::Known;
use crate::snapshot::Live;
use crate::transports::engine::{H2, Http};
use crate::transports::tcp::transport::raw_tcp_pair;
use arkham_transport::Direction;
use arkham_transport::{Error as TransportError, Hello, MintStore, Prefixed, dial_marked, read_client_hello, relay_guarded};
use tokio::net::TcpStream;

/// The `https://` transport: terminate the guest's TLS, dial upstream, and
/// pump the framed substitution through the boring MITM relay.
#[derive(Debug, Default)]
pub struct HttpsTransport;

impl Transport for HttpsTransport {
  /// The `https://` MITM arm. Bytes that never complete a hello cannot be
  /// served here.
  async fn serve<G>(&self, ServeStream { guest, params }: ServeStream<'_, G>) -> Result<(), Error>
  where
    G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
  {
    self.terminate(guest, params, None).await
  }
}

impl HttpsTransport {
  /// Terminate the guest's TLS and pump the substitution. An identity a scope
  /// names dials arkham's own resolution of it and swaps toward the server.
  /// Any other identity, or a scoped one arkham cannot reach, goes to
  /// `dialled`, or the address the guest dialled, with nothing swapped toward
  /// the server and the response still redacted.
  pub(crate) async fn terminate<G>(&self, mut guest: G, params: CandidateParams<'_>, dialled: Option<TcpStream>) -> Result<(), Error>
  where
    G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
  {
    let CandidateParams {
      state,
      snapshot,
      dial_host,
      port,
      host,
      initial,
      cgroup_id,
      live,
      ..
    } = params;
    let budget = Duration::from_secs(snapshot.proxy.handshake_timeout_secs);
    let Some(read) = read_client_hello(&mut guest, initial, budget).await? else {
      return Ok(());
    };
    let (buf, sni, parsed) = match read {
      Hello::Named { buf, sni, hello } => (buf, Some(sni), Some(hello)),
      // A complete hello without SNI still carries the client's ALPN and
      // fingerprint: mirror it instead of falling back to boring defaults,
      // which negotiate no ALPN and drop framed substitution.
      Hello::Unnamed { buf, hello } => (buf, None, hello),
    };
    if let (Some(authority), Some(sni)) = (host, sni.as_deref())
      && !sni.eq_ignore_ascii_case(authority)
    {
      tracing::debug!(authority, sni, "CONNECT authority differs from SNI; closing");
      return Ok(());
    }
    // Transparent capture of an IP-literal client (kubectl against an
    // address) carries no SNI, so the captured destination is the identity
    // to mint for.
    let identity = host.or(sni.as_deref()).unwrap_or(dial_host);
    let scope = snapshot
      .grants
      .iter()
      .find_map(|grant| grant.endpoint(Scheme::Https, Some(identity), port));
    let identity = identity.to_string();
    if !state.mint.allow(&identity) {
      return Err(Error::Transport(TransportError::BurstExceeded {
        identity: identity.clone(),
      }));
    }
    let proven = match scope {
      Some(scope) => match dial_marked(&identity, port, state.fwmark, &snapshot.proxy.resolve).await {
        Ok(upstream) => Some((scope, upstream)),
        Err(err) => {
          tracing::warn!(%identity, %err, "arkham cannot reach the granted host; forwarding unchanged to the dialled address");
          None
        }
      },
      None => None,
    };
    let (upstream, relay, policy, pump_host) = if let Some((scope, upstream)) = proven {
      // The real value goes only where arkham's own resolution of the
      // granted name points, never to the address the guest dialled.
      // Entries naming `root_cert` ride the relay built for this flow's
      // project. A miss is a bundle the project never loaded.
      let relay = state.relay_for(cgroup_id, scope.root_cert.as_ref())?;
      (upstream, relay, client_auth_policy(scope, &state.mtls_trust)?, identity.clone())
    } else {
      let upstream = match dialled {
        Some(upstream) => upstream,
        None => dial_marked(dial_host, port, state.fwmark, &snapshot.proxy.resolve).await?,
      };
      // A granted name arkham did not reach keys the pump by the dialled
      // address instead, which no grant of that name covers.
      let pump_host = if scope.is_some() { dial_host.to_string() } else { identity.clone() };
      (upstream, state.unscoped_relay.clone(), None, pump_host)
    };
    let mut guest_io = GuestIo::with_target(Prefixed::new(buf, guest), &identity, port)?;
    // The entry can name the proxy's upstream client identity, and the rule
    // can demand a guest certificate: the relay reads the resulting policy
    // off the guest leg's extensions and enforces it on both legs.
    if let Some(policy) = policy {
      guest_io = guest_io.with_client_auth_policy(policy);
    }
    let bridge = BridgeIo::io(guest_io, GuestIo::bare(upstream));
    let pump = SubstitutionService {
      snapshot: Arc::new(snapshot.clone()),
      identity: pump_host,
      port,
      plugins: state.plugins_for(cgroup_id),
      mint: Some(state.mint_for(cgroup_id)),
      known: state.known(cgroup_id),
      leases: state.leases_for(cgroup_id),
      live: live.cloned(),
    };
    let relay = TlsMitmRelayService::new(relay, pump);
    match parsed {
      Some(hello) => relay
        .serve(InputWithClientHello {
          input: bridge,
          client_hello: hello,
        })
        .await
        .map_err(|err| Error::MitmRelay { source: err.into() }),
      None => relay.serve(bridge).await.map_err(|err| Error::MitmRelay { source: err.into() }),
    }
  }
}

/// The `http://` transport: cleartext, the `Host` head names the peer.
#[derive(Debug, Default)]
pub struct HttpTransport;

impl Transport for HttpTransport {
  /// The `http://` arm: a head that never completes is not HTTP, so the
  /// connection closes; a host the config does not name falls to the raw
  /// scopes for this destination, or else is framed only for the response.
  async fn serve<G>(&self, ServeStream { mut guest, params }: ServeStream<'_, G>) -> Result<(), Error>
  where
    G: AsyncRead + AsyncWrite + Unpin + Send + 'static,
  {
    let CandidateParams {
      state,
      snapshot,
      dial_host,
      port,
      raw_host,
      initial,
      cgroup_id,
      live,
      ..
    } = params;
    let budget = Duration::from_secs(snapshot.proxy.handshake_timeout_secs);
    let Some((head, head_host, head_port)) = read_http_head(&mut guest, initial, budget, port).await? else {
      return Ok(());
    };
    let named = snapshot
      .grants
      .iter()
      .any(|grant| grant.endpoint(Scheme::Http, Some(&head_host), head_port).is_some());
    let raw = !named
      && snapshot
        .grants
        .iter()
        .any(|grant| grant.endpoint(Scheme::Tcp, Some(raw_host), port).is_some());
    let proven = if named {
      match dial_marked(&head_host, head_port, state.fwmark, &snapshot.proxy.resolve).await {
        Ok(upstream) => Some(upstream),
        Err(err) => {
          tracing::warn!(host = %head_host, %err, "arkham cannot reach the granted host; forwarding unchanged to the dialled address");
          None
        }
      }
    } else {
      None
    };
    let reached = proven.is_some();
    let upstream = match proven {
      Some(upstream) => upstream,
      None => dial_marked(dial_host, port, state.fwmark, &snapshot.proxy.resolve).await?,
    };
    // A granted name arkham did not reach keys the pair by the dialled
    // address instead, which no grant of that name covers.
    let (host, pair_port) = if raw {
      (raw_host, port)
    } else if named && !reached {
      (dial_host, port)
    } else {
      (head_host.as_str(), head_port)
    };
    let ctx = PairCtx {
      grants: &snapshot.grants,
      host,
      port: pair_port,
      plugins: state.plugins_for(cgroup_id),
      mint: Some(state.mint_for(cgroup_id)),
      known: state.known(cgroup_id),
      leases: state.leases_for(cgroup_id),
      live: live.cloned(),
    };
    if raw {
      let (mut downstream_machine, mut upstream_machine) = raw_tcp_pair(&ctx);
      relay_guarded(guest, upstream, &mut downstream_machine, &mut upstream_machine, &head, &[]).await?;
    } else {
      let (mut downstream_machine, mut upstream_machine) = http_pair(&ctx);
      relay_guarded(guest, upstream, &mut downstream_machine, &mut upstream_machine, &head, &[]).await?;
    }
    Ok(())
  }
}

/// The https vertical's per-connection substitution service: the boring
/// MITM relay terminates both legs and hands the paired TLS streams here,
/// where the negotiated ALPN picks the framing and the substitution
/// machines pump. A struct, not a closure, because rama's relay calls a
/// `Service` and the guest-side stream type belongs to the caller.
/// Decoded-request middleware is deliberately not used: a `Request<Body>`
/// round-trips through the HTTP codec and would break the byte-identical
/// guarantee the verbatim tests pin.
#[derive(Debug, Clone)]
pub(crate) struct SubstitutionService {
  snapshot: Arc<ResolvedConfig>,
  identity: String,
  port: u16,
  plugins: Arc<arkham_plugin::Registry>,
  mint: Option<MintStore>,
  known: Known,
  leases: Option<Arc<Leases>>,
  live: Option<Live>,
}

impl<GI, GE> Service<BridgeIo<TlsStream<GI>, TlsStream<GE>>> for SubstitutionService
where
  GI: AsyncRead + AsyncWrite + Unpin + Send + 'static + ExtensionsRef,
  GE: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
  type Output = ();
  type Error = BoxError;

  async fn serve(&self, input: BridgeIo<TlsStream<GI>, TlsStream<GE>>) -> Result<Self::Output, Self::Error> {
    let mut guest_tls = input.ingress.into_inner();
    let mut server_tls = input.egress.into_inner();
    // The scope that matched selected TLS termination; framing picks the legs.
    // Schemes below are grant scopes (authorization), never selection.
    let ctx = PairCtx {
      grants: &self.snapshot.grants,
      host: &self.identity,
      port: self.port,
      plugins: Arc::clone(&self.plugins),
      mint: self.mint.clone(),
      known: self.known.clone(),
      leases: self.leases.clone(),
      live: self.live.clone(),
    };
    // The relay handshook the upstream leg before the guest's, and answered
    // the guest with what that leg agreed, so this one fact frames both
    // directions. Nothing here reads a plaintext byte.
    let negotiated = guest_tls
      .extensions()
      .get_ref::<NegotiatedTlsParameters>()
      .and_then(|params| params.application_layer_protocol.as_ref());
    // An `https://` grant is HTTP: h2 when the legs agreed it (RFC 9113
    // §3.1), HTTP/1.1 otherwise.
    match negotiated {
      Some(proto) if proto.as_bytes() == ApplicationProtocol::HTTP_2.as_bytes() => {
        let (mut downstream_machine, mut upstream_machine) = https_h2_pair(&ctx);
        relay_guarded(
          &mut guest_tls,
          &mut server_tls,
          &mut downstream_machine,
          &mut upstream_machine,
          &[],
          &[],
        )
        .await
        .map_err(|err| into_box_error(&err))
      }
      _ => {
        let (mut downstream_machine, mut upstream_machine) = https_pair(&ctx);
        relay_guarded(
          &mut guest_tls,
          &mut server_tls,
          &mut downstream_machine,
          &mut upstream_machine,
          &[],
          &[],
        )
        .await
        .map_err(|err| into_box_error(&err))
      }
    }
  }
}

/// Both directions for a cleartext HTTP connection.
pub fn http_pair(ctx: &PairCtx<'_>) -> (Http, Http) {
  (
    Http::new(
      ctx.grants,
      Scheme::Http,
      ctx.host,
      ctx.port,
      Direction::Downstream,
      ctx.plugins.select(Scheme::Http, ctx.host, ctx.port, HookDirection::Request),
      ctx.mint.clone(),
    )
    .leasing(ctx.leases.clone(), Scheme::Http, ctx.host, ctx.port)
    .storing(ctx.leases.clone())
    .following(ctx.live.clone(), Scheme::Http, ctx.host, ctx.port),
    Http::new(
      ctx.grants,
      Scheme::Http,
      ctx.host,
      ctx.port,
      Direction::Upstream,
      ctx.plugins.select(Scheme::Http, ctx.host, ctx.port, HookDirection::Response),
      ctx.mint.clone(),
    )
    .redacting(ctx.known.clone())
    .storing(ctx.leases.clone())
    .following(ctx.live.clone(), Scheme::Http, ctx.host, ctx.port),
  )
}

/// Both directions behind terminated TLS, HTTP/1 framing.
pub(crate) fn https_pair(ctx: &PairCtx<'_>) -> (Http, Http) {
  (
    Http::new(
      ctx.grants,
      Scheme::Https,
      ctx.host,
      ctx.port,
      Direction::Downstream,
      ctx.plugins.select(Scheme::Https, ctx.host, ctx.port, HookDirection::Request),
      ctx.mint.clone(),
    )
    .leasing(ctx.leases.clone(), Scheme::Https, ctx.host, ctx.port)
    .storing(ctx.leases.clone())
    .following(ctx.live.clone(), Scheme::Https, ctx.host, ctx.port),
    Http::new(
      ctx.grants,
      Scheme::Https,
      ctx.host,
      ctx.port,
      Direction::Upstream,
      ctx.plugins.select(Scheme::Https, ctx.host, ctx.port, HookDirection::Response),
      ctx.mint.clone(),
    )
    .redacting(ctx.known.clone())
    .storing(ctx.leases.clone())
    .following(ctx.live.clone(), Scheme::Https, ctx.host, ctx.port),
  )
}

/// Both directions behind terminated TLS, HTTP/2 framing.
pub(crate) fn https_h2_pair(ctx: &PairCtx<'_>) -> (H2, H2) {
  (
    H2::new(
      ctx.grants,
      Scheme::Https,
      ctx.host,
      ctx.port,
      Direction::Downstream,
      ctx.plugins.select(Scheme::Https, ctx.host, ctx.port, HookDirection::Request),
      ctx.mint.clone(),
    )
    .leasing(ctx.leases.clone(), Scheme::Https, ctx.host, ctx.port)
    .storing(ctx.leases.clone())
    .following(ctx.live.clone(), Scheme::Https, ctx.host, ctx.port),
    H2::new(
      ctx.grants,
      Scheme::Https,
      ctx.host,
      ctx.port,
      Direction::Upstream,
      ctx.plugins.select(Scheme::Https, ctx.host, ctx.port, HookDirection::Response),
      ctx.mint.clone(),
    )
    .redacting(ctx.known.clone())
    .storing(ctx.leases.clone())
    .following(ctx.live.clone(), Scheme::Https, ctx.host, ctx.port),
  )
}

/// Cap for one client head: over this without a complete head, the bytes are
/// not a request head, so the reader stops instead of buffering an unbounded
/// drip.
pub const MAX_HEAD: usize = 64 * 1024;
