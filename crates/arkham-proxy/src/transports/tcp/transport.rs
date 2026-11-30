use arkham_config::Scheme;

use arkham_transport::{Direction, Raw};
use arkham_transport::{dial_marked, relay_guarded};
use tokio::io::{AsyncRead, AsyncWrite};

use super::super::PairCtx;
use super::super::{ServeStream, Transport};
use crate::Error;

/// The `tcp://` transport: opaque bytes, equal-length substitution.
#[derive(Debug, Default)]
pub struct TcpTransport;

impl Transport for TcpTransport {
  /// The `tcp://` arm: nothing is read, the machines scan as the stream
  /// arrives.
  async fn serve<G>(&self, ServeStream { guest, params }: ServeStream<'_, G>) -> Result<(), Error>
  where
    G: AsyncRead + AsyncWrite + Unpin,
  {
    let upstream = dial_marked(params.dial_host, params.port, params.state.fwmark).await?;
    let ctx = PairCtx::new(&params, params.raw_host);
    let (mut downstream_machine, mut upstream_machine) = raw_tcp_pair(&ctx);
    relay_guarded(guest, upstream, &mut downstream_machine, &mut upstream_machine, params.initial, &[]).await?;
    Ok(())
  }
}

/// Cleartext non-HTTP bytes: raw equal-length swap on tcp grants.
pub(crate) fn raw_tcp_pair(ctx: &PairCtx<'_>) -> (Raw, Raw) {
  (
    Raw::new(ctx.grants, Scheme::Tcp, ctx.host, ctx.port, Direction::Downstream),
    Raw::new(ctx.grants, Scheme::Tcp, ctx.host, ctx.port, Direction::Upstream),
  )
}
