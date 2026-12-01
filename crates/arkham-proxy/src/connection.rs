//! Connection layer: guest adapters and the egress client-auth policy.
//! Knows bytes and TLS; nothing of wire formats.

use std::io::Error as IoError;
use std::pin::Pin;
use std::str::FromStr;
use std::task::{Context, Poll};

use rama::extensions::{Extensions, ExtensionsRef};
use rama::net::address::{Host, HostWithPort};
use rama::net::client::ConnectorTarget;
use rama::service::service_fn;
use rama::tls::boring::client::ConnectorConfigClientAuth;
use rama::tls::boring::core::ssl::SslCredential;
use rama::tls::boring::core::x509::store::X509Store;
use rama::tls::boring::proxy::client_auth::{TlsMitmClientAuthInput, TlsMitmClientAuthPlan, TlsMitmClientAuthPolicy};
use rama::tls::client::ClientAuth;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, pem::Error as PemError};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use arkham_config::{EndpointScope, GuestTlsMode, Material};
use arkham_transport::client_identity;

use crate::Error;

/// Guest-side adapter: any tokio stream plus a rama extension map. The relay
/// reads the [`ConnectorTarget`] identity from these extensions to derive
/// egress SNI and verification identity.
pub(crate) struct GuestIo<S> {
  inner: S,
  extensions: Extensions,
}

impl<S> GuestIo<S> {
  pub(crate) fn with_target(inner: S, identity: &str, port: u16) -> Result<Self, Error> {
    let host: Host = identity.parse().map_err(|err: <Host as FromStr>::Err| Error::BadIdentity {
      identity: identity.to_string(),
      source: err,
    })?;
    let extensions = Extensions::new();
    extensions.insert(ConnectorTarget::Authority(HostWithPort::new(host, port)));
    Ok(Self { inner, extensions })
  }

  pub(crate) fn bare(inner: S) -> Self {
    Self {
      inner,
      extensions: Extensions::new(),
    }
  }

  /// Record the MITM client-auth policy the relay enforces on both legs.
  pub(crate) fn with_client_auth_policy(self, policy: TlsMitmClientAuthPolicy) -> Self {
    self.extensions.insert(policy);
    self
  }
}

impl<S: AsyncRead + Unpin> AsyncRead for GuestIo<S> {
  fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.inner).poll_read(cx, buf)
  }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GuestIo<S> {
  fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
    Pin::new(&mut self.inner).poll_write(cx, buf)
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.inner).poll_flush(cx)
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Pin::new(&mut self.inner).poll_shutdown(cx)
  }
}
impl<S> ExtensionsRef for GuestIo<S> {
  fn extensions(&self) -> &Extensions {
    &self.extensions
  }
}

/// Per-connection MITM client-auth policy for one https scope: the entry's
/// upstream identity when upstream requests one, a guest-certificate demand
/// in `Mtls` mode, and an explicit empty answer otherwise. The empty plan
/// matters: with no policy the relay rejects an upstream certificate
/// request outright, while every ordinary TLS client answers it empty and
/// carries on — which is what servers that request without requiring (like
/// a kube apiserver) expect.
pub(crate) fn client_auth_policy(scope: &EndpointScope, trust: &X509Store) -> Result<Option<TlsMitmClientAuthPolicy>, Error> {
  let auth = match (&scope.client_cert, &scope.client_key) {
    (Some(cert), Some(key)) => Some(client_identity(cert, key)?),
    (Some(_) | None, None) | (None, Some(_)) => None,
  };
  match (scope.guest_tls, auth) {
    (GuestTlsMode::Tls, None) => Ok(Some(TlsMitmClientAuthPolicy::new(service_fn(|_: TlsMitmClientAuthInput| async {
      Ok::<_, std::convert::Infallible>(TlsMitmClientAuthPlan::fixed(None))
    })))),
    (GuestTlsMode::Tls, Some(auth)) => TlsMitmClientAuthPolicy::try_from(auth)
      .map(Some)
      .map_err(|err| Error::ClientAuthPolicy { source: err }),
    (GuestTlsMode::Mtls, auth) => mtls_policy(trust, auth).map(Some),
  }
}

/// Policy demanding a guest certificate trusted by `store`, offering the
/// entry's upstream identity only when upstream requests one (`None` admits
/// the guest without an egress identity).
fn mtls_policy(store: &X509Store, auth: Option<ClientAuth>) -> Result<TlsMitmClientAuthPolicy, Error> {
  let credential: Option<SslCredential> = auth
    .map(|auth| {
      let configured = ConnectorConfigClientAuth::try_from(auth).map_err(|err| Error::ClientAuthPolicy { source: err })?;
      SslCredential::try_from(configured).map_err(|err| Error::ClientAuthPolicy { source: err })
    })
    .transpose()?;
  let store = store.clone();
  Ok(TlsMitmClientAuthPolicy::new(service_fn(move |input: TlsMitmClientAuthInput| {
    let credential = if input.request.is_some() { credential.clone() } else { None };
    let store = store.clone();
    async move { Ok::<_, std::convert::Infallible>(TlsMitmClientAuthPlan::fixed(credential).with_ingress_trust(store)) }
  })))
}

/// Failure loading an upstream CA bundle for one entry's extra egress trust.
#[derive(Debug, Error)]
pub enum TrustAnchorsError {
  /// The bundle could not be read.
  #[error("read {material}: {source}")]
  Read {
    /// Bundle that failed to read.
    material: Material,
    /// The read failure.
    #[source]
    source: IoError,
  },
  /// The bundle holds no parseable PEM certificates.
  #[error("certificate {material}: {source}")]
  Parse {
    /// Bundle that failed to parse.
    material: Material,
    /// The parse failure.
    #[source]
    source: PemError,
  },
  /// The bundle holds zero certificates.
  #[error("{material} holds no certificates")]
  Empty {
    /// Empty bundle.
    material: Material,
  },
}

/// Load an upstream CA bundle for one entry's extra egress trust: the PEM
/// certificates `material` holds, additive to the global egress trust. Only
/// the entry or the operator's `root_certs` names this bundle; nothing
/// invents one.
pub(crate) fn trust_anchors(material: &Material) -> Result<Vec<CertificateDer<'static>>, TrustAnchorsError> {
  let bytes = material.read().map_err(|source| TrustAnchorsError::Read {
    material: material.clone(),
    source,
  })?;
  let chain: Vec<CertificateDer<'static>> =
    CertificateDer::pem_slice_iter(&bytes)
      .collect::<Result<_, _>>()
      .map_err(|source| TrustAnchorsError::Parse {
        material: material.clone(),
        source,
      })?;
  if chain.is_empty() {
    return Err(TrustAnchorsError::Empty {
      material: material.clone(),
    });
  }
  Ok(chain)
}

#[cfg(test)]
mod tests {
  use rama::tls::boring::core::x509::store::X509StoreBuilder;

  use super::*;
  use arkham_config::Scheme;
  use arkham_pki::CertAuthority;

  fn tls_scope() -> EndpointScope {
    EndpointScope {
      scheme: Scheme::Https,
      host: "localhost".parse().unwrap(),
      port: 443,
      client_cert: None,
      client_key: None,
      root_cert: None,
      guest_tls: GuestTlsMode::Tls,
    }
  }

  fn test_trust() -> X509Store {
    let ca = CertAuthority::generate().unwrap();
    let (crt, _) = ca.boring_pair().unwrap();
    let mut builder = X509StoreBuilder::new().unwrap();
    builder.add_cert(&crt).unwrap();
    builder.build()
  }

  #[test]
  fn anonymous_scopes_carry_an_explicit_empty_client_auth_plan() {
    let policy = client_auth_policy(&tls_scope(), &test_trust()).expect("policy builds");
    assert!(
      policy.is_some(),
      "anonymous legs must answer an upstream certificate request empty instead of dying"
    );
  }
}
