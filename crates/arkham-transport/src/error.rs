//! Crate error type: every fallible API returns [`Result`].

use std::error::Error as StdError;
use std::io::Error as IoError;
use std::path::PathBuf;
use std::result::Result as StdResult;
use std::time::Duration;

use arkham_config::Material;
use rustls::Error as RustlsError;

/// Every way the shared transport layer fails: leaf minting, the TLS legs,
/// the dial, and the relay pump.
///
/// Per-connection failures mostly close quietly with a debug log; these are
/// the pre-auth and relay errors the caller reports.
#[derive(Debug, thiserror::Error)]
pub enum Error {
  /// A PKI error passes through.
  #[error(transparent)]
  Pki(#[from] arkham_pki::Error),
  /// A raw I/O failure with no extra context.
  #[error(transparent)]
  Io(#[from] IoError),
  /// MITM issuance bursts past its guard.
  #[error("MITM issuance burst exceeded for {identity}")]
  BurstExceeded {
    /// Identity being minted.
    identity: String,
  },
  /// Key or certificate material cannot be read.
  #[error("read {material}: {source}")]
  ReadMaterial {
    /// Material that could not be read.
    material: Material,
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// Minting refuses an empty value.
  #[error("cannot mint a decoy for an empty value")]
  MintEmpty,
  /// A token response carries a refresh token for a grant that names no
  /// fnox key to keep it in, or no env name to derive its decoy from.
  #[error("grant `{label}`: refresh token issued, but the grant names no fnox key or env name for it")]
  RefreshUnbound {
    /// Grant label.
    label: String,
  },
  /// A budget is too large to set a deadline from now.
  #[error("a {budget:?} budget overflows the clock")]
  DeadlineOverflow {
    /// Requested budget.
    budget: Duration,
  },
  /// The relay fails writing the request head upstream.
  #[error("relay request head to upstream: {source}")]
  RequestHeadToUpstream {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails flushing the request head upstream.
  #[error("relay request head flush: {source}")]
  RequestHeadFlush {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails flushing the request to upstream.
  #[error("relay request flush to upstream: {source}")]
  RequestFlushToUpstream {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails writing a request chunk upstream.
  #[error("relay request chunk to upstream: {source}")]
  RequestChunkToUpstream {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails reading the guest.
  #[error("guest read: {source}")]
  GuestRead {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails reading upstream.
  #[error("upstream read: {source}")]
  UpstreamRead {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails flushing the response to the guest.
  #[error("relay response flush to guest: {source}")]
  ResponseFlushToGuest {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails writing a response chunk to the guest.
  #[error("relay response chunk to guest: {source}")]
  ResponseChunkToGuest {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails flushing the guest.
  #[error("relay guest flush: {source}")]
  GuestFlush {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails on the final guest flush.
  #[error("relay final guest flush: {source}")]
  FinalGuestFlush {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails writing a protocol reply to the guest.
  #[error("relay protocol reply to guest: {source}")]
  ProtocolReplyToGuest {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// The relay fails flushing a protocol reply.
  #[error("relay protocol reply flush: {source}")]
  ProtocolReplyFlush {
    /// Underlying I/O failure.
    #[source]
    source: IoError,
  },
  /// A client certificate chain does not parse.
  #[error("certificate {material}: {source}")]
  GuestCertificate {
    /// Chain that failed to parse.
    material: Material,
    /// Underlying parse failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// A client chain holds no certificates.
  #[error("{material} holds no certificates")]
  EmptyChain {
    /// Chain that holds nothing.
    material: Material,
  },
  /// A client key does not parse.
  #[error("key {material}: {source}")]
  ClientKey {
    /// Key that failed to parse.
    material: Material,
    /// Underlying parse failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// A guest TLS handshake fails.
  #[error("guest {protocol} TLS: {source}")]
  GuestTls {
    /// Protocol that accepted the guest.
    protocol: &'static str,
    /// Underlying handshake failure.
    #[source]
    source: IoError,
  },
  /// A server TLS handshake fails.
  #[error("server {protocol} TLS: {source}")]
  ServerTls {
    /// Protocol that connected upstream.
    protocol: &'static str,
    /// Underlying handshake failure.
    #[source]
    source: IoError,
  },
  /// An upstream name cannot become a TLS server name.
  #[error("{protocol} server name: {source}")]
  ServerName {
    /// Protocol that read the name.
    protocol: &'static str,
    /// Underlying name failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// A protocol handshake exceeded its budget.
  #[error("{protocol} handshake timed out")]
  HandshakeTimeout {
    /// Protocol that ran the handshake.
    protocol: &'static str,
  },
  /// The configured client identity is empty.
  #[error("client identity {material} is empty")]
  EmptyClientIdentity {
    /// Identity certificate that is empty.
    material: Material,
  },
  /// The client identity does not build.
  #[error("client identity {material}: {source}")]
  ClientIdentity {
    /// Identity certificate that failed.
    material: Material,
    /// Underlying build failure.
    #[source]
    source: RustlsError,
  },
  /// The mTLS guest roots do not build.
  #[error("mtls guest roots: {source}")]
  MtlsGuestRoots {
    /// Underlying build failure.
    #[source]
    source: RustlsError,
  },
  /// The mTLS guest verifier does not build.
  #[error("mtls guest verifier: {source}")]
  MtlsGuestVerifier {
    /// Underlying build failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The mTLS leaf does not build.
  #[error("mtls leaf: {source}")]
  MtlsLeaf {
    /// Underlying build failure.
    #[source]
    source: RustlsError,
  },
  /// The crypto provider supports none of the default TLS versions.
  #[error("tls protocol versions: {source}")]
  TlsVersions {
    /// Underlying build failure.
    #[source]
    source: RustlsError,
  },
  /// An `sslrootcert` file fails.
  #[error("sslrootcert {path}: {source}", path = path.display())]
  SslRootCert {
    /// Root file that failed.
    path: PathBuf,
    /// Underlying failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// An `sslrootcert` file holds no certificate.
  #[error("sslrootcert {path}: no certificate in file", path = path.display())]
  EmptyRootCert {
    /// Root file that holds nothing.
    path: PathBuf,
  },
  /// The system trust store reports an error.
  #[error("sslrootcert system store: {source}")]
  SystemStore {
    /// Underlying store failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The system trust store holds no certificates.
  #[error("sslrootcert system store holds no certificates")]
  EmptySystemStore,
  /// A minted pair could not be persisted.
  #[error("writing minted pairs: {source}")]
  MintPersist {
    /// Underlying write failure.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
  /// The sandbox was destroyed before issuance completed.
  #[error("mint store is closed")]
  MintClosed,
  /// A protocol crate's own wire failure after both legs settled.
  #[error("{protocol}: {source}")]
  Protocol {
    /// Protocol whose wire failed.
    protocol: &'static str,
    /// The protocol crate's error.
    #[source]
    source: Box<dyn StdError + Send + Sync>,
  },
}

/// Result of this crate's fallible APIs.
pub type Result<T, E = Error> = StdResult<T, E>;
