//! PKI: the signing CA and per-domain leaf certificates for test stubs.

mod ca;
mod error;
mod key_file;
mod ssh;

pub use ca::{
  CertAuthority, ClientCertificateIssuer, client_pair_pem, crypto_provider, generate_client_pair, generate_domain_cert,
  generate_domain_pair, install_crypto_provider, load_or_generate,
};
pub use error::Error;
pub use key_file::write_private_key;
pub use ssh::{SshKey, append_known_host, known_hosts_line_for_public, load_or_generate_host_key, pinned_host_keys};
