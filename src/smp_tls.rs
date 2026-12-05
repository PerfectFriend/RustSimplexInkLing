//! SMP server TLS via OpenSSL.
//!
//! rustls cannot expose the peer's TLS Finished verify_data, which stock
//! simplexmq (Haskell) uses as the SMP `sessionId` (bound into the SMP
//! block-encryption chain keys and the SMP ServerHandshake).  OpenSSL can,
//! via `SSL_get_peer_finished`. This module therefore terminates SMP TLS with
//! OpenSSL while the rest of the codebase stays on rustls.
//!
//! Constraints to keep stock simplex-chat compatibility:
//! * TLS 1.3 only, ALPN `smp/1` (stock refuses anything else),
//! * certificate chain = leaf (router online key, Ed25519) + offline CA (Ed25519),
//! * the private key of the leaf signs the SMP ServerHandshake X25519 SPKI.

use std::io;
use std::net::TcpStream;

use openssl::pkey::PKey;
use openssl::ssl::{select_next_proto, AlpnError, Ssl, SslAcceptor, SslMethod, SslStream, SslVersion};
use openssl::x509::X509;

use crate::identity::RouterIdentity;

/// ALPN protocol id used by SimpleX ("smp/1").
pub const ALPN_SMP_WIRE: &[u8] = b"\x05smp/1";

pub struct SmpTlsServer {
    acceptor: SslAcceptor,
    pub leaf_der: Vec<u8>,
    pub ca_der: Vec<u8>,
    pub online_key_pkcs8: Vec<u8>,
}

impl SmpTlsServer {
    pub fn from_identity(id: &RouterIdentity) -> Result<Self, String> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
            .map_err(|e| format!("tls acceptor: {e}"))?;
        let pkey = PKey::private_key_from_pkcs8(&id.online_key_pkcs8)
            .map_err(|e| format!("leaf key: {e}"))?;
        builder.set_private_key(&pkey).map_err(|e| format!("set_private_key: {e}"))?;
        let leaf = X509::from_der(&id.online_der).map_err(|e| format!("leaf cert: {e}"))?;
        builder.set_certificate(&leaf).map_err(|e| format!("set_certificate: {e}"))?;
        let ca = X509::from_der(&id.offline_der).map_err(|e| format!("ca cert: {e}"))?;
        builder.add_extra_chain_cert(ca).map_err(|e| format!("add_extra_chain_cert: {e}"))?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3)).map_err(|e| format!("min proto: {e}"))?;
        builder.set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384").map_err(|e| format!("ciphersuites: {e}"))?;
        builder.set_alpn_select_callback(|_ssl, client| {
            match select_next_proto(ALPN_SMP_WIRE, client) {
                Some(proto) => Ok(proto),
                None => Err(AlpnError::NOACK),
            }
        });
        builder.check_private_key().map_err(|e| format!("cert/key mismatch: {e}"))?;
        Ok(Self {
            acceptor: builder.build(),
            leaf_der: id.online_der.clone(),
            ca_der: id.offline_der.clone(),
            online_key_pkcs8: id.online_key_pkcs8.clone(),
        })
    }

    /// Perform the TLS 1.3 accept on an already-connected socket.
    /// Returns the stream and the peer's Finished verify_data (the value the
    /// stock server uses as the SMP sessionId).
    pub fn accept(&self, tcp: TcpStream) -> Result<(SslStream<TcpStream>, Vec<u8>), String> {
        let ssl = Ssl::new(self.acceptor.context()).map_err(|e| format!("ssl: {e}"))?;
        let mut stream = SslStream::new(ssl, tcp).map_err(|e| format!("stream: {e}"))?;
        stream.accept().map_err(|e| format!("tls accept: {e}"))?;
        let mut buf = [0u8; 64];
        let n = stream.ssl().peer_finished(&mut buf);
        if n == 0 {
            return Err("peer Finished not available (TLS < 1.3?)".into());
        }
        Ok((stream, buf[..n].to_vec()))
    }
}

/// Helper for callers that hold `io::Result`: wrap a string error.
pub fn io_err(e: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, e.into())
}
