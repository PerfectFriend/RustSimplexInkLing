//! Transport: SMP handshake blocks + fixed 16384-byte block I/O over a byte stream,
//! plus optional TLS 1.3 (rustls) matching simplexmq's network surface:
//!   - ALPN "smp/1", TLS 1.3 only, self-signed 2-cert Ed25519 chain (offline+online)
//!   - client pins the router by keyHash = SHA-256(offline SPKI)
//!
//! After (optional) TLS the router sends padded routerHello, the client answers
//! padded clientHello. For plain TCP sessionId = "" ; over TLS we also use "" on
//! both ends (channel binding to tls-unique is a known follow-up for real-client interop).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned,
};

use crate::encoding::*;
use crate::identity::{cert_fingerprint, RouterIdentity};

pub const ALPN_SMP: &[u8] = b"smp/1";

// ---------- handshake blocks ----------

pub fn server_hello_block(min_v: u16, max_v: u16, session_id: &[u8]) -> Result<Vec<u8>, EncodeError> {
    server_hello_block_key(min_v, max_v, session_id, None)
}

/// Server hello with optional X25519 session pubkey (authPubKey = Just) used for SMP proxy sessions.
pub fn server_hello_block_key(min_v: u16, max_v: u16, session_id: &[u8], auth_pub: Option<&[u8; 32]>) -> Result<Vec<u8>, EncodeError> {
    // SMPServerHandshake: smpEncode (vRange, sessionId) <> authPubKey(maybe, v>=7).
    let mut c = Vec::new();
    w_u16(&mut c, min_v);
    w_u16(&mut c, max_v);
    w_short(&mut c, session_id)?;
    match auth_pub {
        Some(pk) => {
            c.push(b'1'); // Maybe = Just
            w_short(&mut c, &crate::crypto::spki_x25519(pk))?;
        }
        None => c.push(b'0'), // authPubKey = Nothing
    }
    pad(&c, BLOCK_SIZE)
}

/// SMP version negotiation (plan item 15): the effective version is
/// `min(client_max, server_max)` when the ranges overlap, else no common version.
pub fn negotiate_version(server_min: u16, server_max: u16, client_min: u16, client_max: u16) -> Option<u16> {
    if server_max < client_min || client_max < server_min {
        None
    } else {
        Some(client_max.min(server_max))
    }
}

pub fn parse_server_hello(block: &[u8]) -> Result<(u16, u16, Vec<u8>), EncodeError> {
    let (min, max, sid, _auth) = parse_server_hello_key(block)?;
    Ok((min, max, sid))
}

/// (min, max, sessionId, authPubKey SPKI DER if Just).
///
/// Stock `smp-server` v15..v23 server-hello layout (verified against simplexmq
/// stable `SMPServerHandshake` + live capture):
///   min:u16 max:u16, sessionId = short (u8 len + bytes),
///   CertChainPubKey          -- only if max>=7 (smpEncode of the tuple element, no tag):
///     count:u8, count x (u16 len + cert DER), then u16 len + signedObject DER
///     (signedObject wraps an X25519 SPKI; the raw 32-byte pubkey is extracted by OID 1.3.101.110 and re-wrapped as SPKI DER),
///   serverInfo               -- only if max>=21: '0' | '1' + Large(u16 len + JSON bytes); ignored by us.
pub type ServerHelloKey = (u16, u16, Vec<u8>, Option<Vec<u8>>);
pub fn parse_server_hello_key(block: &[u8]) -> Result<ServerHelloKey, EncodeError> {
    let c = unpad(block)?;
    let mut r = Reader::new(&c);
    let min = r.u16()?;
    let max = r.u16()?;
    let sid = r.short().map_err(|e| EncodeError(format!("server hello sid: {e}")))?;
    let mut auth: Option<Vec<u8>> = None;
    if r.remaining() > 0 && (r.peek_u8() == Ok(b'0') || r.peek_u8() == Ok(b'1')) {
        // Legacy (our pre-v1 plain engine / v6-style) hello: Maybe authPubKey,
        // '0' = Nothing, '1' + short(SPKI DER) = Just. Distinct from the stock
        // layout because stock chain-count bytes are 1..=8, never 0x30/0x31.
        let tag = r.u8()?;
        if tag == b'1' {
            let spki = r.short()?;
            if spki.len() != 44 {
                return Err(EncodeError("legacy hello: bad authPubKey SPKI length".into()));
            }
            auth = Some(spki);
        }
    } else if r.remaining() > 0 {
        let count = r.u8()? as usize;
        if count == 0 || count > 8 {
            return Err(EncodeError(format!("server hello: suspicious cert chain count {count}")));
        }
        for _ in 0..count {
            let clen = r.u16()? as usize;
            if clen == 0 || clen > 16384 {
                return Err(EncodeError("server hello: bad cert length".into()));
            }
            let _ = r.take(clen)?; // we don't need the certs themselves
        }
        let slen = r.u16()? as usize;
        let so = r.take(slen)?.to_vec();
        auth = Some(extract_x25519_spki(&so).ok_or_else(|| EncodeError("server hello: X25519 SPKI not found in signed object".into()))?);
    }
    if max >= 21 {
        // serverInfo: '0' or '1' + Large(u16 len + bytes) — consume and ignore.
        match r.u8() {
            Ok(b'0') => {}
            Ok(b'1') => { let n = r.u16()? as usize; let _ = r.take(n)?; }
            Ok(_) => {}
            Err(_) => {}
        }
    }
    Ok((min, max, sid, auth))
}

/// Find the X25519 SubjectPublicKeyInfo inside an X.509 SignedObject DER blob and
/// return it re-wrapped as a standard SPKI DER (like our `spki_x25519`).
/// X25519 OID is 1.3.101.110 = 06 03 2b 65 6e; the SPKI BIT STRING header is 03 21 00.
fn extract_x25519_spki(der: &[u8]) -> Option<Vec<u8>> {
    const SPKI_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00];
    let pos = der.windows(SPKI_OID.len()).position(|w| w == SPKI_OID)?;
    let key_start = pos + SPKI_OID.len();
    if key_start + 32 > der.len() {
        return None;
    }
    let mut spki = Vec::with_capacity(44);
    spki.extend_from_slice(&[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00]);
    spki.extend_from_slice(&der[key_start..key_start + 32]);
    Some(spki)
}

pub fn client_hello_block(version: u16, key_hash: &[u8], proxy: bool) -> Result<Vec<u8>, EncodeError> {
    client_hello_block_key(version, key_hash, proxy, None)
}

/// Client hello with optional X25519 pubkey (authPubKey = Just) — used by proxy sessions.
pub fn client_hello_block_key(version: u16, key_hash: &[u8], proxy: bool, auth_pub: Option<Vec<u8>>) -> Result<Vec<u8>, EncodeError> {
    let mut c = Vec::new();
    w_u16(&mut c, version);
    w_short(&mut c, key_hash)?;
    // Stock layout (simplexmq Transport.hs, SMPClientHandshake): version, keyHash,
    //   authPubKey (v>=7): ONLY if present — raw SPKI DER bytes, len-prefixed, NO Maybe tag
    //   proxyServer (v>=14): 'T' | 'F'
    //   clientService (v>=16): '0' (Nothing) | '1' + payload — we always send Nothing.
    if version >= 7 {
        if let Some(k) = &auth_pub {
            w_short(&mut c, k)?;
        }
    }
    if version >= 14 {
        c.push(if proxy { b'T' } else { b'F' });
    }
    if version >= 16 {
        c.push(b'0'); // clientService = Nothing
    }
    pad(&c, BLOCK_SIZE)
}

pub fn parse_client_hello(block: &[u8]) -> Result<(u16, Vec<u8>, bool), EncodeError> {
    let (v, kh, proxy, _auth) = parse_client_hello_key(block)?;
    Ok((v, kh, proxy))
}

/// (version, keyHash, proxyServer, authPubKey SPKI DER if Just).
pub type ClientHelloKey = (u16, Vec<u8>, bool, Option<Vec<u8>>);
pub fn parse_client_hello_key(block: &[u8]) -> Result<ClientHelloKey, EncodeError> {
    let c0 = unpad(block)?;
    // Stock layout (simplexmq Transport.hs): v, keyHash, [auth SPKI short (v>=7) if present],
    //   proxyServer 'T'/'F' (v>=14), clientService '0'/'1' (v>=16).
    // Legacy layout kept as fallback for peers built with the pre-interop encoder:
    //   v, keyHash, tagged Maybe auth, tagged proxy.
    let c: &[u8] = if c0.len() >= 4 && u16::from_be_bytes([c0[0], c0[1]]) as usize == c0.len() - 2 { &c0[2..] } else { &c0[..] };
    let parse_stock = |c: &[u8]| -> Option<ClientHelloKey> {
        let mut r = Reader::new(c);
        let v = r.u16().ok()?;
        let kh = r.short().ok()?;
        let mut auth = None;
        if v >= 7 {
            match r.peek_u8().ok()? {
                b'T' | b'F' => {} // no auth key in this hello
                b => {
                    let der = r.short().ok()?;
                    // SPKI DER always starts with a SEQUENCE tag 0x30; sanity-check to
                    // avoid swallowing the proxy byte on tagless/legacy layouts.
                    if der.first() != Some(&0x30) { return None; }
                    auth = Some(der);
                    let _ = b;
                }
            }
        }
        let proxy = if v >= 14 {
            match r.u8().ok()? {
                b'T' => true,
                b'F' => false,
                _ => return None,
            }
        } else { false };
        if v >= 16 {
            match r.u8().ok()? {
                b'0' => {}
                // '1' = clientService present: not yet supported by this parser
                _ => return None,
            }
        }
        Some((v, kh, proxy, auth))
    };
    let parse_legacy = |c: &[u8]| -> Option<ClientHelloKey> {
        let mut r = Reader::new(c);
        let v = r.u16().ok()?;
        let kh = r.short().ok()?;
        let auth = match r.u8().ok()? { 0x01 | b'1' => Some(r.short().ok()?), _ => None };
        let proxy = matches!(r.u8().ok()?, 0x01 | b'T');
        Some((v, kh, proxy, auth))
    };
    parse_stock(c).or_else(|| parse_legacy(c))
        .ok_or_else(|| EncodeError("bad client hello layout".into()))
}

// ---------- block I/O ----------

/// Tolerant write: retries on WouldBlock/TimedOut (for non-blocking sockets / TLS).
pub fn write_all_tol(w: &mut impl Write, buf: &[u8]) -> std::io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        match w.write(&buf[off..]) {
            Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "write 0")),
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
    w.flush()
}

/// Tolerant read_exact: retries on WouldBlock/TimedOut until the buffer is full.
pub fn read_exact_tol(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof")),
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn write_block(w: &mut impl Write, block: &[u8]) -> std::io::Result<()> {
    write_all_tol(w, block)
}

/// Blocking read of one full block (client side).
pub fn read_block(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; BLOCK_SIZE];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// Tolerant read of one full block (handshake on a non-blocking socket).
pub fn read_block_tol(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; BLOCK_SIZE];
    read_exact_tol(r, &mut buf)?;
    Ok(buf)
}

pub fn read_block_stream(s: &TcpStream) -> std::io::Result<Vec<u8>> {
    let mut s = s;
    read_block(&mut s)
}

// ---------- generic stream ----------

pub trait RW: Read + Write + Send + 'static {}
impl<T: Read + Write + Send + 'static> RW for T {}
pub type BoxStream = Box<dyn RW>;

// ---------- TLS ----------

pub fn tls_server_config(id: &RouterIdentity) -> std::io::Result<Arc<ServerConfig>> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .with_no_client_auth()
        .with_single_cert(id.cert_chain(), PrivateKeyDer::Pkcs8(id.private_key()))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    cfg.alpn_protocols = vec![ALPN_SMP.to_vec()];
    Ok(Arc::new(cfg))
}

/// Client-side certificate verifier: pins the router by keyHash (SHA-256 of offline SPKI)
/// found anywhere in the presented chain; handshake CertificateVerify is checked against
/// the leaf key via the provider's signature algorithms.
#[derive(Debug)]
pub struct PinVerifier {
    pub key_hash: [u8; 32],
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};
        // SEC-01: pin strictly to the last certificate in the chain (offline CA), never "any cert in chain".
        let pinned = intermediates.last().unwrap_or(end_entity);
        if !crate::crypto::ct_eq32(&cert_fingerprint(pinned.as_ref()), &self.key_hash) {
            // self-signed relay cert pinned directly by its own hash (stock simplex
            // keyHash semantics): the pin IS the certificate, no chain to verify.
            if crate::crypto::ct_eq32(&cert_fingerprint(end_entity.as_ref()), &self.key_hash) {
                return Ok(ServerCertVerified::assertion());
            }
            return Err(TlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer));
        }
        // Verify the leaf is actually signed by the pinned CA (blocks [evil_leaf, pinned_CA] MITM).
        let anchor = anchor_from_trusted_cert(pinned)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer))?;
        let ee = EndEntityCert::try_from(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        ee.verify_for_usage(
            ALL_VERIFICATION_ALGS,
            std::slice::from_ref(&anchor),
            &[],
            now,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer))?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("tls1.2 disabled".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // v0.26: no-SNI public relay may serve an ECDSA/RSA cert — widen schemes
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

pub fn tls_client_config(key_hash: [u8; 32]) -> std::io::Result<Arc<ClientConfig>> {
    // v0.26: match simplexmq defaultSupportedParams — CHACHA20-POLY1305 for TLS1.3,
    // groups X448+X25519 (no-SNI public relay otherwise answers HandshakeFailure)
    // v0.26: default aws-lc-rs suites work with the public relay (verified via openssl/python:
    // no-SNI + ALPN smp/1 negotiates TLS_AES_256_GCM_SHA384) — keep provider defaults.
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier { key_hash }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_SMP.to_vec()];
    if std::env::var("SSLKEYLOGFILE").is_ok() {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }
    Ok(Arc::new(cfg))
}

/// Accept a TLS connection (server side). Underlying socket set non-blocking for the pump.
pub fn accept_tls(listener: &TcpListener, cfg: Arc<ServerConfig>) -> std::io::Result<BoxStream> {
    let (tcp, _peer) = listener.accept()?;
    tcp.set_nonblocking(true)?;
    let conn = ServerConnection::new(cfg).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Box::new(StreamOwned::new(conn, tcp)))
}

/// Accept a plain TCP connection (server side). Non-blocking for the pump.
pub fn accept_plain(listener: &TcpListener) -> std::io::Result<BoxStream> {
    let (tcp, _peer) = listener.accept()?;
    tcp.set_nonblocking(true)?;
    Ok(Box::new(tcp))
}

/// Connect over TLS 1.3 to a router, pinning `key_hash`. Client socket stays blocking.
pub fn connect_tls(addr: SocketAddr, host: &str, key_hash: [u8; 32]) -> std::io::Result<BoxStream> {
    connect_tls_sni(addr, host, key_hash, true)
}

/// v0.26: `with_sni=false` connects WITHOUT SNI — public simplex relays serve the HTTPS/web
/// cert on SNI and route those connections to the web handler; no-SNI gets the SMP cert.
pub fn connect_tls_sni(addr: SocketAddr, host: &str, key_hash: [u8; 32], with_sni: bool) -> std::io::Result<BoxStream> {
    Ok(connect_tls_sni_bound(addr, host, key_hash, with_sni)?.0)
}

/// Probe-only TLS config: NoVerify. NEVER use outside `v71-probes` diagnostic binaries.
/// (U-09, audit #3: gated behind the `v71-probes` feature so the default library
/// build cannot disable certificate verification at all.)
#[cfg(feature = "v71-probes")]
pub fn tls_client_config_noverify() -> std::io::Result<Arc<ClientConfig>> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_SMP.to_vec()];
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
#[cfg(feature = "v71-probes")]
struct NoVerify;
#[cfg(feature = "v71-probes")]
impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(&self, _e: &CertificateDer<'_>, _i: &[CertificateDer<'_>], _n: &ServerName<'_>, _o: &[u8], _now: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::RSA_PKCS1_SHA256, rustls::SignatureScheme::ECDSA_NISTP256_SHA256, rustls::SignatureScheme::ED25519, rustls::SignatureScheme::RSA_PSS_SHA256]
    }
}

/// TLS connect with explicit ALPN (None = offer no ALPN; needed for the 443 web/NTF vhost).
pub fn connect_tls_sni_alpn(addr: SocketAddr, host: &str, key_hash: [u8; 32], with_sni: bool, alpn: Option<&[u8]>) -> std::io::Result<BoxStream> {
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    let name = if with_sni {
        ServerName::try_from(host.to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
    } else {
        ServerName::try_from("localhost".to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
    };
    let mut cfg = tls_client_config(key_hash)?.as_ref().clone();
    if !with_sni {
        cfg.enable_sni = false;
    }
    cfg.alpn_protocols = alpn.map(|a| vec![a.to_vec()]).unwrap_or_default();
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut stream = StreamOwned::new(conn, tcp);
    stream.conn.complete_io(&mut stream.sock).map_err(std::io::Error::other)?;
    Ok(Box::new(stream))
}

/// Probe-only variant of connect_tls_sni_alpn with NoVerify cert verifier (v71-probes bins).
#[cfg(feature = "v71-probes")]
pub fn connect_tls_sni_alpn_noverify(addr: SocketAddr, host: &str, with_sni: bool, alpn: Option<&[u8]>) -> std::io::Result<BoxStream> {
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    let name = if with_sni {
        ServerName::try_from(host.to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
    } else {
        ServerName::try_from("localhost".to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
    };
    let mut cfg = tls_client_config_noverify()?.as_ref().clone();
    if !with_sni {
        cfg.enable_sni = false;
    }
    cfg.alpn_protocols = alpn.map(|a| vec![a.to_vec()]).unwrap_or_default();
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut stream = StreamOwned::new(conn, tcp);
    stream.conn.complete_io(&mut stream.sock).map_err(std::io::Error::other)?;
    Ok(Box::new(stream))
}

/// How the SMP session id is bound to the TLS session.
///
/// Upstream (simplexmq on hs-tls) binds it to the TLS 1.3 Finished verify_data:
/// the server sets `sessionId = getPeerFinished` (the CLIENT's Finished) and the
/// client aborts unless the server's session id equals its own `getFinished`.
///
/// rustls 0.23 cannot reproduce that value: the Finished exists only inside the
/// handshake state machine, and RFC 8446's exporter has no label that derives
/// it. The rustls path therefore binds the session id to the exporter output
/// instead — the same 32-byte, symmetric, transcript-bound property, but not
/// byte-equal to upstream's `tlsUnique`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionIdBinding {
    /// RFC 8446 exporter output with a local label (rustls).
    Exporter,
    /// The raw TLS 1.3 Finished verify_data (upstream-compatible).
    Finished,
}

/// Derive the SMP session id from the TLS session.
///
/// A `Finished` binding never falls back to the exporter: if the stack did not
/// expose the Finished, or exposed a malformed one, this is an error. A silent
/// fallback would break the upstream contract with no visible symptom.
pub fn derive_session_id(
    binding: SessionIdBinding,
    exporter: &[u8; 32],
    finished: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    match binding {
        SessionIdBinding::Exporter => Ok(exporter.to_vec()),
        SessionIdBinding::Finished => match finished {
            // The Finished verify_data is as long as the negotiated cipher suite's
            // hash: 32 bytes for SHA-256, 48 for SHA-384. Upstream carries it
            // verbatim in the session id, so the length must not be normalised.
            Some(f) if f.len() == 32 || f.len() == 48 => Ok(f.to_vec()),
            Some(f) => Err(format!(
                "TLS 1.3 Finished must be 32 or 48 bytes, got {}",
                f.len()
            )),
            None => Err("TLS 1.3 Finished is not available from this TLS stack".to_string()),
        },
    }
}

/// The raw TLS 1.3 Finished verify_data — upstream's `tlsUnique`.
///
/// Only stacks that expose it can provide this; rustls 0.23 does not.
#[cfg(feature = "v71-probes")]
pub fn tls13_finished(ssl: &openssl::ssl::SslRef) -> Option<Vec<u8>> {
    let mut buf = [0u8; 64];
    let n = ssl.finished(&mut buf);
    if n != 32 && n != 48 {
        return None;
    }
    Some(buf[..n].to_vec())
}

/// The peer's TLS 1.3 Finished verify_data — what upstream's server puts into
/// `sessionId` (`getPeerFinished`).
#[cfg(feature = "v71-probes")]
pub fn tls13_peer_finished(ssl: &openssl::ssl::SslRef) -> Option<Vec<u8>> {
    let mut buf = [0u8; 64];
    let n = ssl.peer_finished(&mut buf);
    if n != 32 && n != 48 {
        return None;
    }
    Some(buf[..n].to_vec())
}

/// Derive the upstream-compatible session id from an openssl connection.
///
/// This is the binding upstream expects: the client's own TLS 1.3 Finished.
#[cfg(feature = "v71-probes")]
pub fn derive_session_id_finished(ssl: &openssl::ssl::SslRef) -> Result<Vec<u8>, String> {
    match tls13_finished(ssl) {
        Some(f) => derive_session_id(SessionIdBinding::Finished, &[0u8; 32], Some(&f)),
        None => Err("TLS 1.3 Finished is not available from this connection".to_string()),
    }
}

/// TLS connect that also completes the handshake and returns a TLS channel binding
/// (exporter label) for SEC-04 `verify_channel_binding`.
pub fn connect_tls_sni_bound(addr: SocketAddr, host: &str, key_hash: [u8; 32], with_sni: bool) -> std::io::Result<(BoxStream, [u8; 32])> {
    let tcp = TcpStream::connect(addr)?;
    // P1: bounded I/O — a stalled peer must not hang the client forever
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    let name = if with_sni {
        ServerName::try_from(host.to_string())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
    } else {
        ServerName::try_from("localhost".to_string())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
    };
    let mut cfg = tls_client_config(key_hash)?.as_ref().clone();
    if !with_sni {
        cfg.enable_sni = false;
    }
    let conn = ClientConnection::new(Arc::new(cfg), name)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut stream = StreamOwned::new(conn, tcp);
    stream.conn.complete_io(&mut stream.sock).map_err(std::io::Error::other)?;
    let mut exporter = [0u8; 32];
    stream
        .conn
        .export_keying_material(&mut exporter, b"SimpleX-channel-binding", None)
        .map_err(std::io::Error::other)?;
    // rustls cannot expose the TLS 1.3 Finished, so the session id is bound to
    // the exporter output. See `SessionIdBinding` for the rationale.
    let binding_vec = derive_session_id(SessionIdBinding::Exporter, &exporter, None)
        .map_err(std::io::Error::other)?;
    if binding_vec.len() != 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the channel binding must be 32 bytes",
        ));
    }
    let mut binding = [0u8; 32];
    binding.copy_from_slice(&binding_vec);
    Ok((Box::new(stream), binding))
}

/// Connect over plain TCP. Client socket stays blocking.
pub fn connect_plain(addr: SocketAddr) -> std::io::Result<BoxStream> {
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    Ok(Box::new(tcp))
}

/// Optional SOCKS5 proxy (Tor/Orbot). DNS is resolved REMOTELY (ATYP=0x03 domain).
#[derive(Clone, Debug)]
pub struct Socks5Config {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
}

/// Connect through SOCKS5 to `dest_host:dest_port` with remote DNS (domain sent to proxy).
pub fn connect_socks5(proxy: &Socks5Config, dest_host: &str, dest_port: u16) -> std::io::Result<TcpStream> {
    use std::io::{Read, Write};
    // U-20: RFC 1929 auth fields are u8-length — reject >255 up front instead of
    // truncating mid-handshake; host length is checked before the request write.
    if let Some(u) = &proxy.user {
        if u.len() > 255 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "socks5 user too long"));
        }
    }
    if let Some(p) = &proxy.pass {
        if p.len() > 255 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "socks5 pass too long"));
        }
    }
    if dest_host.len() > 255 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "host too long"));
    }
    let mut s = TcpStream::connect((proxy.host.as_str(), proxy.port))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    s.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    let methods: &[u8] = if proxy.user.is_some() { &[0x05, 0x02, 0x00, 0x02] } else { &[0x05, 0x01, 0x00] };
    s.write_all(methods)?;
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "not socks5")); }
    match hdr[1] {
        0x00 => {}
        0x02 => {
            let u = proxy.user.clone().unwrap_or_default();
            let p = proxy.pass.clone().unwrap_or_default();
            let mut a = vec![0x01u8, u.len() as u8];
            a.extend_from_slice(u.as_bytes());
            a.push(p.len() as u8);
            a.extend_from_slice(p.as_bytes());
            s.write_all(&a)?;
            let mut r = [0u8; 2];
            s.read_exact(&mut r)?;
            if r[1] != 0x00 { return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "socks5 auth failed")); }
        }
        m => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("socks5 method {m} unsupported"))),
    }
    let host_b = dest_host.as_bytes();
    if host_b.len() > 255 { return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "host too long")); }
    let mut req = vec![0x05u8, 0x01, 0x00, 0x03, host_b.len() as u8];
    req.extend_from_slice(host_b);
    req.extend_from_slice(&dest_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rh = [0u8; 4];
    s.read_exact(&mut rh)?;
    if rh[1] != 0x00 { return Err(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, format!("socks5 connect err {}", rh[1]))); }
    let skip = match rh[3] { 0x01 => 4, 0x04 => 16, 0x03 => { let mut l=[0u8;1]; s.read_exact(&mut l)?; l[0] as usize }, _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad atyp")) };
    let mut buf = vec![0u8; skip + 2];
    s.read_exact(&mut buf)?;
    Ok(s)
}

/// Plain TCP through SOCKS5, remote DNS by hostname (no local resolve).
pub fn connect_plain_proxy(host: &str, port: u16, proxy: &Socks5Config) -> std::io::Result<BoxStream> {
    let tcp = connect_socks5(proxy, host, port)?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    Ok(Box::new(tcp))
}

/// TLS 1.3 through SOCKS5 with remote DNS; SNI still uses `host` (PinVerifier by key_hash).
pub fn connect_tls_sni_proxy(host: &str, port: u16, key_hash: [u8; 32], with_sni: bool, proxy: &Socks5Config) -> std::io::Result<(BoxStream, [u8; 32])> {
    let tcp = connect_socks5(proxy, host, port)?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
    let name = if with_sni {
        ServerName::try_from(host.to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
    } else {
        ServerName::try_from("localhost".to_string()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
    };
    let mut cfg = tls_client_config(key_hash)?.as_ref().clone();
    if !with_sni { cfg.enable_sni = false; }
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut stream = StreamOwned::new(conn, tcp);
    stream.conn.complete_io(&mut stream.sock).map_err(std::io::Error::other)?;
    let mut binding = [0u8; 32];
    stream.conn.export_keying_material(&mut binding, b"SimpleX-channel-binding", None).map_err(std::io::Error::other)?;
    Ok((Box::new(stream), binding))
}
