//! Router identity: self-signed 2-cert chain (offline + online, both Ed25519),
//! matching simplexmq's router certificate model. Router identity (keyHash) =
//! SHA-256 of the offline certificate's SPKI DER — this is the `smp://` address key.

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ED25519,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

use crate::crypto::{base64url_nopad, sha256};

/// RFC 8410 PKCS#8 v1 prefix for a raw 32-byte Ed25519 seed.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// rcgen 0.14 serializes Ed25519 as a OneAsymmetricKey (PKCS#8 v2) whose publicKey
/// is a primitive context tag `0x81` instead of the required constructed `[1]` BIT STRING.
/// OpenSSL >= 3.5 accepts it; OpenSSL 3.0 (e.g. Debian bookworm) rejects it with
/// "PKCS8_PRIV_KEY_INFO wrong tag". Detect that exact layout and re-emit canonical v1.
const RCGEN_ED25519_PKCS8_QUIRK: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Build canonical RFC 8410 PKCS#8 v1 from a raw 32-byte Ed25519 seed.
fn pkcs8_v1_ed25519(seed: &[u8]) -> Result<Vec<u8>, String> {
    if seed.len() != 32 {
        return Err(format!("ed25519 seed must be 32 bytes, got {}", seed.len()));
    }
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
    out.extend_from_slice(seed);
    Ok(out)
}

/// Normalize an Ed25519 PKCS#8 blob to the canonical v1 form.
/// Accepts canonical v1 unchanged and the rcgen 0.14 quirk layout.
pub(crate) fn normalize_ed25519_pkcs8(der: &[u8]) -> Result<Vec<u8>, String> {
    if der.len() == 48 && der.starts_with(&ED25519_PKCS8_V1_PREFIX) {
        return Ok(der.to_vec());
    }
    if der.len() >= 48 && der.starts_with(&RCGEN_ED25519_PKCS8_QUIRK) {
        return pkcs8_v1_ed25519(&der[16..48]);
    }
    Err(format!("unrecognized Ed25519 PKCS#8 layout ({} bytes)", der.len()))
}

#[derive(Clone)]
pub struct RouterIdentity {
    pub key_hash: [u8; 32],
    pub offline_der: Vec<u8>,
    pub online_der: Vec<u8>,
    pub online_key_pkcs8: Vec<u8>,
}

impl RouterIdentity {
    /// Generate a fresh router identity for `host`.
    pub fn generate(host: &str) -> Result<RouterIdentity, String> {
        // offline (root) CA cert — self-signed, owns the offline signing key.
        // Extension layout mirrors simplexmq's offline CA (no KU, BC+SKID+AKID):
        // the Haskell client's x509 stack is picky about unexpected CA extensions.
        let offline_kp = KeyPair::generate_for(&PKCS_ED25519).map_err(|e| e.to_string())?;
        let mut off = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        off.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        off.key_usages = vec![];
        off.use_authority_key_identifier_extension = true;
        off.not_before = rcgen::date_time_ymd(2025, 1, 1);
        off.not_after = rcgen::date_time_ymd(2045, 1, 1);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "simplex-rs offline router");
        off.distinguished_name = dn;
        let ca = CertifiedIssuer::self_signed(off, offline_kp).map_err(|e| e.to_string())?;
        let offline_der = ca.der().to_vec();
        // keyHash = SHA-256 of the FULL offline CA certificate DER (x509 getFingerprint HashSHA256)
        let key_hash = sha256(&offline_der);

        // online (leaf) cert — signed by the offline CA, ServerAuth.
        // Extension layout mirrors simplexmq's leaf: explicit CA:FALSE, SKID/AKID,
        // KU = digitalSignature|contentCommitment|keyAgreement, no SAN
        // (clients pin the chain via the smp:// keyHash, CN carries host:port).
        let online_kp = KeyPair::generate_for(&PKCS_ED25519).map_err(|e| e.to_string())?;
        let mut on = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        on.is_ca = IsCa::ExplicitNoCa;
        on.use_authority_key_identifier_extension = true;
        on.not_before = rcgen::date_time_ymd(2025, 1, 1);
        on.not_after = rcgen::date_time_ymd(2045, 1, 1);
        let mut dn2 = DistinguishedName::new();
        dn2.push(DnType::CommonName, host);
        on.distinguished_name = dn2;
        on.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::ContentCommitment,
            KeyUsagePurpose::KeyAgreement,
        ];
        on.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let online_cert = on.signed_by(&online_kp, &ca).map_err(|e| e.to_string())?;
        let online_der = online_cert.der().to_vec();
        // Canonical RFC 8410 PKCS#8 v1 — parses on every OpenSSL/rustls version
        // (rcgen's default serialization trips OpenSSL 3.0, see normalize_ed25519_pkcs8).
        let online_key_pkcs8 = normalize_ed25519_pkcs8(&online_kp.serialize_der())?;

        Ok(RouterIdentity {
            key_hash,
            offline_der,
            online_der,
            online_key_pkcs8,
        })
    }

    pub fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![
            CertificateDer::from(self.online_der.clone()),
            CertificateDer::from(self.offline_der.clone()),
        ]
    }
    pub fn private_key(&self) -> PrivatePkcs8KeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.online_key_pkcs8.clone())
    }
    /// smp://<keyHashB64>@<host>:<port>
    pub fn address(&self, host: &str, port: u16) -> String {
        format!(
            "smp://{}@{}:{}",
            base64url_nopad(&self.key_hash),
            host,
            port
        )
    }
}

/// Fingerprint of a certificate = SHA-256 of its full DER (matches x509 `getFingerprint` HashSHA256,
/// which is what simplexmq puts in the `smp://` keyHash). Used by the client to pin the router.
pub fn cert_fingerprint(cert_der: &[u8]) -> [u8; 32] {
    sha256(cert_der)
}

/// Router identity material as persisted inside the (encrypted) server store.
///
/// Audited as P0-4: the identity used to be regenerated on every start, so the
/// `smp://` keyHash changed and every pinned client address went dead.
///
/// The `key_hash` is deliberately NOT stored: [`StoredIdentity::to_router`] always
/// recomputes it as SHA-256 of the full offline CA certificate DER, so a tampered
/// store cannot claim an address that does not match the keys it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredIdentity {
    pub offline_der: Vec<u8>,
    pub online_der: Vec<u8>,
    pub online_key_pkcs8: Vec<u8>,
}

impl StoredIdentity {
    pub fn from_router(id: &RouterIdentity) -> Self {
        Self {
            offline_der: id.offline_der.clone(),
            online_der: id.online_der.clone(),
            online_key_pkcs8: id.online_key_pkcs8.clone(),
        }
    }

    /// Rebuild the identity, recomputing the keyHash from the offline certificate DER.
    pub fn to_router(&self) -> Result<RouterIdentity, String> {
        if self.offline_der.is_empty() || self.online_der.is_empty() || self.online_key_pkcs8.is_empty() {
            return Err("the stored router identity is incomplete".to_string());
        }
        // Stores created by builds <= 0.99 may hold the rcgen OneAsymmetricKey quirk;
        // normalize on load so the identity keeps working after the fix.
        let online_key_pkcs8 = normalize_ed25519_pkcs8(&self.online_key_pkcs8)?;
        Ok(RouterIdentity {
            key_hash: sha256(&self.offline_der),
            offline_der: self.offline_der.clone(),
            online_der: self.online_der.clone(),
            online_key_pkcs8,
        })
    }
}
