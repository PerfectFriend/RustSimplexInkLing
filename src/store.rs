//! Queue persistence: atomic binary snapshot (write tmp + rename).
//! Format: u32 count, then per queue:
//!   u32 rcv_id_len, rcv_id, u32 snd_id_len, snd_id,
//!   32B rcv_auth_raw, u8 snd_auth_present + 32B, 32B rcv_dh_secret,
//!   u32 msg_count, per msg: u32 msg_id_len, msg_id, u32 body_len, body
//! All integers big-endian. Optional XFTP section and ALG1 auth-alg trailer follow.
//!
//! v0.20 hardening: when env `SMP_STORE_KEY` holds a 64-hex-char 32-byte key, the
//! snapshot is written as `SMP1` magic + 24B nonce + XSalsa20-Poly1305(key, nonce,
//! snapshot) — authenticated encryption (MAC built in). Without the key the legacy
//! plaintext format is written/read (backward compatible).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fs2::FileExt;

use crate::crypto::{random_bytes, secretbox_decrypt, secretbox_encrypt};
use crate::server::{Queue, QueuedMessage, ServerState};

const ENC_MAGIC: &[u8; 4] = b"SMP1";

/// Store encryption key from env `SMP_STORE_KEY` (hex-encoded 32 bytes).
pub fn store_key() -> Option<[u8; 32]> {
    env_key().ok().flatten()
}

fn parse_hex_key(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s.trim()).map_err(|e| format!("bad store-key hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "the store key must be exactly 32 bytes".to_string())
}

/// SEC-10: if the env var is set but invalid, that is a config error — never silently plaintext.
///
/// P1-5: the key file (`SMP_STORE_KEY_FILE`) takes precedence over the env var
/// (`SMP_STORE_KEY`), because the env var is readable through `/proc/<pid>/environ`.
pub(crate) fn env_key() -> Result<Option<[u8; 32]>, String> {
    if let Ok(p) = std::env::var("SMP_STORE_KEY_FILE") {
        let s = std::fs::read_to_string(p.trim())
            .map_err(|e| format!("cannot read SMP_STORE_KEY_FILE={p}: {e}"))?;
        return parse_hex_key(&s).map(Some);
    }
    match std::env::var("SMP_STORE_KEY") {
        Ok(hex_key) => parse_hex_key(&hex_key).map(Some),
        Err(_) => Ok(None),
    }
}

/// The store encryption key, wiped on drop.
///
/// P1-5: keep the key in a dedicated type so it cannot be copied around as a plain
/// array and left in freed memory.
pub struct StoreKey([u8; 32]);

impl StoreKey {
    pub fn from_hex(s: &str) -> Result<StoreKey, String> {
        parse_hex_key(s).map(StoreKey)
    }
    pub fn from_bytes(b: [u8; 32]) -> StoreKey {
        StoreKey(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Clone for StoreKey {
    fn clone(&self) -> Self {
        StoreKey(self.0)
    }
}

impl Drop for StoreKey {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            *b = 0;
        }
    }
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

/// The store key from the environment: `SMP_STORE_KEY_FILE` first, then `SMP_STORE_KEY`.
pub fn store_key_from_env() -> Result<Option<StoreKey>, String> {
    env_key().map(|k| k.map(StoreKey::from_bytes))
}

/// Encrypt with an explicitly supplied key (no process-global env lookup).
///
/// The env-driven `seal`/`unseal` are convenient for the server binary but unusable from
/// concurrent code: `SMP_STORE_KEY` is process-global state, so two threads saving with
/// different keys race each other. These variants take the key as an argument.
pub fn seal_with_key(plain: Vec<u8>, key: Option<[u8; 32]>) -> Result<Vec<u8>, String> {
    match key {
        Some(k) => {
            let nb = random_bytes(24);
            let nonce: [u8; 24] = nb.as_slice().try_into().unwrap_or([0u8; 24]);
            let mut out = Vec::with_capacity(4 + 24 + plain.len() + 16);
            out.extend_from_slice(ENC_MAGIC);
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&secretbox_encrypt(&k, &nonce, &plain)?);
            Ok(out)
        }
        None => Ok(plain),
    }
}

/// Decrypt with an explicitly supplied key (no process-global env lookup).
pub fn unseal_with_key(buf: &[u8], key: Option<[u8; 32]>) -> Option<Vec<u8>> {
    if buf.len() >= 4 && &buf[..4] == ENC_MAGIC {
        let k = key?; // encrypted snapshot requires a key — no silent empty state
        if buf.len() < 4 + 24 {
            return None;
        }
        let nonce: [u8; 24] = buf[4..28].try_into().ok()?;
        secretbox_decrypt(&k, &nonce, &buf[28..])
    } else {
        // SEC-10: when a key is configured, a non-SMP1 file is a downgrade attempt — reject it.
        if key.is_some() {
            return None;
        }
        Some(buf.to_vec()) // legacy plaintext snapshot only when no key configured
    }
}

pub fn snapshot_bytes(st: &ServerState) -> Vec<u8> {
    let mut out = Vec::new();
    let qs: Vec<&Queue> = st.by_rcv.values().collect();
    out.extend_from_slice(&(qs.len() as u32).to_be_bytes());
    for q in &qs {
        put_bytes(&mut out, &q.rcv_id);
        put_bytes(&mut out, &q.snd_id);
        out.extend_from_slice(&q.rcv_auth_raw);
        match &q.snd_auth {
            Some(k) => {
                out.push(1);
                out.extend_from_slice(k);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&q.rcv_dh_secret);
        // ntf fields
        match &q.ntf_id {
            Some(nid) => { out.push(1); put_bytes(&mut out, nid); }
            None => out.push(0),
        }
        match &q.ntf_auth_raw {
            Some(k) => { out.push(1); out.extend_from_slice(k); }
            None => out.push(0),
        }
        match &q.rcv_ntf_dh_secret {
            Some(k) => { out.push(1); out.extend_from_slice(k); }
            None => out.push(0),
        }
        out.extend_from_slice(&(q.messages.len() as u32).to_be_bytes());
        for m in &q.messages {
            put_bytes(&mut out, &m.msg_id);
            put_bytes(&mut out, &m.body);
        }
    }
    // XFTP packets (appended; old snapshots simply lack this section)
    out.extend_from_slice(&(st.xftp.len() as u32).to_be_bytes());
    for (pid, p) in &st.xftp {
        put_bytes(&mut out, pid);
        out.extend_from_slice(&p.size.to_be_bytes());
        put_bytes(&mut out, &p.digest);
        out.extend_from_slice(&p.sender_raw);
        out.extend_from_slice(&(p.chunks.len() as u32).to_be_bytes());
        for (off, ch) in &p.chunks {
            out.extend_from_slice(&off.to_be_bytes());
            put_bytes(&mut out, ch);
        }
    }
    // ALG1 trailer: per-queue auth algorithm (same order as `qs`), backward-compatible
    out.extend_from_slice(b"ALG1");
    out.extend_from_slice(&(qs.len() as u32).to_be_bytes());
    for q in &qs {
        out.push(if q.rcv_auth_x { 1 } else { 0 });
    }
    // SRVID trailer (v3 snapshot): the router identity and the server ephemeral key,
    // so a restart keeps the same smp:// keyHash and the same onion-hop address (P0-4).
    out.extend_from_slice(b"SRVID");
    match &st.identity {
        Some(id) => {
            out.push(1);
            put_bytes(&mut out, &id.offline_der);
            put_bytes(&mut out, &id.online_der);
            put_bytes(&mut out, &id.online_key_pkcs8);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&st.eph_secret);
    out.extend_from_slice(&st.eph_pub);
    // LNK1 trailer: queue link data (messaging/contact queues created with link data)
    let link_qs: Vec<&Queue> = qs.iter().copied().filter(|q| q.link.is_some()).collect();
    out.extend_from_slice(b"LNK1");
    out.extend_from_slice(&(link_qs.len() as u32).to_be_bytes());
    for q in link_qs {
        put_bytes(&mut out, &q.rcv_id);
        out.push(q.queue_mode.unwrap_or(0));
        let Some(l) = q.link.as_ref() else { continue; };
        put_bytes(&mut out, &l.link_id);
        put_bytes(&mut out, &l.enc_fixed);
        put_bytes(&mut out, &l.enc_user);
    }
    // SNDA trailer: per-queue snd_auth algorithm flag (1 = X25519 crypto_box), same order as `qs`
    out.extend_from_slice(b"SNDA");
    out.extend_from_slice(&(qs.len() as u32).to_be_bytes());
    for q in &qs {
        out.push(if q.snd_auth_x { 1 } else { 0 });
    }
    // MSGF1 trailer: per-queue queued-message metadata (ts i64 BE, flags u8), keyed by msg_id,
    // same queue order as `qs`. Absent in older snapshots (messages default ts=0/flags=false).
    out.extend_from_slice(b"MSGF1");
    out.extend_from_slice(&(qs.len() as u32).to_be_bytes());
    for q in &qs {
        out.extend_from_slice(&(q.messages.len() as u32).to_be_bytes());
        for m in &q.messages {
            put_bytes(&mut out, &m.msg_id);
            out.extend_from_slice(&m.ts.to_be_bytes());
            out.push(if m.flags { 1 } else { 0 });
        }
    }
    out
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        Some(self.take(n)?.to_vec())
    }
}

pub fn parse_snapshot(buf: &[u8]) -> Option<ServerState> {
    let mut r = Reader { buf, pos: 0 };
    let count = r.u32()? as usize;
    let mut st = ServerState::new();
    let mut order: Vec<Vec<u8>> = Vec::new(); // rcv_ids in snapshot order (for ALG1 trailer)
    for _ in 0..count {
        let rcv_id = r.bytes()?;
        let snd_id = r.bytes()?;
        let rcv_auth_raw: [u8; 32] = r.take(32)?.try_into().ok()?;
        let snd_auth = match r.take(1)?[0] {
            1 => Some(r.take(32)?.try_into().ok()?),
            _ => None,
        };
        let rcv_dh_secret: [u8; 32] = r.take(32)?.try_into().ok()?;
        let ntf_id = match r.take(1)?[0] {
            1 => Some(r.bytes()?),
            _ => None,
        };
        let ntf_auth_raw = match r.take(1)?[0] {
            1 => Some(r.take(32)?.try_into().ok()?),
            _ => None,
        };
        let rcv_ntf_dh_secret = match r.take(1)?[0] {
            1 => Some(r.take(32)?.try_into().ok()?),
            _ => None,
        };
        let nmsg = r.u32()? as usize;
        let mut messages = std::collections::VecDeque::new();
        for _ in 0..nmsg {
            let mid = r.bytes()?;
            let body = r.bytes()?;
            messages.push_back(QueuedMessage { msg_id: mid, ts: 0, flags: false, body });
        }
        if let Some(nid) = &ntf_id {
            st.by_ntf.insert(nid.clone(), rcv_id.clone());
        }
        st.by_snd.insert(snd_id.clone(), rcv_id.clone());
        order.push(rcv_id.clone());
        st.by_rcv.insert(
            rcv_id.clone(),
            Queue {
                rcv_id,
                snd_id,
                rcv_auth_raw,
                rcv_auth_x: false, // may be overridden by ALG1 trailer below
                snd_auth,
                snd_auth_x: false, // may be overridden by SNDA trailer below
                rcv_dh_secret,
                messages,
                subscriber: None,
                ntf_id,
                ntf_auth_raw,
                rcv_ntf_dh_secret,
                ntf_subscriber: None,
                queue_mode: None,
                link: None,
            },
        );
    }
    // optional XFTP section (absent in older snapshots)
    if r.pos < buf.len() {
        let n = r.u32()? as usize;
        for _ in 0..n {
            let pid = r.bytes()?;
            let size = u64::from_be_bytes(r.take(8)?.try_into().ok()?);
            let digest = r.bytes()?;
            let sender_raw: [u8; 32] = r.take(32)?.try_into().ok()?;
            let nc = r.u32()? as usize;
            let mut chunks = std::collections::BTreeMap::new();
            for _ in 0..nc {
                let off = u32::from_be_bytes(r.take(4)?.try_into().ok()?);
                let ch = r.bytes()?;
                chunks.insert(off, ch);
            }
            st.xftp.insert(
                pid,
                crate::xftp::XftpPacket { size, digest, sender_raw, chunks },
            );
        }
    }
    // optional ALG1 trailer (absent in older snapshots): per-queue rcv_auth_x flags
    if r.pos + 4 <= buf.len() && &buf[r.pos..r.pos + 4] == b"ALG1" {
        r.pos += 4;
        let n = r.u32()? as usize;
        for i in 0..n {
            let flag = r.take(1)?[0];
            if let Some(rcv_id) = order.get(i) {
                if let Some(q) = st.by_rcv.get_mut(rcv_id) {
                    q.rcv_auth_x = flag == 1;
                }
            }
        }
    }
    // optional SRVID trailer (absent in older snapshots): router identity + ephemeral key
    if r.pos + 5 <= buf.len() && &buf[r.pos..r.pos + 5] == b"SRVID" {
        r.pos += 5;
        let flags = r.take(1)?[0];
        if flags & 1 == 1 {
            let offline_der = r.bytes()?;
            let online_der = r.bytes()?;
            let online_key_pkcs8 = r.bytes()?;
            st.identity = Some(crate::identity::StoredIdentity { offline_der, online_der, online_key_pkcs8 });
        }
        st.eph_secret = r.take(32)?.try_into().ok()?;
        st.eph_pub = r.take(32)?.try_into().ok()?;
    }
    // optional LNK1 trailer (absent in older snapshots): queue link data
    if r.pos + 4 <= buf.len() && &buf[r.pos..r.pos + 4] == b"LNK1" {
        r.pos += 4;
        let n = r.u32()? as usize;
        for _ in 0..n {
            let rcv_id = r.bytes()?;
            let mode = r.take(1)?[0];
            let link_id = r.bytes()?;
            let enc_fixed = r.bytes()?;
            let enc_user = r.bytes()?;
            if let Some(q) = st.by_rcv.get_mut(&rcv_id) {
                q.queue_mode = if mode == 0 { None } else { Some(mode) };
                q.link = Some(crate::server::QueueLink {
                    link_id: link_id.clone(),
                    enc_fixed,
                    enc_user,
                });
                st.by_link.insert(link_id, rcv_id.clone());
            }
        }
    }
    // optional SNDA trailer (absent in older snapshots): per-queue snd_auth_x flags.
    if r.pos + 4 <= buf.len() && &buf[r.pos..r.pos + 4] == b"SNDA" {
        r.pos += 4;
        let n = r.u32()? as usize;
        for i in 0..n {
            let flag = r.take(1)?[0];
            if let Some(rcv_id) = order.get(i) {
                if let Some(q) = st.by_rcv.get_mut(rcv_id) {
                    q.snd_auth_x = flag == 1;
                }
            }
        }
    }
    // optional MSGF1 trailer (absent in older snapshots): per-message ts/flags.
    if r.pos + 5 <= buf.len() && &buf[r.pos..r.pos + 5] == b"MSGF1" {
        r.pos += 5;
        let nqs = r.u32()? as usize;
        for i in 0..nqs {
            let nm = r.u32()? as usize;
            let mut meta: Vec<(Vec<u8>, i64, bool)> = Vec::with_capacity(nm);
            for _ in 0..nm {
                let mid = r.bytes()?;
                let ts = i64::from_be_bytes(r.take(8)?.try_into().ok()?);
                let flags = r.take(1)?[0] != 0;
                meta.push((mid, ts, flags));
            }
            if let Some(rcv_id) = order.get(i) {
                if let Some(q) = st.by_rcv.get_mut(rcv_id) {
                    for (mid, ts, flags) in meta {
                        if let Some(m) = q.messages.iter_mut().find(|m| m.msg_id == mid) {
                            m.ts = ts;
                            m.flags = flags;
                        }
                    }
                }
            }
        }
    }
    Some(st)
}

// --- the versioned store envelope ------------------------------------------------

/// The magic prefix of a versioned store file.
const STORE_MAGIC: &[u8; 8] = b"SMPSTORE";
/// magic (8) + version (4) + payload length (8) + checksum (8)
const STORE_HEADER_LEN: usize = 28;
/// The current store format version.
///
/// v1 — the snapshot payload with no header (the original format).
/// v2 — magic + version + payload length + checksum + the same payload.
pub const CURRENT_STORE_VERSION: u32 = 2;

/// FNV-1a 64 — a non-cryptographic checksum that catches accidental
/// corruption of a plaintext store (keyed stores are already sealed).
fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Wraps a snapshot payload in the versioned store envelope.
fn envelope(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STORE_HEADER_LEN + payload.len());
    out.extend_from_slice(STORE_MAGIC);
    out.extend_from_slice(&CURRENT_STORE_VERSION.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&fnv1a64(payload).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// The version of a store payload and the snapshot bytes inside it.
///
/// A payload without the magic is a legacy (v1) store: the bytes are the
/// snapshot itself. A version newer than this build is refused — loading it
/// would mean writing a format we do not understand.
fn unenvelope(bytes: &[u8]) -> Result<(u32, &[u8]), String> {
    if bytes.len() < STORE_HEADER_LEN || &bytes[..STORE_MAGIC.len()] != STORE_MAGIC {
        return Ok((1, bytes));
    }
    let version = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| "truncated store version".to_string())?,
    );
    if version > CURRENT_STORE_VERSION {
        return Err(format!(
            "store version {version} is newer than the supported version {CURRENT_STORE_VERSION}"
        ));
    }
    let len = u64::from_le_bytes(
        bytes[12..20]
            .try_into()
            .map_err(|_| "truncated store length".to_string())?,
    ) as usize;
    let sum = u64::from_le_bytes(
        bytes[20..28]
            .try_into()
            .map_err(|_| "truncated store checksum".to_string())?,
    );
    let body = &bytes[STORE_HEADER_LEN..];
    if body.len() != len {
        return Err(format!(
            "store length mismatch: the header says {len}, the file carries {}",
            body.len()
        ));
    }
    if fnv1a64(body) != sum {
        return Err("store checksum mismatch — the file is corrupt".to_string());
    }
    Ok((version, body))
}

/// The outcome of a store migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Migration {
    /// The store is already in the current format.
    UpToDate,
    /// The store was upgraded; the previous bytes are kept in `backup`.
    Upgraded {
        from: u32,
        to: u32,
        backup: PathBuf,
    },
}

/// Upgrades a store file to the current format.
///
/// The store is never damaged: the new payload is built and validated before
/// anything on disk is touched, the previous bytes are kept next to the store
/// as `<store>.v{from}.bak`, and the replacement itself is an atomic write.
/// A failed migration therefore leaves the store exactly as it was.
pub fn migrate_store(path: &Path, key: Option<[u8; 32]>) -> std::io::Result<Migration> {
    let raw = fs::read(path)?;
    let payload = match key {
        Some(k) => unseal_with_key(&raw, Some(k)).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the store cannot be decrypted with this key",
            )
        })?,
        None => raw.clone(),
    };
    let (version, body) = unenvelope(&payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if version >= CURRENT_STORE_VERSION {
        return Ok(Migration::UpToDate);
    }
    if parse_snapshot(body).is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the store payload is not a valid snapshot — the store was left untouched",
        ));
    }
    let upgraded = envelope(body);
    let new_raw = match key {
        Some(k) => seal_with_key(upgraded, Some(k)).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, e)
        })?,
        None => upgraded,
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".to_string());
    let backup = path.with_file_name(format!("{name}.v{version}.bak"));
    fs::write(&backup, &raw)?;
    write_atomic(path, &new_raw)?;
    Ok(Migration::Upgraded {
        from: version,
        to: CURRENT_STORE_VERSION,
        backup,
    })
}

/// Writes bytes to `path` atomically: a unique temp file, fsync, rename.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // A unique name per write: two threads of the same process would
    // otherwise share the temp path and interleave their writes.
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".to_string());
    let tmp = path.with_file_name(format!(".{name}.tmp{}-{seq}", std::process::id()));
    {
        let mut oo = fs::OpenOptions::new();
        oo.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            oo.mode(0o600);
        }
        let mut f = oo.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Atomic save: write to `<path>.tmp` then rename.
pub fn save(path: &Path, st: &ServerState) -> std::io::Result<()> {
    save_with_key(path, st, env_key().map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?)
}

/// Atomic save with an explicit key (does not read `SMP_STORE_KEY`).
pub fn save_with_key(path: &Path, st: &ServerState, key: Option<[u8; 32]>) -> std::io::Result<()> {
    let payload = envelope(&snapshot_bytes(st));
    let sealed = seal_with_key(payload, key).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    write_atomic(path, &sealed)
}

pub fn load(path: &Path) -> Option<ServerState> {
    load_with_key(path, env_key().ok().flatten())
}

/// Fail-closed load (audited as P0-2).
///
/// * `Ok(None)` — no store file at `path` (a fresh store).
/// * `Ok(Some(st))` — the store was read and parsed.
/// * `Err(..)` — the file EXISTS but cannot be decrypted or parsed (wrong key,
///   corrupt payload, unsupported version).
///
/// `load()` collapses the last case into `None`, which let the server start with an
/// empty state and then overwrite the real — but unreadable — store on the first
/// mutation. Callers that persist state must use this function instead.
pub fn load_checked(path: &Path) -> Result<Option<ServerState>, String> {
    let key = env_key().map_err(|e| e.to_string())?;
    load_checked_with_key(path, key)
}

/// Fail-closed load with an explicit key (does not read the environment).
///
/// Same contract as [`load_checked`]: `Ok(None)` = no file, `Err` = the file exists
/// but cannot be decrypted/parsed — the caller must refuse to start.
pub fn load_checked_with_key(path: &Path, key: Option<[u8; 32]>) -> Result<Option<ServerState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    match load_with_key(path, key) {
        Some(st) => Ok(Some(st)),
        None => Err(format!(
            "store at {} exists but cannot be loaded (wrong key, corrupt file, \
             unsupported version or parse error) — refusing to start and overwrite it",
            path.display()
        )),
    }
}

/// Serialize + seal a state for persistence. Call while holding the state lock.
pub fn seal_state(st: &ServerState, key: Option<[u8; 32]>) -> Result<Vec<u8>, String> {
    seal_with_key(envelope(&snapshot_bytes(st)), key)
}

/// Write already-sealed store bytes atomically. Call WITHOUT holding the state lock:
/// the fsync here must not block every other connection (audited as P0-3).
pub fn write_store_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic(path, bytes)
}

/// Load with an explicit key (does not read `SMP_STORE_KEY`).
pub fn load_with_key(path: &Path, key: Option<[u8; 32]>) -> Option<ServerState> {
    let buf = fs::read(path).ok()?;
    let payload = unseal_with_key(&buf, key)?;
    let (_version, body) = unenvelope(&payload).ok()?;
    parse_snapshot(body)
}

/// The format version of a store file, without decrypting it.
///
/// `None` means the file is not a store of this format at all.
pub fn store_version(path: &Path) -> Option<u32> {
    let buf = fs::read(path).ok()?;
    let payload = unseal_with_key(&buf, None)?;
    unenvelope(&payload).ok().map(|(v, _)| v)
}

pub fn default_store_path() -> PathBuf {
    PathBuf::from(std::env::var("SMP_STORE").unwrap_or_else(|_| "smp-queues.bin".to_string()))
}

/// Path of the lock file that guards `path`.
///
/// The lock lives in its own file, NOT in the store file: the store is
/// replaced by rename, which installs a NEW inode — a lock held on the old
/// inode would not protect the new file.
pub fn lock_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".lock");
    path.with_file_name(name)
}

/// Exclusive advisory lock over a store file.
///
/// The store is a whole-file snapshot, so a writer that read the state before
/// another writer saved will silently drop the other writer's queues. Holding
/// this lock across the load-mutate-save cycle closes that window.
///
/// The lock is released when the guard is dropped (or the process exits).
pub struct StoreLock {
    file: fs::File,
    path: PathBuf,
}

impl StoreLock {
    /// The lock file behind this lock.
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        // the fs2 trait method, not std's inherent File::unlock (Rust 1.89+;
        // the crate's MSRV is 1.87)
        let _ = FileExt::unlock(&self.file);
    }
}

fn open_lock_file(path: &Path) -> std::io::Result<fs::File> {
    let lp = lock_path(path);
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(lp)
}

/// Take the exclusive store lock, waiting for a concurrent holder.
///
/// Use this around a load-mutate-save cycle; see [`update_store`].
pub fn lock_store(path: &Path) -> std::io::Result<StoreLock> {
    let file = open_lock_file(path)?;
    file.lock_exclusive()?;
    Ok(StoreLock {
        file,
        path: lock_path(path),
    })
}

/// Take the exclusive store lock without waiting.
///
/// `Ok(None)` means another process holds it — the caller decides whether that
/// is an error (a second relay on the same store) or a normal condition.
/// Is the error from try_lock_* just "another process holds the lock"?
/// Unix reports WouldBlock (flock/fcntl) and some platforms PermissionDenied;
/// Windows' LockFileEx reports ERROR_LOCK_VIOLATION (33) as ErrorKind::Uncategorized.
fn is_lock_contended(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::WouldBlock
        || e.kind() == std::io::ErrorKind::PermissionDenied
        || e.raw_os_error() == Some(33) // ERROR_LOCK_VIOLATION (Windows)
}

pub fn try_lock_store(path: &Path) -> std::io::Result<Option<StoreLock>> {
    let file = open_lock_file(path)?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(Some(StoreLock {
            file,
            path: lock_path(path),
        })),
        Err(e) if is_lock_contended(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Atomic read-modify-write of the store, safe across processes.
///
/// The lock is held while the state is loaded, while `f` mutates it and while
/// the result is written, so a concurrent writer cannot lose its update (and
/// cannot interleave with ours).
///
/// `f` receives the current state; a missing store is an empty state.
pub fn update_store<F>(path: &Path, key: Option<[u8; 32]>, f: F) -> std::io::Result<()>
where
    F: FnOnce(&mut ServerState),
{
    let _lock = lock_store(path)?;
    // U-06/H5 (audit #3): fail-closed — an existing but undecryptable store is an
    // ERROR, never a silent reset to default (the old unwrap_or_default() overwrote
    // the real store on the first mutation, exactly the P0-2 pattern).
    let mut st = load_checked_with_key(path, key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        .unwrap_or_default();
    f(&mut st);
    save_with_key(path, &st, key)
}

/// Operational backup: copy a live store to `dst` under the store lock.
///
/// Fails with `WouldBlock` if another process (e.g. a running `smp-server`)
/// holds the lock, unless `allow_locked` is set (then the copy may tear —
/// only for forensic capture, never for a restorable backup).
/// Returns the number of bytes written. `dst` is created 0600.
pub fn backup_store(src: &Path, dst: &Path, allow_locked: bool) -> std::io::Result<u64> {
    let _lock = if allow_locked {
        None
    } else {
        match try_lock_store(src)? {
            Some(l) => Some(l),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    format!(
                        "store {} is locked by a running server (or another process); \
                         stop it first, or pass --unsafe-without-lock to copy anyway",
                        src.display()
                    ),
                ))
            }
        }
    };
    let bytes = std::fs::read(src)?;
    write_store_bytes(dst, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o600));
    }
    Ok(bytes.len() as u64)
}

/// Restore a backup into `dst`.
///
/// The candidate is fully decrypted and parsed BEFORE `dst` is touched — a
/// corrupt or wrong-key backup never clobbers a good store. Refuses to
/// overwrite an existing `dst` unless `force`. `dst` is created 0600.
pub fn restore_store(src: &Path, dst: &Path, key: Option<[u8; 32]>, force: bool) -> Result<(), String> {
    if dst.exists() && !force {
        return Err(format!("{} exists (use --force to overwrite)", dst.display()));
    }
    // Fail-closed validation: must decrypt (when keyed) and parse as a store of this build.
    load_with_key(src, key)
        .ok_or_else(|| "source is not a valid store for this key/build".to_string())?;
    let bytes = std::fs::read(src).map_err(|e| e.to_string())?;
    write_store_bytes(dst, &bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}
