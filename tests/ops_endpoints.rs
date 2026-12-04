//! Ops surface tests: `/healthz` + `/metrics` HTTP endpoint and store backup/restore.
//! These back the commercial-deployment story (monitoring + disaster recovery).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;

use smp_rs::server::Engine;
use smp_rs::store;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("smp-ops-test-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let code: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (code, body)
}

#[test]
fn healthz_and_metrics_respond() {
    // engine only needed to own an Arc<Metrics>/Arc<AtomicUsize> pair for the ops listener
    let ops_src = Engine::bind_plain_with_strict("127.0.0.1:0", false).unwrap();
    let ops_addr = ops_src.spawn_ops_listener("127.0.0.1:0").unwrap();

    let (code, body) = http_get(ops_addr, "/healthz");
    assert_eq!(code, 200);
    assert_eq!(body.trim(), "ok");

    let (code, body) = http_get(ops_addr, "/metrics");
    assert_eq!(code, 200);
    assert!(body.contains("smp_conns_active"), "metrics body: {body}");
    assert!(body.contains("smp_conns_accepted_total"));
    assert!(body.contains("smp_uptime_seconds"));

    let (code, _) = http_get(ops_addr, "/definitely-not-a-route");
    assert_eq!(code, 404);
}

#[test]
fn backup_restore_roundtrip_and_guards() {
    let dir = tmpdir("backup");
    let store_path = dir.join("queues.bin");
    let key = [7u8; 32];

    // create a valid, sealed store
    store::update_store(&store_path, Some(key), |_st| {}).unwrap();
    let before = std::fs::metadata(&store_path).unwrap().len();
    assert!(before > 0);

    // backup while nobody holds the lock
    let backup = dir.join("backup.bin");
    let n = store::backup_store(&store_path, &backup, false).unwrap();
    assert_eq!(n as u64, before);

    // restore into a fresh path works and round-trips bytes
    let restored = dir.join("restored.bin");
    store::restore_store(&backup, &restored, Some(key), false).unwrap();
    assert_eq!(std::fs::read(&restored).unwrap(), std::fs::read(&store_path).unwrap());

    // restore refuses to overwrite without force
    let err = store::restore_store(&backup, &restored, Some(key), false).unwrap_err();
    assert!(err.contains("--force"), "unexpected: {err}");
    // ... and succeeds with it
    store::restore_store(&backup, &restored, Some(key), true).unwrap();

    // corrupt backup is rejected BEFORE touching the destination
    let bad = dir.join("corrupt.bin");
    std::fs::write(&bad, b"definitely not a sealed store").unwrap();
    let victim = dir.join("victim.bin");
    std::fs::write(&victim, b"precious").unwrap();
    assert!(store::restore_store(&bad, &victim, Some(key), true).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");

    // wrong key is rejected, victim untouched
    assert!(store::restore_store(&backup, &victim, Some([9u8; 32]), true).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");

    // backup refused while the store is locked
    let _lock = store::lock_store(&store_path).unwrap();
    assert!(store::backup_store(&store_path, &dir.join("x.bin"), false).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
