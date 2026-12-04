//! Connect, TLS-handshake, send NOTHING, wait for an unsolicited block (30s TCP timeout).
use std::io::Read;
use std::net::SocketAddr;

fn b64url_dec(s: &str) -> Vec<u8> {
    let mut tbl = [0xffu8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".iter().enumerate() { tbl[*c as usize] = i as u8; }
    let mut out = Vec::new(); let mut acc = 0u32; let mut nbits = 0;
    for c in s.bytes() { let v = tbl[c as usize]; if v == 0xff { if c == b'=' { break; } panic!() } acc = (acc << 6) | v as u32; nbits += 6; if nbits >= 8 { nbits -= 8; out.push((acc >> nbits) as u8); } }
    out
}

fn main() {
    let kh: [u8; 32] = b64url_dec("GbJOBCvGc__rS9DZVQYTz0FH84LRPDygo1S8bPJzLMg=").try_into().unwrap();
    let addr: SocketAddr = "127.0.0.1:5223".parse().unwrap();
    let (mut conn, _binding) = smp_rs::transport::connect_tls_sni_bound(addr, "127.0.0.1", kh, false).expect("tls");
    let mut buf = vec![0u8; 16384];
    match conn.read_exact(&mut buf) {
        Ok(_) => println!("UNEXPECTED BLOCK of {} bytes: {}", buf.len(), buf[..16].iter().map(|b| format!("{b:02x}")).collect::<String>()),
        Err(e) => println!("no block (timeout/EOF): {e}"),
    }
}
