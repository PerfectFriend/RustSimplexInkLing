//! Probe: print simplexmq-compatible secretbox layout via the library's
//! simplex_secretbox_* helpers (double-HSalsa20 XSalsa20). Compare against
//! any independent implementation byte-for-byte.
use smp_rs::crypto::{simplex_secretbox_open, simplex_secretbox_seal};

fn main() {
    let key = [7u8; 32];
    let nonce = [9u8; 24];
    let pt = b"hello simplex transport layout test";
    let ct = simplex_secretbox_seal(&key, &nonce, pt);
    println!("ct_len={} tag=16 tail_ct_len={}", ct.len(), ct.len() - 16);
    for b in &ct { print!("{:02x}", b); }
    println!();
    let back = simplex_secretbox_open(&key, &nonce, &ct).expect("open");
    assert_eq!(back, pt);
    println!("roundtrip: ok");
}
