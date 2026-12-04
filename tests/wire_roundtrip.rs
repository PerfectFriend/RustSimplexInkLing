//! Property-style round-trip tests for the SMP wire codec: for randomly generated
//! commands/broker messages/pads, decode(encode(x)) == x. Seeded xorshift PRNG (same
//! style as tests/fuzz_parse.rs) — deterministic, no external deps.
//!
//! Generators produce *spec-valid* values (see protocol/simplex-messaging.md):
//!   optBasicAuth / optServiceId = "0" | "1" shortString
//!   optQueueMode                = "0" | "1" ('M'|'C')          — raw single byte
//!   optQueueReqData             = "0" | "1" queueReqData       — structured, no length prefix
//!   optNtfCreds                 = "0" | "1" short(auth) short(dh)

use smp_rs::encoding::{pad, unpad};
use smp_rs::protocol::{encode_broker, encode_command, parse_broker, parse_command, BrokerMsg, Command};

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn rand_bytes(st: &mut u64, len: usize) -> Vec<u8> {
    (0..len).map(|_| xorshift(st) as u8).collect()
}

fn rand_len(st: &mut u64, max: usize) -> usize {
    (xorshift(st) as usize) % (max + 1)
}

/// random byte string of length 1..=max (always non-empty, valid shortString)
fn rb(st: &mut u64, max: usize) -> Vec<u8> {
    let n = rand_len(st, max - 1) + 1;
    rand_bytes(st, n)
}

/// random byte string of length 0..=max
fn rbl(st: &mut u64, max: usize) -> Vec<u8> {
    let n = rand_len(st, max);
    rand_bytes(st, n)
}

fn short_of(b: &[u8]) -> Vec<u8> {
    assert!(b.len() < 256);
    let mut v = vec![b.len() as u8];
    v.extend_from_slice(b);
    v
}

fn large_of(b: &[u8]) -> Vec<u8> {
    assert!(b.len() <= u16::MAX as usize);
    let mut v = (b.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

fn rand_ntf_creds(st: &mut u64) -> Vec<u8> {
    let mut v = short_of(&rand_bytes(st, 32));
    v.extend_from_slice(&short_of(&rand_bytes(st, 32)));
    v
}

fn rand_queue_req_data(st: &mut u64) -> Vec<u8> {
    match xorshift(st) % 4 {
        0 => vec![b'M', b'0'],
        1 => {
            let mut v = vec![b'M', b'1'];
            v.extend_from_slice(&short_of(&rand_bytes(st, 24))); // senderId
            v.extend_from_slice(&large_of(&rbl(st, 64))); // encFixedData
            v.extend_from_slice(&large_of(&rbl(st, 64))); // encUserData
            v
        }
        2 => vec![b'C', b'0'],
        _ => {
            let mut v = vec![b'C', b'1'];
            v.extend_from_slice(&short_of(&rand_bytes(st, 24))); // linkId
            v.extend_from_slice(&short_of(&rand_bytes(st, 24))); // senderId
            v.extend_from_slice(&large_of(&rbl(st, 64))); // encFixedData
            v.extend_from_slice(&large_of(&rbl(st, 64))); // encUserData
            v
        }
    }
}

fn opt<T>(st: &mut u64, f: impl FnOnce(&mut u64) -> T) -> Option<T> {
    if xorshift(st) & 1 == 1 { Some(f(st)) } else { None }
}

fn rand_ascii(st: &mut u64, max: usize) -> String {
    (0..=rand_len(st, max))
        .map(|_| (b'a' + (xorshift(st) % 26) as u8) as char)
        .collect()
}

fn rand_command(st: &mut u64) -> Command {
    match xorshift(st) % 20 {
        0 => Command::New {
            rcv_auth_key: rand_bytes(st, 44),
            rcv_dh_key: rand_bytes(st, 44),
            basic_auth: opt(st, |s| rb(s, 64)),
            sub_mode: if xorshift(st) & 1 == 1 { b'S' } else { b'C' },
            queue_req_data: opt(st, rand_queue_req_data),
            ntf_creds: opt(st, rand_ntf_creds),
        },
        1 => Command::Sub,
        2 => Command::Key(rb(st, 200)),
        3 => Command::Skey(rb(st, 200)),
        4 => Command::Send {
            flags: xorshift(st) & 1 == 1,
            body: rbl(st, 2048),
        },
        5 => Command::Ping,
        6 => Command::Get,
        7 => Command::Ack(rb(st, 64)),
        8 => Command::Off,
        9 => Command::Del,
        10 => Command::Nkey {
            ntf_key: rb(st, 64),
            rcv_ntf_dh_key: rand_bytes(st, 44),
        },
        11 => Command::Nsub,
        12 => Command::Ndel,
        13 => Command::Proxy {
            hosts: {
                let n = 1 + rand_len(st, 2); // 1..=3 hosts (ABNF 1*host)
                (0..n).map(|_| rb(st, 32)).collect()
            },
            port: {
                let n = 2 + rand_len(st, 3);
                rand_bytes(st, n)
            },
            fingerprint: rb(st, 32),
            auth: opt(st, |s| rb(s, 64)),
        },
        14 => Command::Pfwd {
            version: xorshift(st) as u16,
            command_key: rb(st, 64),
            enc: rbl(st, 512),
        },
        15 => Command::Rfwd { enc: rbl(st, 512) },
        16 => Command::Fnew {
            size: xorshift(st),
            digest: rand_bytes(st, 32),
            sender_key: rand_bytes(st, 44),
        },
        17 => Command::Fput {
            packet_id: rb(st, 48),
            offset: xorshift(st) as u32,
            chunk: rb(st, 1024),
        },
        18 => Command::Fget {
            packet_id: rb(st, 48),
            offset: xorshift(st) as u32,
        },
        _ => Command::Fdel { packet_id: rb(st, 48) },
    }
}

fn rand_broker(st: &mut u64) -> BrokerMsg {
    match xorshift(st) % 14 {
        0 => BrokerMsg::Ids {
            rcv_id: rb(st, 24),
            snd_id: rb(st, 24),
            rcv_dh_key: rand_bytes(st, 44),
            queue_mode: opt(st, |s| vec![if xorshift(s) & 1 == 0 { b'M' } else { b'C' }]),
            link_id: opt(st, |s| rb(s, 24)),
            service_id: opt(st, |s| rb(s, 24)),
            ntf_creds: opt(st, rand_ntf_creds),
        },
        1 => BrokerMsg::Sok(opt(st, |s| rb(s, 24))),
        2 => BrokerMsg::Msg {
            msg_id: rb(st, 48),
            body: rbl(st, 256),
        },
        3 => BrokerMsg::Nid {
            ntf_id: rb(st, 24),
            srv_ntf_dh: rand_bytes(st, 44),
        },
        4 => BrokerMsg::Nmsg {
            nonce: rand_bytes(st, 24),
            enc_meta: rb(st, 64),
        },
        5 => BrokerMsg::Pkey {
            session_id: rb(st, 32),
            v_min: xorshift(st) as u16,
            v_max: xorshift(st) as u16,
            cert_key: rb(st, 64),
        },
        6 => BrokerMsg::Pres { enc: rbl(st, 256) },
        7 => BrokerMsg::Rres { enc: rbl(st, 256) },
        8 => BrokerMsg::Fid { packet_id: rb(st, 48) },
        9 => BrokerMsg::Fdata {
            offset: xorshift(st) as u32,
            chunk: rb(st, 512),
        },
        10 => BrokerMsg::Err(rand_ascii(st, 64)),
        11 => BrokerMsg::Ok,
        12 => BrokerMsg::Pong,
        _ => BrokerMsg::End,
    }
}

#[test]
fn command_encode_parse_roundtrip() {
    let mut st = 0x5eed_1234_5678_9abc_u64;
    for i in 0..2000 {
        let cmd = rand_command(&mut st);
        let bytes = match encode_command(&cmd) {
            Ok(b) => b,
            Err(e) => panic!("case {i}: encode failed for {cmd:?}: {e}"),
        };
        let back = parse_command(&bytes)
            .unwrap_or_else(|e| panic!("case {i}: parse failed for {cmd:?}: {e}"));
        assert_eq!(cmd, back, "case {i}: roundtrip mismatch");
    }
}

#[test]
fn broker_encode_parse_roundtrip() {
    let mut st = 0xa5a5_5a5a_1234_dcba_u64;
    for i in 0..2000 {
        let msg = rand_broker(&mut st);
        let bytes = match encode_broker(&msg) {
            Ok(b) => b,
            Err(e) => panic!("case {i}: encode failed for {msg:?}: {e}"),
        };
        let back = parse_broker(&bytes)
            .unwrap_or_else(|e| panic!("case {i}: parse failed for {msg:?}: {e}"));
        assert_eq!(msg, back, "case {i}: roundtrip mismatch");
    }
}

#[test]
fn pad_unpad_roundtrip() {
    let mut st = 0xdead_beef_cafe_f00d_u64;
    for i in 0..500 {
        let body_len = rand_len(&mut st, 1024);
        let body = rand_bytes(&mut st, body_len);
        let total = 1024 + (rand_len(&mut st, 15) + 1) * 8; // >= 1024+16, multiple of 8
        let padded = pad(&body, total).unwrap_or_else(|e| panic!("case {i}: pad failed: {e}"));
        assert_eq!(padded.len(), total);
        let back = unpad(&padded).unwrap_or_else(|e| panic!("case {i}: unpad failed: {e}"));
        assert_eq!(back, body, "case {i}: pad/unpad mismatch");
    }
}
