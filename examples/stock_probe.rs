//! Live interoperability probe against a STOCK simplexchat/smp-server.
//!
//! Usage: stock_probe <addr> <pin-hex> [sni|nosni]
//!   addr      e.g. 127.0.0.1:5223
//!   pin-hex   SHA-256 of the server's CA certificate DER (the SMP link key hash)
//!
//! Performs: TLS 1.3 handshake with pinned CA verification -> SMP handshake
//! (stock hello parse, sessionId == client TLS Finished check) -> NEW queue ->
//! PING -> SUB -> (second connection) SEND -> MSG -> ACK -> DEL.

use std::io::Write;
use std::net::SocketAddr;

use smp_rs::client::Client;
use smp_rs::crypto::*;
use smp_rs::protocol::*;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let addr: SocketAddr = args[1].parse().expect("addr");
    let pin_hex = args[2].trim();
    assert_eq!(pin_hex.len(), 64, "pin must be 32 bytes hex");
    let mut pin = [0u8; 32];
    for i in 0..32 {
        pin[i] = u8::from_str_radix(&pin_hex[2 * i..2 * i + 2], 16).expect("hex pin");
    }
    let with_sni = args.get(3).map(|s| s.as_str()) != Some("nosni");
    println!("== connecting to {addr} (SNI: {with_sni}) ==");

    let mut rcv = Client::connect_tls_sni(addr, "127.0.0.1", pin, with_sni)
        .expect("TLS+SMP handshake failed");
    println!(
        "handshake OK: negotiated_version={:?} session_id_len={}",
        rcv.negotiated_version,
        rcv.session_id().len()
    );

    // create a queue
    let rcv_auth = ed25519_keypair();
    let rcv_dh = x25519_keypair();
    let resp = rcv
        .request(
            Command::New {
                rcv_auth_key: spki_ed25519(&rcv_auth.verifying.to_bytes()),
                rcv_dh_key: spki_x25519(&rcv_dh.public.to_bytes()),
                basic_auth: None,
                sub_mode: b'S',
                queue_req_data: None,
                ntf_creds: None,
            },
            vec![],
            Some(&rcv_auth),
        )
        .expect("NEW failed");
    let (rcv_id, snd_id) = match &resp[0] {
        BrokerMsg::Ids { rcv_id, snd_id, .. } => {
            println!("queue created: rcv_id={} snd_id={}", hex(rcv_id), hex(snd_id));
            (rcv_id.clone(), snd_id.clone())
        }
        other => panic!("expected IDS, got {other:?}"),
    };

    let p = rcv.request(Command::Ping, vec![], None).expect("PING failed");
    assert!(matches!(p[0], BrokerMsg::Pong), "expected PONG, got {p:?}");
    println!("PING -> PONG ok");

    let s = rcv.request(Command::Sub, rcv_id.clone(), Some(&rcv_auth)).expect("SUB failed");
    assert!(matches!(s[0], BrokerMsg::Sok(_)), "expected SOK, got {s:?}");
    println!("SUB -> SOK ok");

    // second connection: the sender side
    let mut snd = Client::connect_tls_sni(addr, "127.0.0.1", pin, with_sni).expect("sender handshake failed");
    let body = b"hello from rustsmp probe".to_vec();
    let r = snd
        .request(Command::Send { flags: false, body: body.clone() }, snd_id.clone(), None)
        .expect("SEND failed");
    assert!(matches!(r[0], BrokerMsg::Ok), "expected OK, got {r:?}");
    println!("SEND -> OK ok");

    let msgs = rcv.recv_block().expect("recv MSG failed");
    let msg_id = match &msgs[0] {
        BrokerMsg::Msg { msg_id, .. } => msg_id.clone(),
        other => panic!("expected MSG, got {other:?}"),
    };
    println!("received MSG ok");

    let a = rcv.request(Command::Ack(msg_id.clone()), rcv_id.clone(), Some(&rcv_auth)).expect("ACK failed");
    assert!(matches!(a[0], BrokerMsg::Ok));
    println!("ACK -> OK ok");
    let d = rcv.request(Command::Del, rcv_id.clone(), Some(&rcv_auth)).expect("DEL failed");
    // upstream: delQueueAndMsgs returns `ok` to the DEL request; DELD is only pushed to OTHER subscribers
    assert!(matches!(d[0], BrokerMsg::Ok), "expected OK, got {d:?}");
    println!("DEL -> OK ok — full SMP roundtrip against STOCK server succeeded");
    let _ = std::io::stdout().flush();
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
