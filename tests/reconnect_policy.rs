//! R3.1 property test: the reconnect policy (the only explicit state machine in
//! the client) must be total and bounded for arbitrary inputs — no panics, no
//! unbounded sleeps, monotone delays, cap respected, even at u32::MAX attempts.
//! Deterministic xorshift PRNG (same style as tests/wire_roundtrip.rs).

use smp_rs::reconnect::{Endpoint, ReconnectingClient};
use std::net::SocketAddr;
use std::time::Duration;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn ep() -> Endpoint {
    Endpoint {
        addr: SocketAddr::from(([127, 0, 0, 1], 1)),
        host: "localhost".to_string(),
        key_hash: [0u8; 32],
        tls: true,
        with_sni: false,
    }
}

#[test]
fn backoff_is_bounded_and_monotone_for_arbitrary_parameters() {
    let mut rng = Rng(0x9E3779B97F4A7C15);
    for case in 0..20_000 {
        // base: 0..=60_000 ms; max: 0..=120_000 ms (sometimes below base — must still hold)
        let base_ms = rng.next() % 60_001;
        let max_ms = rng.next() % 120_001;
        let attempt = match rng.next() % 4 {
            0 => (rng.next() % 40) as u32,
            1 => (rng.next() % 1_000_000) as u32,
            2 => u32::MAX,
            _ => rng.next() as u32,
        };
        let c = ReconnectingClient::with_backoff(
            ep(),
            Duration::from_millis(base_ms),
            Duration::from_millis(max_ms),
        );
        let got = c.backoff_for(attempt);
        assert!(got <= Duration::from_millis(max_ms),
            "case {case}: attempt {attempt} -> {got:?} exceeds max {max_ms}ms");
        if base_ms == 0 {
            assert_eq!(got, Duration::ZERO, "case {case}: zero base must yield zero delay");
        }
        // monotonicity: attempt+1 >= attempt
        let next = c.backoff_for(attempt.saturating_add(1));
        assert!(next >= got, "case {case}: non-monotone at attempt {attempt}");
    }
}

#[test]
fn backoff_reaches_cap_and_stays_there() {
    let c = ReconnectingClient::with_backoff(
        ep(),
        Duration::from_millis(100),
        Duration::from_secs(8),
    );
    let mut prev = Duration::ZERO;
    for attempt in 0..32u32 {
        let d = c.backoff_for(attempt);
        assert!(d >= prev, "non-monotone at {attempt}");
        prev = d;
    }
    assert_eq!(prev, Duration::from_secs(8), "must saturate at the cap");
    // And u32::MAX must not hang or overflow (loop must exit at the cap).
    let d = c.backoff_for(u32::MAX);
    assert_eq!(d, Duration::from_secs(8));
}

#[test]
fn normal_progression_doubles_until_cap() {
    let c = ReconnectingClient::with_backoff(
        ep(),
        Duration::from_millis(50),
        Duration::from_secs(8),
    );
    assert_eq!(c.backoff_for(0), Duration::from_millis(50));
    assert_eq!(c.backoff_for(1), Duration::from_millis(100));
    assert_eq!(c.backoff_for(2), Duration::from_millis(200));
    assert_eq!(c.backoff_for(3), Duration::from_millis(400));
}
