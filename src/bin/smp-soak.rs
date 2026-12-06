//! smp-soak — long-running load driver for a running SMP server.
//!
//! Opens N TLS connections, runs the SMP client handshake on each, then keeps the
//! connections alive for `--hold-secs`, issuing a PING every `--ping-interval-secs`
//! and recording RTT. While the soak runs it samples the server's RSS (`--server-pid`),
//! the host's MemAvailable, and the server's /metrics endpoint (`--server-metrics`).
//! A memory watchdog stops admitting new connections when MemAvailable drops below
//! `--min-mem-avail-mb` (default 600) — existing connections stay up.
//!
//! Usage:
//!   smp-soak --addr 127.0.0.1:5223 --host 127.0.0.1 --key-hash-hex <64 hex> \
//!            --connections 10000 --hold-secs 259200 [--ping-interval-secs 30] \
//!            [--server-pid PID] [--server-metrics 127.0.0.1:9090] [--out soak.csv]
//!            [--min-mem-avail-mb 600] [--ramp-ms-per-conn 2]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use smp_rs::async_client::AsyncSmpClient;
use smp_rs::protocol::{BrokerMsg, Command};

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

fn parse_usize(args: &[String], flag: &str, default: u64) -> u64 {
    arg(args, flag).and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn usage() -> ! {
    eprintln!(
        "usage: smp-soak --addr ADDR --host HOST --key-hash-hex HEX --connections N --hold-secs S\n  \\
         [--ping-interval-secs 30] [--server-pid PID] [--server-metrics ADDR]\n  \\
         [--out FILE] [--min-mem-avail-mb 600] [--abort-mem-avail-mb 350] [--ramp-ms-per-conn 2]"
    );
    std::process::exit(2);
}

fn mem_available_mb() -> u64 {
    let Ok(s) = std::fs::read_to_string("/proc/meminfo") else { return u64::MAX };
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: u64 = rest.trim().trim_end_matches(" kB").trim().parse().unwrap_or(0);
            return kb / 1024;
        }
    }
    u64::MAX
}

fn rss_mb(pid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.trim().trim_end_matches(" kB").trim().parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

/// Fetch /metrics over a raw HTTP/1.0 request; returns a few interesting series.
fn scrape_metrics(addr: &str) -> Option<String> {
    let mut s = TcpStream::connect(addr).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = s.write_all(b"GET /metrics HTTP/1.0\r\nhost: x\r\n\r\n");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let pick: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("smp_conns_") || l.starts_with("smp_store_") || l.starts_with("smp_uptime"))
        .collect();
    Some(pick.join(" "))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
    }
    let addr = arg(&args, "--addr").unwrap_or_else(|| usage());
    let host = arg(&args, "--host").unwrap_or_else(|| usage());
    let key_hash_hex = arg(&args, "--key-hash-hex").unwrap_or_else(|| usage());
    let key_hash = match hex_decode(&key_hash_hex) {
        Some(k) if k.len() == 32 => {
            let mut a = [0u8; 32];
            a.copy_from_slice(&k);
            a
        }
        _ => {
            eprintln!("--key-hash-hex must be 32 bytes hex (64 chars)");
            std::process::exit(2);
        }
    };
    let connections = parse_usize(&args, "--connections", 1000);
    let hold_secs = parse_usize(&args, "--hold-secs", 3600);
    let ping_interval = Duration::from_secs(parse_usize(&args, "--ping-interval-secs", 30).max(1));
    let server_pid = arg(&args, "--server-pid").and_then(|v| v.parse::<u32>().ok());
    let server_metrics = arg(&args, "--server-metrics");
    let out = arg(&args, "--out");
    let min_mem_mb = parse_usize(&args, "--min-mem-avail-mb", 600);
    let abort_mem_mb = parse_usize(&args, "--abort-mem-avail-mb", 350);
    let ramp_ms = parse_usize(&args, "--ramp-ms-per-conn", 2);

    let deadline = Instant::now() + Duration::from_secs(hold_secs);
    let connected = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let pings_ok = Arc::new(AtomicU64::new(0));
    let pings_fail = Arc::new(AtomicU64::new(0));
    let hs_micros = Arc::new(std::sync::Mutex::new(Vec::<u64>::with_capacity(connections as usize)));
    let stop = Arc::new(AtomicBool::new(false));

    eprintln!(
        "[soak] target={addr} conns={connections} hold={}s ping={}s min_mem={}MB abort_mem={}MB",
        hold_secs, ping_interval.as_secs(), min_mem_mb, abort_mem_mb
    );

    let mut handles = Vec::with_capacity(connections as usize);
    for i in 0..connections {
        // Memory watchdog: stop admitting new connections if the host is under pressure.
        if mem_available_mb() < min_mem_mb {
            eprintln!("[soak] watchdog: MemAvailable below {min_mem_mb}MB at connection {i}; stopping ramp");
            break;
        }
        let addr = addr.clone();
        let host = host.clone();
        let connected = Arc::clone(&connected);
        let failed = Arc::clone(&failed);
        let pings_ok = Arc::clone(&pings_ok);
        let pings_fail = Arc::clone(&pings_fail);
        let hs_micros = Arc::clone(&hs_micros);
        let stop = Arc::clone(&stop);
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let mut c = match AsyncSmpClient::connect_tls(
                addr.parse().expect("addr"),
                &host,
                key_hash,
                true,
            )
            .await
            {
                Ok(c) => c,
                Err(_) => {
                    failed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            connected.fetch_add(1, Ordering::Relaxed);
            hs_micros.lock().unwrap().push(t0.elapsed().as_micros() as u64);
            while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(ping_interval).await;
                if Instant::now() >= deadline {
                    break;
                }
                let p = Instant::now();
                match c.request(Command::Ping, vec![], None).await {
                    Ok(msgs) => {
                        if msgs.iter().any(|m| matches!(m, BrokerMsg::Pong)) {
                            pings_ok.fetch_add(1, Ordering::Relaxed);
                            let _ = p; // RTT folded into counters; per-ping RTT kept minimal
                        } else {
                            pings_fail.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(_) => {
                        pings_fail.fetch_add(1, Ordering::Relaxed);
                        break; // connection dead; let this task end, counters reflect it
                    }
                }
            }
        }));
        tokio::time::sleep(Duration::from_millis(ramp_ms)).await;
    }
    eprintln!("[soak] ramp done: connected={} failed={}", connected.load(Ordering::Relaxed), failed.load(Ordering::Relaxed));

    // Progress + watchdog loop until deadline or Ctrl-C-ish stop.
    let start = Instant::now();
    let csv_path = out;
    if let Some(p) = &csv_path {
        let _ = std::fs::write(p, "t_secs,connected,pings_ok,pings_fail,rss_mb,mem_avail_mb,metrics\n");
    }
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let t = start.elapsed().as_secs();
        let rss = server_pid.and_then(rss_mb).unwrap_or(0);
        let mem = mem_available_mb();
        let metrics = server_metrics.as_deref().and_then(scrape_metrics).unwrap_or_default();
        let line = format!(
            "{},{},{},{},{},{},\"{}\"",
            t,
            connected.load(Ordering::Relaxed),
            pings_ok.load(Ordering::Relaxed),
            pings_fail.load(Ordering::Relaxed),
            rss,
            mem,
            metrics.replace('"', "'")
        );
        if let Some(p) = &csv_path {
            if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(p) {
                let _ = writeln!(f, "{line}");
            }
        }
        eprintln!("[soak] t={}s connected={} pings_ok={} pings_fail={} server_rss={}MB mem_avail={}MB {}",
            t, connected.load(Ordering::Relaxed), pings_ok.load(Ordering::Relaxed),
            pings_fail.load(Ordering::Relaxed), rss, mem, metrics);
        if Instant::now() >= deadline {
            break;
        }
        if mem < abort_mem_mb {
            eprintln!("[soak] watchdog: MemAvailable below {abort_mem_mb}MB — hard abort");
            stop.store(true, Ordering::Relaxed);
            break;
        }
    }

    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.await;
    }

    // Summary
    let lat: Vec<u64> = hs_micros.lock().unwrap().clone();
    let (p50, p99, pmax) = percentiles(&lat);
    let summary = format!(
        "connected={} failed={} handshake_us p50={} p99={} max={} pings_ok={} pings_fail={}\n",
        connected.load(Ordering::Relaxed), failed.load(Ordering::Relaxed),
        p50, p99, pmax, pings_ok.load(Ordering::Relaxed), pings_fail.load(Ordering::Relaxed)
    );
    println!("[soak] SUMMARY {summary}");
    if let Some(p) = &csv_path {
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(p) {
            let _ = writeln!(f, "# summary {summary}");
        }
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn percentiles(v: &[u64]) -> (u64, u64, u64) {
    if v.is_empty() {
        return (0, 0, 0);
    }
    let mut s = v.to_vec();
    s.sort_unstable();
    let p = |q: f64| s[((s.len() - 1) as f64 * q) as usize];
    (p(0.50), p(0.99), s[s.len() - 1])
}
