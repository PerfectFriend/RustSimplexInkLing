//! ntf-server: reference NTF (notifications) server.
//!   ntf-server [--bind 127.0.0.1:5229] [--metrics 127.0.0.1:9091]
//!
//! Speaks the SimpleX NTF wire protocol (NTF v1/v2 client handshake:
//! TNEW/SNEW registration, IDTKN/IDSUB answers) against the implementation in
//! `smp_rs::ntf_server`. This is the server the `ntf-probe`/`ntf-client`
//! binaries and the `tests/ntf_*` suites exercise end-to-end.
//!
//! Scope and honest limitations:
//! - **Plain TCP only.** There is no TLS listener in this binary. Put it on a
//!   trusted network/loopback, or terminate TLS in a proxy in front of it.
//! - **In-memory state.** Registered tokens and subscriptions are lost on
//!   restart; clients are expected to re-register (the stock protocol
//!   re-registers on reconnect). Quotas are enforced (`--max-tokens`,
//!   `--max-subscriptions`); persistence is not implemented.
//! - Not a drop-in replacement for the public NTF fleet (which will not
//!   issue tokens to arbitrary third parties).
//!
//! `--metrics ADDR` exposes a read-only ops endpoint on ADDR:
//!   GET /healthz  -> 200 "ok\n"
//!   GET /metrics  -> Prometheus text format
//! Bind it to loopback or a private interface.
//!
//! Shutdown: SIGINT/SIGTERM -> stop accepting, drain, exit 0.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use smp_rs::ntf_server::{spawn_engine, NtfEngine, NtfState};

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

/// Parse an optional numeric flag; exits(2) on garbage or zero, quietly accepts absence.
fn checked_usize_arg(args: &[String], flag: &str) -> Option<usize> {
    match arg(args, flag) {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n >= 1 => Some(n),
            _ => {
                eprintln!("[ntf-server] {flag} must be a positive integer, got '{v}'");
                std::process::exit(2);
            }
        },
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: ntf-server [--bind ADDR] [--metrics ADDR] [--max-tokens N] [--max-subscriptions N]\n  \\
         --bind ADDR            plain-TCP listen address (default 127.0.0.1:5229)\n  \\
         --metrics ADDR         ops endpoint for /healthz and /metrics\n  \\
         --max-tokens N         cap on registered tokens (default 10000)\n  \\
         --max-subscriptions N  cap on registered subscriptions (default 100000)\n"
    );
    std::process::exit(2);
}

fn serve_metrics(
    addr: &str,
    state: Arc<std::sync::Mutex<NtfState>>,
    shutdown: Arc<AtomicBool>,
    started: Instant,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(false)?;
    let local = listener.local_addr()?;
    {
        eprintln!("[ntf-server] ops endpoint on http://{local} (/healthz, /metrics)");
    }
    for stream in listener.incoming() {
        if shutdown.load(Ordering::Relaxed) {
            return Ok(());
        }
        let Ok(mut s) = stream else { continue };
        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut buf = [0u8; 2048];
        let mut n = 0usize;
        while n < buf.len() {
            match s.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => {
                    n += k;
                    if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let req = String::from_utf8_lossy(&buf[..n]);
        let path = req.split_whitespace().nth(1).unwrap_or("/");
        let (code, body) = match path {
            "/healthz" => (200, "ok\n".to_string()),
            "/metrics" => {
                let (tokens, subs, max_t, max_s, quota_rejections) = match state.lock() {
                    Ok(g) => (
                        g.token_count(),
                        g.subscription_count(),
                        g.max_tokens,
                        g.max_subscriptions,
                        g.quota_rejections,
                    ),
                    Err(_) => (0, 0, 0, 0, 0),
                };
                (
                    200,
                    format!(
                        "# HELP ntf_tokens_registered Currently registered notification tokens\n\
                         # TYPE ntf_tokens_registered gauge\n\
                         ntf_tokens_registered {tokens}\n\
                         # HELP ntf_tokens_max Configured token cap\n\
                         # TYPE ntf_tokens_max gauge\n\
                         ntf_tokens_max {max_t}\n\
                         # HELP ntf_subscriptions_registered Currently registered subscriptions\n\
                         # TYPE ntf_subscriptions_registered gauge\n\
                         ntf_subscriptions_registered {subs}\n\
                         # HELP ntf_subscriptions_max Configured subscription cap\n\
                         # TYPE ntf_subscriptions_max gauge\n\
                         ntf_subscriptions_max {max_s}\n\
                         # HELP ntf_quota_rejections_total Registrations rejected by quota\n\
                         # TYPE ntf_quota_rejections_total counter\n\
                         ntf_quota_rejections_total {quota_rejections}\n\
                         # HELP ntf_uptime_seconds Uptime in seconds\n\
                         # TYPE ntf_uptime_seconds gauge\n\
                         ntf_uptime_seconds {}\n",
                        started.elapsed().as_secs()
                    ),
                )
            }
            _ => (404, "not found\n".to_string()),
        };
        let reason = if code == 200 { "OK" } else { "Not Found" };
        let resp = format!(
            "HTTP/1.1 {code} {reason}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(resp.as_bytes());
        let _ = s.flush();
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
    }
    let bind = arg(&args, "--bind").unwrap_or_else(|| "127.0.0.1:5229".to_string());
    let metrics = arg(&args, "--metrics");
    let max_tokens = checked_usize_arg(&args, "--max-tokens");
    let max_subscriptions = checked_usize_arg(&args, "--max-subscriptions");

    let engine = match NtfEngine::bind_plain(&bind) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[ntf-server] bind {bind}: {e}");
            std::process::exit(1);
        }
    };
    {
        match engine.state.lock() {
            Ok(mut st) => {
                if let Some(m) = max_tokens {
                    st.max_tokens = m;
                }
                if let Some(m) = max_subscriptions {
                    st.max_subscriptions = m;
                }
            }
            Err(e) => {
                eprintln!("[ntf-server] state lock poisoned: {e}");
                std::process::exit(1);
            }
        }
    }
    let started = Instant::now();
    let (addr, state, shutdown, handle) = spawn_engine(engine);
    eprintln!("[ntf-server] listening on {addr} (plain TCP, in-memory state)");

    if let Some(maddr) = metrics {
        let s2 = Arc::clone(&shutdown);
        let st = Arc::clone(&state);
        std::thread::spawn(move || {
            if let Err(e) = serve_metrics(&maddr, st, s2, started) {
                eprintln!("[ntf-server] metrics listener failed: {e}");
            }
        });
    }

    // Graceful shutdown on SIGINT/SIGTERM: flip the flag; the engine's accept
    // loop wakes via its self-connecting watcher and returns.
    #[cfg(unix)]
    {
        let flag = Arc::clone(&shutdown);
        let mut signals = match signal_hook::iterator::Signals::new([
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
        ]) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[ntf-server] signal setup failed: {e}");
                std::process::exit(1);
            }
        };
        std::thread::spawn(move || {
            if signals.forever().next().is_some() {
                flag.store(true, Ordering::SeqCst);
            }
        });
    }
    #[cfg(not(unix))]
    {
        // signal-hook's iterator API is unix-only; register the flag directly
        // (Ctrl+C). Failure is non-fatal: the server runs, just without
        // graceful shutdown on Ctrl+C.
        let flag = Arc::clone(&shutdown);
        if let Err(e) = signal_hook::flag::register(signal_hook::consts::SIGINT, flag) {
            eprintln!("[ntf-server] SIGINT handler unavailable: {e}");
        }
    }

    if let Err(e) = handle.join() {
        eprintln!("[ntf-server] engine thread panicked: {e:?}");
        std::process::exit(1);
    }
    eprintln!("[ntf-server] stopped");
}
