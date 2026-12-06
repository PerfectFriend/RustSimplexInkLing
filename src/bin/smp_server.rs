#![allow(dead_code)]
//! smp-server: the Rust SMP router engine.
//!   smp-server [--bind 127.0.0.1:5223] [--tls <host>] [--store <path>]
//!              [--store-key-file <path>] [--insecure-plain-store] [--metrics <addr>]
//!   smp-server init [--bind 127.0.0.1:5223] [--tls <host>] [--store <path>]
//!              [--store-key-file <path>] [--insecure-plain-store]
//!   smp-server backup  --store <path> --out <file> [--unsafe-without-lock]
//!   smp-server restore --store <path> --from <file> [--force]
//!              [--store-key-file <path>] [--insecure-plain-store]
//!
//! `init` creates (or opens) the store with a router identity and prints the stable
//! smp://<keyHash>@<host>:<port> address — P0-4: the keyHash survives restarts.
//! Without --tls the engine runs plain TCP. A configured store must be encrypted
//! (SMP_STORE_KEY / SMP_STORE_KEY_FILE / --store-key-file) unless --insecure-plain-store
//! is given explicitly (P1-5).
//! `--metrics 127.0.0.1:9090` serves read-only GET /healthz and GET /metrics
//! (Prometheus text) on that address — bind loopback or a private interface.
//! `backup` copies the store under its file lock (0600); `restore` validates the
//! backup (decrypt + parse) BEFORE touching the target and refuses to overwrite
//! without --force.

use std::path::PathBuf;
use std::process::exit;

use smp_rs::protocol::SMP_VERSION;
use smp_rs::server::{Engine, StoreOpts};
use smp_rs::store::StoreKey;

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

fn store_opts(args: &[String]) -> Result<StoreOpts, String> {
    let mut opts = StoreOpts::from_env()?;
    if let Some(kf) = arg(args, "--store-key-file") {
        let s = std::fs::read_to_string(kf.trim())
            .map_err(|e| format!("cannot read --store-key-file {kf}: {e}"))?;
        opts.key = Some(StoreKey::from_hex(&s)?);
    }
    if args.iter().any(|a| a == "--insecure-plain-store") {
        opts.key = None;
        opts.allow_plain_store = true;
    }
    Ok(opts)
}

/// Resolve the store key exactly the way `store_opts` does, but returning raw bytes
/// for direct calls into `store::*`. `None` = plain store (explicit opt-in).
fn key_bytes_from_flags(args: &[String]) -> Result<Option<[u8; 32]>, String> {
    if args.iter().any(|a| a == "--insecure-plain-store") {
        return Ok(None);
    }
    if let Some(kf) = arg(args, "--store-key-file") {
        let s = std::fs::read_to_string(&kf).map_err(|e| format!("cannot read --store-key-file {kf}: {e}"))?;
        return Ok(Some(*smp_rs::store::StoreKey::from_hex(&s)?.as_bytes()));
    }
    match smp_rs::store::store_key_from_env()? {
        Some(k) => Ok(Some(*k.as_bytes())),
        None => Err("no store key: set SMP_STORE_KEY(_FILE), pass --store-key-file, or --insecure-plain-store".into()),
    }
}

fn spawn_metrics(e: &smp_rs::server::Engine, args: &[String]) {
    if let Some(maddr) = arg(args, "--metrics") {
        match e.spawn_ops_listener(&maddr) {
            Ok(local) => eprintln!("[smp-server] ops endpoint on http://{local} (/healthz, /metrics)"),
            Err(err) => {
                eprintln!("[smp-server] metrics bind failed: {err}");
                exit(1);
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    const USAGE: &str = "smp-server — Rust SMP router engine\n\
        usage:\n\
        \x20 smp-server                          serve (plain TCP on 127.0.0.1:5223)\n\
        \x20 smp-server --tls <host>             serve with TLS 1.3 (ALPN smp/1, self-signed for <host>)\n\
        \x20 smp-server init [--tls <host>]      create/open store, print stable smp://<keyHash>@<host>:<port>\n\
        \x20 smp-server backup  --store <p> --out <f> [--unsafe-without-lock]\n\
        \x20 smp-server restore --store <p> --from <f> [--force] [--store-key-file <f>]\n\
        options:\n\
        \x20 --bind <addr>            listen address (default 127.0.0.1:5223)\n\
        \x20 --tls <host>             enable TLS 1.3 with embedded self-signed cert for <host>\n\
        \x20 --store <path>           encrypted store file (default: per-OS data dir)\n\
        \x20 --store-key-file <path>  read store key from file (or SMP_STORE_KEY / SMP_STORE_KEY_FILE)\n\
        \x20 --insecure-plain-store   explicitly allow plaintext store (NOT for real deployments)\n\
        \x20 --metrics <addr>         ops endpoint: GET /healthz, GET /metrics (bind loopback/private)\n\
        \x20 --max-conns <n>          global connection cap (default 1024)\n\
        \x20 --max-conns-per-ip <n>   per-source-IP cap (default 64; loopback testing raises this)\n\
";
    const KNOWN: [&str; 12] = [
        "--bind", "--tls", "--store", "--store-key-file", "--insecure-plain-store",
        "--metrics", "--out", "--from", "--force", "--unsafe-without-lock",
        "--max-conns", "--max-conns-per-ip",
    ];
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return;
    }
    for a in &args {
        if a.starts_with('-') && !KNOWN.contains(&a.as_str()) {
            eprintln!("unknown option: {a}\n{USAGE}");
            exit(2);
        }
    }

    let bind = arg(&args, "--bind").unwrap_or_else(|| "127.0.0.1:5223".into());
    let store = arg(&args, "--store").map(PathBuf::from);
    let max_conns = arg(&args, "--max-conns").map(|v| {
        v.parse::<usize>().ok().filter(|n| *n >= 1).unwrap_or_else(|| {
            eprintln!("--max-conns must be a positive integer, got '{v}'");
            exit(2);
        })
    });
    let max_conns_per_ip = arg(&args, "--max-conns-per-ip").map(|v| {
        v.parse::<usize>().ok().filter(|n| *n >= 1).unwrap_or_else(|| {
            eprintln!("--max-conns-per-ip must be a positive integer, got '{v}'");
            exit(2);
        })
    });
    fn apply_conn_caps(engine: &mut smp_rs::server::Engine, a: Option<usize>, b: Option<usize>) {
        if let Some(n) = a {
            engine.max_conns = n;
        }
        if let Some(n) = b {
            engine.max_conns_per_ip = n;
        }
    }

    // --- operational subcommands (no engine) ---
    match args.first().map(String::as_str) {
        Some("backup") => {
            let store = store.unwrap_or_else(smp_rs::store::default_store_path);
            let out = match arg(&args, "--out") {
                Some(o) => PathBuf::from(o),
                None => {
                    eprintln!("usage: smp-server backup --store <path> --out <file> [--unsafe-without-lock]");
                    exit(2);
                }
            };
            match smp_rs::store::backup_store(
                &store,
                &out,
                args.iter().any(|a| a == "--unsafe-without-lock"),
            ) {
                Ok(n) => {
                    use sha2::{Digest, Sha256};
                    let bytes = std::fs::read(&out).unwrap_or_default();
                    println!(
                        "backed up {} -> {} ({} bytes, sha256 {})",
                        store.display(),
                        out.display(),
                        n,
                        hex::encode(Sha256::digest(&bytes))
                    );
                    exit(0);
                }
                Err(e) => {
                    eprintln!("[smp-server] backup failed: {e}");
                    exit(1);
                }
            }
        }
        Some("restore") => {
            let store = store.unwrap_or_else(smp_rs::store::default_store_path);
            let from = match arg(&args, "--from") {
                Some(f) => PathBuf::from(f),
                None => {
                    eprintln!("usage: smp-server restore --store <path> --from <file> [--force] [--store-key-file <path>] [--insecure-plain-store]");
                    exit(2);
                }
            };
            let key = if args.iter().any(|a| a == "--insecure-plain-store") {
                None
            } else {
                match key_bytes_from_flags(&args) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("[smp-server] {e}");
                        exit(2);
                    }
                }
            };
            match smp_rs::store::restore_store(&from, &store, key, args.iter().any(|a| a == "--force")) {
                Ok(()) => {
                    println!("restored {} -> {}", from.display(), store.display());
                    exit(0);
                }
                Err(e) => {
                    eprintln!("[smp-server] restore failed: {e}");
                    exit(1);
                }
            }
        }
        _ => {}
    }

    let opts = match store_opts(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[smp-server] {e}");
            exit(2);
        }
    };

    // `init`: create/open the store + router identity, print the stable address, exit.
    if args.first().map(|a| a == "init").unwrap_or(false) {
        let host = arg(&args, "--tls").unwrap_or_else(|| "localhost".into());
        let store = store.unwrap_or_else(smp_rs::store::default_store_path);
        match smp_rs::server::init_router_store(&bind, &host, &store, opts) {
            Ok(addr) => println!("{addr}"),
            Err(e) => {
                eprintln!("[smp-server] init error: {e}");
                exit(1);
            }
        }
        return;
    }

    // Single-instance guard: the store is a whole-file snapshot, so two
    // relays on one store would overwrite each other's queues. The lock is
    // held for the lifetime of the process.
    let _store_lock = match &store {
        Some(p) => match smp_rs::store::try_lock_store(p) {
            Ok(Some(l)) => Some(l),
            Ok(None) => {
                eprintln!("[smp-server] store {} is locked by another process", p.display());
                exit(1);
            }
            Err(e) => {
                eprintln!("[smp-server] cannot lock store {}: {e}", p.display());
                exit(1);
            }
        },
        None => None,
    };
    match arg(&args, "--tls") {
        Some(host) => match Engine::bind_tls_store_opts(&bind, &host, store, opts) {
            Ok(mut e) => {
                apply_conn_caps(&mut e, max_conns, max_conns_per_ip);
                eprintln!("[smp-server] TLS 1.3 listening on {bind} (SMP v{SMP_VERSION}, ALPN smp/1)");
                spawn_metrics(&e, &args);
                eprintln!("[smp-server] router address: {}", e.address().unwrap_or_default());
                if let Err(err) = e.serve() {
                    eprintln!("server error: {err}");
                    exit(1);
                }
            }
            Err(e) => {
                eprintln!("bind_tls error: {e}");
                exit(1);
            }
        },
        None => match Engine::bind_plain_store_opts(&bind, store, opts) {
            Ok(mut e) => {
                apply_conn_caps(&mut e, max_conns, max_conns_per_ip);
                eprintln!("[smp-server] plain TCP listening on {bind} (SMP v{SMP_VERSION})");
                spawn_metrics(&e, &args);
                if let Err(err) = e.serve() {
                    eprintln!("server error: {err}");
                    exit(1);
                }
            }
            Err(e) => {
                eprintln!("bind error: {e}");
                exit(1);
            }
        },
    }
}
