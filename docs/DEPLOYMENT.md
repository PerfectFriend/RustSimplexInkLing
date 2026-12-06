# Deployment — SMP relay + NTF reference server

Scope: self-hosted deployment of `smp-server` (and optionally `ntf-server`) from this repository.
What this does NOT cover: terminating TLS for web clients (SMP uses its own TLS 1.3 with
pinned self-signed certs — see below), and public-relay policy (this document describes a
relay you own).

## 1. What you get

| Component | Port (default) | Purpose |
|---|---|---|
| `smp-server` | 5223/tcp | SMP relay: client connections, queues, store |
| `smp-server --metrics ADDR` | e.g. 9090 | read-only `/healthz` + `/metrics` (Prometheus text) |
| `ntf-server` | 5229/tcp | reference NTF server (registration of tokens/subscriptions) |

### Connection limits (DoS guards)

`smp-server` caps concurrent connections: `--max-conns N` (default **1024**) and
`--max-conns-per-ip N` (default **64**). Excess connections are dropped before any
handshake work and counted in `smp_conns_rejected_total`. Raise them deliberately —
each connection costs a thread and ~100–150 KB RSS; e.g. for a relay expecting 5k
simultaneous clients from diverse IPs, set `--max-conns 6000 --max-conns-per-ip 128`.
Note the per-IP cap makes load tests from a single host impossible above the cap;
raise it explicitly for benchmarks (e.g. `--max-conns-per-ip 10000`).

## 2. Prerequisites

- Linux host (x86_64 or aarch64), Docker 24+ **or** a Rust 1.88+ toolchain.
- 64-bit; ~200 MB disk for a release build.
- A store key: `openssl rand -hex 32 > secrets/store_key.txt && chmod 600 secrets/store_key.txt`
  (lose it → store is unrecoverable; see RUNBOOK).

## 3. Docker Compose (recommended)

```bash
mkdir -p secrets && openssl rand -hex 32 > secrets/store_key.txt && chmod 600 secrets/store_key.txt
docker compose up -d --build
docker compose logs -f smp-server
```

The compose file starts:
- `smp-server` bound to 0.0.0.0:5223 with the store on the `smp-data` volume,
  key from `./secrets/store_key.txt`, metrics on 127.0.0.1:9090 (loopback only);
- `ntf-server` on 0.0.0.0:5229 (plain TCP — front it with TLS or keep on a trusted network).

### Plain Docker (no compose)

```bash
docker build -t smp-rs .
docker run -d --name smp-server \
  -p 5223:5223 \
  -v smp-data:/data \
  -v "$PWD/secrets:/run/secrets:ro" \
  smp-rs \
  --bind 0.0.0.0:5223 --tls smp.example.org \
  --store /data/store.dat --store-key-file /run/secrets/store_key --metrics 127.0.0.1:9090
```

`--metrics` is bound to container loopback; scrape it via `docker exec` or a sidecar, or
override to a private-interface address — never expose it publicly (it leaks connection counts).

Container notes:
- The image runs as uid 10001 (`smprs`). Any bind-mounted secret/store/key files must be
  readable/writable by it (`chmod 644` the key, `chmod 777` a scratch dir — or use named
  volumes / compose secrets, which arrive with correct permissions).
- The built-in `--tls` cert is self-signed and pinned by clients via the `smp://` address —
  do not replace it with a CA cert expecting browser trust.

## 4. Bare metal / systemd

```bash
cargo build --release --locked --bin smp-server --bin ntf-server
sudo install -m 0755 target/release/smp-server target/release/ntf-server /usr/local/bin/
```

Minimal unit `/etc/systemd/system/smp-server.service`:

```ini
[Unit]
Description=SMP relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=smp-server
Environment=SMP_STORE_KEY_FILE=/etc/smp-server/store_key
ExecStart=/usr/local/bin/smp-server --bind 0.0.0.0:5223 --tls smp.example.org \
  --store /var/lib/smp-server/store.dat --metrics 127.0.0.1:9090
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/smp-server

[Install]
WantedBy=multi-user.target
```

Initialize the store and get the stable client address once:

```bash
SMP_STORE_KEY_FILE=... smp-server init --tls smp.example.org --store /var/lib/smp-server/store.dat
# -> smp://<keyHash>@smp.example.org:5223   ← clients pin this
```

The TLS identity is generated once and **persisted inside the store**; the keyHash in the
`smp://` address is stable across restarts. Deleting the store/identity changes it and
breaks every pinned client — treat `store.dat` + `store_key` as one critical pair.

## 5. TLS model (important)

`smp-server` terminates TLS 1.3 itself with an embedded self-signed certificate derived
from the store identity. SMP clients authenticate the relay **by pinning** the SPKI hash
from the `smp://keyHash@host:port` address, not by CA chain. Consequences:

- Do NOT put a TLS-terminating proxy in front unless it presents the *same* key (impractical).
- Do NOT swap in a CA-signed cert "for the web" — it changes the pin and breaks clients.
- Firewall 5223 to your user base or leave it open (it is designed to face the internet);
  the relay already enforces connection/queue/byte limits (see RUNBOOK).

## 6. Backup / restore

```bash
smp-server backup  --store /data/store.dat --out /backups/store-$(date +%F).bak
smp-server restore --store /data/store.dat --from /backups/store-2026-12-05.bak
```

- Backup copies the store under its file lock (consistent snapshot) and prints sha256.
- Restore **verifies** (decrypt + parse + checksum) before touching the target and refuses
  to overwrite without `--force`.
- Automate: nightly cron + keep N generations; the store holds queued messages, so
  RPO = backup interval.
- Backup the store key too — an unkeyed backup is useless (AES-GCM, key never in the file).

## 7. Upgrading

1. `systemctl stop smp-server` (or `docker stop`)
2. `smp-server backup ...`
3. Replace binary/image.
4. Start; check `journalctl -u smp-server` / `docker logs` for the listening line and
   `/healthz`.
5. Rollback = restore backup + previous binary. The store format (`SMPSTORE` v2) is
   forward-tolerant within the 1.x line; do not downgrade across a format bump.

## 8. NTF reference server

`ntf-server` is a minimal in-memory NTF registration server (TNEW/SNEW cycle) for
development and private deployments. It is **not** a drop-in for the public NTF fleet:
state is lost on restart (clients re-register by design) and it speaks plain TCP.
Quotas are enforced (`--max-tokens`, default 10000; `--max-subscriptions`, default 100000;
excess registrations are rejected with `ERR QUOTA` and counted in `ntf_quota_rejections_total`).
Bind it to a trusted interface or front it with a TLS proxy.

## 9. What is NOT covered here

XFTP file-transfer relay (runs over SMP inside the same listener), FCM/APNs push bridges
(not implemented), multi-node federation (explicitly out of scope — relays are independent).
