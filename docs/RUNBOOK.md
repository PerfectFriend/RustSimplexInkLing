# Runbook — SMP relay incident response

Precondition: you have SSH/console access to the host and the `smp-server` binary.
Know where the store lives (`--store`), where the key file lives, and where backups land.

Triage first: `journalctl -u smp-server -n 100` (or `docker logs --tail 100`), then
`curl -s localhost:9090/metrics` (adjust addr). `/healthz` tells you the process is alive,
not that the queue is healthy.

## Triage cheat sheet

| Signal | Meaning | First move |
|---|---|---|
| `smp_conns_rejected_total` rising | caps or overload | see "Connection flood" |
| `/healthz` ok, clients time out | event loop wedged / disk full | see "Store write failures" |
| restart loop, `store is locked` | second instance vs stale lock | find holder (`fuser <store>.lock`), do not delete blindly |
| `bind error` | port busy / addr in use | check duplicate unit or stale process |
| high RSS, growing | leak | capture `pid`, watch `/proc/<pid>/status` VmRSS; restart with restart=on-failure (state is crash-safe: atomic rename) |

## Incidents

### 1. Disk full / store write failures
Symptoms: client errors sending messages, `store persist` errors in logs, `NOSPACE`.
1. `df -h` the store volume. Note XFTP chunks and queue payloads share it.
2. Free space: prune old backups, raise volume. Do **not** delete `store.dat` or `.lock`.
3. The relay reaps idle queues and stale XFTP packets automatically (TTL sweep);
   if the disk filled with live queues, capacity is the issue → plan a bigger volume.
4. After space is back, no manual fix is needed; writes resume on their own.

### 2. Store corruption / failed startup
Symptoms: `smp-server` exits with checksum/parse error at startup.
1. Do NOT restart in a loop with the same binary — it will fail deterministically.
2. `smp-server restore --store /data/store.dat --from <latest good backup>`
3. Start and watch the log; verify a client can fetch a message end-to-end.
4. Data written after that backup is lost — tell affected users. There is no
   server-side decryption of queued payloads; only redelivery of new traffic helps.

### 3. Store key lost
Symptoms: EVERY startup fails with key/decrypt errors; no backup of the key exists.
- The store is unrecoverable by design (AES-GCM, key never in the file).
1. Move the corrupt store aside: `mv store.dat store.dat.lost-$(date +%F)`.
2. `smp-server init --tls <host> --store /data/store.dat` → **new identity, new keyHash**.
3. Clients pinning the old address cannot connect until they re-add the relay from
   the new `smp://` string. There is no in-band way to notify them — availability incident.
4. Post-mortem item: key backup procedure (offline copy, password manager).

### 4. Store key (or store file) leaked
1. Assume all queued ciphertext is readable to the thief (but messages are E2E —
   contents stay protected; metadata and undelivered queue metadata do not).
2. Rotate: new store + new key (`init`), distribute the new address out-of-band.
3. The old store contains no message *contents* (E2E), but treat queue metadata
   (sender/recipient pairing, timing) as compromised.
4. Revoke/rotate any other secrets on the host (deploy keys, API tokens) as hygiene.

### 5. Connection flood / DoS
Built-in limits (per process): max connections, per-IP concurrency, handshake deadline,
max queue bytes, max XFTP file/packet sizes, TTL sweep of idle queues. Watch
`smp_conns_rejected_total` and `smp_conns_active`.
1. If rejections spike from few IPs: block at the firewall (fail2ban/nftables), do not
   touch the relay.
2. If global overload: scale horizontally — SimpleX relays don't federate, so add a
   second relay and give users the new `smp://` address (client-side choice).
3. Never raise caps just to "keep up" before confirming memory headroom (RSS +
   store mmap/write buffer).

### 6. TLS identity / cert pin complaints after host migration
Clients pin SPKI of the embedded self-signed cert, which lives **in the store**.
Migrating hosts with the same store → same keyHash, no action needed.
Migrating without the store → new identity; clients must re-pin (same procedure as #3).

### 7. ntf-server misbehaving
It is stateless across restarts; tokens/subscriptions re-register automatically.
Restart freely: `docker restart ntf-server` or `systemctl restart ntf-server`.
No persistence to corrupt.

### 8. Backup verification (monthly, and after every restore drill)
1. `smp-server backup --store ... --out /tmp/test.bak`
2. Move the live store aside; `smp-server restore --store ... --from /tmp/test.bak`
3. Start; confirm healthz + a test client round-trip; then put the live store back.
Never run `restore` against the live path without `--force` and a current backup taken first.

## Metrics reference (smp-server `--metrics ADDR`)

- `/healthz` — liveness only.
- `/metrics` — `smp_conns_active` (gauge), `smp_conns_accepted_total`,
  `smp_conns_rejected_total`, uptime. Scrape into Prometheus; alert on
  `rate(smp_conns_rejected_total[5m]) > 0` sustained and on process restarts.
