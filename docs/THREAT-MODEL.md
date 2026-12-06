# Threat model — smp-rs relay stack

Scope: the self-hosted server stack in this repo (`smp-server`, `ntf-server`, `xftp` path)
and the wire protocols it terminates. The client library threat model lives in DESIGN/SECURITY docs.

## Assets

1. **Message confidentiality & integrity (E2E).** Payload plaintext never exists on the
   relay — messages arrive and leave AEAD-encrypted to sender/recipient keys. The relay
   cannot read content even if fully compromised at software level.
2. **Queue metadata.** Which queue ids carry which ciphertext volumes and when — traffic
   analysis material. Not encrypted by design (routing requires it).
3. **Store integrity & availability.** Queued (encrypted) payloads + router identity.
   Loss = lost undelivered messages; corruption = relay downtime.
4. **Router identity (keyHash).** The stable `smp://keyHash@host:port` address clients pin.
   Compromise lets an attacker impersonate the relay to *future* pin updates.
5. **Store key** (`SMP_STORE_KEY*`). Protects data at rest. Leakage exposes queue metadata
   and stored ciphertext (still E2E-protected, but metadata-rich).

## Adversaries

- **A1 – PASSIVE NETWORK** (ISP, upstream): sees ciphertext + timing. Mitigation: TLS 1.3
  for all client sessions; ALPN `smp/1`; no plaintext fallback (strict mode is default).
- **A2 – MITM / ROGUE RELAY**: presents wrong cert → rejected by client SPKI pinning
  (`smp://keyHash` is the pin). Downgrade attempts covered by TLS 1.3 + mandatory pinning;
  the SMP session id is bound to the TLS `Finished` (see `smp_tls`), defeating relay
  session-splicing.
- **A3 – MALICIOUS RELAY OPERATOR**: can drop/delay/duplicate messages, see queue metadata,
  enumerate nothing else (no plaintext, no keys). Cannot forge sender auth (Ed25519).
  Mitigation boundary: this is *why* clients encrypt end-to-end. Our relay additionally
  enforces quotas and per-queue caps to bound abuse (see `MAX_*` in `server.rs`).
- **A4 – HOST/DISK THEFT**: mitigated by AES-GCM store encryption (key from
  `SMP_STORE_KEY[_FILE]`) + 0600 permissions + filesystem hardening recommendation.
  Metadata inside the store remains visible to a forensic attacker *with the store key*.
- **A5 – REMOTE UNAUTHENTICATED DoS**: connection/handshake floods, giant frames, queue
  flooding. Mitigations: TLS handshake with timeout, per-connection caps, per-queue byte
  caps, XFTP size/count caps, TTL sweep of idle queues, `/metrics` for detection. No
  protocol-auth at connect (by design — discovery is anonymous), so L3/L4 filtering remains
  the operator's last resort (see RUNBOOK §5).
- **A6 – SUPPLY CHAIN**: dependencies via crates.io. Mitigations: `cargo audit` in CI
  (`.github/workflows`), `Cargo.lock` committed, `cargo deny` recommended (not yet wired —
  tracked in docs/plans/2026-12-05-v1.0-readiness-master.md §C2), release provenance
  attestation + SBOM in `release.yml`.

## Explicit non-goals

- Global passive adversary doing traffic-analysis at AS level (SimpleX doesn't claim this either).
- Endpoint compromise (client device malware) — out of scope.
- Anonymity network guarantees (Tor/Mixnet) — use one if needed; don't expect the relay to provide it.
- Multi-relay federation — deliberately absent; each relay is an independent trust domain.
- Side-channel-free constant-time everywhere: xsalsa20-poly1305/x25519/ed25519 are the
  wire-mandated primitives; the audit ledger (docs/AUDIT3-RESPONSE.md) tracks the rest.

## Known weak points (honest)

- Store-at-rest encryption protects contents, not access patterns (which queue files grow).
- `/metrics` reveals connection counts — bind to loopback or a private interface.
- NTF reference server is plain TCP, in-memory only: use only on trusted segments.
- Windows build is not a supported relay platform yet (see plan §C3).

## Verification entry points

- Wire-protocol KATs & property tests: `cargo test --locked` (see `tests/`).
- TLS binding: `tests/tls_finished_binding.rs`.
- Live stock-relay interop transcript: `docs/live/live-interop-2026-12-04.log`.
- Audit ledger with per-finding fixes: `docs/AUDIT3-RESPONSE.md`.
