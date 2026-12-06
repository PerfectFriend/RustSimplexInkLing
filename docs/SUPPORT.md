# Support policy — smp-rs

Scope of what we support, as of 2026-12.

## Supported

| Surface | What is supported | Notes |
|---|---|---|
| SMP wire protocol | v17–v23 (client + relay), TLS 1.3 + ALPN `smp/1` | Interop-tested against official SimpleX relays and the vendored `simplexmq` etalon (see `tests/`, `docs/live/`) |
| XFTP | client/frames per `spec/simplex-file-transfer.md` | Relay-side `xftp` runs **in-process** inside `smp-server`; a standalone `xftpd` is **not** a supported artifact yet |
| NTF | TNEW/SNEW registration cycle, reference `ntf-server` (plain TCP, in-memory) | Suitable for dev/private deployments; quotas enforced; **no** persistence |
| smp-server (relay) | self-hosted, Linux x86_64/aarch64 | see `docs/DEPLOYMENT.md`, `docs/RUNBOOK.md` |
| Library API | `smp-rs` crate, semver | 1.0 will freeze the public API per `docs/SEMVER` (pending A7) |

## Explicitly NOT supported / not guaranteed

- **Windows relay** — not a supported platform for `smp-server` today (CI is red there; tracked as C3 in the readiness plan). The library itself builds on Windows for clients.
- **Public relay operations** — we do not run or endorse a public relay; anti-abuse for a public deployment is out of scope. Self-host only.
- **NTF against the public SimpleX NTF fleet** — third-party clients do not receive tokens from the public fleet; use `ntf-server` locally.
- **NTF push delivery (FCM/APNs)** — not implemented; without it, notifications work in-app only when the app is running.
- **Onion/proxy transport to public relays** — blocked by upstream egress policy; self-hosted relays work.
- **Migration between major store formats** — the store format is versioned (`SMPSTORE` v2); downgrade/rollback across a format bump is unsupported.
- **24/7 SLA** — best effort. Security fixes: see `SECURITY.md` (72h acknowledgement target).

## Where to ask

- Bugs / features: GitHub issues (templates provided; security → `docs/SECURITY.md`, **not** public issues)
- Protocol semantics: `docs/spec/` and the vendored `simplexmq` references in `docs/`
- Ops help: `docs/RUNBOOK.md` (incident playbooks), `docs/DEPLOYMENT.md`

## What "supported" means here

A supported configuration gets: tests in CI, a release binary when tagged, security
fixes on the stable branch, and an honest "not supported" answer here instead of
silent bit-rot. Unsupported ≠ broken — it means we don't test it and won't promise fixes.
