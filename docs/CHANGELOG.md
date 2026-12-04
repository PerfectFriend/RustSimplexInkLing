# Changelog

All notable changes to `smp-rs` are recorded here. The release workflow appends a section per
tag on push (`git tag vX.Y.Z` → GitHub Actions → crates.io publish + GitHub release).

## Unreleased

(none — next is 1.0.x; 1.0.0 prepared 2026-12-04, publish gated on owner approval of tag `v1.0.0`)

## 1.0.0 — 2026-12-04

First stable release. Everything below was validated locally (220 tests, 0 failed; clippy clean),
against local stock servers (smp-server, xftp-server v7.1.0) in Docker, and live against the
public simplex.im relays (SMP v17–v23 7/7; XFTP 1 MiB byte-exact; NTF PING→PONG). See
`docs/RELEASE-READINESS.md` rev.20 and `docs/plans/2026-12-04-evolution-v2.md` for the audit trail.

### Fixed — wire codec (found by new property tests)

- **`Maybe` encoding was asymmetric and mostly wrong on the send path.** The SMP wire spec
  encodes `Maybe a` as `'0'` | `'1'` <> `encode(a)`, where `encode(shortString)` carries its own
  1-byte length. The encoder wrote `'1'` + raw payload for every `Maybe` field; the decoder
  expected `'1'` + shortString for every `Maybe` field. Both were wrong for structured fields:
  - `optQueueReqData` (NEW) is `'0' | '1' queueReqData` — structured (`'M'|'C'` + optional link
    payload), **no** length prefix — both sides now agree (raw span captured/emitted verbatim).
  - `optNtfCreds` (NEW and IDS) is `'1' shortString(auth SPKI) shortString(dh SPKI)` — was encoded
    as raw blob / decoded as a single shortString. Fixed both directions.
  - `queueMode` (IDS) is `'0' | '1'` + single raw byte `'M'|'C'` — decoder now reads one byte.
  - `optBasicAuth` / `optServiceId` (SOK) — encoder now emits `'1'` + shortString (was raw).
  The first three could not round-trip *and* would desynchronize the stock server parser; live
  interop was green only because all these optionals had value `None` in the live runs.

### Added

- `tests/wire_roundtrip.rs` (3 tests, seeded xorshift PRNG, no new deps): property round-trips
  for all 20 `Command` variants, all 13 `BrokerMsg` variants, and `pad`/`unpad`.
- `tests/wire.rs`: ABNF golden vectors `new_command_wire_layout_matches_abnf`,
  `ids_wire_layout_matches_abnf`.
  220 tests total, 0 failed; clippy clean.
- `#[derive(PartialEq)]` on `Command` and `BrokerMsg` (required by round-trip assertions).
- `tests/fuzz_parse.rs` extended: asserts replace swallowed errors (panics now fail the test);
  added pad/unpad/sb_chain/ntf unpad coverage (2000 random buffers, no panics).
- CI: experimental `test-os` job (macOS + Windows, continue-on-error) to derisk the ubuntu-only matrix.
- **Security (rev.20):** removed env-gated secret dumps (`SMP_DUMP`) in `sb_chain.rs`/`client.rs`
  (chain key, DH secret, ephemeral keys written to a hardcoded dev path); `PinVerifier` now compares
  pins constant-time (`crate::crypto::ct_eq32`); `SECURITY.md` documents debug outputs.
- Docs fact-pass (rev.19): README (RU/EN/ES) no longer claims relay-disabled proxy /
  public-relay 64 KiB FPUT success — both were our bugs/relay-side storage, now documented
  accurately; SBOM count 219→226; ES test count 209→220; live-interop log got a dated correction.
- `docs/state-machine.md` + `tests/reconnect_policy.rs`: the connection lifecycle is now
  documented (dial → TLS → SMP handshake → session, retry-once policy with bounded backoff,
  fail-closed session-id binding, resubscribe-on-reconnect) and property-tested
  (20k randomized triples: bounded/monotone/saturating backoff; `u32::MAX` attempt; zero base).
- Local XFTP full-cycle vs stock `simplexchat/xftp-server` v7.1.0: 64 KiB and 1 MiB byte-exact
  (FNEW→FPUT→FGET→FDEL, sha256 match) — see `docs/live/live-xftp-local-2026-12-04.log`.
  The public-relay "partial" 64 KiB result is server-side storage (`/srv/xftp` missing), not a
  client defect. Also fixed a probe panic on error payloads (`src/bin/xftp_h2_v71.rs`).
- **PRXY wire format now matches ABNF** (`PRXY SP <u8 hosts-count> (short host)+ short port
  short fingerprint basicAuth`) — previously the fingerprint was missing entirely and hosts had
  no count byte. API change (pre-1.0): `Command::Proxy{hosts, port, fingerprint, auth}`;
  `Client::proxy_open` takes `dest_fingerprint: &[u8]`; engine-side proxies to the destination
  now TLS-1.3-pin to the supplied 32-byte fingerprint (MITM-to-destination closed).
  Live re-probe of smp11.simplex.im:5223 with the spec-correct command returns
  `PROXY BROKER NETWORK` (was `ERR CMD SYNTAX` = our encoder bug) — proxy is not disabled by
  relays at the SMP layer; end-to-end proxying remains broker-policy-blocked.
- Earlier in this cycle (tagged v0.99.4+): sb_chain double-HSalsa20 fix, hostile-chain TLS tests
  (expired leaf, clientAuth-only EKU) — see `docs/plans/2026-12-04-evolution-v2.md`.

## v0.99.4 — security patch (2026-12-03)

- **RUSTSEC-2026-0620 fixed**: curve25519-dalek 4.1.3 → 5.1.0 (AVX-512 scalar-multiplication arithmetic bug).
  ed25519-dalek 2.2.0 → 3.0.0, x25519-dalek 2.0.1 → 3.0.0, rand 0.8 → 0.10, `zeroize` semantics updated
  (`StaticSecret` zeroizes on Drop; explicit `.zeroize()` call removed). `cargo audit`: **exit 0**, 0 vulnerabilities.
- **xsalsa20poly1305 → crypto_secretbox 0.1.1** (rename, RUSTSEC-2023-0037); wire format unchanged.
- Everything from the previously-unreleased audit#3 remediation, now tagged: Sprints A/B/C
  (2026-11-25): fail-closed E2E decode (U-01), RFWD fixed-array try_into (U-02), SKEY by snd_id with
  mandatory signature + KEY sets rcv_auth (U-04), persist revision+mutex race fix (U-05), fail-closed
  store update (U-06), x25519_dh_checked everywhere (U-07), mandatory KEM ct on DH ratchet (U-08),
  NoVerify behind v71-probes (U-09), full SSRF range guard incl. IPv4-mapped v6 (U-10), strict mode
  fails closed (U-11), ACK-after-decrypt and no message loss in chat (U-12), conn cap + handshake
  timeout + store/XFTP quotas (U-13/U-19), parser checked_add + SOCKS5 field lengths + debug-dump
  feature gate (U-20/U-20b), XFTP download verify-before-rename with 0o600 tmp (U-17), reconnect
  re-SUB via send_only (U-18), TLS refuse empty session binding (U-16), proxy/onion TLS+pinning
  (U-15), FFI pinned TLS + real msg_id (U-03/U-21), CI hygiene+MSRV jobs, stand-server stock interop
  investigation (see docs/plans/2026-12-03-final-evolution.md).
- crates.io package: `exclude` extended — tests/, docs/plans/, simplexmq/ reference clone.
- Test suite: 209 passed / 0 failed on dalek-5 stack; clippy clean (default/ffi/v71-probes).

## v0.99.1 — library release candidate

- **NTF client made reachable from library code**: `NtfClient` (`connect` with a mandatory
  CA-fingerprint pin that fails closed before any I/O, `request`/`request_with_corr`, `ping`),
  the full NTF command/response tag set, and the transmission/batch framing helpers.
  Live-verified through the public API against `ntf2.simplex.im:443`: `PING→PONG` (NTF v3).
- **NTF pinning enforced**: the probe aborts with exit code 3 before sending anything when the
  served CA fingerprint does not match the expected one; a corrupted keyHash is rejected by the
  server (negative control).
- **XFTP probe pinning fixed**: `xftp-h2-v71` now requires an expected CA fingerprint and refuses
  to continue when the served chain does not match. Live-verified full cycle against
  `xftp1.simplex.im:443`: `PING→PONG / FNEW→SIDS / FPUT→OK / FGET→FILE (byte-exact) / FDEL→OK`.
- **crates.io packaging**: description, readme, repository, keywords, categories, MSRV 1.87 and
  an `exclude` list for the vendored Haskell reference. `cargo package` verified.
- **CI matrix**: `default / v71-probes / ffi`, plus `no-default-features`, the strict transport
  suite, a blocking `rustsec/audit-check`, the seeded mutation fuzz harness and a
  `cargo package` dry-run with a content assertion.

## v0.98

- SMP v17..v23 full round-trip live against the public relay
  (`PING→PONG, NEW→IDS, SUB→SOK, SEND→MSG(decrypt), ACK→OK, DEL→OK`).
- XFTP v4 live full cycle against `xftp1.simplex.im`.
- NTF transport handshake accepted live (the command layer came later, in v0.99.1).

## v0.97

- Release-readiness audit, security documentation and the external-auditor prompt
  (`docs/RELEASE-READINESS.md`, `docs/SECURITY.md`, `docs/AUDIT-PROMPT.md`).

## v0.99.3

- fix(tests): remove hardcoded /home/thomas scratch path from the test suite (bbba0ab)
- release: v0.99.3 — X448 security fix (RUSTSEC-2026-0387) + CI pipeline repair (41d1025)
- fix(security): replace cx448 with RustCrypto x448 — clears RUSTSEC-2026-0387 (96d8f96)
- docs: readiness revision 12 — v0.99.2 published with trilingual README (a85dda5)

- fix(release): keep the working tree clean for cargo publish (0c2d729)

## v1.0.0

- build: sync Cargo.lock with sha2 feature split (20e5825)
- build: pure-Rust sha2 on Windows (asm requires NASM/ml64) (34172a7)
- docs: de-version README install lines for 1.0.0; ci: add nasm for Windows sha2-asm (f557523)
- docs: sync test count to 221 (CI docs-sync check) (004d101)
- test(fuzz): harden fuzz smoke + experimental macOS/Windows CI job (R4.1, R4.4) (c3f4956)
- chore(release): prepare v1.0.0 locally — NOT published (51a0a19)
- security: remove env-gated secret dumps; CT pin compare; NTF/docs fact-pass (54a0ab1)
- docs: fact-pass README/RELEASE-READINESS/live-log (SBOM 226, proxy + XFTP truth) (9efcd92)
- test(reconnect): R3.1 state-machine doc + property tests for backoff policy (df0f085)
- fix(proxy): align PRXY wire format with ABNF (hosts count + fingerprint) (747e4d4)
- test(xftp): local stock xftp-server v7.1.0 full-cycle verification (R2.6) (fce5e67)
- fix(wire): Maybe codec now matches spec ABNF; add property round-trip + spec golden vectors (a799a72)
- docs: sync test count to 212 (hostile-chain tests added) (8337ee8)
- docs: live interop 2026-12-04 (public SMP v17-v23 7/7, XFTP 1MiB byte-exact, NTF PONG); mark R1/R1.5/R2.1-R2.4 done in evolution-v2 (c71a7f3)
- test(interop): hostile-chain cases — expired leaf and clientAuth-EKU leaf must be rejected by PinVerifier/webpki (7fbb7ad)
- docs: Evolution Plan v2 + RELEASE-READINESS rev.15 (sb_chain fix, 210 tests, MSRV 1.88, CI green) (88b1857)
- ci: fix red pipeline — MSRV 1.88 (deps require it), v71-probes rand-0.10 API, no-unwrap in crypto.rs, docs sync 210 (127cf7d)
- examples: fix layout_probe for simplex_secretbox API; add tls silence probe; clippy clean (0 warnings) (fa48f9e)
- sb-chain: simplexmq xSalsa20 = double-HSalsa20 — live-verified interop (52f2a61)
