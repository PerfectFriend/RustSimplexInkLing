# Contributing to smp-rs

Thanks for helping. This project is a wire-protocol implementation — correctness
matters more than features, and the bar for "it works" is a passing interop suite,
not a manual demo.

## Ground rules

1. **Spec fidelity over convenience.** The reference is the vendored `simplexmq`
   Haskell sources (`simplexmq/`, gitignored, fetched at test time where needed).
   If behavior differs from upstream, that is a bug to document and fix — not a
   design decision, unless explicitly called out in `docs/`.
2. **Tests or it doesn't exist.** Every protocol change needs: unit tests,
   wire round-trip KATs where applicable, and — for anything touching the network —
   an integration test under `tests/`. `cargo test --locked` must stay green.
3. **Lockfile is sacred.** Never commit a `Cargo.lock` that doesn't build with
   `--locked`. Pin new dependencies to exact versions in `Cargo.toml`.
4. **No secrets, ever.** Keys, tokens, store keys belong in `secrets/` (gitignored)
   or your CI secret store. CI fails on detected secrets; reviewers reject them too.
5. **Small PRs.** One concern per PR. Protocol changes get a doc note in
   `docs/` describing the wire-level delta.

## Dev loop

```bash
cargo test --locked                # full suite
cargo clippy --all-targets -- -D warnings
cargo fmt --check                  # if you have rustfmt
scripts/soak.sh 300 32             # TLS-handshake soak against a local server
```

CI runs: unit + integration tests, clippy, cargo audit, cargo deny,
the deterministic fuzz harness, package dry-run, and pinned-toolchain MSRV (1.88).

## Commit style

`type(scope): summary` — e.g. `fix(ntf): reject TNEW when token quota is reached`.
Body: what + why, not how. Reference issues/audit IDs when applicable.

## Security

Do **not** open public issues for vulnerabilities. See `docs/SECURITY.md`.
