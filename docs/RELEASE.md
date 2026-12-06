# Release runbook — smp-rs

Precondition: you have push access to `inkling` (working remote) and, when cutting
the public release, to the release remote. `cargo publish` additionally requires the
crates.io token (see `RELEASE-READINESS.md` / readiness plan §A1 — currently blocked
on the account owner).

## 0. Pre-flight (always)

```bash
cargo test --locked
cargo clippy --all-targets -- -D warnings
scripts/soak.sh 300 32          # TLS handshake soak, expects PASS
cargo package --list            # sanity: no secrets/target dirs in the crate
```

Check `git status` is clean; everything you ship is committed.

## 1. Version bump

1. `Cargo.toml`: bump `version` (semver).
2. `docs/CHANGELOG.md`: move `Unreleased` → `x.y.z (YYYY-MM-DD)`, keep entries user-facing.
3. Commit: `release: vX.Y.Z`.

## 2. Tag & push

```bash
git tag -a vX.Y.Z -m "vX.Y.Z"
git push inkling main --tags
```

Pushing a `v*.*.*` tag triggers two workflows:

- **release.yml** — builds, packages, SBOM, attestation, creates the GitHub Release,
  publishes to crates.io (**will fail until A1 is resolved — that failure is expected and harmless to the artifacts**).
- **release-servers.yml** — builds `smp-server`/`ntf-server` for linux-x86_64 and
  macOS-arm64, uploads tarballs + sha256 to the same GitHub Release.

## 3. If release.yml fails at `cargo publish`

1. Check the failed step log. Usual causes, in order:
   - **403 email not verified / wrong account** — A1 blocker; resolve with crates.io, then re-run via Actions → Release → Re-run failed jobs. Tag stays valid.
   - **`cargo package` mismatch** — local fix, new commit, re-tag (`git tag -d vX.Y.Z && git tag -a ...`) — force-push of the tag is NOT allowed on protected branches; bump to the next patch instead.
   - **Missing CHANGELOG / dirty tree** — fix locally, new tag.
2. Nothing about the tag needs rewriting as long as no release consumed it.

## 4. Post-release verification

- GitHub Release page: artifacts present (sdist/wheel? no — crate + server tarballs),
  SBOM `.cdx.json` attached, attestations listed.
- `cargo install smp-rs --locked` in a clean container; run `smp-server --help`.
- docs.rs builds green (first build after publish can lag ~15 min).
- File the "post-release checks" issue with: soak result, interop result link, docs.rs link.

## 5. Yank / rollback

crates.io has no delete. If a release is broken:
1. `cargo yank --version X.Y.Z` (stops NEW resolves; existing lockfiles unaffected).
2. Fix forward: `X.Y.Z+1`. Never re-tag a version.
3. GitHub Release: mark as pre-release/draft or add a prominent warning; do not delete the tag.
4. Server tarballs: attach corrected build to the new release; leave old one with the warning.

## 6. Manual build of server artifacts (no tag)

```bash
just release-ish:   # or manually:
cargo build --locked --release --bin smp-server --bin ntf-server
tar -czf smp-rs-servers-$(git describe --tags)-linux-x86_64.tar.gz \
  -C target/release smp-server ntf-server
sha256sum smp-rs-servers-*.tar.gz
```
