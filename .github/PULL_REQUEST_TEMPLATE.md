<!-- Thanks for the PR. Keep it focused; one concern per PR. -->

## What & why

<!-- What does this change, and why? Link the issue/audit ID if any. -->

## How to verify

- [ ] `cargo test --locked` green locally
- [ ] `cargo clippy --all-targets -- -D warnings` clean
- [ ] Wire-affecting change? KAT / interop test added or updated (`tests/`)
- [ ] Docs updated (`docs/`, spec delta) if behavior changed
- [ ] No secrets, no local paths, `Cargo.lock` consistent with `--locked`

## Risk

<!-- What breaks if this is wrong? Who else talks to this code path? -->
