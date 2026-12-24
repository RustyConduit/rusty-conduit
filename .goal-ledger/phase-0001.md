# phase-0001 — Move to engine v0.8.1 and current dependencies

- Status: done
- Owner: executor
- Depends on: none
- Goal: Every dependency is at its newest stable version on engine v0.8.1.
- Done when: the Verify block exits 0
- Pattern to follow: the previous engine bump: `git log --oneline -S'tag = "v0.8.0"' -- Cargo.toml`

## Context
Engine v0.8.1 only refreshes dependencies; it has no API change. rustls 0.23.48 and later mark `rustls::crypto::ring::default_provider` as deprecated,
because ring has no post-quantum key exchange. This project keeps ring on purpose (pure-Rust crypto; aws-lc is banned).
The version of rusty-conduit itself does not change here.

## Scope
- In: Cargo.toml, Cargo.lock, DOX.md, src/, tests/ (only what an update forces)
- Out: .github/, Dockerfile, docs/, README.md, the `version` field in Cargo.toml

## Sub-tasks
1. [done] Pin rusty-conduit-engine to v0.8.1 in every entry of Cargo.toml and in the DOX.md line that names the pin — done when: `git grep -n 'v0\.8\.0' -- Cargo.toml DOX.md` finds nothing
2. [done] Set nothing else by hand, then run `cargo update` — done when: `cargo update --dry-run --verbose` lists only crates that another dependency holds back
3. [done] Where this repo's own code or tests call `rustls::crypto::ring::default_provider`, put `#[allow(deprecated)]` on the smallest item, with the comment "`ring` is kept on purpose (pure-Rust crypto, no aws-lc)" — done when: clippy passes with -D warnings

## Verify
```sh
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- a test needs its expected value changed → stop, set Status: needs-human — reason: the test, old and new value
- check-pure-rust-crypto.py reports a banned crate → stop, set Status: needs-human — reason: the crate and what pulls it in
- a library's changelog between the old and new version changes behaviour this repo relies on → stop, set Status: needs-human — reason: the entry and the file it touches

## Log
- (append-only, one line per event)
- sub-task 1: engine tag v0.8.0 -> v0.8.1 in both Cargo.toml entries and the DOX.md Project Contract line
- sub-task 2: ran `cargo update`; only Cargo.lock changed
- sub-task 3: no edit needed; no code or test in this repo calls `default_provider`
- read the available release notes for the direct dependencies and TLS/HTTP crates that moved; no entry changes behaviour this repo's code, tests or docs rely on. socket2 0.6.6/0.6.7 has no published notes found
- for the reviewer: rustls 0.23.48/0.23.49 prefer P-384 key exchange (engine v0.8.1 release notes, M-29); rcgen 0.14.11 makes `KeyPair::generate()` P-384, which here affects only test CAs (tests/mitm_proxy.rs:57, tests/socks_proxy.rs:62), as the engine pins MITM leaf keys to P-256 (engine src/mitm/signer.rs:135)

## Evidence
- (append-only: command → observed result)
- `git grep -n 'v0\.8\.0' -- Cargo.toml DOX.md` → no output, exit 1
- `cargo update --dry-run --verbose` → "Locking 0 packages to highest compatible versions"; no held-back crate listed
- `git grep -n default_provider -- src tests` → no match; `cargo clippy --all-targets --locked -- -D warnings` → Finished, no warnings
- Verify block → exit 0; 98 tests passed, 0 failed; PURE_RUST_CRYPTO_OK
