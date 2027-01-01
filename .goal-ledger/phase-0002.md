# phase-0002 — Update DOX.md and run full CI verification

- Status: ongoing
- Owner: executor
- Depends on: phase-0001
- Goal: Document the bounded regular-file config and MITM passphrase reads, `zeroize` buffer wiping, and local `resolved_mitm_options` contract in `DOX.md`, and run the full CI verification suite.
- Done when: `DOX.md` matches the phase-0001 implementation and the full CI verification suite exits 0.
- Pattern to follow: `../rusty-conduit-switch/DOX.md:223-240`.

## Context
- `rusty-conduit` is a single-crate repo with one root `DOX.md` and no child `DOX.md` files.
- Keep `DOX.md` concise and operational; do not touch `README.md` or `docs/` (user-facing docs are updated at release time).

## Scope
- In: `DOX.md`
- Out: `src/**`, `tests/**`, `Cargo.toml`, `Cargo.lock`, `README.md`, `docs/**`

## Sub-tasks
1. [ongoing] Update `DOX.md` Project Contract and Feature Map (`Configuration loading and validation` / `HTTPS MITM inspection`) to document bounded regular-file reads for `--config` (4 MiB) and `--mitm-ca-passphrase-file` (64 KiB) with pre/post-open checks, `zeroize` wipe-on-drop buffers, content-free passphrase errors, and local `resolved_mitm_options` resolution before handing options to engine v0.9.0 — done when: `DOX.md` matches `src/config.rs` and `src/lib.rs`.
2. [todo] Run the full CI verification suite (`cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`, and `python3 scripts/check-pure-rust-crypto.py`) — done when: `## Verify` exits 0 and `git status --porcelain` shows only `DOX.md` and `.goal-ledger/`.

## Verify
```sh
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked && python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- Any check in `## Verify` fails → stop, set Status: needs-human — reason: report exact failing command and error output (do not edit Rust code in phase-0002).

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
