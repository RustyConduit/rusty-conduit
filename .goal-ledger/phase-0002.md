# phase-0002 — Update DOX.md and run full CI verification

- Status: done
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
1. [done] Update `DOX.md` Project Contract and Feature Map (`Configuration loading and validation` / `HTTPS MITM inspection`) to document bounded regular-file reads for `--config` (4 MiB) and `--mitm-ca-passphrase-file` (64 KiB) with pre/post-open checks, `zeroize` wipe-on-drop buffers, content-free passphrase errors, and local `resolved_mitm_options` resolution before handing options to engine v0.9.0 — done when: `DOX.md` matches `src/config.rs` and `src/lib.rs`.
2. [done] Run the full CI verification suite (`cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`, and `python3 scripts/check-pure-rust-crypto.py`) — done when: `## Verify` exits 0 and `git status --porcelain` shows only `DOX.md` and `.goal-ledger/`.

## Verify
```sh
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked && python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- Any check in `## Verify` fails → stop, set Status: needs-human — reason: report exact failing command and error output (do not edit Rust code in phase-0002).

## Log
- (append-only, one line per event)
- sub-task 1: added the "Config and secret reads are bounded" contract to DOX.md and updated the Configuration loading and HTTPS MITM inspection Feature Map entries
- sub-task 2: ran the full CI verification suite; no fix-ups needed

## Evidence
- (append-only: command → observed result)
- compared DOX.md with the source: limits at src/config.rs:55,57; pre/post-open checks and the wiped buffer in `read_bounded`; `resolved_mitm_options` at src/config.rs:723, called from src/lib.rs:111 (`run`) and src/lib.rs:300 (`preflight_checks`); engine v0.9.0 (338b310) reads the passphrase file with a plain `fs::read_to_string` at src/mitm/mod.rs:126 → all statements match
- `rusty-conduit --config <file with a malformed passphrase line> validate` → the parse error quotes the config line, as DOX.md says
- the Verify block → exit 0; lib 65 passed, integration 3+5+7+5+9+9+7 passed, 0 failed; rustdoc generated without warnings; PURE_RUST_CRYPTO_OK
- `git status --porcelain` after the Verify block → only ` M DOX.md` (ledger updated afterwards)
