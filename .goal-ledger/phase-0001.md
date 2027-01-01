# phase-0001 — Bound TOML config and MITM passphrase file reads with zeroization (F-28, F-30)

- Status: ongoing
- Owner: executor
- Depends on: none
- Goal: Enforce bounded regular-file reads with `zeroize` buffer wiping for `--config` (4 MiB) and `--mitm-ca-passphrase-file` (64 KiB), and wire `resolved_mitm_options` into `run` and `preflight_checks` so startup and `validate` enforce the bounds immediately while pinned to engine v0.9.0.
- Done when: `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, and `python3 scripts/check-pure-rust-crypto.py` exit 0, with regression tests covering oversized files, directories, Unix `/dev/zero`, Unix FIFOs, non-UTF-8 secret-redaction, and `validate`/`run` rejection.
- Pattern to follow: `../rusty-conduit-switch/src/config.rs:482-575,1062-1075` (`read_bounded`, `utf8`, `read_secret_file`, `FileConfig::load`, `Config::resolved_mitm_options`) and `../rusty-conduit-switch/src/lib.rs:167-171,360-363`.

## Context
- `zeroize` (`1.9.2`) is already in `Cargo.lock`; adding `zeroize = "1"` to `Cargo.toml` and refreshing with `cargo metadata --offline` adds a single dependency line to `Cargo.lock` with zero network access.
- `rusty-conduit` remains pinned to `rusty-conduit-engine` `tag = "v0.9.0"` whose `MitmOptions::resolve_passphrase` does an unbounded `fs::read_to_string`; resolving `passphrase_file` locally in `Config::resolved_mitm_options` before passing `MitmOptions` to `MitmState::from_options` and `preflight::check_mitm` closes F-28 immediately without bumping the engine pin.
- Allocate `Zeroizing::new(Vec::with_capacity(max_bytes + 1))` once in `read_bounded` so growing reallocations cannot leave unwiped copies behind.
- Check `fs::metadata(path)?.is_file()` before opening (so a FIFO never blocks `File::open`), open the file, and re-check `file.metadata()?.is_file()` on the open handle (closing swap TOCTOU).

## Scope
- In: `Cargo.toml`, `Cargo.lock`, `src/config.rs`, `src/lib.rs`
- Out: `DOX.md`, `README.md`, `docs/**`, `Dockerfile`, `.github/**`

## Sub-tasks
1. [todo] Add `zeroize = "1"` to `Cargo.toml` and update `Cargo.lock` offline via `cargo metadata --offline` — done when: `git diff Cargo.lock` adds only the `"zeroize"` edge under `rusty-conduit` and `python3 scripts/check-pure-rust-crypto.py` prints `PURE_RUST_CRYPTO_OK`.
2. [todo] In `src/config.rs`, add `MAX_CONFIG_FILE_SIZE` (4 MiB), `MAX_SECRET_FILE_SIZE` (64 KiB), `read_bounded`, `utf8`, and `read_secret_file`, update `FileConfig::load` and `Config::resolve_passphrase` to use them, add `pub(crate) fn resolved_mitm_options(&self) -> Result<MitmOptions, PassphraseError>`, and add unit tests covering exact-limit files, oversized files, directories, Unix `/dev/zero`, Unix FIFO (`libc::mkfifo`), non-UTF-8 secret redaction, and `resolved_mitm_options` (including MITM-off no-op) — done when: `cargo test --locked config::tests` exits 0.
3. [todo] In `src/lib.rs`, wire `cfg.resolved_mitm_options()` into both `run` (`MitmState::from_options`) and `preflight_checks` (`preflight::check_mitm`), and add unit tests confirming an oversized file, directory, or Unix `/dev/zero` passphrase file fails both `preflight_checks` and `run` cleanly without leaking any canary secret — done when: `## Verify` exits 0.

## Verify
```sh
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- `cargo metadata --offline` tries to access the network or modifies more than adding `"zeroize"` to `rusty-conduit` in `Cargo.lock` → stop, set Status: needs-human — reason: show `git diff Cargo.lock`.
- Any existing test in `src/` or `tests/` conflicts with `read_bounded` or `resolved_mitm_options` error text → stop, set Status: needs-human — reason: cite the failing test and expected message.

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
