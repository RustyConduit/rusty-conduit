# GOAL — Direct CLI Zero-UX-Impact Security Hardening

## Goal
- Goal ID: 20270101-direct-zero-ux-security
- Outcome: Patch all verified zero-UX-impact security hardening gaps in `rusty-conduit` (F-28, F-30: bounded regular-file config and passphrase reads with zeroization, wired into startup and `validate`) with regression tests and updated DOX contracts.
- Done when: Both phases pass their checks, `DOX.md` matches the updated behavior, and the full CI verification suite (`cargo fmt --check`, `clippy`, `test`, `rustdoc`, and `check-pure-rust-crypto.py`) exits 0.
- Goal status: executing
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: none

## Execution
- Execution mode: delegated
- Planner tier: Antigravity (Gemini Neon High)
- Executor tier: herdr-subagent claude (opus, effort=high)
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20270101-direct-zero-ux-security
- Baseline commit: da4c8df8fd6ab481dca9663da955b8366debe70f
- Starting upstream at start: origin/main@da4c8df8fd6ab481dca9663da955b8366debe70f
- Work upstream at start: none

## Phases
- [ongoing] phase-0001 — Bound TOML config and MITM passphrase file reads with zeroization (F-28, F-30)
- [todo] phase-0002 — Update DOX.md and run full CI verification

## Handoff
- Current position: phase-0001 executing
- Next role: executor
- Next action: finish phase-0001
- Last verified evidence: Goal Ledger valid (2 phases, 0 warnings)
- Blockers: none

## Review
- Reviewed by: none
- Verification result: none
- Diff reviewed: none
- Findings: none

## Log
- created ledger with 2 phases
- user approved Gates A-C; created isolated branch goal/20270101-direct-zero-ux-security from main@da4c8df8fd6ab481dca9663da955b8366debe70f
- began execution; delegated phase-0001 to herdr-subagent claude (opus, effort=high)
