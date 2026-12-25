# phase-0002 — User guides, Docker guide and DOX

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: A reader can find, set up and understand blocklists in this tool's own docs.
- Done when: every command in Verify exits 0
- Pattern to follow: docs/USER-GUIDE-ADVANCED.md, the `--block <RULE>` table row: copy its column layout

## Context
- phase-0001 is done: `--block-list <PATH>`, `RUSTY_CONDUIT_BLOCK_LIST` and TOML `block_lists` work. Read `git diff` of the earlier phases of this goal before writing, and describe only what the code does.
- Text to use for facts: accepted formats are plain domain lists, hosts files and AdGuard DNS filter lists. A name in a plain domain list or an AdGuard rule also blocks its subdomains; a hosts file blocks only the exact names it lists. Blocked requests get `403` (HTTP) or a SOCKS rejection, before any DNS lookup. Files are checked for changes every 60 seconds; a missing or broken file is logged, never stops the proxy, and keeps the last good entries. At most 32 files. The tool never downloads a list itself.
- Coverage limits to state: only clients that use the proxy are covered; a client that resolves names itself and sends an IP address is not (with SOCKS, use `socks5h://`); whole hosts are blocked, so ads served from a site's own domain are not.
- Warning to state wherever `--allow` is explained: `--allow` without `--block` is an allowlist, but together with a blocklist file its rules are only exceptions and every other destination is allowed. Only host-name rules work as exceptions to a list; IP and CIDR rules do not.
- Download command: `mkdir -p lists && curl -fsSL -o lists/pro.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt`
- Run command: `rusty-conduit --block-list lists/pro.txt`
- Series guide URL: `https://github.com/RustyConduit/rusty-conduit-series/blob/main/docs/BLOCKLISTS.md` (the planner writes it in the series repository; it does not exist yet and must not be created here).
- Memory figures: 10 HaGeZi lists plus Steven Black and AdGuard hold 2,055,437 different names in 24.7 MB, at about 0.1 microseconds per lookup. The planner measured them with the engine's `examples/blocklist_bench.rs`.
- Public text: no home-lab names, private addresses other than documentation examples, or personal details.

## Scope
- In: `README.md`, `docs/USER-GUIDE-BASIC.md`, `docs/USER-GUIDE-ADVANCED.md`, `docs/DOCKER-GUIDE.md`, `docs/PERFORMANCE-AND-SIZING.md`, `DOX.md`
- Out: `src/`, `tests/`, `Cargo.toml` (including the version), `docs/TODO.md`, `docs/MITM-CA-GUIDE.md`, any other repository

## Sub-tasks
1. [done] In `docs/USER-GUIDE-ADVANCED.md` add a table row after `--block`: `--block-list <PATH>`, `RUSTY_CONDUIT_BLOCK_LIST`, `block_lists`, *(none)*, and a one-sentence description; add `block_lists` to the sample TOML there; and add a short `Blocklist files` section after the options tables with the formats, the refresh, the order (your own filter also applies) and the `--allow` warning — done when: `grep -n 'block_lists' docs/USER-GUIDE-ADVANCED.md` shows the row, the sample and the section
2. [done] In `docs/USER-GUIDE-BASIC.md` add `### Block ads, trackers and malware with blocklists` right after the section `### Block private / loopback destinations (or allowlist specific hosts)`, with the download command and the run command given in Context, one sentence on exceptions with `--allow`, the coverage limits, and the link to the series guide — done when: the section exists and its two commands are copied exactly from Context
3. [done] In `docs/DOCKER-GUIDE.md` add a short section `Blocklists` at the end of the configuration-file section (as a `###` heading, so no section number changes) that mounts a **directory** read-only at `/etc/rusty-conduit/lists`, says why a single-file mount misses updates (the update replaces the file by a rename), and links to the series guide for a scheduled update — done when: the heading exists and the numbered headings are unchanged
4. [done] In `docs/PERFORMANCE-AND-SIZING.md` add one paragraph on blocklist memory with the figures in Context, saying that they were measured in the engine's benchmark — done when: the paragraph names 2,055,437 names and 24.7 MB
5. [done] In `README.md` add a `**Blocklists:**` bullet directly after the bullet about the allowlist and blocklist, or as the second bullet of the feature list if there is none, linking to the new section of the basic guide — done when: `grep -n 'Blocklists' README.md` shows it
6. [done] In `DOX.md` add a Feature Map entry `**Subscribed blocklists**` after the allow/block entry (or last if there is none), with its Start and Files, and a project rule: this tool reads list files and never downloads them, and `--allow` next to a list holds exceptions only — done when: both are in `DOX.md`

## Verify
```sh
grep -q 'block_lists' docs/USER-GUIDE-ADVANCED.md
grep -q 'RUSTY_CONDUIT_BLOCK_LIST' docs/USER-GUIDE-ADVANCED.md
grep -q 'pro-onlydomains.txt' docs/USER-GUIDE-BASIC.md
grep -q 'BLOCKLISTS.md' docs/DOCKER-GUIDE.md
grep -q '24.7 MB' docs/PERFORMANCE-AND-SIZING.md
grep -q 'Blocklists' README.md
grep -q 'Subscribed blocklists' DOX.md
test -z "$(git status --porcelain -- src tests Cargo.toml Cargo.lock)"
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- the code does something other than what Context says → stop, set Status: needs-human — reason: the difference
- a guide has no place that matches a sub-task → stop, set Status: needs-human — reason: the file and the heading list
- a check in Verify still fails after two attempts → stop, set Status: needs-human — reason: the command and its output

## Log
- (append-only, one line per event)
- sub-task 1: stopped before writing any text; a Context fact differs from the code (first Escalate-when item)

- planner answer: use the corrected per-format sentence and the note on IP and CIDR rules, both now in Context; the figures are confirmed
- sub-task 1: row, sample key and Blocklist files section in the advanced guide; also the --allow row, the fatal-error and notice lists, and the validate notes
- sub-task 2: blocklist section in the basic guide, plus the --allow warning in the section before it
- sub-task 3: Blocklists section at the end of section 3 of the Docker guide
- sub-task 4: blocklist memory paragraph in the sizing guide, under its own heading in section 2
- sub-task 5: Blocklists bullet in README.md after the allowlist / blocklist bullet
- sub-task 6: project rule and Feature Map entry in DOX.md; blocklist files added to the validate entry

## Evidence
- (append-only: command → observed result)
- real debug binary, `--block-list` with one list per format, plain HTTP: hosts file `0.0.0.0 hosts-entry.invalid` → name 403, `sub.` 502 (passed the filter, did not resolve); domain list → name 403, `sub.` 403; AdGuard `||…^` → name 403, `sub.` 403
- engine v0.9.0 `src/blocklist.rs:8-9` → "Hosts files (...): blocks exactly the names given, not their subdomains"
- sub-task 1: `grep -n 'block_lists' docs/USER-GUIDE-ADVANCED.md` → 35:| `--block-list <PATH>` | `RUSTY_CONDUIT_BLOCK_LIST` | `block_lists; 58:- **Files:** at most 32. A path in `block_lists` is used exactly as; 79:# block_lists = ["/etc/rusty-conduit/lists/pro.txt"]; 125:- More than 32 `--block-list` / `block_lists` files.
- sub-task 2: `grep -n -F -e '### Block ads, trackers and malware with blocklists' -e 'mkdir -p lists && curl -fsSL -o lists/pro.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt' -e 'rusty-conduit --block-list lists/pro.txt' docs/USER-GUIDE-BASIC.md` → 175:### Block ads, trackers and malware with blocklists; 180:mkdir -p lists && curl -fsSL -o lists/pro.txt https://raw.githubus; 181:rusty-conduit --block-list lists/pro.txt
- sub-task 3: `grep -n '^### Blocklists' docs/DOCKER-GUIDE.md && test "$(git show HEAD:docs/DOCKER-GUIDE.md | grep -E '^##+ [0-9]')" = "$(grep -E '^##+ [0-9]' docs/DOCKER-GUIDE.md)" && echo numbered headings unchanged` → 90:### Blocklists; numbered headings unchanged
- sub-task 4: `grep -n -o '2,055,437 different names in total, take 24.7 MB' docs/PERFORMANCE-AND-SIZING.md` → 53:2,055,437 different names in total, take 24.7 MB
- sub-task 5: `grep -n 'Blocklists' README.md` → 24:- **Blocklists:** Block ads, trackers, and malware with lists you d
- sub-task 6: `grep -n -o -e 'Blocklists are read, never downloaded' -e 'Subscribed blocklists' DOX.md` → 224:Blocklists are read, never downloaded; 264:Subscribed blocklists
- Verify: all 7 `grep -q` checks and the `git status --porcelain` check → exit 0; `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; `cargo test --locked` → exit 0, 105 passed, 0 failed; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- documented download and run commands with the debug binary (other ports) → 240864 names blocked, 0 lines skipped; a listed host 403, its subdomain 403, `socks5h://` refused
- sample TOML with `block_lists` uncommented, `validate --settings-only` → config OK; `validate` with a missing list → exit 1
