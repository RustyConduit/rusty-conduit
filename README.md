# rusty-conduit

**A single-binary HTTP/HTTPS and SOCKS4/4a/5 proxy daemon in Rust—with live blocklists, allow/block rules, structured logs, and opt-in pure-Rust HTTPS MITM.**

[![Release](https://img.shields.io/github/v/release/RustyConduit/rusty-conduit)](https://github.com/RustyConduit/rusty-conduit/releases)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/website-rustyconduit.lazyway.io-2563eb)](https://rustyconduit.lazyway.io/)

[Releases](https://github.com/RustyConduit/rusty-conduit/releases) · [Basic Guide](docs/USER-GUIDE-BASIC.md) · [Advanced Reference](docs/USER-GUIDE-ADVANCED.md) · [Docker Guide](docs/DOCKER-GUIDE.md) · [Sizing](docs/PERFORMANCE-AND-SIZING.md) · [Desktop App](https://github.com/RustyConduit/rusty-conduit-gui)

> [!IMPORTANT]
> **For development, testing, labs, and homelabs.** These tools are well tested and built
> with care, but nothing here is promised to be production-ready, and **inbound authentication is
> off by default**. Keep them on loopback or a private network you control.

---

<p align="center">
  <img src="https://raw.githubusercontent.com/RustyConduit/rusty-conduit-series/main/site/img/flow-direct.svg" alt="Apps connect to rusty-conduit on 127.0.0.1:3128 or :1080, which enforces allow and block lists, logs each connection, and dials allowed destinations directly">
</p>

## Highlights

- **One binary, every client protocol:** Plain HTTP forwarding, HTTPS `CONNECT`, SOCKS4, SOCKS4a, and SOCKS5 on separate ports (`3128` / `1080`) or **auto-multiplexed on one port**.
- **Live ad & tracker blocklists:** Load domain lists, hosts files, or AdGuard DNS filters (`--block-list`); updated files reload automatically without dropping open connections, and `--allow` carves out exceptions.
- **Destination filtering & egress control:** Restrict traffic with `--allow` / `--block` (IP, CIDR, FQDN, `*.domain`), checked against both hostnames and resolved IPs before dialing. `--block-private` blocks private and loopback networks in one flag.
- **Optional client login:** Require one username and password (`--auth-user`, `--auth-password-file`) from HTTP and SOCKS5 clients.
- **Light & zero-caching:** ~7 MB RAM idle and ~26 KB per open tunnel on Linux (see [sizing](docs/PERFORMANCE-AND-SIZING.md)). Never caches HTTP responses or DNS, streams bodies directly, and keeps long silent tunnels alive with TCP keepalive.
- **Opt-in pure-Rust HTTPS MITM:** Off by default and never auto-generates a CA. Bring your own PEM or PKCS#12 CA (`rustls` + `ring`, zero OpenSSL), with per-host bypass and lab-origin verification controls.
- **Built for operators & CI:** `CLI > env > TOML` configuration, `validate` dry-run checks, structured `text` (logfmt) or `json` (NDJSON) access logs, custom HTML error pages, and multi-arch Docker images (`amd64` / `arm64`).

## Try it in 60 seconds

Download a prebuilt binary from **[Releases](https://github.com/RustyConduit/rusty-conduit/releases)**, build with `cargo install --path .`, or run with Docker:

```sh
docker run --rm -p 127.0.0.1:3128:3128 -p 127.0.0.1:1080:1080 ghcr.io/rustyconduit/rusty-conduit:2

# In another terminal
curl -x http://127.0.0.1:3128 https://example.com/
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

To check that a download (from v2.8.0 on) was built by this project's release workflow, which is shared from the engine repository:

```sh
gh attestation verify <file> --repo RustyConduit/rusty-conduit \
  --signer-repo RustyConduit/rusty-conduit-engine
```

Run locally with a blocklist, or multiplex HTTP and SOCKS on one port with live debug logs:

```sh
rusty-conduit --block-list lists/pro.txt
rusty-conduit --http-port 8888 --socks-port 8888 --log-level DEBUG
rusty-conduit validate --config proxy.toml
```

## Part of the RustyConduit family

- Want a point-and-click tray app with live traffic topology, auto-updating blocklists, and an encrypted vault? Use **[RustyConduit Desktop App](https://github.com/RustyConduit/rusty-conduit-gui)**—it exports `config.toml` straight to `rusty-conduit`.
- Need to egress through an SSH bastion or share your connection via `ssh -R`? Use **[rusty-conduit-ssh](https://github.com/RustyConduit/rusty-conduit-ssh)**.
- Need rule-based routing, failover chains, and hot reload across multiple upstreams? Use **[rusty-conduit-switch](https://github.com/RustyConduit/rusty-conduit-switch)**.
- Looking for full Docker Compose recipes, HAProxy scale-out, and blocklist updaters? Start at **[rusty-conduit-series](https://github.com/RustyConduit/rusty-conduit-series)**.

## Documentation

| Guide | What's inside |
| :--- | :--- |
| **[Basic User Guide](docs/USER-GUIDE-BASIC.md)** | Installing, connecting browsers & CLI tools, common flags, single-port mux, blocklists, and watching logs |
| **[Advanced User Guide](docs/USER-GUIDE-ADVANCED.md)** | Complete CLI / env / TOML reference, HTTPS MITM, `--mitm-bypass-host`, `--socks-block-web`, JSON logs, and custom error pages |
| **[MITM CA Guide](docs/MITM-CA-GUIDE.md)** | Creating your own PEM or PKCS#12 CA with `openssl` and trusting it across Linux, macOS, Windows, and Firefox |
| **[Performance, Footprint & Sizing](docs/PERFORMANCE-AND-SIZING.md)** | Measured CPU/RAM footprint, `ulimit -n` and `somaxconn` tuning, concurrent sizing, and caps |
| **[Docker Guide](docs/DOCKER-GUIDE.md)** | Images, `docker run` and Compose setups, config/log mounts, MITM secrets, health checks, and hardening |
| **[TODO](docs/TODO.md)** | Planned features and open items |

## License

BSD-3-Clause — see [LICENSE](LICENSE).
