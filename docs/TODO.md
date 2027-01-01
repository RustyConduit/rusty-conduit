# TODO

Features not yet in `rusty-conduit`. The [Advanced User Guide](USER-GUIDE-ADVANCED.md#6-protocol-matrix) lists what each protocol supports today.

## 1. Proxy authentication
- **Several users:** Today there is one username and password. Several users in the TOML config or in an htpasswd-style file with hashed passwords (Argon2 or bcrypt), rather than plaintext CLI flags.

## 2. SOCKS5 `UDP ASSOCIATE` and `BIND`
- RFC 1928 `UDP ASSOCIATE` (`0x03`) for DNS over UDP, QUIC/HTTP3, and other UDP protocols, with relay socket management, client-IP restriction, idle timeouts, and UDP session logging.
- `BIND` (`0x02`) for legacy active-mode protocols, if needed.

## 3. TLS-over-SOCKS MITM inspection
- An opt-in flag (for example `--mitm-socks-tls`) to sniff the TLS `ClientHello` on SOCKS connections, inspect decrypted HTTP/1.1 or HTTP/2 traffic when HTTP ALPN is detected, and pass other TLS protocols through unchanged.

## 4. Upstream chaining
- Upstream proxy chaining: forward traffic through another HTTP or SOCKS5 proxy. The shared engine already supports it, and `rusty-conduit-switch` exposes it.

## 5. Operations and observability
- **Log rotation:** Reopen `--http-access-log` and `--socks-log` on `SIGHUP` (Unix) for `logrotate`, and optionally rotate by size or time.
- **Metrics:** An optional Prometheus `/metrics` listener (active connections, bytes transferred, MITM cert-cache hits, misses, and evictions).
- **Config reload:** Hot-reload settings that do not affect listeners (log level, filters) without dropping active tunnels.

## 6. Packaging
- Static `musl` Linux builds alongside the current glibc builds.
- Sample service definitions: a `systemd` unit (Linux), a `launchd` plist (macOS), and a Windows service wrapper.
