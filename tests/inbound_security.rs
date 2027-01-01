//! The real binary with inbound authentication, the self-loop guard, `--block-private`, and
//! `--block-list` files that cannot be used.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rusty_conduit::config::Config;
use rusty_conduit::logging::{AccessLogConfig, AccessLogger, LogLevel, Logger};
use rusty_conduit::server::{EngineHandlers, ListenPlan, Server};
use rusty_conduit::{build_engines_with, routing_state};

const TIMEOUT: Duration = Duration::from_secs(20);
/// `alice:canary-pw` in Base64.
const ALICE: &str = "YWxpY2U6Y2FuYXJ5LXB3";
const PASSWORD: &str = "canary-pw";

fn command(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rusty-conduit"));
    for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("RUSTY_CONDUIT_")) {
        cmd.env_remove(name);
    }
    cmd.args(args).stdout(Stdio::null()).stderr(Stdio::piped());
    cmd
}

/// A port that is free right now.
/// Counts up through a range that no system assigns ports from by itself, so a test running at
/// the same time can't be handed this port. Each test process starts somewhere else in it.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = (std::process::id() % 1000) as u16 * 12;
    loop {
        let port = 20_000 + (start + NEXT.fetch_add(1, Ordering::Relaxed)) % 12_000;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// A running proxy with HTTP and SOCKS on one port.
struct Proxy {
    child: Child,
    addr: SocketAddr,
    /// What it logged up to the line that says it listens.
    startup: String,
}

impl Proxy {
    fn start(args: &[&str]) -> Self {
        Self::start_with(args, &[])
    }

    fn start_with(args: &[&str], env: &[(&str, &str)]) -> Self {
        // Another process may still take the port first, so try a few.
        let mut failed = String::new();
        for _ in 0..5 {
            let port = free_port();
            let port_arg = port.to_string();
            let mut child = command(args)
                .args(["--http-port", &port_arg, "--socks-port", &port_arg])
                .envs(env.iter().copied())
                .spawn()
                .unwrap();
            let mut log = BufReader::new(child.stderr.take().unwrap());
            let mut startup = String::new();
            while log.read_line(&mut startup).unwrap() > 0 {
                if startup.contains("proxy listening on") {
                    // Keep reading, or the proxy would block on a full pipe.
                    std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
                    return Self {
                        child,
                        addr: SocketAddr::from(([127, 0, 0, 1], port)),
                        startup,
                    };
                }
            }
            let _ = child.wait();
            failed = startup;
        }
        panic!("did not start: {failed}");
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.addr).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream
    }

    /// Status code and raw response of `GET http://target/`, with `extra` header lines.
    fn get(&self, target: &str, extra: &str) -> (u16, String) {
        self.request(&format!(
            "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n{extra}Connection: close\r\n\r\n"
        ))
    }

    fn connect_status(&self, target: &str, extra: &str) -> u16 {
        self.request(&format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{extra}\r\n"
        ))
        .0
    }

    fn request(&self, request: &str) -> (u16, String) {
        let mut stream = self.connect();
        stream.write_all(request.as_bytes()).unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        (head.split(' ').nth(1).unwrap().parse().unwrap(), head)
    }

    /// The method chosen for a SOCKS5 greeting that offers `methods`.
    fn socks5_method(&self, methods: &[u8]) -> (TcpStream, u8) {
        let mut stream = self.connect();
        stream.write_all(&[5, methods.len() as u8]).unwrap();
        stream.write_all(methods).unwrap();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], 5);
        (stream, reply[1])
    }

    /// RFC 1929 status for `alice` with `password`.
    fn socks5_login(&self, password: &str) -> (TcpStream, u8) {
        let (mut stream, method) = self.socks5_method(&[0, 2]);
        assert_eq!(method, 2);
        let mut login = vec![1, 5];
        login.extend_from_slice(b"alice");
        login.push(password.len() as u8);
        login.extend_from_slice(password.as_bytes());
        stream.write_all(&login).unwrap();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).unwrap();
        (stream, reply[1])
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The log of a start that must fail with exit code 1, before it listens.
fn failed_start(args: &[&str]) -> String {
    let mut child = command(args).spawn().unwrap();
    let mut log = String::new();
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    while reader.read_line(&mut log).unwrap() > 0 {
        if log.contains("listening on") {
            let _ = child.kill();
            let _ = child.wait();
            panic!("started: {log}");
        }
    }
    assert_eq!(child.wait().unwrap().code(), Some(1), "{log}");
    log
}

/// The SOCKS5 reply code of a `CONNECT` to `target`.
fn socks5_connect(stream: &mut TcpStream, target: SocketAddr) -> u8 {
    let SocketAddr::V4(target) = target else {
        panic!("IPv4 only")
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).unwrap();
    reply[1]
}

/// An HTTP server that answers every request with `200` and its request head.
fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut head = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                while reader.read_line(&mut head).is_ok_and(|n| n > 2) {}
                let credentials = head.to_lowercase().contains("proxy-authorization");
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nx-saw-credentials: {credentials}\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
            });
        }
    });
    addr
}

struct TempFile(PathBuf);

impl TempFile {
    fn new(text: &str) -> Self {
        let file = Self::missing();
        std::fs::write(&file.0, text).unwrap();
        file
    }

    fn missing() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        Self(std::env::temp_dir().join(format!(
            "rc-it-inbound-{}-{}.txt",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        )))
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn assert_authenticates(proxy: &Proxy) {
    let origin = origin();
    let target = origin.to_string();
    let good = format!("Proxy-Authorization: Basic {ALICE}\r\n");
    // `alice:wrong`
    let bad = "Proxy-Authorization: Basic YWxpY2U6d3Jvbmc=\r\n";

    for extra in ["", bad] {
        let (status, head) = proxy.get(&target, extra);
        assert_eq!(status, 407, "{head}");
        assert!(
            head.to_lowercase().contains("proxy-authenticate: basic"),
            "{head}"
        );
        assert_eq!(proxy.connect_status(&target, extra), 407);
    }
    let (status, head) = proxy.get(&target, &good);
    assert_eq!(status, 200, "{head}");
    assert!(
        head.contains("x-saw-credentials: false"),
        "the origin never sees the proxy credentials: {head}"
    );
    assert_eq!(proxy.connect_status(&target, &good), 200);

    assert_eq!(proxy.socks5_method(&[0]).1, 0xFF, "no-auth is refused");
    assert_ne!(proxy.socks5_login("wrong").1, 0);
    let (mut stream, status) = proxy.socks5_login(PASSWORD);
    assert_eq!(status, 0);
    assert_eq!(socks5_connect(&mut stream, origin), 0);

    // SOCKS4 has no password, so it is refused.
    let mut stream = proxy.connect();
    let port = origin.port().to_be_bytes();
    stream
        .write_all(&[4, 1, port[0], port[1], 127, 0, 0, 1, 0])
        .unwrap();
    let mut reply = [0; 8];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0x5B);

    assert!(
        proxy.startup.contains(" auth=on ")
            && proxy
                .startup
                .contains("inbound authentication enabled: user \"alice\""),
        "{}",
        proxy.startup
    );
    assert!(!proxy.startup.contains(PASSWORD), "{}", proxy.startup);
}

#[test]
fn clients_must_authenticate_with_flags_env_or_toml() {
    let secret = TempFile::new(&format!("{PASSWORD}\n"));
    assert_authenticates(&Proxy::start(&[
        "--auth-user",
        "alice",
        "--auth-password-file",
        secret.path(),
    ]));
    assert_authenticates(&Proxy::start_with(
        &[],
        &[
            ("RUSTY_CONDUIT_AUTH_USER", "alice"),
            ("RUSTY_CONDUIT_AUTH_PASSWORD", PASSWORD),
        ],
    ));
    let config = TempFile::new("[auth]\nusername = \"alice\"\npassword_env = \"RC_IT_PW\"\n");
    assert_authenticates(&Proxy::start_with(
        &["--config", config.path()],
        &[("RC_IT_PW", PASSWORD)],
    ));
}

#[test]
fn authentication_is_off_by_default() {
    let proxy = Proxy::start(&[]);
    let origin = origin();
    assert_eq!(proxy.get(&origin.to_string(), "").0, 200);
    let (mut stream, method) = proxy.socks5_method(&[0]);
    assert_eq!(method, 0);
    assert_eq!(socks5_connect(&mut stream, origin), 0);
    assert!(proxy.startup.contains(" auth=off "), "{}", proxy.startup);
}

#[test]
fn unusable_credentials_stop_the_start() {
    let missing = TempFile::missing();
    for (args, problem) in [
        (&["--auth-user", "alice"][..], "username but no password"),
        (
            &["--auth-password", PASSWORD],
            "has a password but no username",
        ),
        (
            &[
                "--auth-user",
                "alice",
                "--auth-password-file",
                missing.path(),
            ],
            "cannot read the password",
        ),
        (
            &["--auth-user", "a:b", "--auth-password", PASSWORD],
            "contains a colon",
        ),
    ] {
        let log = failed_start(args);
        let fatal = log.lines().last().unwrap();
        assert!(fatal.contains("FATAL") && fatal.contains(problem), "{log}");
        assert!(!log.contains(PASSWORD), "{log}");
    }
}

#[test]
fn requests_to_the_proxy_itself_are_refused() {
    let proxy = Proxy::start(&[]);
    for host in ["127.0.0.1", "localhost"] {
        let target = format!("{host}:{}", proxy.addr.port());
        assert_eq!(proxy.get(&target, "").0, 403, "{target}");
        assert_eq!(proxy.connect_status(&target, ""), 403, "{target}");
    }
    let (mut stream, _) = proxy.socks5_method(&[0]);
    assert_eq!(socks5_connect(&mut stream, proxy.addr), 0x02);
}

/// The guard of [`routing_state`] covers a port that is known only once the server is bound.
#[tokio::test]
async fn a_registered_ephemeral_port_is_refused() {
    let cfg = Config::default();
    let quiet = Logger::with_writer(LogLevel::Quiet, Box::new(std::io::sink()));
    let access = AccessLogger::start(
        AccessLogConfig::new(LogLevel::Quiet, cfg.log_format, None, None),
        quiet.clone(),
    )
    .await
    .unwrap();
    let routing = routing_state(&cfg, None).unwrap();
    let page = cfg.error_page_template().unwrap();
    let (http, socks) = build_engines_with(
        Arc::clone(&routing),
        &cfg,
        None,
        None,
        page,
        &access,
        &quiet,
    );
    let server = Server::bind(
        ListenPlan::Multiplexed("127.0.0.1:0".parse().unwrap()),
        Arc::new(EngineHandlers::new(http, socks)),
        quiet,
    )
    .await
    .unwrap();
    server.register_self_loop_guard(routing.load().self_loop_guard().unwrap());
    let addr = server.local_http_addr().unwrap();
    let token = server.shutdown_token();
    let run = tokio::spawn(server.run());
    let head = tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        write!(
            stream,
            "GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut head = [0; 12];
        stream.read_exact(&mut head).unwrap();
        head
    })
    .await
    .unwrap();
    assert_eq!(&head, b"HTTP/1.1 403");
    token.cancel();
    run.await.unwrap();
}

#[test]
fn block_private_refuses_private_destinations_except_allowed_ones() {
    let origin = origin();
    let by_ip = origin.to_string();
    // A name is checked by the addresses it resolves to.
    let by_name = format!("localhost:{}", origin.port());
    let config = TempFile::new("block_private = true\n");
    for args in [&["--block-private"][..], &["--config", config.path()]] {
        let proxy = Proxy::start(args);
        for target in [&by_ip, &by_name] {
            assert_eq!(proxy.get(target, "").0, 403, "{target}");
            assert_eq!(proxy.connect_status(target, ""), 403, "{target}");
        }
        let (mut stream, _) = proxy.socks5_method(&[0]);
        assert_eq!(socks5_connect(&mut stream, origin), 0x02);
    }

    let proxy = Proxy::start(&["--block-private", "--allow", "127.0.0.1"]);
    assert_eq!(proxy.get(&by_ip, "").0, 200);
}

#[test]
fn an_unusable_block_list_stops_the_start() {
    let missing = TempFile::missing();
    let empty = TempFile::new("# nothing\n");
    let good = TempFile::new("listed.invalid\n");
    for (bad, problem) in [
        (&missing, "cannot read"),
        (&empty, "has no usable entries"),
        (
            &TempFile(std::env::temp_dir().join(".")),
            "not a regular file",
        ),
    ] {
        let log = failed_start(&["--block-list", good.path(), "--block-list", bad.path()]);
        let fatal = log.lines().last().unwrap();
        assert!(
            fatal.contains("FATAL") && fatal.contains("config invalid: blocklist"),
            "{log}"
        );
        assert!(fatal.contains(problem), "{log}");
    }
}

#[test]
fn a_missing_block_list_may_be_allowed_and_keeps_the_allowlist() {
    let origin = origin().to_string();
    let missing = TempFile::missing();
    let good = TempFile::new("listed.invalid\n");
    let allow_missing = ["--allow-missing-block-list", "--block-list", good.path()];
    let with_missing = [&allow_missing[..], &["--block-list", missing.path()]].concat();

    // Nothing but the missing list stands in the way.
    let proxy = Proxy::start(&with_missing);
    assert!(
        proxy
            .startup
            .contains("it blocks nothing until the file can be read"),
        "{}",
        proxy.startup
    );
    assert_eq!(proxy.get(&origin, "").0, 200);
    assert_eq!(proxy.get("listed.invalid", "").0, 403);

    // `--allow` must not turn into "allow everything" because a list is missing.
    let allow = ["--allow", "ok.invalid"];
    let proxy = Proxy::start(&[&with_missing[..], &allow].concat());
    assert_eq!(proxy.get(&origin, "").0, 403);

    // With every file loaded, its rules are exceptions.
    let proxy = Proxy::start(&[&allow_missing[..], &allow].concat());
    assert_eq!(proxy.get(&origin, "").0, 200);

    let config = TempFile::new(&format!(
        "allow_missing_block_list = true\nallow = [\"ok.invalid\"]\nblock_lists = [{:?}]\n",
        missing.path()
    ));
    let proxy = Proxy::start(&["--config", config.path()]);
    assert_eq!(proxy.get(&origin, "").0, 403);
}
