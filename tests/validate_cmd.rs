//! Binary tests for the `validate` subcommand and CLI usage exit codes.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFile(PathBuf);

impl TempFile {
    fn new(tag: &str, body: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rusty-conduit-validate-{tag}-{}-{n}.toml",
            std::process::id()
        ));
        fs::write(&path, body).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }

    fn name(&self) -> &str {
        self.0.file_name().unwrap().to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let bin = env!("CARGO_BIN_EXE_rusty-conduit");
    let out = Command::new(bin)
        .args(args)
        .env_remove("RUSTY_CONDUIT_CONFIG")
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn validate_defaults_exits_zero() {
    let (code, out, err) = run(&["validate"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("config OK: none"), "{out}");
}

#[test]
fn validate_with_valid_toml_exits_zero() {
    let ok = TempFile::new("valid-toml", "http_port = 3128\n");
    let (code, out, err) = run(&["validate", "--config", ok.path()]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("config OK:"), "{out}");
    assert!(out.contains(ok.path()), "{out}");
}

#[test]
fn validate_with_invalid_toml_exits_one() {
    let bad = TempFile::new("bad-toml", "http_port = \"nope\"\n");
    let (code, _, err) = run(&["validate", "--config", bad.path()]);
    assert_eq!(code, Some(1));
    assert!(err.contains("config invalid:"), "{err}");
}

#[test]
fn unknown_flag_exits_two() {
    let (code, _, _) = run(&["--no-such-flag"]);
    assert_eq!(code, Some(2));
}

#[test]
fn validate_checks_the_mitm_ca_files_unless_settings_only() {
    let ca = [
        "--mitm-ca-cert",
        "/nonexistent/ca.pem",
        "--mitm-ca-key",
        "/nonexistent/ca.key",
    ];
    let (code, out, err) = run(&[&ca[..], &["validate"]].concat());
    assert_eq!(code, Some(1), "{out}");
    assert!(
        err.starts_with("config invalid: MITM setup failed:"),
        "{err}"
    );

    let (code, out, err) = run(&[&ca[..], &["validate", "--settings-only"]].concat());
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("config OK: none"), "{out}");
}

#[test]
fn validate_checks_log_paths_unless_settings_only() {
    let log = "/nonexistent-rusty-conduit-dir/access.log";
    let (code, _, err) = run(&["--http-access-log", log, "validate"]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with("config invalid: cannot create --http-access-log /nonexistent-rusty-conduit-dir/access.log"),
        "{err}"
    );
    let (code, _, err) = run(&["--http-access-log", log, "validate", "--settings-only"]);
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn validate_checks_block_lists_unless_settings_only() {
    let good = TempFile::new("good-list", "ads.example.com\n");
    let empty = TempFile::new("empty-list", "# nothing\n");
    let missing = "/nonexistent-rusty-conduit-dir/list.txt";

    let (code, out, err) = run(&["--block-list", good.path(), "validate"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("config OK: none"), "{out}");

    let lists = [missing, good.path(), empty.path()].join(",");
    let (code, _, err) = run(&["--block-list", &lists, "validate"]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with(&format!(
            "config invalid: blocklist list.txt: cannot read {missing}: "
        )),
        "{err}"
    );
    assert!(
        err.contains(&format!("; blocklist {}", empty.name())),
        "{err}"
    );
    assert!(
        err.contains(&format!("{} has no usable entries", empty.path())),
        "{err}"
    );
    assert!(!err.contains(good.path()), "{err}");

    let (code, _, err) = run(&["--block-list", missing, "validate", "--settings-only"]);
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn validate_warns_about_allowed_missing_block_lists() {
    let missing = "/nonexistent-rusty-conduit-dir/list.txt";
    let args = [
        "--block-list",
        missing,
        "--allow-missing-block-list",
        "validate",
    ];
    let (code, out, err) = run(&args);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains(&format!(
            "WARN: blocklist list.txt: cannot read {missing}: "
        )),
        "{out}"
    );
    let (code, out, err) = run(&[&args[..], &["--settings-only"]].concat());
    assert_eq!(code, Some(0), "{err}");
    assert!(!out.contains("WARN"), "{out}");
}

#[test]
fn validate_resolves_the_inbound_password_unless_settings_only() {
    let config = TempFile::new(
        "auth",
        "[auth]\nusername = \"alice\"\npassword_file = \"/nonexistent/pw\"\n",
    );
    let (code, _, err) = run(&["validate", "--config", config.path()]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with(
            "config invalid: inbound authentication: cannot read the password: \
             password file /nonexistent/pw: "
        ),
        "{err}"
    );
    let (code, _, err) = run(&["validate", "--config", config.path(), "--settings-only"]);
    assert_eq!(code, Some(0), "{err}");

    // Half a configuration is wrong in the settings themselves.
    let (code, _, err) = run(&["--auth-user", "alice", "validate", "--settings-only"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("username but no password"), "{err}");
}

#[test]
fn validate_warns_about_inline_secrets_without_showing_them() {
    let config = TempFile::new(
        "inline",
        "[auth]\nusername = \"alice\"\npassword = \"canary-secret\"\n",
    );
    let (code, out, err) = run(&["validate", "--config", config.path(), "--settings-only"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("WARN: auth.password is set in clear text in the config file"),
        "{out}"
    );
    assert!(!out.contains("canary-secret"), "{out}");
    let world = "is accessible to other users";
    assert!(!out.contains(world), "no file is looked at: {out}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (mode, warns) in [(0o644, true), (0o600, false)] {
            fs::set_permissions(config.path(), fs::Permissions::from_mode(mode)).unwrap();
            let (code, out, err) = run(&["validate", "--config", config.path()]);
            assert_eq!(code, Some(0), "{err}");
            let warning = format!("WARN: --config {} {world}", config.path());
            assert_eq!(out.contains(&warning), warns, "{mode:o}: {out}");
        }
    }
}
