//! Wrong arguments are errors, and `tool | head` must not crash.
#![cfg(unix)]
use std::process::{Command, Stdio};

#[test]
fn a_closed_stdout_is_not_a_crash() {
    let d = tempfile::tempdir().unwrap();
    let tool = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_scrubrun"));
        c.args(args).env("SCRUBRUN_DIR", d.path()).env("SCRUBRUN_KEY", "test-key-not-real").env("V", "fake-value-0123456789");
        c
    };
    assert!(tool(&["add", "K", "--from-env", "V"]).output().unwrap().status.success());
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let o = tool(&["list"]).stdout(writer).stderr(Stdio::piped()).output().unwrap();
    assert!(!String::from_utf8_lossy(&o.stderr).contains("panicked"), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn wrong_arguments_are_errors_and_never_echo_a_secret() {
    let d = tempfile::tempdir().unwrap();
    let tool = |key: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scrubrun")).args(args).stdin(Stdio::null()).current_dir(d.path())
            .env("SCRUBRUN_DIR", d.path().join("v")).env("SCRUBRUN_KEY", key).env("V", "fake-value-0123456789").output().unwrap()
    };
    for args in [&["add", "K", "fake-secret-as-arg"][..], &["add", "K", "--form-env", "V"], &["add", "K", "--from-env"], &["add", "K", "--from-env", "V", "x"],
                 &["list", "x"], &["rm", "K", "x"], &["redteam", "--bogus"], &["redteam", "--cmd"]] {
        let o = tool("k", args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(!String::from_utf8_lossy(&o.stderr).contains("fake-secret"), "{args:?}");
    }
    assert!(tool("k", &["add", "K", "--from-env", "V"]).status.success());
    std::fs::write(d.path().join("log.txt"), "fake-value-0123456789").unwrap();
    assert_eq!(tool("k", &["scan", "log.txt"]).status.code(), Some(1));
    // the vault cannot be opened: say so instead of just looking clean
    assert!(String::from_utf8_lossy(&tool("wrong", &["scan", "log.txt"]).stderr).contains("NOT looked for"));
}

#[test]
fn scan_finds_keys_glued_to_a_name_or_url() {
    let t = "ghp_fakefakefakefakefakefakefakefake1234";
    for l in [format!("X={t}"), format!("curl https://x.invalid/?a={t}"), format!("git clone https://{t}@github.invalid/a/b"), "u=eyJfake.eyJfake0123456789abcdef.fakefake".into()] {
        assert!(scrubrun::scan::scan_line(&l).iter().any(|(k, _)| k == "github token" || k == "jwt"), "{l}");
    }
}
