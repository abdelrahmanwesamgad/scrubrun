//! `tool | head` must not crash the tool once the reader is gone.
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
