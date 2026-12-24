//! What a confused user types. All secrets are fake.
#![cfg(unix)]
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn tool(d: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_scrubrun"));
    c.args(args).env_clear().env("PATH", "/usr/bin:/bin").env("SCRUBRUN_DIR", d).env("SCRUBRUN_KEY", "test-key-not-real").current_dir(d);
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    c
}
fn av(d: &Path, args: &[&str], stdin: &str) -> Output {
    let mut ch = tool(d, args).stdin(Stdio::piped()).spawn().unwrap();
    let _ = ch.stdin.take().unwrap().write_all(stdin.as_bytes());
    ch.wait_with_output().unwrap()
}
fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}
fn ends_within(mut ch: std::process::Child, secs: u64) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        if ch.try_wait().unwrap().is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = ch.kill();
    let _ = ch.wait();
    false
}

#[test]
fn values_the_scrubber_cannot_match_are_refused() {
    let d = tempdir().unwrap();
    for v in ["ab      \n", "        \n", "a b c d\n"] {
        let o = av(d.path(), &["add", "K"], v);
        assert_eq!(o.status.code(), Some(2), "{v:?}");
        assert!(text(&o).contains("too short"), "{v:?}");
    }
    assert!(text(&av(d.path(), &["add", "K"], "")).contains("no value received"));
    assert!(av(d.path(), &["add", "K"], "my fake pass\n").status.success());
}

#[test]
fn a_closed_pipe_stops_the_command() {
    let d = tempdir().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let ch = tool(d.path(), &["run", "--", "yes"]).stdout(writer).stderr(Stdio::null()).spawn().unwrap();
    assert!(ends_within(ch, 10), "`run -- yes | head` never ended");
}

#[test]
fn ctrl_c_works_while_a_background_process_holds_the_output() {
    let d = tempdir().unwrap();
    let ch = tool(d.path(), &["run", "--", "sh", "-c", "sleep 30 & echo $! > pid"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(2)); // the shell is done, its `sleep` is not
    let kill = |a: &[&str]| Command::new("kill").args(a).status().unwrap().success();
    assert!(kill(&["-INT", &ch.id().to_string()]));
    let ended = ends_within(ch, 10);
    kill(&[std::fs::read_to_string(d.path().join("pid")).unwrap().trim()]);
    assert!(ended, "Ctrl-C was ignored");
}

#[test]
fn a_command_that_cannot_start_has_the_shell_exit_code() {
    let d = tempdir().unwrap();
    let o = av(d.path(), &["run", "--", "no-such-command-here"], "");
    assert_eq!(o.status.code(), Some(127));
    assert!(text(&o).contains("command not found"), "{}", text(&o));
    assert_eq!(av(d.path(), &["run", "--", "/etc/passwd"], "").status.code(), Some(126));
}

#[test]
fn a_missing_keychain_tool_says_what_to_do() {
    let d = tempdir().unwrap();
    for cmd in ["list", "init"] {
        let o = tool(d.path(), &[cmd]).env_remove("SCRUBRUN_KEY").env("PATH", d.path()).output().unwrap();
        assert!(!o.status.success() && text(&o).contains("Set SCRUBRUN_KEY"), "{cmd}: {}", text(&o));
    }
}

#[test]
fn a_damaged_vault_or_wrong_key_names_the_file_and_the_fix() {
    let d = tempdir().unwrap();
    assert!(av(d.path(), &["add", "K"], "fake-value-0123456789\n").status.success());
    let o = tool(d.path(), &["list"]).env("SCRUBRUN_KEY", "other").output().unwrap();
    assert!(text(&o).contains("vault.bin") && text(&o).contains("Check SCRUBRUN_KEY"), "{}", text(&o));
    std::fs::write(d.path().join("vault.bin"), "garbage").unwrap();
    let o = av(d.path(), &["add", "K"], "fake-value-0123456789\n");
    assert!(!o.status.success() && text(&o).contains("vault.bin") && text(&o).contains("Move it away"), "{}", text(&o));
}

#[test]
fn mistakes_get_an_answer_that_says_what_to_do() {
    let d = tempdir().unwrap();
    for (args, code, want) in [
        (&["run", "sh", "-c", "true"][..], 2, "put `--` before the command"),
        (&["run", "--help"], 0, "scrubrun run"),
        (&["add", "--help"], 0, "scrubrun add"),
        (&["help"], 0, "scrubrun add"),
        (&["lsit"], 2, "unknown command"),
        (&["add", "my key"], 2, "letters, digits and _"),
        (&["list"], 0, "no secrets stored"),
        (&["rm", "NOPE"], 2, "`scrubrun list`"),
    ] {
        let o = av(d.path(), args, "");
        assert_eq!(o.status.code(), Some(code), "{args:?}");
        assert!(text(&o).contains(want), "{args:?}: {}", text(&o));
    }
    assert!(av(d.path(), &["add", "K"], "fake-value-0123456789\n").status.success());
    assert!(text(&av(d.path(), &["add", "K"], "fake-value-9876543210\n")).contains("replaced"));
    assert!(text(&av(d.path(), &["add", "B"], "\u{1}\n")).contains("too short"));
}

#[test]
fn list_marks_stored_values_that_are_too_short_without_showing_them() {
    let d = tempdir().unwrap();
    // saved through the vault API, as versions up to 0.1.12 allowed
    let m = [("BLANK", "qz      "), ("GOOD", "fake-value-0123456789"), ("SPACED", "w j x k     ")];
    let m = m.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    scrubrun::vault::Vault::open(d.path(), "test-key-not-real").save(&m).unwrap();
    let o = av(d.path(), &["list"], "");
    assert_eq!(o.status.code(), Some(1));
    let out = text(&o);
    let marked: Vec<&str> = out.lines().filter(|l| l.contains("may not be redacted")).map(|l| l.split(' ').next().unwrap()).collect();
    assert_eq!(marked, ["BLANK", "SPACED"], "{out}");
    assert!(out.lines().any(|l| l == "GOOD"), "{out}");
    for part in ["qz", "w j", "wjxk", "fake-value"] {
        assert!(!out.contains(part), "{out}");
    }
    // the release notes say: under 4 non-space characters is printed as is, 4 to 7 is redacted
    let o = av(d.path(), &["run", "--only", "BLANK", "--", "sh", "-c", "echo \"[$BLANK]\""], "");
    assert!(text(&o).contains("[qz      ]"), "{}", text(&o));
    let o = av(d.path(), &["run", "--only", "SPACED", "--", "sh", "-c", "echo \"[$SPACED]\""], "");
    assert!(!text(&o).contains("w j x k"), "{}", text(&o));
}
