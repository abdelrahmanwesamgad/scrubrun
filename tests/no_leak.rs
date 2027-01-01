//! Fake secrets only. Each test is a way a real value used to stay visible or get lost.
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

const V: &str = "FAKEsecret-0123456789-abcdef";

fn start(vault: &Path, cwd: &Path, args: &[&str], stdin: &str) -> Child {
    let mut c = Command::new(env!("CARGO_BIN_EXE_scrubrun"))
        .args(args).current_dir(cwd).env("SCRUBRUN_DIR", vault).env("SCRUBRUN_KEY", "test key")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    c
}
fn sr(vault: &Path, cwd: &Path, args: &[&str], stdin: &str) -> Output {
    start(vault, cwd, args, stdin).wait_with_output().unwrap()
}
fn all(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn a_private_key_is_stored_whole_and_every_line_is_hidden() {
    let (v, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let lines: Vec<String> = (0..5).map(|i| format!("FakeKeyLine{i}abcdefghijklmnopqrstuvwxyz0123456789")).collect();
    let pem = format!("-----BEGIN FAKE KEY-----\n{}\n-----END FAKE KEY-----", lines.join("\n"));
    assert!(all(&sr(v.path(), d.path(), &["add", "PEM"], &format!("{pem}\n"))).contains("7 lines"));
    std::fs::write(d.path().join("k"), &pem).unwrap();
    for cmd in ["cat k", "head -3 k", "sed -n 4p k", "printf %s \"$PEM\"", "sed -n 3p k | base64"] {
        let o = all(&sr(v.path(), d.path(), &["run", "--", "sh", "-c", cmd], ""));
        assert!(o.contains("[REDACTED:PEM]") && !o.contains("FakeKeyLine") && !o.contains("RmFrZUtleUxpbm"), "{cmd}: {o}");
    }
    // the command gets the real thing
    let same = sr(v.path(), d.path(), &["run", "--", "sh", "-c", "printf %s \"$PEM\" | cmp - k && echo same"], "");
    assert!(all(&same).contains("same"), "{}", all(&same));
}

#[test]
fn subst_files_never_keep_the_value_and_keep_edits() {
    let (v, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (f, t) = (d.path().join("c.conf"), "token={{vault:TOK}}\n");
    sr(v.path(), d.path(), &["add", "TOK"], V);
    let read = || std::fs::read_to_string(&f).unwrap();

    std::fs::write(&f, t).unwrap();
    sr(v.path(), d.path(), &["run", "--subst", "c.conf", "--subst", "c.conf", "--", "true"], "");
    assert_eq!(read(), t, "same file twice");

    let a = start(v.path(), d.path(), &["run", "--subst", "c.conf", "--", "sleep", "0.6"], "");
    std::thread::sleep(std::time::Duration::from_millis(300));
    let b = start(v.path(), d.path(), &["run", "--subst", "c.conf", "--", "sleep", "0.6"], "");
    for p in [a, b] {
        p.wait_with_output().unwrap();
    }
    assert_eq!(read(), t, "two runs at once");

    sr(v.path(), d.path(), &["run", "--subst", "c.conf", "--", "sh", "-c", "echo added=1 >> c.conf"], "");
    assert_eq!(read(), format!("{t}added=1\n"), "edit by the command");

    let o = sr(v.path(), d.path(), &["run", "--subst", "c.conf", "--", "rm", "c.conf"], "");
    assert!(!f.exists(), "a file the command deleted came back");
    assert!(!all(&o).contains("WARNING"), "{}", all(&o));

    std::fs::write(&f, b"\xff{{vault:TOK}}").unwrap();
    assert!(!sr(v.path(), d.path(), &["run", "--subst", "c.conf", "--", "true"], "").status.success());
    assert_eq!(std::fs::read(&f).unwrap(), b"\xff{{vault:TOK}}");
}

#[test]
fn a_failed_start_does_not_print_the_value() {
    let (v, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    sr(v.path(), d.path(), &["add", "TOK"], V);
    let o = sr(v.path(), d.path(), &["run", "--", "{{vault:TOK}}"], "");
    assert!(!o.status.success() && !all(&o).contains(V), "{}", all(&o));
}

#[test]
fn secrets_added_at_once_are_all_kept() {
    let (v, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let ps: Vec<_> = (0..12).map(|i| start(v.path(), d.path(), &["add", &format!("K{i}")], &format!("{V}{i}"))).collect();
    for p in ps {
        assert!(p.wait_with_output().unwrap().status.success());
    }
    assert_eq!(all(&sr(v.path(), d.path(), &["list"], "")).lines().count(), 12);
}
