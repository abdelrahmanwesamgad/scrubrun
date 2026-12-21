//! Security regression tests. All secrets are fake.
use std::fs;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tempfile::tempdir;

const EXE: &str = env!("CARGO_BIN_EXE_scrubrun");
const FAKE: &str = "AVRTfake/Zq9+k3y=Wm7_Xp2\"Rb5\\Tn8";

/// `scan` used to build a fresh scrubber (about 40 encoded patterns) for every line, so a file of
/// many short lines took minutes. It must be linear in the input.
#[test]
fn scan_of_many_short_lines_is_fast() {
    let d = tempdir().unwrap();
    let f = d.path().join("lines.txt");
    fs::write(&f, "\n".repeat(300_000)).unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let r = scrubrun::scan::scan(&[f], &[("K".into(), FAKE.into())]);
        let _ = tx.send(r.len());
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(20)).expect("scan did not finish in 20 s"), 0);
}

/// The scan must still find a vault secret per line after the reuse.
#[test]
fn scan_still_reports_vault_secret_lines() {
    let d = tempdir().unwrap();
    let f = d.path().join("t.txt");
    fs::write(&f, format!("nothing\nleak: {FAKE}\nnothing\nleak again {FAKE}\n")).unwrap();
    let r = scrubrun::scan::scan(&[f], &[("K".into(), FAKE.into())]);
    let lines: Vec<usize> = r.iter().filter(|x| x.kind.starts_with("vault secret (")).map(|x| x.line).collect();
    assert_eq!(lines, vec![2, 4]);
}

/// SIGTERM/SIGINT/SIGHUP are catchable: a --subst file must not be left holding the real value.
#[cfg(unix)]
#[test]
#[allow(clippy::zombie_processes)] // failure paths panic before wait; the child is killed on timeout
fn termination_signal_restores_subst_files() {
    for sig in ["TERM", "INT", "HUP"] {
        let d = tempdir().unwrap();
        let run = |args: &[&str]| {
            let mut c = Command::new(EXE);
            c.args(args).env_clear().env("PATH", "/usr/bin:/bin").env("SCRUBRUN_DIR", d.path()).env("SCRUBRUN_KEY", "k-not-real").current_dir(d.path());
            c
        };
        let mut add = run(&["add", "API_KEY"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
        use std::io::Write;
        writeln!(add.stdin.take().unwrap(), "{FAKE}").unwrap();
        assert!(add.wait().unwrap().success());
        let orig = "token={{vault:API_KEY}}\n";
        let f = d.path().join("conf.txt");
        fs::write(&f, orig).unwrap();
        let mut ch = run(&["run", "--subst", "conf.txt", "--", "sleep", "20"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let t = Instant::now();
        while fs::read_to_string(&f).unwrap() == orig {
            assert!(t.elapsed() < Duration::from_secs(10), "substitution never happened");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(Command::new("kill").arg(format!("-{sig}")).arg(ch.id().to_string()).status().unwrap().success());
        let t = Instant::now();
        let mut done = false;
        while t.elapsed() < Duration::from_secs(10) {
            if ch.try_wait().unwrap().is_some() {
                done = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if !done {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        assert!(done, "scrubrun ignored SIG{sig} or did not stop its child");
        assert_eq!(fs::read_to_string(&f).unwrap(), orig, "SIG{sig} left the real secret in the --subst file");
    }
}

/// Evidence, not a bug: the vault and its directory are owner-only and hold no plaintext.
#[cfg(unix)]
#[test]
fn vault_is_owner_only_and_not_plaintext() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempdir().unwrap();
    let dir = d.path().join("v");
    let mut c = Command::new(EXE);
    c.args(["add", "API_KEY"]).env_clear().env("SCRUBRUN_DIR", &dir).env("SCRUBRUN_KEY", "k-not-real").stdin(Stdio::piped()).stdout(Stdio::null());
    let mut ch = c.spawn().unwrap();
    use std::io::Write;
    writeln!(ch.stdin.take().unwrap(), "{FAKE}").unwrap();
    assert!(ch.wait().unwrap().success());
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("vault.bin")), 0o600);
    assert!(!fs::read(dir.join("vault.bin")).unwrap().windows(8).any(|w| w == &FAKE.as_bytes()[..8]));
}
