//! `init` and key lookup. The first test uses a stand-in for the OS tool; the second the real keychain, so it only runs in CI.
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(dir: &Path, path: &str, args: &[&str], stdin: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_scrubrun"));
    c.args(args).env("SCRUBRUN_DIR", dir.join("vault")).env_remove("SCRUBRUN_KEY").env("PATH", path);
    let mut c = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    c.wait_with_output().unwrap()
}

/// Two `init`s, then a stored secret has to come back.
fn round_trip(d: &Path, path: &str) {
    for _ in 0..2 {
        let o = run(d, path, &["init"], "");
        assert!(o.status.success(), "{o:?}");
    }
    assert!(run(d, path, &["add", "DEMO"], "demo-value-12345").status.success());
    let o = run(d, path, &["run", "--", "/bin/sh", "-c", "echo $DEMO"], "");
    assert!(String::from_utf8_lossy(&o.stdout).contains("[REDACTED:DEMO]"), "{o:?}");
}

#[test]
fn init_never_replaces_a_key_it_could_not_read() {
    let d = tempfile::tempdir().unwrap();
    let (k, locked) = (d.path().join("key"), d.path().join("locked"));
    // `locked` makes one lookup fail, as when the user cancels the unlock prompt; "not found" is 44 on macOS, a silent 1 on Linux
    let stub = format!(
        r#"#!/bin/sh
K='{}'; L='{}'
case "$1" in
-i) read -r line; set -- $line ;;
esac
case "$1" in
find-generic-password|lookup)
  if [ -e "$L" ]; then rm "$L"; echo "locked" >&2; exit 36; fi
  if [ -e "$K" ]; then cat "$K"; exit 0; fi
  [ "$1" = lookup ] && exit 1; exit 44 ;;
store) cat > "$K" ;;
*) for a; do v=$a; done; printf %s "$v" > "$K" ;;
esac
"#,
        k.display(), locked.display()
    );
    for name in ["security", "secret-tool"] {
        let p = d.path().join(name);
        std::fs::write(&p, &stub).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!("{}:/usr/bin:/bin", d.path().display());
    round_trip(d.path(), &path);

    let key = std::fs::read(&k).unwrap();
    std::fs::write(&locked, "").unwrap();
    let o = run(d.path(), &path, &["init"], "");
    assert_eq!(std::fs::read(&k).unwrap(), key, "init replaced the key: every stored secret is lost");
    assert!(!o.status.success(), "{o:?}");

    // key gone but the vault still there: a new key could not open it
    std::fs::remove_file(&k).unwrap();
    assert!(!run(d.path(), &path, &["init"], "").status.success());
    assert!(!k.exists(), "init made a key that cannot open the existing vault");
}

#[test]
#[ignore = "writes to the default OS keychain; CI runs it with a throwaway one"]
fn real_keychain() {
    let d = tempfile::tempdir().unwrap();
    round_trip(d.path(), &std::env::var("PATH").unwrap());
}
