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
        assert!(scrubrun::scan::scan_line(&l).iter().any(|(k, _, _)| k == "github token" || k == "jwt"), "{l}");
    }
}

#[test]
fn scan_hides_names_paths_and_checksums_but_says_so() {
    use scrubrun::scan::scan_line;
    let strong = |l: &str| scan_line(l).iter().any(|(_, _, weak)| !weak);
    for l in [
        "access_token=self.access_token_2,", "keywords = \"a1-b2-c3-d4-e5\"", "tokenizer: \"bert-base-v2-1234\"",
        "  \"integrity\": \"sha512-fakeA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0fake==\"",
        "example.invalid/mod v1.2.3 h1:fakeA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8=",
        "com.example.app.WidgetControllerFactoryImpl2.createInstance3From", "path/to/Some1/Deep2/Folder3/WithManyParts4/File5.java",
    ] {
        assert!(!strong(l), "{l}");
    }
    for l in ["API_KEY=fake1234fake5678", "\"dbPassword\": \"fake-pass-99-word\"", "saw aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY in log", "k=aB3/E5fG7hJ9kL+mN3pQ5rS7tU9vW1xYaB3dE5fG"] {
        assert!(strong(l), "{l}");
    }
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("f"), "access_token=self.access_token_2,\n").unwrap();
    let run = |a: &[&str]| Command::new(env!("CARGO_BIN_EXE_scrubrun")).args(a).current_dir(d.path()).env("SCRUBRUN_DIR", d.path().join("v")).env("SCRUBRUN_KEY", "k").output().unwrap();
    let o = run(&["scan", "f"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stderr).contains("1 weak guess(es) not shown"));
    assert_eq!(run(&["scan", "--all", "f"]).status.code(), Some(1));
}

#[test]
fn scan_knows_newer_key_formats() {
    let keys = ["ghu_", "npm_", "hf_", "gsk_", "shpat_", "dop_v1_", "whsec_"].map(|p| format!("{p}{}", "Fake0123".repeat(9)));
    for k in keys.iter().map(String::as_str).chain(["ASIAFAKEFAKEFAKEFAKE", "pypi-AgEIfake-fake_fakefakefakefakefakefakefakefakefakefake"]) {
        assert!(scrubrun::scan::scan_line(&format!("v: {k}")).iter().any(|(kind, ..)| kind.contains("token") || kind.contains("key") || kind.contains("webhook")), "{k}");
    }
    for l in ["hf_transformers_model_loader_for_causal_lm", "npm_config_registry_and_other_long_names", "gsk_a_very_long_function_name_that_goes_on_and_on_and_on"] {
        assert!(scrubrun::scan::scan_line(l).iter().all(|(.., weak)| *weak), "{l}");
    }
}

#[test]
fn scan_reads_deep_folders_and_names_closed_ones() {
    let d = tempfile::tempdir().unwrap();
    let deep = d.path().join("d/".repeat(20));
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join(".env.example"), "X=ghp_fakefakefakefakefakefakefakefake1234\n").unwrap();
    let locked = d.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let (f, skipped) = scrubrun::scan::scan_with_skipped(&[d.path().to_path_buf()], &[]);
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert_eq!(f.len(), 1);
    if skipped.is_empty() {
        return; // root opens everything
    }
    assert!(skipped[0].0.ends_with("locked"));
}

#[test]
fn version_is_printed() {
    let o = Command::new(env!("CARGO_BIN_EXE_scrubrun")).arg("--version").output().unwrap();
    assert!(o.status.success());
    assert_eq!(String::from_utf8_lossy(&o.stdout), concat!("scrubrun ", env!("CARGO_PKG_VERSION"), "\n"));
}

#[test]
fn help_is_not_an_error() {
    let o = Command::new(env!("CARGO_BIN_EXE_scrubrun")).arg("--help").output().unwrap();
    assert!(o.status.success() && !o.stdout.is_empty());
}
