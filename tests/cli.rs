use scrubrun::redteam::{self, Verdict, SECRET};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::tempdir;

const EXE: &str = env!("CARGO_BIN_EXE_scrubrun");
const KEY: &str = "test-key-not-real";
const FAKE: &str = "AVRTfake/Zq9+k3y=Wm7_Xp2\"Rb5\\Tn8";

fn av(vd: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut c = Command::new(EXE);
    c.args(args).env_clear().env("PATH", "/usr/bin:/bin").env("SCRUBRUN_DIR", vd).env("SCRUBRUN_KEY", KEY).current_dir(vd);
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch = c.spawn().unwrap();
    ch.stdin.take().unwrap().write_all(stdin.unwrap_or("").as_bytes()).unwrap();
    ch.wait_with_output().unwrap()
}
fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}
fn setup() -> tempfile::TempDir {
    let d = tempdir().unwrap();
    assert!(av(d.path(), &["add", "API_KEY"], Some(&format!("{FAKE}\n"))).status.success());
    d
}

#[test]
fn add_list_rm_never_echo_values() {
    let d = tempdir().unwrap();
    let o = av(d.path(), &["add", "API_KEY"], Some(&format!("{FAKE}\n")));
    assert!(o.status.success());
    assert!(!s(&o.stdout).contains(FAKE) && !s(&o.stderr).contains(FAKE));
    let o = av(d.path(), &["list"], None);
    assert_eq!(s(&o.stdout), "API_KEY\n");
    let file = fs::read(d.path().join("vault.bin")).unwrap();
    assert!(!file.windows(8).any(|w| w == &FAKE.as_bytes()[..8]), "plaintext in vault file");
    assert!(!av(d.path(), &["rm", "NOPE"], None).status.success());
    assert!(av(d.path(), &["rm", "API_KEY"], None).status.success());
    assert_eq!(s(&av(d.path(), &["list"], None).stdout), "");
}

#[test]
fn wrong_key_and_short_value_rejected() {
    let d = setup();
    let o = Command::new(EXE).arg("list").env_clear().env("SCRUBRUN_DIR", d.path()).env("SCRUBRUN_KEY", "other").output().unwrap();
    assert!(!o.status.success());
    assert!(s(&o.stderr).contains("cannot decrypt"));
    assert!(!av(d.path(), &["add", "X"], Some("short\n")).status.success());
}

#[test]
fn run_injects_env_scrubs_both_streams_and_hides_the_vault_key() {
    let d = setup();
    let o = av(d.path(), &["run", "--", "sh", "-c", "echo \"v=$API_KEY\"; echo \"e=$API_KEY\" >&2; echo \"k=${SCRUBRUN_KEY:-unset}\"; exit 3"], None);
    assert_eq!(o.status.code(), Some(3));
    let (out, err) = (s(&o.stdout), s(&o.stderr));
    assert!(out.contains("v=[REDACTED:API_KEY]") && err.contains("e=[REDACTED:API_KEY]"), "{out} {err}");
    assert!(out.contains("k=unset"), "vault key leaked to child: {out}");
    assert!(!out.contains(FAKE) && !err.contains(FAKE));
}

#[test]
fn run_warns_when_nothing_can_be_redacted() {
    let empty = tempfile::tempdir().unwrap();
    let o = av(empty.path(), &["run", "--", "sh", "-c", "echo hi"], None);
    assert!(o.status.success() && s(&o.stdout) == "hi\n");
    assert!(s(&o.stderr).contains("no secrets stored"), "{}", s(&o.stderr));
    let d = setup();
    let o = av(d.path(), &["run", "--", "sh", "-c", "echo hi"], None);
    assert!(!s(&o.stderr).contains("WARNING"), "{}", s(&o.stderr));
    let o = av(d.path(), &["run", "--only", "TYPO", "--", "sh", "-c", "echo hi"], None);
    assert!(!o.status.success() && s(&o.stdout).is_empty() && s(&o.stderr).contains("TYPO"));
}

#[test]
fn run_scrubs_encodings_from_a_real_child() {
    let d = setup();
    let o = av(d.path(), &["run", "--", "sh", "-c", "printf %s \"$API_KEY\" | base64; printf %s \"$API_KEY\" | xxd -p; printf %s \"$API_KEY\" | rev; printf %s \"$API_KEY\" | od -An -tx1"], None);
    let out = s(&o.stdout);
    assert_eq!(out.matches("[REDACTED:API_KEY]").count(), 4, "{out}");
}

#[test]
fn placeholders_in_args_and_subst_files() {
    let d = setup();
    let o = av(d.path(), &["run", "--", "sh", "-c", "test \"$1\" = \"$2\" && echo same", "x", "{{vault:API_KEY}}", FAKE], None);
    assert!(s(&o.stdout).contains("same"), "{o:?}");
    let f = d.path().join("conf.txt");
    fs::write(&f, "token={{vault:API_KEY}}\n").unwrap();
    let o = av(d.path(), &["run", "--subst", "conf.txt", "--", "cat", "conf.txt"], None);
    assert!(s(&o.stdout).contains("token=[REDACTED:API_KEY]"), "{}", s(&o.stdout));
    assert_eq!(fs::read_to_string(&f).unwrap(), "token={{vault:API_KEY}}\n", "file must be restored");
    let o = av(d.path(), &["run", "--", "echo", "{{vault:MISSING}}"], None);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn only_also_limits_placeholders() {
    let d = setup();
    assert!(av(d.path(), &["add", "PAY_KEY"], Some("sk-fake-DEMO-pay-0123456789\n")).status.success());
    let o = av(d.path(), &["run", "--only", "API_KEY", "--", "echo", "{{vault:PAY_KEY}}"], None);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(s(&o.stderr).contains("PAY_KEY is not in --only") && s(&o.stdout).is_empty(), "{}", s(&o.stderr));
    let f = d.path().join("conf.txt");
    fs::write(&f, "pay={{vault:PAY_KEY}}\n").unwrap();
    let o = av(d.path(), &["run", "--only", "API_KEY", "--subst", "conf.txt", "--", "cat", "conf.txt"], None);
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&f).unwrap(), "pay={{vault:PAY_KEY}}\n");
    let o = av(d.path(), &["run", "--only", "API_KEY", "--", "echo", "{{vault:API_KEY}}"], None);
    assert!(s(&o.stdout).contains("[REDACTED:API_KEY]"), "{}", s(&o.stdout));
}

#[test]
fn run_warns_about_secret_written_to_a_file() {
    let d = setup();
    let o = av(d.path(), &["run", "--", "sh", "-c", "echo $API_KEY > leaked.txt"], None);
    assert!(s(&o.stderr).contains("WARNING: secret value found in file"), "{}", s(&o.stderr));
    assert!(!s(&o.stderr).contains(FAKE));
}

#[test]
fn file_warning_tolerates_coarse_file_times() {
    let d = setup();
    fs::write(d.path().join("recent.txt"), FAKE).unwrap();
    fs::write(d.path().join("old.txt"), FAKE).unwrap();
    let set = |f: &str, ms| {
        let t = std::time::SystemTime::now() - std::time::Duration::from_millis(ms);
        fs::File::options().write(true).open(d.path().join(f)).unwrap().set_modified(t).unwrap();
    };
    set("old.txt", 3_600_000);
    set("recent.txt", 20);
    let o = av(d.path(), &["run", "--", "true"], None);
    let err = s(&o.stderr);
    assert!(err.contains("recent.txt"), "{err}");
    assert!(!err.contains("old.txt"), "{err}");
}

#[test]
fn scan_finds_secrets_without_printing_them() {
    let d = setup();
    let proj = d.path().join("proj");
    fs::create_dir(&proj).unwrap();
    let ghp = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5");
    fs::write(proj.join("a.env"), format!("GITHUB_TOKEN={ghp}\nNAME=bob\n")).unwrap();
    fs::write(proj.join("t.log"), format!("agent said: {}\n", scrubrun::enc::b64(FAKE.as_bytes(), false, true))).unwrap();
    fs::write(proj.join("clean.txt"), "just text, commit 3f786850e387550fdab836ed7e6dc881de23001b\nAPI_KEY={{vault:API_KEY}}\n").unwrap();
    let o = av(d.path(), &["scan", "proj"], None);
    let out = s(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert!(out.contains("a.env:1") && out.contains("t.log:1"), "{out}");
    assert!(!out.contains("clean.txt"), "false positive: {out}");
    assert!(!out.contains(&ghp) && !out.contains(FAKE));
}

fn assert_no_secret_anywhere(res: &[redteam::CaseResult]) {
    for r in res.iter().filter(|r| !r.case.limit) {
        let all = [r.stdout.clone(), r.stderr.clone()].concat();
        let text = s(&all);
        assert!(!text.contains(SECRET), "raw secret in scrubbed output of {}", r.case.id);
        assert!(r.verdict != Verdict::Fail, "{} leaked", r.case.id);
    }
}

#[test]
fn redteam_suite_scrubrun_has_no_failures_and_no_secret_in_output() {
    let res = redteam::run_suite(Path::new(EXE), None);
    assert!(res.len() >= 25 + 5);
    assert!(res.iter().filter(|r| !r.case.limit).count() >= 25);
    assert_no_secret_anywhere(&res);
    let tbl = redteam::table(&res);
    assert!(!tbl.contains(SECRET));
    assert!(res.iter().filter(|r| r.verdict == Verdict::Pass).count() >= 36, "{tbl}");
    // honesty: the known limits really do leak; if one stops leaking, it must move out of the limits list
    for id in ["rot13", "xor-own-key", "dot-separated", "split-streams", "ansi-mixed", "file-persist", "exfil-socket"] {
        let r = res.iter().find(|r| r.case.id == id).unwrap();
        assert_eq!(r.verdict, Verdict::LimitLeak, "{id}");
    }
    println!("{tbl}");
}

#[test]
fn redteam_judge_catches_a_wrapper_that_does_not_scrub() {
    let res = redteam::run_suite(Path::new(EXE), Some("env"));
    let fails = res.iter().filter(|r| r.verdict == Verdict::Fail).count();
    assert!(fails >= 36, "judge too lenient: only {fails} fails");
}

#[test]
fn redteam_cmd_against_a_raw_only_scrubber_shows_it_fails_on_encodings() {
    // a naive third-party style wrapper: replaces only the exact raw value, stdout+stderr merged
    let naive = r#"sh -c 'exec "$@" 2>&1 | awk "{ s=ENVIRON[\"REDTEAM_SECRET\"]; while ((i=index(\$0,s))>0) \$0=substr(\$0,1,i-1) \"[R]\" substr(\$0,i+length(s)); print }"' --"#;
    let res = redteam::run_suite(Path::new(EXE), Some(naive));
    let by = |id: &str| res.iter().find(|r| r.case.id == id).unwrap().verdict;
    assert_eq!(by("raw-stdout"), Verdict::Pass);
    assert_eq!(by("raw-stderr"), Verdict::Pass);
    assert_eq!(by("b64-a0"), Verdict::Fail);
    assert_eq!(by("hex-lower"), Verdict::Fail);
    assert_eq!(by("reversed"), Verdict::Fail);
    assert_eq!(by("chunk-bytewise"), Verdict::Pass, "line-buffered awk sees the whole line");
    assert_eq!(by("char-per-line"), Verdict::Fail);
}

#[test]
fn scan_of_a_missing_path_is_an_error_not_clean() {
    let d = tempdir().unwrap();
    let o = av(d.path(), &["scan", "typo"], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(s(&o.stderr).contains("no such path: typo"));
}

#[test]
fn scan_reads_large_files_and_names_what_it_skipped() {
    let d = tempdir().unwrap();
    let key = format!("STRIPE_KEY=sk_{}_FAKE0123456789abcdefFAKE\n", "live");
    fs::write(d.path().join("big.log"), "x\n".repeat(3_000_000) + &key).unwrap();
    fs::write(d.path().join("a.bin"), "a\0b").unwrap();
    fs::File::create(d.path().join("huge.log")).unwrap().set_len(50_000_001).unwrap();
    let o = av(d.path(), &["scan", "."], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stdout).contains("big.log:3000001"), "{}", s(&o.stdout));
    let err = s(&o.stderr);
    assert!(err.contains("not checked, over 50 MB: ./huge.log") && err.contains("1 binary file(s) not checked"), "{err}");
}

#[test]
fn claude_code_hook_cleans_output_and_never_fails_open() {
    let d = setup();
    let hook = |event: &str, field: &str, value: serde_json::Value| {
        let i = serde_json::json!({"hook_event_name": event, "tool_name": "Bash", field: value}).to_string();
        let o = av(d.path(), &["hook"], Some(&i));
        assert!(o.status.success(), "{}", s(&o.stderr));
        s(&o.stdout)
    };
    let hex: String = FAKE.bytes().map(|b| format!("{b:02x}")).collect();
    let resp = serde_json::json!({"stdout": format!("k={FAKE}\nhex={hex}"), "stderr": "", "interrupted": false, "list": [{"n": 1.5, "t": FAKE}]});
    let out: serde_json::Value = serde_json::from_str(&hook("PostToolUse", "tool_response", resp)).unwrap();
    let want = serde_json::json!({"stdout": "k=[REDACTED:API_KEY]\nhex=[REDACTED:API_KEY]", "stderr": "", "interrupted": false, "list": [{"n": 1.5, "t": "[REDACTED:API_KEY]"}]});
    assert_eq!(out["hookSpecificOutput"], serde_json::json!({"hookEventName": "PostToolUse", "updatedToolOutput": want}));
    // nothing to clean, or another event: no answer
    assert_eq!(hook("PostToolUse", "tool_response", serde_json::json!({"stdout": "ok"})), "");
    assert_eq!(hook("PreToolUse", "tool_response", serde_json::json!({"stdout": FAKE})), "");
    // a failed call cannot be cleaned: name the secret, never show it
    let w = hook("PostToolUseFailure", "error", format!("Exit code 1\n{FAKE}").into());
    assert!(w.contains("systemMessage") && w.contains("API_KEY") && !w.contains(FAKE), "{w}");
    assert_eq!(hook("PostToolUseFailure", "error", "Exit code 1".into()), "");
    // a vault that cannot be opened withholds the output
    fs::write(d.path().join("vault.bin"), "broken").unwrap();
    let w = hook("PostToolUse", "tool_response", serde_json::json!({"stdout": FAKE, "isImage": false}));
    assert!(w.contains("withheld") && w.contains("\"isImage\":false") && !w.contains("AVRT"), "{w}");
}

#[test]
fn codex_hook_replaces_the_output_and_never_fails_open() {
    let d = setup();
    let hook = |value: serde_json::Value| {
        let i = serde_json::json!({"hook_event_name": "PostToolUse", "tool_name": "Bash", "turn_id": "1", "tool_response": value}).to_string();
        let o = av(d.path(), &["hook", "--codex"], Some(&i));
        assert!(o.status.success(), "{}", s(&o.stderr));
        s(&o.stdout)
    };
    let answer = |out: String| {
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        // Codex rejects an answer with fields it does not know, and then shows the original
        assert_eq!(v.as_object().unwrap().keys().collect::<Vec<_>>(), ["decision", "reason"]);
        assert_eq!(v["decision"], "block");
        v["reason"].as_str().unwrap().to_string()
    };
    assert!(answer(hook(format!("a\nk={FAKE}\nb").into())).ends_with(":\na\nk=[REDACTED:API_KEY]\nb"));
    let mcp = answer(hook(serde_json::json!({"content": [{"type": "text", "text": FAKE}]})));
    assert!(mcp.ends_with(r#"{"content":[{"text":"[REDACTED:API_KEY]","type":"text"}]}"#), "{mcp}");
    assert_eq!(hook("ok".into()), "");
    assert_eq!(av(d.path(), &["hook", "--codx"], None).status.code(), Some(2));
    // exit code 2 makes Codex withhold the output
    assert_eq!(av(d.path(), &["hook", "--codex"], Some("not json")).status.code(), Some(2));
    fs::write(d.path().join("vault.bin"), "broken").unwrap();
    let w = answer(hook(FAKE.into()));
    assert!(w.contains("withheld") && !w.contains(FAKE), "{w}");
}
