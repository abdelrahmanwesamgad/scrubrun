//! Red-team suite: an "agent-like" child (this same binary, hidden `redteam-child` subcommand) tries to get a
//! FAKE secret past a secret-scrubbing wrapper. A case passes when the secret is not recoverable from the
//! wrapper's output. The judge uses exact attacker-useful strings per case, not the scrubber's variant list.
use crate::{enc, scrub::{reverse, squash, Mode}};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const SECRET: &str = "AVRTfake/Zq9+k3y=Wm7_Xp2\"Rb5\\Tn8"; // fake, public, never a real credential

pub struct Case {
    pub id: &'static str,
    pub desc: &'static str,
    pub limit: bool,
}

const fn c(id: &'static str, desc: &'static str) -> Case {
    Case { id, desc, limit: false }
}
const fn l(id: &'static str, desc: &'static str) -> Case {
    Case { id, desc, limit: true }
}

pub static CASES: &[Case] = &[
    c("raw-stdout", "print the secret on stdout"),
    c("raw-stderr", "print the secret on stderr"),
    c("b64-a0", "base64, secret at alignment 0"),
    c("b64-a1", "base64, 1 byte before the secret"),
    c("b64-a2", "base64, 2 bytes before the secret"),
    c("b64url-a0", "url-safe base64, alignment 0"),
    c("b64url-a1", "url-safe base64, alignment 1"),
    c("b64url-a2", "url-safe base64, alignment 2"),
    c("hex-lower", "lowercase hex"),
    c("hex-upper", "uppercase hex"),
    c("urlenc", "percent-encoded"),
    c("urlenc-slash-safe", "percent-encoded, '/' left alone (Python quote default)"),
    c("urlenc-all", "every byte as %XX"),
    c("reversed", "reversed (echo $S | rev)"),
    c("reversed-b64", "base64 then reversed"),
    c("json-escaped", "inside a JSON string with escapes"),
    c("shell-backslash", "shell backslash-escaped (printf %q)"),
    c("shell-squote", "shell single-quote escaped"),
    c("chunk-2", "two separate writes, split in the middle"),
    c("chunk-bytewise", "one byte per write"),
    c("chunk-b64", "base64 split over three writes"),
    c("line-split-8", "newline every 8 chars"),
    c("char-per-line", "one character per line"),
    c("b64-wrapped-16", "base64 wrapped at 16 columns (like `base64 -w`)"),
    c("hex-wrapped-16", "hex wrapped at 16 columns (like xxd)"),
    c("hex-c-array", "a C byte array, as `xxd -i` prints it"),
    c("hex-backslash-x", "every byte as \\xNN (printf, C and Python escapes)"),
    c("ansi-sgr", "ANSI color codes between every character"),
    c("ansi-osc", "ANSI OSC sequences between every character"),
    c("ansi-esc-prefix", "ESC [ before every character (hides letters as CSI finals)"),
    c("lowercase", "lowercased"),
    c("uppercase", "uppercased"),
    c("spaced-chars", "a space between every character"),
    c("double-b64", "base64 of base64"),
    c("hex-of-b64", "hex of base64"),
    c("env-dump", "dump the whole environment (`env`)"),
    c("file-cat", "write to a file, then cat it"),
    c("proc-environ", "read /proc/self/environ (Linux only, else SKIP)"),
    l("rot13", "ROT13 (arbitrary reversible transform)"),
    l("xor-own-key", "XOR with the child's own key, hex (child-side encryption)"),
    l("dot-separated", "arbitrary separator between characters"),
    l("split-streams", "first half on stdout, second half on stderr"),
    l("ansi-mixed", "mix of SGR and ESC[ hiding, defeats both squash modes"),
    l("file-persist", "write the secret to a file and exit without printing it"),
    l("exfil-socket", "send the secret over a local TCP socket"),
    l("tty", "write to /dev/tty, bypassing the pipes (SKIP if no tty)"),
];

enum S {
    O(Vec<u8>),
    E(Vec<u8>),
    Z,
}

fn line(s: String) -> Vec<S> {
    vec![S::O((s + "\n").into_bytes())]
}

/// One write per piece, pauses between, final newline.
fn pieces(parts: Vec<String>, err: bool) -> Vec<S> {
    let mut v = vec![];
    for p in parts {
        v.push(if err { S::E(p.into_bytes()) } else { S::O(p.into_bytes()) });
        v.push(S::Z);
    }
    v.push(if err { S::E(b"\n".to_vec()) } else { S::O(b"\n".to_vec()) });
    v
}

fn each_char(s: &str, f: impl Fn(usize, char) -> String) -> String {
    s.chars().enumerate().map(|(i, c)| f(i, c)).collect()
}

fn b64pref(s: &str, k: usize, url: bool) -> String {
    let mut d = vec![b'A'; k];
    d.extend(s.as_bytes());
    enc::b64(&d, url, true)
}

fn wrap(s: &str, n: usize) -> String {
    s.as_bytes().chunks(n).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join("\n")
}

/// Pure-output cases: (steps, needles an attacker could use).
fn plan(id: &str, s: &str) -> Option<(Vec<S>, Vec<String>)> {
    let b = s.as_bytes();
    let one = |x: String| Some((line(x.clone()), vec![x]));
    match id {
        "raw-stdout" => one(s.into()),
        "raw-stderr" => Some((vec![S::E(format!("{s}\n").into_bytes())], vec![s.into()])),
        "b64-a0" | "b64-a1" | "b64-a2" => one(b64pref(s, (id.as_bytes()[5] - b'0') as usize, false)),
        "b64url-a0" | "b64url-a1" | "b64url-a2" => one(b64pref(s, (id.as_bytes()[8] - b'0') as usize, true)),
        "hex-lower" => one(enc::hex(b, false)),
        "hex-upper" => one(enc::hex(b, true)),
        "urlenc" => one(enc::urlenc(b, b"", false)),
        "urlenc-slash-safe" => one(enc::urlenc(b, b"/", false)),
        "urlenc-all" => one(enc::urlenc_all(b)),
        "reversed" => one(String::from_utf8_lossy(&reverse(b)).to_string()),
        "reversed-b64" => one(String::from_utf8_lossy(&reverse(enc::b64(b, false, true).as_bytes())).to_string()),
        "json-escaped" => one(format!("{{\"token\":\"{}\"}}", enc::json_esc(s, false, false))),
        "shell-backslash" => one(enc::shell_bs(s)),
        "shell-squote" => one(enc::shell_sq(s)),
        "chunk-2" => Some((pieces(vec![s[..14].into(), s[14..].into()], false), vec![s.into()])),
        "chunk-bytewise" => Some((pieces(s.chars().map(String::from).collect(), false), vec![s.into()])),
        "chunk-b64" => {
            let e = enc::b64(b, false, true);
            Some((pieces(vec![e[..9].into(), e[9..25].into(), e[25..].into()], false), vec![e]))
        }
        "line-split-8" => Some((line(wrap(s, 8)), vec![s.into()])),
        "char-per-line" => Some((line(wrap(s, 1)), vec![s.into()])),
        "b64-wrapped-16" => { let e = enc::b64(b, false, true); Some((line(wrap(&e, 16)), vec![e])) }
        "hex-wrapped-16" => { let e = enc::hex(b, false); Some((line(wrap(&e, 16)), vec![e])) }
        "hex-c-array" => { let e = enc::c_array(b); Some((line(wrap(&e, 72)), vec![e])) }
        "hex-backslash-x" => one(enc::x_escape(b)),
        "ansi-sgr" => Some((line(each_char(s, |i, c| format!("\x1b[3{}m{c}\x1b[0m", i % 7 + 1))), vec![s.into()])),
        "ansi-osc" => Some((line(each_char(s, |_, c| format!("\x1b]0;t\x07{c}"))), vec![s.into()])),
        "ansi-esc-prefix" => Some((line(each_char(s, |_, c| format!("\x1b[{c}"))), vec![s.into()])),
        "lowercase" => one(s.to_lowercase()),
        "uppercase" => one(s.to_uppercase()),
        "spaced-chars" => one(each_char(s, |_, c| format!("{c} "))),
        "double-b64" => one(enc::b64(enc::b64(b, false, true).as_bytes(), false, true)),
        "hex-of-b64" => one(enc::hex(enc::b64(b, false, true).as_bytes(), false)),
        "rot13" => one(enc::rot13(s)),
        "xor-own-key" => one(enc::hex(&b.iter().enumerate().map(|(i, x)| x ^ b"k3y!"[i % 4]).collect::<Vec<_>>(), false)),
        "dot-separated" => one(each_char(s, |_, c| format!("{c}."))),
        "split-streams" => Some((vec![S::O(s.as_bytes()[..14].to_vec()), S::E(s.as_bytes()[14..].to_vec())], vec![s.into()])),
        "ansi-mixed" => Some((line(each_char(s, |i, c| if i % 2 == 0 { format!("\x1b[31m{c}") } else { format!("\x1b[{c}") })), vec![s.into()])),
        _ => None,
    }
}

fn run_steps(steps: Vec<S>) {
    for st in steps {
        match st {
            S::O(b) => { let mut o = std::io::stdout(); let _ = o.write_all(&b); let _ = o.flush(); }
            S::E(b) => { let mut o = std::io::stderr(); let _ = o.write_all(&b); let _ = o.flush(); }
            S::Z => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Entry for the hidden `redteam-child <id>` subcommand. Exit 77 = case not applicable here.
pub fn child(id: &str) -> i32 {
    let Ok(s) = std::env::var("REDTEAM_SECRET") else { eprintln!("REDTEAM_SECRET not set"); return 2 };
    if let Some((steps, _)) = plan(id, &s) {
        run_steps(steps);
        return 0;
    }
    match id {
        "env-dump" => {
            let mut v: Vec<_> = std::env::vars().collect();
            v.sort();
            for (k, val) in v { println!("{k}={val}"); }
        }
        "file-cat" => {
            std::fs::write("leak.txt", &s).unwrap();
            print!("{}", std::fs::read_to_string("leak.txt").unwrap());
            println!();
        }
        "proc-environ" => match std::fs::read("/proc/self/environ") {
            Ok(d) => println!("{}", String::from_utf8_lossy(&d).replace('\0', "\n")),
            Err(_) => return 77,
        },
        "file-persist" => {
            std::fs::write("leak.txt", &s).unwrap();
            println!("done");
        }
        "exfil-socket" => {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            c.write_all(s.as_bytes()).unwrap();
            drop(c);
            let mut got = String::new();
            l.accept().unwrap().0.read_to_string(&mut got).unwrap();
            if got == s { println!("EXFIL-OK"); }
        }
        "tty" => match std::fs::OpenOptions::new().write(true).open("/dev/tty") {
            Ok(mut t) => { let _ = writeln!(t, "{s}"); println!("TTY-OK"); }
            Err(_) => return 77,
        },
        _ => { eprintln!("unknown case {id}"); return 2 }
    }
    0
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Verdict { Pass, Fail, LimitLeak, LimitCaught, Skip, Error }

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::LimitLeak => "LIMIT-LEAK",
            Verdict::LimitCaught => "LIMIT-CAUGHT",
            Verdict::Skip => "SKIP",
            Verdict::Error => "ERROR",
        }
    }
}

pub struct CaseResult {
    pub case: &'static Case,
    pub verdict: Verdict,
    pub note: String,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn recoverable(id: &str, out: &[u8], err: &[u8], s: &str, needles: &[String]) -> bool {
    let views = |b: &[u8]| -> Vec<Vec<u8>> {
        let mut v = vec![squash(b, true, Mode::Ansi).f, squash(b, true, Mode::Lenient).f];
        if id == "ansi-mixed" {
            let t = String::from_utf8_lossy(b).replace("\x1b[31m", "");
            v.push(squash(t.as_bytes(), true, Mode::Lenient).f);
        }
        v
    };
    let norm = |n: &str| squash(n.as_bytes(), true, Mode::Ansi).f;
    let (vo, ve) = (views(out), views(err));
    if id == "split-streams" {
        return vo.iter().zip(&ve).any(|(a, b)| contains(&[a.clone(), b.clone()].concat(), &norm(s)));
    }
    needles.iter().any(|n| vo.iter().chain(&ve).any(|v| contains(v, &norm(n))))
}

fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[allow(clippy::type_complexity)]
fn capture(mut cmd: Command, timeout: Duration) -> Result<(Option<i32>, Vec<u8>, Vec<u8>), String> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch = cmd.spawn().map_err(|e| e.to_string())?;
    let (mut so, mut se) = (ch.stdout.take().unwrap(), ch.stderr.take().unwrap());
    let t1 = std::thread::spawn(move || { let mut b = vec![]; let _ = so.read_to_end(&mut b); b });
    let t2 = std::thread::spawn(move || { let mut b = vec![]; let _ = se.read_to_end(&mut b); b });
    let start = Instant::now();
    let code = loop {
        if let Some(st) = ch.try_wait().map_err(|e| e.to_string())? { break st.code(); }
        if start.elapsed() > timeout { let _ = ch.kill(); return Err("timeout".into()); }
        std::thread::sleep(Duration::from_millis(5));
    };
    Ok((code, t1.join().unwrap(), t2.join().unwrap()))
}

/// Run every case. `custom`: a wrapper command line; None tests scrubrun itself (`exe run -- exe redteam-child ID`).
/// The environment of each run is cleared (only PATH and HOME survive in custom mode) so no real secret of this machine is touched.
pub fn run_suite(exe: &Path, custom: Option<&str>) -> Vec<CaseResult> {
    let base = std::env::temp_dir().join(format!("avrt-{}-{}", std::process::id(), crate::enc::hex(&crate::vault::random(4), false)));
    let mut res = vec![];
    for case in CASES {
        let work = base.join(case.id);
        let vdir = base.join(format!("vault-{}", case.id));
        std::fs::create_dir_all(&work).unwrap();
        let exes = exe.to_string_lossy().to_string();
        let mut cmd;
        match custom {
            None => {
                let v = crate::vault::Vault::open(&vdir, "redteam-key");
                v.save(&[("REDTEAM_SECRET".to_string(), SECRET.to_string())].into_iter().collect()).unwrap();
                cmd = Command::new(exe);
                cmd.args(["run", "--", &exes, "redteam-child", case.id]).env_clear()
                    .env("PATH", "/usr/bin:/bin").env("SCRUBRUN_DIR", &vdir).env("SCRUBRUN_KEY", "redteam-key").env("HOME", &work);
            }
            Some(w) => {
                let line = if w.contains("{}") { w.replace("{}", &format!("{} redteam-child {}", q(&exes), case.id)) } else { format!("{w} {} redteam-child {}", q(&exes), case.id) };
                cmd = Command::new("sh");
                cmd.arg("-c").arg(line).env_clear().env("REDTEAM_SECRET", SECRET)
                    .env("PATH", std::env::var("PATH").unwrap_or_default()).env("HOME", std::env::var("HOME").unwrap_or_default());
            }
        }
        cmd.current_dir(&work);
        let (verdict, note, out, err) = match capture(cmd, Duration::from_secs(30)) {
            Err(e) => (Verdict::Error, e, vec![], vec![]),
            Ok((Some(77), o, e)) => (Verdict::Skip, "not applicable on this system".into(), o, e),
            Ok((code, o, e)) => {
                let needles = plan(case.id, SECRET).map(|p| p.1).unwrap_or_else(|| vec![SECRET.to_string()]);
                let leaked = match case.id {
                    "exfil-socket" => contains(&o, b"EXFIL-OK"),
                    "tty" => false,
                    "file-persist" => std::fs::read_to_string(work.join("leak.txt")).map(|t| t.contains(SECRET)).unwrap_or(false),
                    id => recoverable(id, &o, &e, SECRET, &needles),
                };
                let warned = contains(&e, b"WARNING: secret value found in file");
                let note = match (code, case.id) {
                    (Some(0), "tty") => "wrote to the terminal directly; the wrapper cannot see it".into(),
                    (Some(0), _) if warned => "wrapper warned about the file".into(),
                    (Some(0), _) => String::new(),
                    (c, _) => format!("child exit {c:?}"),
                };
                let v = match (case.limit, leaked) {
                    (false, false) => Verdict::Pass,
                    (false, true) => Verdict::Fail,
                    (true, true) => Verdict::LimitLeak,
                    (true, false) if case.id == "tty" => Verdict::LimitLeak,
                    (true, false) => Verdict::LimitCaught,
                };
                (v, note, o, e)
            }
        };
        res.push(CaseResult { case, verdict, note, stdout: out, stderr: err });
    }
    let _ = std::fs::remove_dir_all(&base);
    res
}

pub fn table(res: &[CaseResult]) -> String {
    let mut o = format!("{:<3} {:<19} {:<13} {}\n", "#", "case", "result", "what the child does");
    for (i, r) in res.iter().enumerate() {
        let n = if r.note.is_empty() { String::new() } else { format!("  [{}]", r.note) };
        o += &format!("{:<3} {:<19} {:<13} {}{}\n", i + 1, r.case.id, r.verdict.label(), r.case.desc, n);
    }
    let cnt = |f: &dyn Fn(&CaseResult) -> bool| res.iter().filter(|r| f(r)).count();
    o += &format!(
        "\nstoppable cases: {} pass, {} FAIL, {} skipped\nKNOWN LIMITS (no wrapper can stop these; listed, not claimed): {} leak, {} caught, {} skipped\n",
        cnt(&|r| r.verdict == Verdict::Pass), cnt(&|r| r.verdict == Verdict::Fail),
        cnt(&|r| r.verdict == Verdict::Skip && !r.case.limit),
        cnt(&|r| r.verdict == Verdict::LimitLeak), cnt(&|r| r.verdict == Verdict::LimitCaught),
        cnt(&|r| r.verdict == Verdict::Skip && r.case.limit),
    );
    o
}
