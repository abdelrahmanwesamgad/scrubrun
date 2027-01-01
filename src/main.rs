use scrubrun::{redteam, scan, scrub, scrub::Scrubber, vault};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

// std's print macros panic when the reader is gone (`| head`); losing the rest of the text is fine, crashing is not.
macro_rules! print { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stdout(), format_args!($($t)*)); }} }
macro_rules! println { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stdout(), format_args!("{}\n", format_args!($($t)*))); }} }
macro_rules! eprintln { ($($t:tt)*) => {{ let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{}\n", format_args!($($t)*))); }} }

const USAGE: &str = "scrubrun: run commands with secrets injected and every output scrubbed

  scrubrun init                       create the key in the OS keychain (or just an empty vault if SCRUBRUN_KEY is set)
  scrubrun add NAME [--from-env VAR]  store a secret (value read from stdin; never echoed)
  scrubrun list                       names only; marks values too short to redact (exit 1)
  scrubrun rm NAME
  scrubrun run [--only A,B] [--subst FILE]... -- CMD [ARGS]
                                         env injection, {{vault:NAME}} in args and --subst files, scrubbed stdout/stderr
  scrubrun scan [--all] PATH...       find secret-like values (exit 1 if any); values are never printed
  scrubrun hook [--codex]             Claude Code or Codex hook: cleans tool output before the model sees it (setup in the README)
  scrubrun redteam [--cmd WRAPPER]    run the bypass suite against scrubrun, or against any wrapper command

Key: SCRUBRUN_KEY env var, else the OS keychain. Store: $SCRUBRUN_DIR or ~/.scrubrun.";

fn open() -> Result<vault::Vault, String> {
    Ok(vault::Vault::open(&vault::default_dir(), &vault::resolve_key()?))
}

/// Counts what the scrubber can match: it ignores spaces, so "ab      " would be stored but never redacted.
fn too_short(val: &str) -> bool {
    scrub::squash(val.as_bytes(), true, scrub::Mode::Ansi).f.len() < 8
}

fn read_value(from_env: Option<String>) -> Result<String, String> {
    if let Some(v) = from_env {
        return std::env::var(&v).map_err(|_| format!("env var {v} not set"));
    }
    let tty = Command::new("stty").arg("-echo").stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
    if tty {
        eprint!("value (hidden): ");
    }
    let mut s = String::new();
    // piped: all of it, a private key has many lines. Typed: one line, or up to the END line of a pasted key.
    let r = if tty {
        loop {
            match std::io::stdin().read_line(&mut s) {
                Ok(n) if n > 0 && s.starts_with("-----BEGIN ") && !s.contains("-----END ") => continue,
                r => break r,
            }
        }
    } else {
        std::io::stdin().read_to_string(&mut s)
    };
    if tty {
        let _ = Command::new("stty").arg("echo").status();
        eprintln!("");
    }
    r.map_err(|e| match e.kind() {
        std::io::ErrorKind::InvalidData => "the value is not text (UTF-8). For a binary key, store its base64 form".to_string(),
        _ => e.to_string(),
    })?;
    let s = s.trim_end_matches(['\n', '\r']).to_string();
    Ok(s)
}

fn subst(s: &str, m: &BTreeMap<String, String>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{vault:") {
        let Some(j) = rest[i..].find("}}") else { break };
        let name = &rest[i + 8..i + j];
        let v = m.get(name).ok_or_else(|| format!("no secret named {name}"))?;
        out += &rest[..i];
        out += v;
        rest = &rest[i + j + 2..];
    }
    Ok(out + rest)
}

/// Forward SIGHUP/SIGINT/SIGTERM to the child instead of dying, so `run` can finish and restore --subst files.
/// (SIGKILL cannot be caught; see README.) The extern declarations avoid a libc dependency; signal numbers are the same on Linux and macOS.
#[cfg(unix)]
mod sig {
    use std::sync::atomic::{AtomicI32, Ordering::SeqCst};
    static CHILD: AtomicI32 = AtomicI32::new(0);
    static EARLY: AtomicI32 = AtomicI32::new(0);
    extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
        fn kill(pid: i32, sig: i32) -> i32;
    }
    extern "C" fn forward(sig: i32) {
        match CHILD.load(SeqCst) {
            0 => EARLY.store(sig, SeqCst), // arrived before the child existed
            pid => unsafe {
                kill(pid, sig);
            },
        }
    }
    pub fn install() {
        for s in [1, 2, 15] {
            unsafe { signal(s, forward as extern "C" fn(i32) as *const () as usize) };
        }
    }
    /// The child is gone: a signal has nobody to go to, so it stops scrubrun itself (0 is SIG_DFL).
    pub fn reset() {
        for s in [1, 2, 15] {
            unsafe { signal(s, 0) };
        }
    }
    pub fn set_child(pid: u32) {
        CHILD.store(pid as i32, SeqCst);
        let early = EARLY.load(SeqCst);
        if early != 0 {
            unsafe { kill(pid as i32, early) };
        }
    }
}

/// Restores --subst files when dropped. shortcut: a SIGKILL of scrubrun leaves the substituted file on disk; use a tmpfs copy to fix.
struct Restore {
    /// path, content before, content with the secrets filled in
    files: Vec<(PathBuf, String, String)>,
    secrets: BTreeMap<String, String>,
}
impl Drop for Restore {
    fn drop(&mut self) {
        for (p, orig, filled) in &self.files {
            let r = match std::fs::read(p) {
                // the command, or another run on the same file, changed it: keep that, and take the values out again
                Ok(now) if now != filled.as_bytes() => std::fs::write(p, unsubst(now, &self.secrets)),
                // the command deleted it: no value is left there, and bringing it back would undo the command
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                _ => std::fs::write(p, orig),
            };
            if let Err(e) = r {
                eprintln!("[scrubrun] WARNING: {} may still hold secrets: {e}", p.display());
            }
        }
    }
}

/// Every secret value back to its `{{vault:NAME}}`, longest first so that a value inside another does not cut it.
fn unsubst(mut d: Vec<u8>, m: &BTreeMap<String, String>) -> Vec<u8> {
    let mut by_len: Vec<_> = m.iter().collect();
    by_len.sort_by_key(|(_, v)| std::cmp::Reverse(v.len()));
    for (name, v) in by_len {
        let (v, mut out, mut i) = (v.as_bytes(), vec![], 0);
        while i < d.len() {
            if d[i..].starts_with(v) {
                out.extend(format!("{{{{vault:{name}}}}}").into_bytes());
                i += v.len();
            } else {
                out.push(d[i]);
                i += 1;
            }
        }
        d = out;
    }
    d
}

fn pump(mut r: impl Read, mut w: impl Write, mut s: Scrubber) -> usize {
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let o = s.feed(&buf[..n]);
                // nobody reads any more (`| head`): close our end too, so the command stops instead of running for ever
                if w.write_all(&o).and_then(|_| w.flush()).is_err_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) {
                    break;
                }
            }
        }
    }
    let _ = w.write_all(&s.finish());
    let _ = w.flush();
    s.hits
}

fn run(args: &[String]) -> Result<i32, String> {
    let (mut only, mut files, mut i) = (None, vec![], 0);
    while i < args.len() && args[i] != "--" {
        match args[i].as_str() {
            "--only" => { i += 1; only = Some(args.get(i).ok_or("--only needs a value")?.split(',').map(String::from).collect::<Vec<_>>()); }
            "--subst" => { i += 1; files.push(PathBuf::from(args.get(i).ok_or("--subst needs a file")?)); }
            "-h" | "--help" => { println!("{USAGE}"); return Ok(0); }
            a if a.starts_with('-') => return Err(format!("unknown option {a}")),
            _ => return Err("put `--` before the command: scrubrun run [options] -- CMD [ARGS]".into()),
        }
        i += 1;
    }
    let cmdline = args.get(i + 1..).filter(|c| !c.is_empty()).ok_or("usage: scrubrun run [options] -- CMD [ARGS]")?;
    let all = open()?.load()?;
    if all.is_empty() {
        eprintln!("[scrubrun] WARNING: no secrets stored, so nothing will be redacted. Store one with `scrubrun add NAME`");
    }
    if let Some(n) = only.iter().flatten().find(|n| !all.contains_key(*n)) {
        return Err(format!("--only: no secret named {n}"));
    }
    let inject: BTreeMap<_, _> = all.iter().filter(|(k, _)| only.as_ref().is_none_or(|o| o.contains(k))).collect();
    let shown = &cmdline[0]; // before the values go in: error messages print it
    // --only limits {{vault:NAME}} too, not just the env; every stored secret is still scrubbed
    let allowed: BTreeMap<String, String> = inject.iter().map(|(k, v)| ((*k).clone(), (*v).clone())).collect();
    let fill = |s: &str| {
        subst(s, &allowed).map_err(|e| match e.strip_prefix("no secret named ") {
            Some(n) if all.contains_key(n) => format!("{n} is not in --only"),
            _ => e,
        })
    };
    let cmdline: Vec<String> = cmdline.iter().map(|a| fill(a)).collect::<Result<_, _>>()?;
    #[cfg(unix)]
    sig::install(); // before any file is substituted; exec resets handlers in the child
    let mut restore = Restore { files: vec![], secrets: all.clone() };
    for f in &files {
        let orig = std::fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
        let orig = String::from_utf8(orig).map_err(|_| format!("{}: not a text file", f.display()))?;
        let new = fill(&orig)?;
        restore.files.push((f.clone(), orig, new.clone()));
        std::fs::write(f, new).map_err(|e| e.to_string())?;
    }
    let secrets: Vec<(String, String)> = all.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let start = SystemTime::now();
    let child = Command::new(&cmdline[0])
        .args(&cmdline[1..])
        .env_remove("SCRUBRUN_KEY")
        .envs(inject.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        // the exit codes a shell uses
        Err(e) => {
            let (why, code) = match e.kind() {
                std::io::ErrorKind::NotFound => ("command not found".to_string(), 127),
                _ => (format!("cannot run it: {e}"), 126),
            };
            eprintln!("scrubrun: {shown}: {why}");
            return Ok(code);
        }
    };
    #[cfg(unix)]
    sig::set_child(child.id());
    let (so, se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let (s1, s2) = (Scrubber::new(&secrets), Scrubber::new(&secrets));
    let t1 = std::thread::spawn(move || pump(so, std::io::stdout(), s1));
    let t2 = std::thread::spawn(move || pump(se, std::io::stderr(), s2));
    let st = child.wait().map_err(|e| e.to_string())?;
    drop(restore);
    // a background process can hold the output open long after the command: Ctrl-C must still work then
    #[cfg(unix)]
    sig::reset();
    let hits = t1.join().unwrap_or(0) + t2.join().unwrap_or(0);
    if hits > 0 {
        eprintln!("[scrubrun] {hits} redaction(s)");
    }
    warn_files(&secrets, start);
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = st.signal() {
            return Ok(128 + sig);
        }
    }
    Ok(st.code().unwrap_or(1))
}

/// Output scrubbing cannot cover files. Tell the user (names only) if a secret landed in a file written during the run.
fn warn_files(secrets: &[(String, String)], start: SystemTime) {
    if secrets.is_empty() {
        return;
    }
    // File times lag the system clock: a few ms on Linux (coarse kernel clock), up to 2 s on FAT.
    let start = start - std::time::Duration::from_secs(2);
    let mut files = vec![];
    fn walk(p: &std::path::Path, d: usize, o: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(p) else { return };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() && d < 5 && !matches!(n.as_str(), ".git" | "target" | "node_modules") {
                walk(&e.path(), d + 1, o);
            } else if t.is_file() && o.len() < 2000 {
                o.push(e.path());
            }
        }
    }
    walk(std::path::Path::new("."), 0, &mut files);
    for f in files {
        let Ok(m) = std::fs::metadata(&f) else { continue };
        if m.len() > 5_000_000 || m.modified().map_or(true, |t| t < start) {
            continue;
        }
        let Ok(d) = std::fs::read(&f) else { continue };
        let mut s = Scrubber::new(secrets);
        s.feed(&d);
        s.finish();
        if s.hits > 0 {
            eprintln!("[scrubrun] WARNING: secret value found in file {} (written during or just before the run; output scrubbing does not cover files)", f.display());
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    // a dropped argument is a mistake the user never hears about
    let max = match a.first().map_or("", String::as_str) {
        "init" | "list" => 1,
        "hook" if a.get(1).is_some_and(|x| x != "--codex") => 1,
        "hook" => 2,
        "rm" => 2,
        "add" if a.len() > 2 && a[2] != "--from-env" => 2,
        "redteam" if a.len() > 1 && a[1] != "--cmd" => 1,
        "add" => 4,
        "redteam" => 3,
        _ => usize::MAX,
    };
    if a.get(1).is_some_and(|x| x == "-h" || x == "--help") && a[0] != "redteam-child" {
        println!("{USAGE}");
        return;
    }
    if a.len() > max {
        // the argument itself is not printed: it may be a secret typed in the wrong place
        let hint = if a[0] == "add" { "; `add` reads the value from stdin or --from-env" } else { "" };
        eprintln!("scrubrun: unexpected argument number {max} after `{}`{hint}", a[0]);
        std::process::exit(2);
    }
    let r: Result<i32, String> = match a.first().map(String::as_str) {
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            Ok(0)
        }
        Some("-V" | "--version") => {
            println!("scrubrun {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Some("init") => (|| {
            if std::env::var("SCRUBRUN_KEY").map_or(true, |k| k.is_empty()) {
                if vault::keychain_get()?.is_some() {
                    println!("key already in keychain");
                } else if vault::default_dir().join("vault.bin").exists() {
                    return Err(format!("{} exists, but its key is not in the keychain. Set SCRUBRUN_KEY to the key it was made with, or move that file away to start over", vault::default_dir().join("vault.bin").display()));
                } else {
                    vault::keychain_set(&scrubrun::enc::hex(&vault::random(32), false))?;
                    println!("created key in the OS keychain");
                }
            }
            let v = open()?;
            let _lock = v.lock()?;
            let m = v.load()?;
            v.save(&m)?;
            println!("vault ready at {}", vault::default_dir().display());
            Ok(0)
        })(),
        Some("add") => (|| {
            let name = a.get(1).ok_or("usage: scrubrun add NAME [--from-env VAR]")?;
            if !vault::valid_name(name) { return Err("the name can only have letters, digits and _, and cannot start with a digit (like STRIPE_KEY)".into()); }
            let from = match a.get(2) {
                Some(_) => Some(a.get(3).cloned().ok_or("--from-env needs a variable name")?),
                None => None,
            };
            let val = read_value(from)?;
            if val.is_empty() { return Err(format!("no value received. Type it at the prompt, or read it from a file: scrubrun add {name} < FILE")); }
            if too_short(&val) { return Err("secret too short (min 8 chars, not counting spaces; shorter values cannot be scrubbed without false positives)".into()); }
            let v = open()?;
            let _lock = v.lock()?;
            let mut m = v.load()?;
            let lines = val.lines().count();
            let replaced = m.insert(name.clone(), val).is_some();
            v.save(&m)?;
            let lines = if lines > 1 { format!(" ({lines} lines)") } else { String::new() };
            println!("stored {name}{lines}{}", if replaced { " (replaced the old value)" } else { "" });
            Ok(0)
        })(),
        Some("list") => open().and_then(|v| v.load()).map(|m| {
            // versions up to 0.1.12 stored values that `add` now refuses
            for (k, v) in &m {
                println!("{k}{}", if too_short(v) { "  (may not be redacted: fewer than 8 non-space characters; add a longer value, or `rm` it)" } else { "" });
            }
            if m.is_empty() { eprintln!("[scrubrun] no secrets stored. Add one with `scrubrun add NAME`"); }
            i32::from(m.values().any(|v| too_short(v)))
        }),
        Some("rm") => (|| {
            let name = a.get(1).ok_or("usage: scrubrun rm NAME")?;
            let v = open()?;
            let _lock = v.lock()?;
            let mut m = v.load()?;
            if m.remove(name).is_none() { return Err(format!("no secret named {name}. `scrubrun list` shows the names")); }
            v.save(&m)?;
            println!("removed {name}");
            Ok(0)
        })(),
        Some("run") => run(&a[1..]),
        Some("hook") => (|| {
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                return Err("`hook` is run by Claude Code or Codex, not by hand. Setup is in the README".into());
            }
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).map_err(|e| e.to_string())?;
            let secrets = open().and_then(|v| v.load()).map(|m| m.into_iter().collect());
            if let Some(o) = scrubrun::hook::respond(&input, secrets, a.len() > 1)? {
                println!("{o}");
            }
            Ok(0)
        })(),
        Some("scan") => (|| {
            let all = a.iter().any(|x| x == "--all");
            let paths: Vec<&String> = a[1..].iter().filter(|x| *x != "--all").collect();
            if paths.is_empty() { return Err("usage: scrubrun scan [--all] PATH...".into()); }
            if let Some(p) = paths.iter().find(|p| !Path::new(p).exists()) {
                return Err(format!("no such path: {p}"));
            }
            let secrets: Vec<(String, String)> = match open().and_then(|v| v.load()) {
                Ok(m) => m.into_iter().collect(),
                Err(e) => {
                    if vault::default_dir().join("vault.bin").exists() {
                        eprintln!("[scrubrun] WARNING: your stored secrets were NOT looked for: {e}");
                    }
                    vec![]
                }
            };
            let (mut f, skipped) = scan::scan_with_skipped(&paths.iter().map(PathBuf::from).collect::<Vec<_>>(), &secrets);
            let total = f.len();
            f.retain(|x| all || !x.weak);
            for x in &f {
                println!("{}:{}: {}{}", x.path.display(), x.line, x.kind, if x.len > 0 { format!(" (length {})", x.len) } else { String::new() });
            }
            println!("{} finding(s)", f.len());
            if f.len() < total {
                eprintln!("[scrubrun] {} weak guess(es) not shown; list them with --all", total - f.len());
            }
            let (binary, other): (Vec<_>, Vec<_>) = skipped.iter().partition(|(_, why)| *why == "binary");
            for (p, why) in other {
                eprintln!("[scrubrun] WARNING: not checked, {why}: {}", p.display());
            }
            if !binary.is_empty() {
                eprintln!("[scrubrun] {} binary file(s) not checked", binary.len());
            }
            Ok(if f.is_empty() { 0 } else { 1 })
        })(),
        Some("redteam") => (|| {
            let cmd = match a.get(1) {
                Some(_) => Some(a.get(2).cloned().ok_or("--cmd needs a command")?),
                None => None,
            };
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let res = redteam::run_suite(&exe, cmd.as_deref());
            println!("target: {}\nfake secret used: {}\n", cmd.as_deref().unwrap_or("scrubrun run"), redteam::SECRET);
            print!("{}", redteam::table(&res));
            Ok(if res.iter().any(|r| matches!(r.verdict, redteam::Verdict::Fail | redteam::Verdict::Error)) { 1 } else { 0 })
        })(),
        Some("redteam-child") => Ok(redteam::child(a.get(1).map(String::as_str).unwrap_or(""))),
        None => { println!("{USAGE}"); Ok(0) }
        // not echoed: it may be a secret pasted in the wrong place
        Some(_) => Err(format!("unknown command. The commands are:\n\n{USAGE}")),
    };
    match r {
        Ok(c) => std::process::exit(c),
        Err(e) => { eprintln!("scrubrun: {e}"); std::process::exit(2) }
    }
}
