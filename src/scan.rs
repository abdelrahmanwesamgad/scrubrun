//! `scrubrun scan`: find secret-like values in files and transcripts. Never returns the values.
use crate::scrub::Scrubber;
use std::path::{Path, PathBuf};

pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub kind: String,
    pub len: usize,
    /// A guess that is usually wrong in source code (ids, hashes, paths); hidden unless `--all`.
    pub weak: bool,
}

const PREFIXES: &[(&str, usize, &str)] = &[
    ("sk-", 20, "api key (sk-)"),
    ("sk_live_", 16, "stripe live key"),
    ("rk_live_", 16, "stripe restricted key"),
    ("ghp_", 30, "github token"),
    ("gho_", 30, "github token"),
    ("ghs_", 30, "github token"),
    ("github_pat_", 30, "github token"),
    ("glpat-", 20, "gitlab token"),
    ("xoxb-", 20, "slack token"),
    ("xoxp-", 20, "slack token"),
    ("AKIA", 20, "aws access key id"),
    ("AIza", 35, "google api key"),
    ("pypi-AgEI", 50, "pypi token"),
    ("xapp-", 40, "slack app token"),
    // from here on the rest of the key is letters and digits only, which keeps `hf_some_function_name` out
    ("ghu_", 40, "github token"),
    ("ghr_", 40, "github token"),
    ("npm_", 40, "npm token"),
    ("hf_", 37, "hugging face token"),
    ("gsk_", 50, "groq api key"),
    ("ASIA", 20, "aws temporary key id"),
    ("shpat_", 38, "shopify token"),
    ("dop_v1_", 70, "digitalocean token"),
    ("whsec_", 38, "stripe webhook secret"),
];
const ALNUM_FROM: &str = "ghu_";

/// The kind of a known key format, if `t` is one.
fn known_key(t: &str) -> Option<&'static str> {
    let strict = PREFIXES.iter().position(|(p, ..)| *p == ALNUM_FROM).unwrap_or(PREFIXES.len());
    PREFIXES.iter().enumerate().find_map(|(i, (p, n, kind))| {
        let rest = t.strip_prefix(p)?;
        let rest_ok = i < strict || rest.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).bytes().all(|b| b.is_ascii_alphanumeric());
        (t.len() >= *n && rest_ok).then_some(*kind)
    })
}

fn entropy(s: &str) -> f64 {
    let mut c = [0usize; 256];
    for b in s.bytes() {
        c[b as usize] += 1;
    }
    c.iter().filter(|&&n| n > 0).map(|&n| { let p = n as f64 / s.len() as f64; -p * p.log2() }).sum()
}

fn is_tok(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-+/=.".contains(c)
}

/// Letters and digits mixed the way generated keys are. Names, paths and hex hashes are not.
fn looks_generated(s: &str) -> bool {
    let s = s.trim_end_matches('=');
    let s = s.rsplit_once('=').map_or(s, |(_, v)| v); // `NAME=value`
    let run: Vec<u8> = s.bytes().filter(u8::is_ascii_alphanumeric).collect();
    // base64 has a `+` or `/` about every 32 characters, paths and snake_case far more
    if run.len() < 20 || (s.len() - run.len()) * 10 > s.len() {
        return false;
    }
    let n = |f: fn(&u8) -> bool| run.iter().filter(|b| f(b)).count();
    // random text changes between a, A and 9 about 6 times in 10 steps, CamelCase names about 2 to 3 times
    let class = |b: &u8| (b.is_ascii_digit(), b.is_ascii_uppercase());
    let changes = run.windows(2).filter(|w| class(&w[0]) != class(&w[1])).count();
    changes * 10 >= (run.len() - 1) * 4 && n(u8::is_ascii_digit) >= 2 && n(u8::is_ascii_uppercase) >= 3 && n(u8::is_ascii_lowercase) >= 3
}

/// Checksums in lock files are public by design.
fn is_checksum(s: &str) -> bool {
    ["sha1-", "sha256-", "sha384-", "sha512-"].iter().any(|p| s.starts_with(p))
}

/// Does the name itself end in key/token/secret/password (`API_KEY`, `"dbPassword"`), not just contain it (`keywords`)?
fn secret_name(k: &str) -> bool {
    let k = k.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).to_ascii_uppercase();
    ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD"].iter().any(|w| k.ends_with(w))
}

/// Classify one line; returns (kind, value length, weak) per finding.
pub fn scan_line(line: &str) -> Vec<(String, usize, bool)> {
    let mut out = vec![];
    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
        out.push(("private key block".to_string(), 0, false));
    }
    if let Some((k, v)) = line.split_once(['=', ':']) {
        let ku = k.to_ascii_uppercase();
        if ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD"].iter().any(|w| ku.contains(w)) {
            let quoted = v.trim_start().starts_with(['"', '\'', '`']);
            let v = v.trim().trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
            let placeholder = v.starts_with("${") || v.starts_with("{{") || v.starts_with('<') || v.starts_with("$(") || v.contains("REDACTED");
            if v.len() >= 12 && !placeholder && !v.contains(' ') {
                let value = v.chars().all(is_tok) && v.bytes().any(|b| b.is_ascii_digit()) && entropy(v) >= 3.3
                    // `token=user.token_2`: a variable, not a value
                    && (quoted || !v.contains(['.', '_']) || v.bytes().any(|b| b.is_ascii_uppercase()));
                out.push(("secret-named assignment".to_string(), v.len(), !(secret_name(k) && value)));
            }
        }
    }
    for tok in line.split(|c: char| !is_tok(c)).filter(|t| t.len() >= 20) {
        // `NAME=sk-...` and `https://ghp_...@host` are one token
        let parts = || tok.split(['=', '/']);
        if let Some(k) = parts().find_map(known_key) {
            out.push((k.to_string(), tok.len(), false));
        } else if parts().any(|t| t.starts_with("eyJ") && t.matches('.').count() == 2 && t.len() >= 30) {
            out.push(("jwt".to_string(), tok.len(), false));
        } else if tok.len() >= 32
            && tok.chars().any(|c| c.is_ascii_digit())
            && tok.chars().any(|c| c.is_ascii_alphabetic())
            && !tok.contains("..")
            && entropy(tok) >= 4.2
        {
            out.push(("high-entropy string".to_string(), tok.len(), tok.len() > 200 || is_checksum(tok) || line.contains(" h1:") || !looks_generated(tok)));
        }
    }
    out
}

fn walk(p: &Path, out: &mut Vec<PathBuf>, skipped: &mut Vec<(PathBuf, &'static str)>) {
    if p.is_file() {
        out.push(p.to_path_buf());
    } else if p.is_dir() {
        let Ok(rd) = std::fs::read_dir(p) else {
            skipped.push((p.to_path_buf(), "folder cannot be opened"));
            return;
        };
        let mut v: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        v.sort();
        for c in v {
            let n = c.file_name().unwrap().to_string_lossy().to_string();
            if matches!(n.as_str(), ".git" | "target" | "node_modules" | ".scrubrun") || c.is_symlink() {
                continue;
            }
            walk(&c, out, skipped);
        }
    }
}

pub fn scan(paths: &[PathBuf], vault_secrets: &[(String, String)]) -> Vec<Finding> {
    scan_with_skipped(paths, vault_secrets).0
}

const MAX_BYTES: u64 = 50_000_000;

/// Findings, plus the files that were not checked and why.
pub fn scan_with_skipped(paths: &[PathBuf], vault_secrets: &[(String, String)]) -> (Vec<Finding>, Vec<(PathBuf, &'static str)>) {
    let mut files = vec![];
    let mut skipped = vec![];
    for p in paths {
        walk(p, &mut files, &mut skipped);
    }
    let mut res = vec![];
    for f in files {
        if std::fs::metadata(&f).is_ok_and(|m| m.len() > MAX_BYTES) {
            skipped.push((f, "over 50 MB"));
            continue;
        }
        let Ok(data) = std::fs::read(&f) else {
            skipped.push((f, "cannot be read"));
            continue;
        };
        if data[..data.len().min(8192)].contains(&0) {
            skipped.push((f, "binary"));
            continue;
        }
        let text = String::from_utf8_lossy(&data);
        for (i, line) in text.lines().enumerate() {
            for (kind, len, weak) in scan_line(line) {
                res.push(Finding { path: f.clone(), line: i + 1, kind, len, weak });
            }
        }
        // exact vault values and their encodings, per line (a value split across lines is also found in the whole-file pass below)
        if !vault_secrets.is_empty() {
            // one scrubber for all lines: building it costs ~40 encodings per secret, and `finish` leaves it empty
            let mut s = Scrubber::new(vault_secrets);
            for (i, line) in text.lines().enumerate() {
                let before = s.hits;
                s.feed(line.as_bytes());
                s.finish();
                if s.hits > before {
                    res.push(Finding { path: f.clone(), line: i + 1, kind: "vault secret (or an encoding of it)".into(), len: 0, weak: false });
                }
            }
            let mut s = Scrubber::new(vault_secrets);
            s.feed(&data);
            s.finish();
            let per_line = res.iter().filter(|r| r.path == f && r.kind.starts_with("vault secret")).count();
            if s.hits > per_line {
                res.push(Finding { path: f.clone(), line: 0, kind: "vault secret split across lines".into(), len: 0, weak: false });
            }
        }
    }
    (res, skipped)
}
