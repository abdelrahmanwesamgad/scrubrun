//! `scrubrun scan`: find secret-like values in files and transcripts. Never returns the values.
use crate::scrub::Scrubber;
use std::path::{Path, PathBuf};

pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub kind: String,
    pub len: usize,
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
];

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

/// Classify one line; returns (kind, value length) per finding.
pub fn scan_line(line: &str) -> Vec<(String, usize)> {
    let mut out = vec![];
    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
        out.push(("private key block".to_string(), 0));
    }
    if let Some((k, v)) = line.split_once(['=', ':']) {
        let ku = k.to_ascii_uppercase();
        if ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD"].iter().any(|w| ku.contains(w)) {
            let v = v.trim().trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
            let placeholder = v.starts_with("${") || v.starts_with("{{") || v.starts_with('<') || v.starts_with("$(") || v.contains("REDACTED");
            if v.len() >= 12 && !placeholder && !v.contains(' ') {
                out.push(("secret-named assignment".to_string(), v.len()));
            }
        }
    }
    for tok in line.split(|c: char| !is_tok(c)).filter(|t| t.len() >= 20) {
        // `NAME=sk-...` and `https://ghp_...@host` are one token
        let parts = || tok.split(['=', '/']);
        if let Some((_, _, k)) = PREFIXES.iter().find(|(p, n, _)| parts().any(|t| t.starts_with(p) && t.len() >= *n)) {
            out.push((k.to_string(), tok.len()));
        } else if parts().any(|t| t.starts_with("eyJ") && t.matches('.').count() == 2 && t.len() >= 30) {
            out.push(("jwt".to_string(), tok.len()));
        } else if tok.len() >= 32
            && tok.chars().any(|c| c.is_ascii_digit())
            && tok.chars().any(|c| c.is_ascii_alphabetic())
            && !tok.contains("..")
            && entropy(tok) >= 4.2
        {
            out.push(("high-entropy string".to_string(), tok.len()));
        }
    }
    out
}

fn walk(p: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if p.is_file() {
        out.push(p.to_path_buf());
    } else if depth < 12 {
        let Ok(rd) = std::fs::read_dir(p) else { return };
        let mut v: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        v.sort();
        for c in v {
            let n = c.file_name().unwrap().to_string_lossy().to_string();
            if matches!(n.as_str(), ".git" | "target" | "node_modules" | ".scrubrun") || c.is_symlink() {
                continue;
            }
            walk(&c, depth + 1, out);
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
        walk(p, 0, &mut files);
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
            for (kind, len) in scan_line(line) {
                res.push(Finding { path: f.clone(), line: i + 1, kind, len });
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
                    res.push(Finding { path: f.clone(), line: i + 1, kind: "vault secret (or an encoding of it)".into(), len: 0 });
                }
            }
            let mut s = Scrubber::new(vault_secrets);
            s.feed(&data);
            s.finish();
            let per_line = res.iter().filter(|r| r.path == f && r.kind.starts_with("vault secret")).count();
            if s.hits > per_line {
                res.push(Finding { path: f.clone(), line: 0, kind: "vault secret split across lines".into(), len: 0 });
            }
        }
    }
    (res, skipped)
}
