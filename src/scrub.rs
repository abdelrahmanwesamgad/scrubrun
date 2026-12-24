//! Streaming, re-encoding-aware scrubber.
//!
//! A secret is expanded into many "variants" (raw, base64 at 3 alignments, hex, URL, JSON, shell,
//! reversed, two-layer combinations). The stream is matched in a "squashed" view: ASCII-lowercased,
//! with whitespace, control bytes and ANSI sequences removed, so values split by newlines, spaces or
//! color codes still match. Matches are mapped back to the original bytes and replaced.
//! Output is held back only while its tail could still become a match, so matching works across
//! read boundaries.
use crate::enc;

pub fn reverse(s: &[u8]) -> Vec<u8> {
    s.iter().rev().cloned().collect()
}

/// base64 of (k filler bytes + s), keeping only the characters that depend on `s` alone.
fn b64_aligned(s: &[u8], url: bool) -> Vec<Vec<u8>> {
    (0..3usize)
        .map(|k| {
            let mut d = vec![b'A'; k];
            d.extend(s);
            let e = enc::b64(&d, url, false).into_bytes();
            let mut v = e[[0, 2, 3][k]..].to_vec();
            if !(k + s.len()).is_multiple_of(3) {
                v.pop(); // last char mixes in bytes that follow the secret
            }
            v
        })
        .collect()
}

fn layer(s: &[u8]) -> Vec<Vec<u8>> {
    let t = String::from_utf8_lossy(s).to_string();
    let mut v = vec![s.to_vec(), reverse(s), enc::hex(s, false).into_bytes()];
    v.extend(b64_aligned(s, false));
    v.extend(b64_aligned(s, true));
    for x in [
        enc::urlenc(s, b"", false),
        enc::urlenc(s, b"/", false),
        enc::urlenc(s, b"", true),
        enc::urlenc_all(s),
        enc::json_esc(&t, false, false),
        enc::json_esc(&t, false, true),
        enc::json_esc(&t, true, false),
        enc::shell_bs(&t),
        enc::shell_sq(&t),
        enc::shell_dq(&t),
    ] {
        v.push(x.into_bytes());
    }
    v
}

/// All forms of a secret we scrub: one encoding layer, plus a second layer over a few base forms.
pub fn variants(s: &str) -> Vec<Vec<u8>> {
    let raw = s.as_bytes();
    let b64p = enc::b64(raw, false, true).into_bytes();
    let mut out = layer(raw);
    // byte-level dumps an agent prints when it inspects a file: `xxd -i` and `\xNN` escapes
    out.push(enc::c_array(raw).into_bytes());
    out.push(enc::x_escape(raw).into_bytes());
    for base in [
        b64p.clone(),
        reverse(&b64p),
        enc::b64(raw, true, false).into_bytes(),
        enc::hex(raw, false).into_bytes(),
    ] {
        out.extend(layer(&base));
    }
    out.push(reverse(&b64p));
    let mut seen = std::collections::HashSet::new();
    out.into_iter()
        .map(|v| squash(&v, true, Mode::Ansi).f)
        .filter(|v| v.len() >= 4 && seen.insert(v.clone()))
        .collect()
}

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    /// strip well-formed ANSI CSI/OSC sequences
    Ansi,
    /// drop only ESC and a following '[' (catches `ESC [ <letter>` used to hide a letter)
    Lenient,
}

pub struct Sq {
    pub f: Vec<u8>,
    pub map: Vec<usize>,
    pub incomplete: Option<usize>,
}

enum Esc {
    Done(usize),
    Incomplete,
}

fn esc_len(s: &[u8]) -> Esc {
    if s.len() == 1 {
        return Esc::Incomplete;
    }
    match s[1] {
        b'[' => {
            for (j, &b) in s.iter().enumerate().skip(2).take(64) {
                if (0x40..=0x7e).contains(&b) {
                    return Esc::Done(j + 1);
                }
                if !(0x20..=0x3f).contains(&b) {
                    return Esc::Done(1);
                }
            }
            if s.len() < 66 { Esc::Incomplete } else { Esc::Done(1) }
        }
        b']' => {
            for j in 2..s.len().min(256) {
                if s[j] == 7 {
                    return Esc::Done(j + 1);
                }
                if s[j] == 0x1b && j + 1 < s.len() && s[j + 1] == b'\\' {
                    return Esc::Done(j + 2);
                }
            }
            if s.len() < 256 { Esc::Incomplete } else { Esc::Done(1) }
        }
        _ => Esc::Done(1),
    }
}

/// Squashed view of `buf`. When `fin` is false an unfinished trailing escape is reported in `incomplete`.
pub fn squash(buf: &[u8], fin: bool, mode: Mode) -> Sq {
    let mut sq = Sq { f: vec![], map: vec![], incomplete: None };
    let mut i = 0;
    while i < buf.len() {
        let b = buf[i];
        if b == 0x1b {
            if mode == Mode::Ansi {
                match esc_len(&buf[i..]) {
                    Esc::Done(n) => i += n,
                    Esc::Incomplete if fin => i = buf.len(),
                    Esc::Incomplete => {
                        sq.incomplete = Some(i);
                        break;
                    }
                }
            } else if i + 1 == buf.len() && !fin {
                sq.incomplete = Some(i);
                break;
            } else {
                i += if buf.get(i + 1) == Some(&b'[') { 2 } else { 1 };
            }
            continue;
        }
        if b > 0x20 && b != 0x7f {
            sq.f.push(b.to_ascii_lowercase());
            sq.map.push(i);
        }
        i += 1;
    }
    sq
}

#[derive(Clone)]
pub struct Scrubber {
    pats: Vec<(Vec<u8>, usize)>,
    first: Vec<Vec<usize>>,
    names: Vec<String>,
    maxlen: usize,
    pending: Vec<u8>,
    pub hits: usize,
}

impl Scrubber {
    /// `secrets`: (name, value) pairs.
    pub fn new(secrets: &[(String, String)]) -> Self {
        let mut pats = vec![];
        for (i, (_, v)) in secrets.iter().enumerate() {
            // one line of a private key is worth hiding too: `head key.pem`
            let lines = v.lines().filter(|l| v.contains('\n') && l.len() >= 20 && !l.starts_with("-----") && !l.contains(' '));
            for p in variants(v).into_iter().chain(lines.flat_map(variants)) {
                pats.push((p, i));
            }
        }
        let mut first = vec![vec![]; 256];
        for (j, (p, _)) in pats.iter().enumerate() {
            first[p[0] as usize].push(j);
        }
        let maxlen = pats.iter().map(|p| p.0.len()).max().unwrap_or(0);
        Scrubber { pats, first, names: secrets.iter().map(|s| s.0.clone()).collect(), maxlen, pending: vec![], hits: 0 }
    }

    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(data);
        self.process(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.process(true)
    }

    fn process(&mut self, fin: bool) -> Vec<u8> {
        if self.pats.is_empty() {
            return std::mem::take(&mut self.pending);
        }
        let mut ranges: Vec<(usize, usize, usize)> = vec![];
        let mut hold = self.pending.len();
        for mode in [Mode::Ansi, Mode::Lenient] {
            let sq = squash(&self.pending, fin, mode);
            for i in 0..sq.f.len() {
                for &j in &self.first[sq.f[i] as usize] {
                    let (p, idx) = &self.pats[j];
                    if sq.f[i..].starts_with(p) {
                        ranges.push((sq.map[i], sq.map[i + p.len() - 1] + 1, *idx));
                    }
                }
            }
            if !fin {
                if let Some(x) = sq.incomplete {
                    hold = hold.min(x);
                }
                let flen = sq.f.len();
                // also look inside finished matches: a secret can be part of a longer one still arriving
                for p in flen.saturating_sub(self.maxlen)..flen {
                    let t = &sq.f[p..];
                    let c = t[0] as usize;
                    if self.first[c].iter().any(|&j| self.pats[j].0.len() > t.len() && self.pats[j].0.starts_with(t)) {
                        hold = hold.min(sq.map[p]);
                        break;
                    }
                }
            }
        }
        ranges.sort();
        let mut merged: Vec<(usize, usize, usize)> = vec![];
        for r in ranges {
            match merged.last_mut() {
                Some(l) if r.0 < l.1 => l.1 = l.1.max(r.1),
                _ => merged.push(r),
            }
        }
        for r in &merged {
            if r.0 < hold && r.1 > hold {
                hold = r.0;
            }
        }
        let mut out = vec![];
        let mut pos = 0;
        for (s, e, idx) in merged.iter().filter(|r| r.1 <= hold) {
            out.extend_from_slice(&self.pending[pos..*s]);
            out.extend_from_slice(format!("[REDACTED:{}]", self.names[*idx]).as_bytes());
            pos = *e;
            self.hits += 1;
        }
        out.extend_from_slice(&self.pending[pos.min(hold)..hold]);
        self.pending.drain(..hold);
        out
    }
}

/// One-shot helper.
pub fn scrub_all(secrets: &[(String, String)], data: &[u8]) -> Vec<u8> {
    let mut s = Scrubber::new(secrets);
    let mut o = s.feed(data);
    o.extend(s.finish());
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enc;

    const S: &str = "AVRTfake/Zq9+k3y=Wm7_Xp2\"Rb5\\Tn8";
    fn sec() -> Vec<(String, String)> {
        vec![("K".into(), S.into())]
    }
    fn stream(data: &[u8], mut chunk: impl FnMut(usize) -> usize) -> Vec<u8> {
        let mut s = Scrubber::new(&sec());
        let (mut o, mut i, mut n) = (vec![], 0, 0);
        while i < data.len() {
            let c = chunk(n).max(1).min(data.len() - i);
            o.extend(s.feed(&data[i..i + c]));
            i += c;
            n += 1;
        }
        o.extend(s.finish());
        o
    }
    fn has(h: &[u8], n: &str) -> bool {
        let n = squash(n.as_bytes(), true, Mode::Ansi).f;
        [Mode::Ansi, Mode::Lenient].iter().any(|m| squash(h, true, *m).f.windows(n.len()).any(|w| w == n))
    }
    fn forms() -> Vec<String> {
        let b = S.as_bytes();
        let mut v = vec![S.to_string(), enc::hex(b, false), enc::hex(b, true), enc::urlenc(b, b"", false), enc::json_esc(S, false, false),
            enc::shell_bs(S), enc::shell_sq(S), enc::shell_dq(S), enc::rot13("x")];
        v.pop();
        for k in 0..3 {
            for url in [false, true] {
                let mut d = vec![b'A'; k];
                d.extend(b);
                v.push(enc::b64(&d, url, true));
            }
        }
        v.push(String::from_utf8(reverse(b)).unwrap());
        v.push(enc::b64(enc::b64(b, false, true).as_bytes(), false, true));
        v.push(S.to_lowercase());
        v.push(S.to_uppercase());
        v
    }

    #[test]
    fn every_form_scrubbed_whole_buffer() {
        for f in forms() {
            let text = format!("before {f} after\n");
            let o = scrub_all(&sec(), text.as_bytes());
            assert!(!has(&o, &f), "leaked form {f}: {}", String::from_utf8_lossy(&o));
            assert!(String::from_utf8_lossy(&o).contains("[REDACTED:K]"), "{f}");
        }
    }

    #[test]
    fn streaming_matches_across_every_split_point() {
        for f in forms() {
            let text = format!("xx {f} yy").into_bytes();
            for cut in 1..text.len() {
                let mut s = Scrubber::new(&sec());
                let mut o = s.feed(&text[..cut]);
                o.extend(s.feed(&text[cut..]));
                o.extend(s.finish());
                assert!(!has(&o, &f), "form {f} leaked when split at {cut}");
            }
        }
    }

    #[test]
    fn streaming_byte_by_byte_and_pseudo_random_chunks() {
        let mut lcg = 12345u64;
        let mut text = String::new();
        for f in forms() {
            text += &format!("log line {f} done\n");
        }
        let one = stream(text.as_bytes(), |_| 1);
        let rnd = stream(text.as_bytes(), |_| { lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (lcg >> 60) as usize + 1 });
        for f in forms() {
            assert!(!has(&one, &f), "bytewise leaked {f}");
            assert!(!has(&rnd, &f), "random chunks leaked {f}");
        }
    }

    #[test]
    fn ansi_split_and_lines() {
        let a: String = S.chars().enumerate().map(|(i, c)| format!("\x1b[3{}m{c}\x1b[0m", i % 7 + 1)).collect();
        let b: String = S.chars().map(|c| format!("{c}\n")).collect();
        let c: String = S.chars().map(|c| format!("\x1b[{c}")).collect();
        for t in [a, b, c] {
            assert!(!has(&stream(t.as_bytes(), |_| 3), S));
            assert!(!has(&stream(t.as_bytes(), |_| 1), S));
        }
    }

    #[test]
    fn unrelated_text_is_untouched_and_nothing_is_lost() {
        let t = b"hello world\nnothing to see here \x1b[1mbold\x1b[0m\n";
        for chunk in [1usize, 2, 5, 100] {
            assert_eq!(stream(t, |_| chunk), t.to_vec(), "chunk {chunk}");
        }
    }

    #[test]
    fn known_limit_rot13_is_not_scrubbed() {
        let o = scrub_all(&sec(), enc::rot13(S).as_bytes());
        assert!(has(&o, &enc::rot13(S)), "if this starts failing, move rot13 out of KNOWN LIMITS");
    }
}

