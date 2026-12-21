//! However output is split into reads, the result must equal scrubbing it in one piece.
//! Longer run: FUZZ_ITERS=300000 cargo test --release --test fuzz
use scrubrun::enc;
use scrubrun::scrub::{reverse, scrub_all, Scrubber};

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

fn secrets(v: &[&str]) -> Vec<(String, String)> {
    v.iter().enumerate().map(|(i, s)| (format!("S{i}"), s.to_string())).collect()
}

#[test]
fn a_secret_inside_a_longer_secret_does_not_cut_it_short() {
    let sec = secrets(&["fakePassw0rd", "postgres://demo:fakePassw0rd@db.invalid/prod"]);
    let text = format!("url {} end", sec[1].1);
    for cut in 1..text.len() {
        let mut s = Scrubber::new(&sec);
        let mut o = s.feed(&text.as_bytes()[..cut]);
        o.extend(s.feed(&text.as_bytes()[cut..]));
        o.extend(s.finish());
        assert_eq!(String::from_utf8_lossy(&o), "url [REDACTED:S1] end", "split at {cut}");
    }
}

#[test]
fn random_splits_give_the_same_result_as_one_piece() {
    let n = std::env::var("FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let sets = [secrets(&["AVRTfake/Zq9+k3y=Wm7"]), secrets(&["fakePassw0rd", "postgres://demo:fakePassw0rd@db.invalid/prod", "fakePassw0rd-2"])];
    let base: Vec<Scrubber> = sets.iter().map(|s| Scrubber::new(s)).collect();
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..n {
        let k = r.below(sets.len());
        let mut text = vec![];
        for _ in 0..1 + r.below(6) {
            let v = sets[k][r.below(sets[k].len())].1.as_bytes();
            let form = match r.below(6) {
                0 => v.to_vec(),
                1 => reverse(v),
                2 => enc::hex(v, r.below(2) == 0).into_bytes(),
                3 => enc::b64(v, false, true).into_bytes(),
                4 => enc::urlenc(v, b"", false).into_bytes(),
                _ => v[..r.below(v.len())].to_vec(), // a partial value
            };
            let sep = r.below(5);
            for (i, b) in form.iter().enumerate() {
                match sep {
                    0 => text.push(b'\n'),
                    1 if i % 4 == 0 => text.extend(b"\x1b[31m"),
                    2 if i % 7 == 0 => text.extend(b"\x1b["),
                    _ => {}
                }
                text.push(*b);
            }
            text.extend([&b" "[..], b"\n", b"", b"\x1b[0m", b"\x1b", b"\x1b]0;t\x07", b"ok "][r.below(7)]);
        }
        let mut s = base[k].clone();
        let (mut out, mut i) = (vec![], 0);
        while i < text.len() {
            let c = (1 + r.below(12)).min(text.len() - i);
            out.extend(s.feed(&text[i..i + c]));
            i += c;
        }
        out.extend(s.finish());
        let whole = scrub_all(&sets[k], &text);
        assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(&whole), "input {:?}", String::from_utf8_lossy(&text));
    }
}
