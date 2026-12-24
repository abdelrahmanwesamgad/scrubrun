//! Tiny encoders. Hand-written so the binary has no encoding dependencies.

pub fn b64(data: &[u8], url: bool, pad: bool) -> String {
    let al: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut o = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            o.push(al[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
        if pad {
            for _ in c.len()..3 {
                o.push('=');
            }
        }
    }
    o
}

pub fn hex(data: &[u8], upper: bool) -> String {
    data.iter().map(|b| if upper { format!("{b:02X}") } else { format!("{b:02x}") }).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Percent-encode everything except unreserved characters and `safe`.
pub fn urlenc(data: &[u8], safe: &[u8], plus: bool) -> String {
    let mut o = String::new();
    for &b in data {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || safe.contains(&b) {
            o.push(b as char);
        } else if plus && b == b' ' {
            o.push('+');
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

pub fn urlenc_all(data: &[u8]) -> String {
    data.iter().map(|b| format!("%{b:02X}")).collect()
}

/// JSON string escape. `unicode_all` escapes every non-alphanumeric as \u00XX; `slash` also escapes '/'.
pub fn json_esc(s: &str, unicode_all: bool, slash: bool) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' if !unicode_all => o.push_str("\\\""),
            '\\' if !unicode_all => o.push_str("\\\\"),
            '/' if slash && !unicode_all => o.push_str("\\/"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || (unicode_all && !c.is_ascii_alphanumeric()) => {
                o.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => o.push(c),
        }
    }
    o
}

/// printf %q style: backslash before anything outside a safe set.
pub fn shell_bs(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        if !(c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c)) {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// Contents of a single-quoted shell word.
pub fn shell_sq(s: &str) -> String {
    s.replace('\'', "'\\''")
}

/// Contents of a double-quoted shell word.
pub fn shell_dq(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        if "\"$`\\".contains(c) {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => ((c as u8 - b'a' + 13) % 26 + b'a') as char,
            'A'..='Z' => ((c as u8 - b'A' + 13) % 26 + b'A') as char,
            c => c,
        })
        .collect()
}

/// A C byte array, as `xxd -i` prints it: `0x41, 0x56, ...`.
pub fn c_array(data: &[u8]) -> String {
    data.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join(", ")
}

/// Every byte as `\xNN`, as printf, C and Python escapes write it.
pub fn x_escape(data: &[u8]) -> String {
    data.iter().map(|b| format!("\\x{b:02x}")).collect()
}
