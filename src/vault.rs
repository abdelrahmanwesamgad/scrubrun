//! Encrypted local store: ChaCha20-Poly1305, key from SCRUBRUN_KEY or the OS keychain.
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Key, Nonce};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAGIC: &[u8] = b"AVLT1";

pub fn default_dir() -> PathBuf {
    if let Ok(d) = std::env::var("SCRUBRUN_DIR") {
        return PathBuf::from(d);
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".scrubrun")
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !n.starts_with(|c: char| c.is_ascii_digit())
}

pub fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("/dev/urandom");
    b
}

/// shortcut: iterated SHA-256 is a weak KDF for human passphrases; use a random key (keychain does) or upgrade to argon2.
fn derive(material: &str) -> [u8; 32] {
    let mut h: [u8; 32] = Sha256::digest([b"scrubrun v1".as_slice(), material.as_bytes()].concat()).into();
    for _ in 0..200_000 {
        h = Sha256::digest(h).into();
    }
    h
}

// Keychain access shells out to the OS tool. tests/keychain.rs covers it, in CI against the real keychain.

/// Ok(None) only when there is no key. A locked or refused keychain is an error, or `init` would replace a key it could not read.
pub fn keychain_get() -> Result<Option<String>, String> {
    let (tool, args): (_, &[&str]) = if cfg!(target_os = "macos") {
        ("security", &["find-generic-password", "-s", "scrubrun", "-a", "default", "-w"])
    } else {
        ("secret-tool", &["lookup", "service", "scrubrun"])
    };
    let out = Command::new(tool).args(args).output().map_err(|e| format!("cannot use the OS keychain ({tool}: {e}). Set SCRUBRUN_KEY to a long random value instead, and keep it: it unlocks your secrets"))?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() && !s.is_empty() {
        return Ok(Some(s));
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    // "not found" is exit 44 on macOS, and exit 1 without a message from secret-tool
    if if cfg!(target_os = "macos") { out.status.code() == Some(44) } else { err.is_empty() } {
        return Ok(None);
    }
    Err(format!("cannot read the key from the OS keychain (is it locked?): {err}"))
}

/// Call only after `keychain_get` found no key.
pub fn keychain_set(key: &str) -> Result<(), String> {
    // both tools take the key on stdin: as an argument, every user could see it in `ps`
    let (tool, args, input): (_, &[&str], _) = if cfg!(target_os = "macos") {
        ("security", &["-i"], format!("add-generic-password -s scrubrun -a default -w {key}\n"))
    } else {
        ("secret-tool", &["store", "--label=scrubrun", "service", "scrubrun"], key.to_string())
    };
    let mut c = Command::new(tool).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().map_err(|e| format!("cannot run {tool}: {e}"))?;
    let sent = c.stdin.take().unwrap().write_all(input.as_bytes());
    c.wait().and(sent).map_err(|e| e.to_string())?;
    // read it back: a key that was not really stored would lock the vault for good
    match keychain_get()? {
        Some(k) if k == key => Ok(()),
        _ => Err("could not store the key in the OS keychain".into()),
    }
}

pub fn resolve_key() -> Result<String, String> {
    if let Ok(k) = std::env::var("SCRUBRUN_KEY") {
        if !k.is_empty() {
            return Ok(k);
        }
    }
    keychain_get()?.ok_or_else(|| "no key: set SCRUBRUN_KEY or run `scrubrun init` to create one in the OS keychain".to_string())
}

pub struct Vault {
    path: PathBuf,
    key: [u8; 32],
}

impl Vault {
    pub fn open(dir: &Path, key_material: &str) -> Self {
        Vault { path: dir.join("vault.bin"), key: derive(key_material) }
    }

    /// Hold this from load to save: of two `add`s at once, the later save would drop the other's secret.
    pub fn lock(&self) -> Result<std::fs::File, String> {
        let dir = self.path.parent().unwrap();
        let open = || {
            std::fs::create_dir_all(dir)?;
            let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(dir.join("lock"))?;
            f.lock().map(|()| f)
        };
        open().map_err(|e: std::io::Error| e.to_string())
    }

    pub fn load(&self) -> Result<BTreeMap<String, String>, String> {
        let data = match std::fs::read(&self.path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(e.to_string()),
        };
        if data.len() < MAGIC.len() + 12 || &data[..MAGIC.len()] != MAGIC {
            return Err(format!("{} is not a scrubrun vault (damaged?). Move it away, then `add` your secrets again", self.path.display()));
        }
        let c = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let n = &data[MAGIC.len()..MAGIC.len() + 12];
        let pt = c
            .decrypt(Nonce::from_slice(n), Payload { msg: &data[MAGIC.len() + 12..], aad: MAGIC })
            .map_err(|_| format!("cannot decrypt vault {} (wrong key or corrupt file). Check SCRUBRUN_KEY; if the key is lost, move the file away and `add` your secrets again", self.path.display()))?;
        let mut m = BTreeMap::new();
        for line in String::from_utf8_lossy(&pt).lines() {
            if let Some((k, v)) = line.split_once('\t') {
                let v = crate::enc::unhex(v).and_then(|b| String::from_utf8(b).ok()).ok_or("corrupt entry")?;
                m.insert(k.to_string(), v);
            }
        }
        Ok(m)
    }

    pub fn save(&self, m: &BTreeMap<String, String>) -> Result<(), String> {
        let pt: String = m.iter().map(|(k, v)| format!("{k}\t{}\n", crate::enc::hex(v.as_bytes(), false))).collect();
        let nonce = random(12);
        let c = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let ct = c.encrypt(Nonce::from_slice(&nonce), Payload { msg: pt.as_bytes(), aad: MAGIC }).map_err(|_| "encrypt failed")?;
        let dir = self.path.parent().unwrap();
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let tmp = self.path.with_extension("tmp");
        let mut buf = MAGIC.to_vec();
        buf.extend(&nonce);
        buf.extend(ct);
        {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            o.open(&tmp).and_then(|mut f| f.write_all(&buf)).map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }
}
