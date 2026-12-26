//! Passphrases encrypted at rest.
//!
//! wifid keeps one random 256-bit key. The key itself is stored only as a
//! systemd credential (`secrets.cred`), encrypted by systemd's credential
//! service with the machine's host key and, when the machine has one, its
//! TPM. wifid asks that service to decrypt it once at startup over Varlink,
//! then seals each passphrase with AES-256-GCM, bound to its profile id.
//! A copied disk, or a profile file moved to another profile, reveals
//! nothing.
//!
//! When the credential service is missing (systemd older than 257, or not
//! systemd), passphrases are stored as root-only plaintext, which is what
//! NetworkManager and iwd do.

use crate::log;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::{Value, json};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const CREDS_SOCKET: &str = "/run/systemd/io.systemd.Credentials";
const KEY_NAME: &str = "wifid-secrets";
const KEY_FILE: &str = "secrets.cred";
const PREFIX: &str = "v1:";

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { B64[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for ch in s.bytes() {
        let v = B64.iter().position(|&b| b == ch)? as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Leftover bits must be padding zeros, and one stray symbol is invalid.
    (bits < 6 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

/// Calls one method on systemd's credential service.
async fn creds_call(method: &str, mut params: Value) -> io::Result<Value> {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    // Root gets a system-bound credential; anyone else one bound to their uid.
    params["scope"] = json!(if root { "system" } else { "user" });
    let stream = UnixStream::connect(CREDS_SOCKET).await?;
    let mut stream = BufReader::new(stream);
    let mut msg = serde_json::to_vec(&json!({ "method": format!("io.systemd.Credentials.{method}"), "parameters": params }))?;
    msg.push(0);
    stream.get_mut().write_all(&msg).await?;
    let mut buf = Vec::new();
    stream.read_until(0, &mut buf).await?;
    if buf.pop() != Some(0) {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "credential service closed the connection"));
    }
    let reply: Value = serde_json::from_slice(&buf)?;
    if let Some(e) = reply.get("error").and_then(Value::as_str) {
        return Err(io::Error::other(e.to_string()));
    }
    Ok(reply.get("parameters").cloned().unwrap_or(Value::Null))
}

pub struct Vault {
    cipher: Option<Aes256Gcm>,
}

impl Vault {
    /// A vault that stores plaintext.
    pub fn plaintext() -> Vault {
        Vault { cipher: None }
    }

    pub fn encrypting(&self) -> bool {
        self.cipher.is_some()
    }

    /// Unlocks the key in `state_dir`, creating it on first use.
    pub async fn open(state_dir: &Path) -> Vault {
        match Self::key(state_dir).await {
            Ok(key) => Vault { cipher: Some(Aes256Gcm::new(&key.into())) },
            Err(e) => {
                log::warn!("passphrases will be stored unencrypted (root-only): {e}");
                Vault::plaintext()
            }
        }
    }

    async fn key(state_dir: &Path) -> io::Result<[u8; 32]> {
        let path = state_dir.join(KEY_FILE);
        match std::fs::read_to_string(&path) {
            Ok(blob) => {
                let r = creds_call("Decrypt", json!({ "name": KEY_NAME, "blob": blob.trim() })).await;
                let data = r.map_err(|e| io::Error::other(format!("decrypting {}: {e}", path.display())))?;
                let key = data.get("data").and_then(Value::as_str).and_then(b64_decode);
                key.and_then(|k| k.try_into().ok()).ok_or_else(|| io::Error::other(format!("{} holds no key", path.display())))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key: [u8; 32] = crate::wifi::eapol::random();
                let r = creds_call("Encrypt", json!({ "name": KEY_NAME, "data": b64_encode(&key) })).await?;
                let blob = r.get("blob").and_then(Value::as_str).ok_or_else(|| io::Error::other("no blob in reply"))?;
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
                f.write_all(blob.as_bytes())?;
                f.sync_all()?;
                log::info!("created the passphrase key {}", path.display());
                Ok(key)
            }
            Err(e) => Err(e),
        }
    }

    /// Seals a passphrase for one profile. None in plaintext mode.
    pub fn seal(&self, id: &str, passphrase: &str) -> Option<String> {
        let cipher = self.cipher.as_ref()?;
        let nonce: [u8; 12] = crate::wifi::eapol::random();
        let ct = cipher.encrypt(&Nonce::from(nonce), Payload { msg: passphrase.as_bytes(), aad: id.as_bytes() }).ok()?;
        Some(format!("{PREFIX}{}", b64_encode(&[&nonce[..], &ct].concat())))
    }

    /// Opens a sealed passphrase. None when locked, tampered with, or
    /// sealed for another profile.
    pub fn open_secret(&self, id: &str, sealed: &str) -> Option<String> {
        let cipher = self.cipher.as_ref()?;
        let raw = b64_decode(sealed.strip_prefix(PREFIX)?)?;
        if raw.len() < 12 + 16 {
            return None;
        }
        let nonce: [u8; 12] = raw[..12].try_into().ok()?;
        let plain = cipher.decrypt(&Nonce::from(nonce), Payload { msg: &raw[12..], aad: id.as_bytes() }).ok()?;
        String::from_utf8(plain).ok()
    }
}

/// A vault with a fixed key, for tests.
#[cfg(test)]
pub fn test_vault(key: u8) -> Vault {
    Vault { cipher: Some(Aes256Gcm::new(&[key; 32].into())) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let cases = [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")];
        for (plain, enc) in cases {
            assert_eq!(b64_encode(plain.as_bytes()), enc);
            assert_eq!(b64_decode(enc).unwrap(), plain.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(b64_decode(&b64_encode(&all)).unwrap(), all);
        assert_eq!(b64_decode("Zm9v!"), None);
        assert_eq!(b64_decode("Zh=="), None, "non-zero padding bits");
    }

    #[test]
    fn sealed_passphrases_open_only_for_their_profile() {
        let v = test_vault(7);
        let sealed = v.seal("home", "correct horse").unwrap();
        assert!(!sealed.contains("correct"));
        assert_ne!(sealed, v.seal("home", "correct horse").unwrap(), "fresh nonce each time");
        assert_eq!(v.open_secret("home", &sealed).as_deref(), Some("correct horse"));
        assert_eq!(v.open_secret("work", &sealed), None, "bound to the profile id");
        let mut tampered = sealed.clone().into_bytes();
        let last = tampered.len() - 3;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(v.open_secret("home", std::str::from_utf8(&tampered).unwrap()), None);
        assert_eq!(Vault::plaintext().seal("home", "x"), None);
    }

    /// Runs against the real systemd credential service, as the calling user.
    #[tokio::test(flavor = "current_thread")]
    #[ignore]
    async fn key_round_trips_through_systemd() {
        let dir = std::env::temp_dir().join(format!("wifid-vault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = Vault::open(&dir).await;
        assert!(a.encrypting());
        let sealed = a.seal("p", "secret").unwrap();
        let b = Vault::open(&dir).await;
        assert_eq!(b.open_secret("p", &sealed).as_deref(), Some("secret"), "same key after reopening");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
