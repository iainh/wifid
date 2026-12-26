//! Connection profiles, one TOML file each under <state>/profiles, and a
//! cache of what wifid learned about each network to rejoin it quickly.
//! Passphrases are sealed by the vault (see secrets.rs); the files and
//! their directory are private to root either way.

use crate::log;
use crate::secrets::Vault;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use wifid_proto::{DeviceKind, Error, Ipv4Method, Profile, Security};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stored {
    pub id: String,
    pub kind: DeviceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Security>,
    /// The passphrase in memory. On disk only when the vault cannot encrypt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    /// The passphrase as sealed by the vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default = "yes")]
    pub autoconnect: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default)]
    pub ipv4: Ipv4Settings,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv4Settings {
    #[serde(default)]
    pub method: Ipv4Method,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
}

fn yes() -> bool {
    true
}

impl Stored {
    pub fn public(&self) -> Profile {
        Profile {
            id: self.id.clone(),
            kind: self.kind,
            ssid: self.ssid.clone(),
            security: self.security,
            hidden: self.hidden,
            autoconnect: self.autoconnect,
            priority: self.priority,
            interface: self.interface.clone(),
            ipv4_method: self.ipv4.method,
            addresses: self.ipv4.addresses.clone(),
            gateway: self.ipv4.gateway.clone(),
            dns: self.ipv4.dns.clone(),
            domains: self.ipv4.domains.clone(),
            has_secret: self.passphrase.is_some() || self.secret.is_some(),
        }
    }

    /// The implicit profile for an Ethernet link without a saved one.
    pub fn default_wired() -> Stored {
        Stored {
            id: "Wired".into(),
            kind: DeviceKind::Ethernet,
            ssid: None,
            security: None,
            passphrase: None,
            secret: None,
            hidden: false,
            autoconnect: true,
            priority: -1000,
            interface: None,
            ipv4: Ipv4Settings::default(),
        }
    }

    pub fn matches_interface(&self, name: &str) -> bool {
        self.interface.as_deref().is_none_or(|i| i == name)
    }

    pub fn static_addresses(&self) -> Vec<(Ipv4Addr, u8)> {
        self.ipv4.addresses.iter().filter_map(|a| parse_cidr(a)).collect()
    }
}

pub fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, p) = s.split_once('/').unwrap_or((s, "24"));
    let p: u8 = p.parse().ok().filter(|&p| p <= 32)?;
    Some((a.parse().ok()?, p))
}

fn invalid(field: &str, reason: &str) -> Error {
    Error::InvalidArgument { field: field.into(), reason: reason.into() }
}

pub fn validate_passphrase(p: &str) -> Result<(), Error> {
    let hex = p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit());
    if hex || (8..=63).contains(&p.len()) {
        Ok(())
    } else {
        Err(invalid("passphrase", "must be 8 to 63 characters or 64 hex digits"))
    }
}

fn validate(s: &Stored) -> Result<(), Error> {
    if s.id.is_empty() || s.id.len() > 64 || s.id.chars().any(char::is_control) {
        return Err(invalid("id", "must be 1 to 64 printable characters"));
    }
    if s.kind == DeviceKind::Wifi {
        let ssid = s.ssid.as_deref().unwrap_or_default();
        if ssid.is_empty() || ssid.len() > 32 {
            return Err(invalid("ssid", "must be 1 to 32 bytes"));
        }
    }
    if let Some(p) = &s.passphrase {
        validate_passphrase(p)?;
    }
    for a in &s.ipv4.addresses {
        parse_cidr(a).ok_or_else(|| invalid("addresses", &format!("{a} is not an IPv4 address in CIDR form")))?;
    }
    if s.ipv4.method == Ipv4Method::Static && s.ipv4.addresses.is_empty() {
        return Err(invalid("addresses", "static configuration needs an address"));
    }
    if let Some(g) = &s.ipv4.gateway {
        g.parse::<Ipv4Addr>().map_err(|_| invalid("gateway", "not an IPv4 address"))?;
    }
    for d in &s.ipv4.dns {
        d.parse::<Ipv4Addr>().map_err(|_| invalid("dns", &format!("{d} is not an IPv4 address")))?;
    }
    Ok(())
}

/// Maps an id to a file name that cannot escape the directory.
fn file_name(id: &str) -> String {
    let mut out = String::new();
    for (i, b) in id.bytes().enumerate() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || (b == b'.' && i > 0) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out + ".toml"
}

fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// What wifid remembers about a network between connections.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetCache {
    /// Channels the network was last joined on, most recent first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub freqs: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease: Option<crate::dhcp::Saved>,
}

pub struct Store {
    dir: PathBuf,
    cache_path: PathBuf,
    vault: Vault,
    profiles: BTreeMap<String, Stored>,
    cache: BTreeMap<String, NetCache>,
}

impl Store {
    pub fn load(state_dir: &Path, vault: Vault) -> io::Result<Store> {
        let dir = state_dir.join("profiles");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let mut profiles = BTreeMap::new();
        let mut migrate = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "toml") {
                continue;
            }
            let parsed = std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|s| toml::from_str::<Stored>(&s).map_err(|e| e.to_string()));
            let mut p = match parsed.and_then(|p| validate(&p).map(|()| p).map_err(|e| e.to_string())) {
                Ok(p) => p,
                Err(e) => {
                    log::error!("{}: {e}", path.display());
                    continue;
                }
            };
            if let Some(sealed) = &p.secret {
                p.passphrase = vault.open_secret(&p.id, sealed);
                if p.passphrase.is_none() {
                    // Kept as is: it may open again once the key is back.
                    log::error!("{}: cannot decrypt the passphrase; it will be asked for again", path.display());
                }
            } else if p.passphrase.is_some() && vault.encrypting() {
                migrate.push(p.id.clone());
            }
            profiles.insert(p.id.clone(), p);
        }
        let cache_path = state_dir.join("cache.toml");
        let cache = std::fs::read_to_string(&cache_path).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default();
        log::info!("loaded {} profiles from {}", profiles.len(), dir.display());
        let mut store = Store { dir, cache_path, vault, profiles, cache };
        for id in migrate {
            match store.write(&id) {
                Ok(()) => log::info!("encrypted the stored passphrase of {id}"),
                Err(e) => log::warn!("encrypting the passphrase of {id}: {e}"),
            }
        }
        Ok(store)
    }

    /// Writes a profile to disk, sealing its passphrase when the vault can.
    fn write(&mut self, id: &str) -> io::Result<()> {
        let p = self.profiles.get_mut(id).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let mut disk = p.clone();
        if let Some(pass) = &p.passphrase {
            match self.vault.seal(id, pass) {
                Some(sealed) => {
                    disk.passphrase = None;
                    disk.secret = Some(sealed);
                }
                None => disk.secret = None,
            }
        }
        p.secret = disk.secret.clone();
        let text = toml::to_string(&disk).map_err(io::Error::other)?;
        write_private(&self.dir.join(file_name(id)), text.as_bytes())
    }

    pub fn list(&self) -> impl Iterator<Item = &Stored> {
        self.profiles.values()
    }

    pub fn get(&self, id: &str) -> Option<&Stored> {
        self.profiles.get(id)
    }

    pub fn find_wifi(&self, ssid: &str) -> Option<&Stored> {
        self.profiles.values().filter(|p| p.kind == DeviceKind::Wifi && p.ssid.as_deref() == Some(ssid)).max_by_key(|p| p.priority)
    }

    /// Creates or replaces a profile. A None passphrase keeps the stored one.
    pub fn save(&mut self, p: &Profile, passphrase: Option<String>) -> Result<(), Error> {
        let old = self.profiles.get(&p.id);
        let secret = if passphrase.is_some() { None } else { old.and_then(|o| o.secret.clone()) };
        let passphrase = passphrase.or_else(|| old.and_then(|o| o.passphrase.clone()));
        let s = Stored {
            id: p.id.clone(),
            kind: p.kind,
            ssid: p.ssid.clone(),
            security: p.security,
            passphrase,
            secret,
            hidden: p.hidden,
            autoconnect: p.autoconnect,
            priority: p.priority,
            interface: p.interface.clone(),
            ipv4: Ipv4Settings {
                method: p.ipv4_method,
                addresses: p.addresses.clone(),
                gateway: p.gateway.clone(),
                dns: p.dns.clone(),
                domains: p.domains.clone(),
            },
        };
        validate(&s)?;
        let id = s.id.clone();
        let previous = self.profiles.insert(id.clone(), s);
        if let Err(e) = self.write(&id) {
            match previous {
                Some(prev) => drop(self.profiles.insert(id, prev)),
                None => drop(self.profiles.remove(&id)),
            }
            return Err(Error::ConnectionFailed { reason: format!("saving profile: {e}") });
        }
        Ok(())
    }

    pub fn delete(&mut self, id: &str) -> Result<(), Error> {
        if self.profiles.remove(id).is_none() {
            return Err(Error::NoSuchProfile { profile: id.into() });
        }
        if let Err(e) = std::fs::remove_file(self.dir.join(file_name(id))) {
            log::warn!("removing profile {id}: {e}");
        }
        if self.cache.remove(id).is_some() {
            self.write_cache();
        }
        Ok(())
    }

    pub fn cache(&self, id: &str) -> Option<&NetCache> {
        self.cache.get(id)
    }

    /// Changes what is cached for a network, writing it out if it changed.
    pub fn update_cache(&mut self, id: &str, f: impl FnOnce(&mut NetCache)) {
        let entry = self.cache.entry(id.to_string()).or_default();
        let before = entry.clone();
        f(entry);
        if *entry != before {
            self.write_cache();
        }
    }

    fn write_cache(&self) {
        if let Err(e) = toml::to_string(&self.cache).map_err(io::Error::other).and_then(|t| write_private(&self.cache_path, t.as_bytes())) {
            log::warn!("saving {}: {e}", self.cache_path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wifi(id: &str, ssid: &str) -> Profile {
        Profile {
            id: id.into(),
            kind: DeviceKind::Wifi,
            ssid: Some(ssid.into()),
            security: Some(Security::Wpa2Personal),
            hidden: false,
            autoconnect: true,
            priority: 0,
            interface: None,
            ipv4_method: Ipv4Method::Dhcp,
            addresses: vec![],
            gateway: None,
            dns: vec![],
            domains: vec![],
            has_secret: false,
        }
    }

    use crate::secrets::test_vault;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wifid-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn profile_file(dir: &Path) -> PathBuf {
        let files: Vec<_> = std::fs::read_dir(dir.join("profiles")).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(files.len(), 1);
        files[0].clone()
    }

    #[test]
    fn saves_reloads_and_never_writes_the_passphrase() {
        let dir = tempdir("seal");
        let mut store = Store::load(&dir, test_vault(1)).unwrap();
        store.save(&wifi("../evil", "Café"), Some("hunter2hunter2".into())).unwrap();
        // Saving again without a passphrase keeps the old one.
        let mut p = wifi("../evil", "Café");
        p.priority = 5;
        store.save(&p, None).unwrap();
        store.update_cache("../evil", |c| c.freqs = vec![5785]);

        let path = profile_file(&dir);
        assert_eq!(path.file_name().unwrap(), "%2E.%2Fevil.toml");
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("hunter2") && text.contains("secret = \"v1:"), "{text}");

        let store = Store::load(&dir, test_vault(1)).unwrap();
        let s = store.find_wifi("Café").unwrap();
        assert_eq!((s.priority, s.passphrase.as_deref()), (5, Some("hunter2hunter2")));
        assert!(s.public().has_secret);
        assert_eq!(store.cache("../evil").unwrap().freqs, vec![5785]);

        // With the wrong key the passphrase is unknown but not lost.
        let mut store = Store::load(&dir, test_vault(2)).unwrap();
        let s = store.find_wifi("Café").unwrap();
        assert!(s.passphrase.is_none() && s.public().has_secret);
        p.priority = 6;
        store.save(&p, None).unwrap();
        let store = Store::load(&dir, test_vault(1)).unwrap();
        assert_eq!(store.find_wifi("Café").unwrap().passphrase.as_deref(), Some("hunter2hunter2"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn encrypts_plaintext_profiles_on_load() {
        let dir = tempdir("migrate");
        let mut store = Store::load(&dir, Vault::plaintext()).unwrap();
        store.save(&wifi("home", "home"), Some("hunter2hunter2".into())).unwrap();
        assert!(std::fs::read_to_string(profile_file(&dir)).unwrap().contains("passphrase = \"hunter2hunter2\""));

        let store = Store::load(&dir, test_vault(1)).unwrap();
        assert_eq!(store.get("home").unwrap().passphrase.as_deref(), Some("hunter2hunter2"));
        let text = std::fs::read_to_string(profile_file(&dir)).unwrap();
        assert!(!text.contains("hunter2") && text.contains("secret"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_bad_input() {
        let dir = tempdir("bad");
        let mut store = Store::load(&dir, test_vault(1)).unwrap();
        assert!(matches!(store.save(&wifi("a", "x"), Some("short".into())), Err(Error::InvalidArgument { .. })));
        let mut p = wifi("b", "x");
        p.ipv4_method = Ipv4Method::Static;
        assert!(matches!(store.save(&p, None), Err(Error::InvalidArgument { .. })));
        p.addresses = vec!["10.0.0.300/24".into()];
        assert!(matches!(store.save(&p, None), Err(Error::InvalidArgument { .. })));
        assert!(store.list().next().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
