//! Connection profiles, one TOML file each under <state>/profiles. Files
//! hold the passphrase, so they and their directory are private to root.

use crate::log;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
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
            has_secret: self.passphrase.is_some(),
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

pub struct Store {
    dir: PathBuf,
    leases_path: PathBuf,
    profiles: BTreeMap<String, Stored>,
    /// Last DHCP address per profile, for INIT-REBOOT.
    leases: HashMap<String, Ipv4Addr>,
}

impl Store {
    pub fn load(state_dir: &Path) -> io::Result<Store> {
        let dir = state_dir.join("profiles");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let mut profiles = BTreeMap::new();
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "toml") {
                continue;
            }
            match std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|s| toml::from_str::<Stored>(&s).map_err(|e| e.to_string())) {
                Ok(p) => match validate(&p) {
                    Ok(()) => drop(profiles.insert(p.id.clone(), p)),
                    Err(e) => log::error!("{}: {e}", path.display()),
                },
                Err(e) => log::error!("{}: {e}", path.display()),
            }
        }
        let leases_path = state_dir.join("leases.toml");
        let leases = std::fs::read_to_string(&leases_path)
            .ok()
            .and_then(|s| toml::from_str::<HashMap<String, String>>(&s).ok())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, v)| Some((k, v.parse().ok()?)))
            .collect();
        log::info!("loaded {} profiles from {}", profiles.len(), dir.display());
        Ok(Store { dir, leases_path, profiles, leases })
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
        let passphrase = passphrase.or_else(|| self.profiles.get(&p.id).and_then(|old| old.passphrase.clone()));
        let s = Stored {
            id: p.id.clone(),
            kind: p.kind,
            ssid: p.ssid.clone(),
            security: p.security,
            passphrase,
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
        let text = toml::to_string(&s).map_err(|e| Error::ConnectionFailed { reason: e.to_string() })?;
        write_private(&self.dir.join(file_name(&s.id)), text.as_bytes())
            .map_err(|e| Error::ConnectionFailed { reason: format!("saving profile: {e}") })?;
        self.profiles.insert(s.id.clone(), s);
        Ok(())
    }

    pub fn delete(&mut self, id: &str) -> Result<(), Error> {
        if self.profiles.remove(id).is_none() {
            return Err(Error::NoSuchProfile { profile: id.into() });
        }
        if let Err(e) = std::fs::remove_file(self.dir.join(file_name(id))) {
            log::warn!("removing profile {id}: {e}");
        }
        if self.leases.remove(id).is_some() {
            self.write_leases();
        }
        Ok(())
    }

    pub fn last_lease(&self, id: &str) -> Option<Ipv4Addr> {
        self.leases.get(id).copied()
    }

    pub fn remember_lease(&mut self, id: &str, addr: Ipv4Addr) {
        if self.leases.insert(id.to_string(), addr) != Some(addr) {
            self.write_leases();
        }
    }

    fn write_leases(&self) {
        let map: BTreeMap<_, _> = self.leases.iter().map(|(k, v)| (k.clone(), v.to_string())).collect();
        if let Err(e) = toml::to_string(&map).map_err(io::Error::other).and_then(|t| write_private(&self.leases_path, t.as_bytes())) {
            log::warn!("saving leases: {e}");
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

    #[test]
    fn saves_reloads_and_keeps_secret_private() {
        let dir = std::env::temp_dir().join(format!("wifid-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = Store::load(&dir).unwrap();
        store.save(&wifi("../evil", "Café"), Some("hunter2hunter2".into())).unwrap();
        // Saving again without a passphrase keeps the old one.
        let mut p = wifi("../evil", "Café");
        p.priority = 5;
        store.save(&p, None).unwrap();
        store.remember_lease("../evil", Ipv4Addr::new(10, 1, 2, 3));

        let files: Vec<_> = std::fs::read_dir(dir.join("profiles")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(files, vec![std::ffi::OsString::from("%2E.%2Fevil.toml")]);
        let meta = std::fs::metadata(dir.join("profiles").join(&files[0])).unwrap();
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777, 0o600);

        let store = Store::load(&dir).unwrap();
        let s = store.find_wifi("Café").unwrap();
        assert_eq!((s.priority, s.passphrase.as_deref()), (5, Some("hunter2hunter2")));
        assert!(s.public().has_secret);
        assert_eq!(store.last_lease("../evil"), Some(Ipv4Addr::new(10, 1, 2, 3)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_bad_input() {
        let dir = std::env::temp_dir().join(format!("wifid-test-bad-{}", std::process::id()));
        let mut store = Store::load(&dir).unwrap();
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
