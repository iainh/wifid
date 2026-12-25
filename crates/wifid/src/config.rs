//! Daemon settings from /etc/wifid/wifid.toml. Every key is optional.

use crate::log;
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Members of this group may change connections and profiles.
    pub admin_group: String,
    /// Interfaces wifid never touches, even physical ones.
    pub unmanaged: Vec<String>,
    /// Extra Ethernet-type interfaces to manage, such as a veth or USB
    /// gadget that wifid would otherwise treat as virtual.
    pub managed: Vec<String>,
    /// Send the hostname to DHCP servers.
    pub send_hostname: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { admin_group: "wheel".into(), unmanaged: vec![], managed: vec![], send_hostname: true }
    }
}

pub fn load(path: &Path) -> Config {
    match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).unwrap_or_else(|e| {
            log::error!("{}: {e}; using defaults", path.display());
            Config::default()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => {
            log::error!("{}: {e}; using defaults", path.display());
            Config::default()
        }
    }
}
