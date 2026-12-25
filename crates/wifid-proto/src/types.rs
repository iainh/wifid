//! Rust mirror of the types in `proto/io.wifid.varlink`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Ethernet,
    Wifi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    Unavailable,
    Disconnected,
    Connecting,
    Authenticating,
    Configuring,
    Connected,
    Disconnecting,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    Open,
    Wpa2Personal,
    Wpa3Personal,
    Wpa2Wpa3Personal,
    Enterprise,
    Wep,
    Unsupported,
}

impl Security {
    /// Whether wifid can connect to this kind of network today.
    pub fn supported(self) -> bool {
        matches!(self, Security::Open | Security::Wpa2Personal | Security::Wpa2Wpa3Personal)
    }

    pub fn needs_passphrase(self) -> bool {
        !matches!(self, Security::Open)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv4Method {
    #[default]
    Dhcp,
    Static,
    Disabled,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv4 {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub name: String,
    pub ifindex: u32,
    pub kind: DeviceKind,
    pub mac: String,
    pub state: DeviceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frequency: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4>,
    pub autoconnect: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Network {
    pub device: String,
    pub ssid: String,
    pub security: Security,
    pub signal: u8,
    pub frequency: u32,
    pub access_points: u32,
    pub known: bool,
    pub connected: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub kind: DeviceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Security>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default = "yes")]
    pub autoconnect: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default)]
    pub ipv4_method: Ipv4Method,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub has_secret: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub wifi_enabled: bool,
    pub devices: Vec<Device>,
    pub networks: Vec<Network>,
    pub profiles: Vec<Profile>,
}

/// Errors the daemon returns, named as in the interface definition.
#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    NoSuchDevice { device: String },
    NoSuchProfile { profile: String },
    NetworkNotFound { ssid: String },
    PermissionDenied,
    InvalidArgument { field: String, reason: String },
    SecretRequired { ssid: String },
    AuthenticationFailed { reason: String },
    ConnectionFailed { reason: String },
    Timeout,
    NotSupported { reason: String },
    Busy,
    /// Any error from outside io.wifid, such as org.varlink.service.MethodNotFound.
    Other { name: String, parameters: serde_json::Value },
}

impl Error {
    pub fn name(&self) -> &str {
        match self {
            Error::NoSuchDevice { .. } => "io.wifid.NoSuchDevice",
            Error::NoSuchProfile { .. } => "io.wifid.NoSuchProfile",
            Error::NetworkNotFound { .. } => "io.wifid.NetworkNotFound",
            Error::PermissionDenied => "io.wifid.PermissionDenied",
            Error::InvalidArgument { .. } => "io.wifid.InvalidArgument",
            Error::SecretRequired { .. } => "io.wifid.SecretRequired",
            Error::AuthenticationFailed { .. } => "io.wifid.AuthenticationFailed",
            Error::ConnectionFailed { .. } => "io.wifid.ConnectionFailed",
            Error::Timeout => "io.wifid.Timeout",
            Error::NotSupported { .. } => "io.wifid.NotSupported",
            Error::Busy => "io.wifid.Busy",
            Error::Other { name, .. } => name,
        }
    }

    pub fn parameters(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            Error::NoSuchDevice { device } => json!({ "device": device }),
            Error::NoSuchProfile { profile } => json!({ "profile": profile }),
            Error::NetworkNotFound { ssid } | Error::SecretRequired { ssid } => json!({ "ssid": ssid }),
            Error::InvalidArgument { field, reason } => json!({ "field": field, "reason": reason }),
            Error::AuthenticationFailed { reason }
            | Error::ConnectionFailed { reason }
            | Error::NotSupported { reason } => json!({ "reason": reason }),
            Error::PermissionDenied | Error::Timeout | Error::Busy => json!({}),
            Error::Other { parameters, .. } => parameters.clone(),
        }
    }

    pub fn from_wire(name: &str, p: serde_json::Value) -> Error {
        let s = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
        match name {
            "io.wifid.NoSuchDevice" => Error::NoSuchDevice { device: s("device") },
            "io.wifid.NoSuchProfile" => Error::NoSuchProfile { profile: s("profile") },
            "io.wifid.NetworkNotFound" => Error::NetworkNotFound { ssid: s("ssid") },
            "io.wifid.PermissionDenied" => Error::PermissionDenied,
            "io.wifid.InvalidArgument" => Error::InvalidArgument { field: s("field"), reason: s("reason") },
            "io.wifid.SecretRequired" => Error::SecretRequired { ssid: s("ssid") },
            "io.wifid.AuthenticationFailed" => Error::AuthenticationFailed { reason: s("reason") },
            "io.wifid.ConnectionFailed" => Error::ConnectionFailed { reason: s("reason") },
            "io.wifid.Timeout" => Error::Timeout,
            "io.wifid.NotSupported" => Error::NotSupported { reason: s("reason") },
            "io.wifid.Busy" => Error::Busy,
            _ => Error::Other { name: name.to_string(), parameters: p },
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoSuchDevice { device } => write!(f, "no such device: {device}"),
            Error::NoSuchProfile { profile } => write!(f, "no such profile: {profile}"),
            Error::NetworkNotFound { ssid } => write!(f, "network not found: {ssid}"),
            Error::PermissionDenied => write!(f, "permission denied"),
            Error::InvalidArgument { field, reason } => write!(f, "invalid {field}: {reason}"),
            Error::SecretRequired { ssid } => write!(f, "{ssid} needs a passphrase"),
            Error::AuthenticationFailed { reason } => write!(f, "authentication failed: {reason}"),
            Error::ConnectionFailed { reason } => write!(f, "connection failed: {reason}"),
            Error::Timeout => write!(f, "timed out"),
            Error::NotSupported { reason } => write!(f, "not supported: {reason}"),
            Error::Busy => write!(f, "busy"),
            Error::Other { name, parameters } => write!(f, "{name} {parameters}"),
        }
    }
}

impl std::error::Error for Error {}
