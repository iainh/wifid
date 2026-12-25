//! The io.wifid Varlink interface: its types, wire messages, and a small
//! blocking client. The interface definition in `proto/io.wifid.varlink` is
//! the source of truth; the types here mirror it.

mod types;

pub use types::*;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

pub const INTERFACE_NAME: &str = "io.wifid";
pub const INTERFACE: &str = include_str!("../../../proto/io.wifid.varlink");
pub const DEFAULT_SOCKET: &str = "/run/wifid/io.wifid";

/// A Varlink method call as it appears on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Call {
    pub method: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub parameters: Value,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub more: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub oneway: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub upgrade: bool,
}

/// A Varlink reply as it appears on the wire.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Value>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub continues: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Reply {
    pub fn ok(parameters: Value) -> Reply {
        Reply { parameters: Some(parameters), ..Default::default() }
    }

    pub fn error(e: &Error) -> Reply {
        Reply { parameters: Some(e.parameters()), error: Some(e.name().to_string()), continues: false }
    }
}

#[derive(Debug)]
pub enum CallError {
    Io(io::Error),
    Remote(Error),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Io(e) => write!(f, "{e}"),
            CallError::Remote(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<io::Error> for CallError {
    fn from(e: io::Error) -> Self {
        CallError::Io(e)
    }
}

/// A blocking Varlink client, used by wifictl and tests.
pub struct Client {
    stream: BufReader<UnixStream>,
}

impl Client {
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Client> {
        Ok(Client { stream: BufReader::new(UnixStream::connect(path)?) })
    }

    fn send(&mut self, call: &Call) -> io::Result<()> {
        let mut buf = serde_json::to_vec(call)?;
        buf.push(0);
        self.stream.get_mut().write_all(&buf)
    }

    fn recv(&mut self) -> Result<Reply, CallError> {
        let mut buf = Vec::new();
        if self.stream.read_until(0, &mut buf)? == 0 || buf.pop() != Some(0) {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "daemon closed the connection").into());
        }
        let reply: Reply = serde_json::from_slice(&buf).map_err(io::Error::from)?;
        if let Some(name) = reply.error {
            return Err(CallError::Remote(Error::from_wire(&name, reply.parameters.unwrap_or(Value::Null))));
        }
        Ok(reply)
    }

    /// Calls a method and decodes its single reply.
    pub fn call<T: DeserializeOwned>(&mut self, method: &str, parameters: Value) -> Result<T, CallError> {
        self.send(&Call { method: method.into(), parameters, more: false, oneway: false, upgrade: false })?;
        let reply = self.recv()?;
        let p = reply.parameters.unwrap_or(Value::Object(Default::default()));
        Ok(serde_json::from_value(p).map_err(io::Error::from)?)
    }

    /// Calls a method with "more" and passes each reply to `f` until the
    /// daemon stops or `f` returns false.
    pub fn call_more(
        &mut self,
        method: &str,
        parameters: Value,
        mut f: impl FnMut(Value) -> bool,
    ) -> Result<(), CallError> {
        self.send(&Call { method: method.into(), parameters, more: true, oneway: false, upgrade: false })?;
        loop {
            let reply = self.recv()?;
            let continues = reply.continues;
            if !f(reply.parameters.unwrap_or(Value::Null)) || !continues {
                return Ok(());
            }
        }
    }
}
