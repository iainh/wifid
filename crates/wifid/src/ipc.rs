//! The io.wifid Varlink server.
//!
//! Each connection is a task. Reads never reach the manager: GetState and
//! Monitor read the published state directly, so a slow or stuck client
//! cannot delay the manager. Everything else becomes a manager Command.

use crate::log;
use crate::manager::{Command, Input, Reply};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use wifid_proto::{Call, Error, Profile, Reply as WireReply, State};

const MAX_MESSAGE: usize = 1 << 20;
const MONITOR_COALESCE: Duration = Duration::from_millis(100);

pub struct Ctx {
    pub tx: mpsc::UnboundedSender<Input>,
    pub state: watch::Receiver<Arc<State>>,
    pub admin_gid: Option<u32>,
}

pub async fn serve(listener: UnixListener, ctx: Arc<Ctx>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(e) = connection(stream, ctx).await {
                        log::debug!("client: {e}");
                    }
                });
            }
            Err(e) => {
                log::error!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

struct Peer {
    uid: u32,
    groups: Vec<u32>,
}

fn peer(stream: &UnixStream) -> std::io::Result<Peer> {
    let fd = stream.as_raw_fd();
    // SAFETY: getsockopt into correctly sized buffers.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = size_of::<libc::ucred>() as u32;
        if libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut _, &mut len) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut groups = vec![0u32; 64];
        loop {
            let mut len = (groups.len() * 4) as u32;
            let r = libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERGROUPS, groups.as_mut_ptr() as *mut _, &mut len);
            if r == 0 {
                groups.truncate(len as usize / 4);
                break;
            }
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE) && groups.len() < 65536 {
                groups.resize(len as usize / 4 + 1, 0);
                continue;
            }
            groups.clear();
            break;
        }
        groups.push(cred.gid);
        Ok(Peer { uid: cred.uid, groups })
    }
}

/// Looks up a group id in /etc/group.
pub fn group_id(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then(|| f.nth(1)?.parse().ok()).flatten()
    })
}

async fn write(w: &mut (impl AsyncWriteExt + Unpin), reply: &WireReply) -> std::io::Result<()> {
    let mut buf = serde_json::to_vec(reply)?;
    buf.push(0);
    w.write_all(&buf).await
}

fn varlink_error(name: &str, parameters: Value) -> WireReply {
    WireReply { parameters: Some(parameters), continues: false, error: Some(name.into()) }
}

fn params<T: DeserializeOwned>(v: &Value) -> Result<T, WireReply> {
    let v = if v.is_null() { json!({}) } else { v.clone() };
    serde_json::from_value(v).map_err(|e| {
        let field = e.to_string();
        varlink_error("org.varlink.service.InvalidParameter", json!({ "parameter": field }))
    })
}

#[derive(Deserialize)]
struct ScanP {
    device: Option<String>,
}
#[derive(Deserialize)]
struct ConnectP {
    ssid: String,
    passphrase: Option<String>,
    hidden: Option<bool>,
    device: Option<String>,
}
#[derive(Deserialize)]
struct ActivateP {
    profile: String,
    device: Option<String>,
}
#[derive(Deserialize)]
struct DeviceP {
    device: String,
}
#[derive(Deserialize)]
struct SaveP {
    profile: Profile,
    passphrase: Option<String>,
}
#[derive(Deserialize)]
struct DeleteP {
    id: String,
}
#[derive(Deserialize)]
struct EnabledP {
    enabled: bool,
}
#[derive(Deserialize)]
struct InterfaceP {
    interface: String,
}

fn command(call: &Call) -> Result<Command, WireReply> {
    let p = &call.parameters;
    Ok(match call.method.as_str() {
        "io.wifid.Scan" => Command::Scan { device: params::<ScanP>(p)?.device },
        "io.wifid.Connect" => {
            let c: ConnectP = params(p)?;
            Command::Connect { ssid: c.ssid, passphrase: c.passphrase, hidden: c.hidden.unwrap_or(false), device: c.device }
        }
        "io.wifid.Activate" => {
            let a: ActivateP = params(p)?;
            Command::Activate { profile: a.profile, device: a.device }
        }
        "io.wifid.Disconnect" => Command::Disconnect { device: params::<DeviceP>(p)?.device },
        "io.wifid.SaveProfile" => {
            let s: SaveP = params(p)?;
            Command::SaveProfile { profile: s.profile, passphrase: s.passphrase }
        }
        "io.wifid.DeleteProfile" => Command::DeleteProfile { id: params::<DeleteP>(p)?.id },
        "io.wifid.SetWifiEnabled" => Command::SetWifiEnabled { enabled: params::<EnabledP>(p)?.enabled },
        m => return Err(varlink_error("org.varlink.service.MethodNotFound", json!({ "method": m }))),
    })
}

async fn connection(stream: UnixStream, ctx: Arc<Ctx>) -> std::io::Result<()> {
    let peer = peer(&stream)?;
    let admin = peer.uid == 0 || ctx.admin_gid.is_some_and(|g| peer.groups.contains(&g));
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut r).take(MAX_MESSAGE as u64).read_until(0, &mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        if buf.pop() != Some(0) {
            return Err(std::io::Error::other("message too long or truncated"));
        }
        let call: Call = match serde_json::from_slice(&buf) {
            Ok(c) => c,
            Err(e) => return Err(std::io::Error::other(format!("bad message: {e}"))),
        };
        let reply = match call.method.as_str() {
            "org.varlink.service.GetInfo" => WireReply::ok(json!({
                "vendor": "wifid",
                "product": "wifid",
                "version": env!("CARGO_PKG_VERSION"),
                "url": "",
                "interfaces": ["org.varlink.service", wifid_proto::INTERFACE_NAME],
            })),
            "org.varlink.service.GetInterfaceDescription" => match params::<InterfaceP>(&call.parameters) {
                Ok(p) if p.interface == wifid_proto::INTERFACE_NAME => WireReply::ok(json!({ "description": wifid_proto::INTERFACE })),
                Ok(p) => varlink_error("org.varlink.service.InterfaceNotFound", json!({ "interface": p.interface })),
                Err(e) => e,
            },
            "io.wifid.GetState" => WireReply::ok(json!({ "state": *ctx.state.borrow().clone() })),
            "io.wifid.Monitor" => {
                if !call.more {
                    varlink_error("org.varlink.service.ExpectedMore", json!({}))
                } else {
                    return monitor(&mut r, &mut w, ctx.state.clone()).await;
                }
            }
            _ => match command(&call) {
                Err(e) => e,
                Ok(_) if !admin => WireReply::error(&Error::PermissionDenied),
                Ok(cmd) => {
                    let (tx, rx) = oneshot::channel::<Reply>();
                    if ctx.tx.send(Input::Command(cmd, tx)).is_err() {
                        return Ok(());
                    }
                    match rx.await {
                        Ok(Ok(v)) => WireReply::ok(v),
                        Ok(Err(e)) => WireReply::error(&e),
                        Err(_) => WireReply::error(&Error::Busy),
                    }
                }
            },
        };
        if !call.oneway {
            write(&mut w, &reply).await?;
        }
    }
}

/// Streams state until the client hangs up.
async fn monitor(
    r: &mut (impl AsyncBufReadExt + Unpin),
    w: &mut (impl AsyncWriteExt + Unpin),
    mut state: watch::Receiver<Arc<State>>,
) -> std::io::Result<()> {
    let mut scratch = Vec::new();
    loop {
        let s = state.borrow_and_update().clone();
        let reply = WireReply { parameters: Some(json!({ "state": *s })), continues: true, error: None };
        write(w, &reply).await?;
        tokio::select! {
            changed = state.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                tokio::time::sleep(MONITOR_COALESCE).await;
            }
            // A Monitor connection carries no further calls; any read ends it.
            n = r.read_until(0, &mut scratch) => {
                let _ = n?;
                return Ok(());
            }
        }
    }
}
