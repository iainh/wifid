//! Hands per-link DNS to systemd-resolved over D-Bus.
//!
//! This is a minimal D-Bus client: method calls on the system bus with
//! EXTERNAL authentication, enough for org.freedesktop.resolve1.Manager.
//! It opens a connection per update, which keeps it stateless across
//! resolved restarts; updates happen only when a lease changes.

use std::io;
use std::net::Ipv4Addr;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const DEST: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const IFACE: &str = "org.freedesktop.resolve1.Manager";

/// D-Bus body marshalling, little-endian.
#[derive(Default)]
pub struct Body(pub Vec<u8>);

impl Body {
    fn pad(&mut self, align: usize) {
        while !self.0.len().is_multiple_of(align) {
            self.0.push(0);
        }
    }
    pub fn i32(&mut self, v: i32) -> &mut Self {
        self.pad(4);
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.pad(4);
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u32(v as u32)
    }
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes());
        self.0.push(0);
        self
    }
    pub fn sig(&mut self, s: &str) -> &mut Self {
        self.0.push(s.len() as u8);
        self.0.extend_from_slice(s.as_bytes());
        self.0.push(0);
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
        self
    }
    /// Writes an array whose elements align to `align` (8 for structs).
    pub fn array(&mut self, align: usize, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.pad(4);
        let len_at = self.0.len();
        self.0.extend_from_slice(&[0; 4]);
        self.pad(align);
        let start = self.0.len();
        f(self);
        let len = (self.0.len() - start) as u32;
        self.0[len_at..len_at + 4].copy_from_slice(&len.to_le_bytes());
        self
    }
    pub fn struct_start(&mut self) -> &mut Self {
        self.pad(8);
        self
    }
}

/// Builds a complete METHOD_CALL message.
pub fn method_call(serial: u32, dest: &str, path: &str, iface: &str, member: &str, sig: &str, body: &[u8]) -> Vec<u8> {
    let mut h = Body::default();
    h.0.extend_from_slice(&[b'l', 1, 0, 1]);
    h.u32(body.len() as u32).u32(serial);
    h.array(8, |h| {
        let field = |h: &mut Body, code: u8, ty: &str, val: &str| {
            h.struct_start();
            h.0.push(code);
            h.sig(ty);
            if ty == "g" { h.sig(val) } else { h.str(val) };
        };
        field(h, 1, "o", path);
        field(h, 2, "s", iface);
        field(h, 3, "s", member);
        field(h, 6, "s", dest);
        if !sig.is_empty() {
            field(h, 8, "g", sig);
        }
    });
    h.pad(8);
    h.0.extend_from_slice(body);
    h.0
}

struct Reply {
    kind: u8,
    reply_serial: Option<u32>,
    error: Option<String>,
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

/// Parses the header fields we need: REPLY_SERIAL and ERROR_NAME.
fn parse_header(fixed: &[u8], fields: &[u8]) -> Reply {
    let mut r = Reply { kind: fixed[1], reply_serial: None, error: None };
    let mut i = 0;
    while i + 4 <= fields.len() {
        i = (i + 7) & !7;
        if i + 4 > fields.len() {
            break;
        }
        let code = fields[i];
        let siglen = fields[i + 1] as usize;
        let sig = fields.get(i + 2..i + 2 + siglen).unwrap_or_default().to_vec();
        i += 3 + siglen;
        match sig.as_slice() {
            b"u" => {
                i = (i + 3) & !3;
                if code == 5 && i + 4 <= fields.len() {
                    r.reply_serial = Some(le32(&fields[i..]));
                }
                i += 4;
            }
            b"s" | b"o" => {
                i = (i + 3) & !3;
                let len = le32(&fields[i..]) as usize;
                if code == 4 {
                    r.error = fields.get(i + 4..i + 4 + len).map(|s| String::from_utf8_lossy(s).into_owned());
                }
                i += 4 + len + 1;
            }
            b"g" => {
                let len = fields[i] as usize;
                i += 1 + len + 1;
            }
            _ => break,
        }
    }
    r
}

pub struct Bus {
    stream: BufReader<UnixStream>,
    serial: u32,
}

impl Bus {
    pub async fn system() -> io::Result<Bus> {
        let path = std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
            .ok()
            .and_then(|a| a.strip_prefix("unix:path=").map(|p| p.split(',').next().unwrap_or(p).to_string()))
            .unwrap_or_else(|| "/run/dbus/system_bus_socket".into());
        let mut stream = BufReader::new(UnixStream::connect(path).await?);
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() }.to_string();
        let hex: String = uid.bytes().map(|b| format!("{b:02x}")).collect();
        stream.get_mut().write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes()).await?;
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        if !line.starts_with("OK ") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("D-Bus auth: {}", line.trim())));
        }
        stream.get_mut().write_all(b"BEGIN\r\n").await?;
        let mut bus = Bus { stream, serial: 0 };
        bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", &[]).await?;
        Ok(bus)
    }

    /// Calls a method and waits for its reply. Returns the reply body.
    pub async fn call(&mut self, dest: &str, path: &str, iface: &str, member: &str, sig: &str, body: &[u8]) -> io::Result<Vec<u8>> {
        self.serial += 1;
        let serial = self.serial;
        self.stream.get_mut().write_all(&method_call(serial, dest, path, iface, member, sig, body)).await?;
        loop {
            let mut fixed = [0u8; 16];
            self.stream.read_exact(&mut fixed).await?;
            if fixed[0] != b'l' {
                return Err(io::Error::other("big-endian D-Bus messages are not supported"));
            }
            let body_len = le32(&fixed[4..]) as usize;
            let fields_len = le32(&fixed[12..]) as usize;
            let mut rest = vec![0u8; ((fields_len + 7) & !7) + body_len];
            self.stream.read_exact(&mut rest).await?;
            let r = parse_header(&fixed, &rest[..fields_len]);
            if r.reply_serial != Some(serial) || !(r.kind == 2 || r.kind == 3) {
                continue; // signals such as NameAcquired
            }
            let body = rest[((fields_len + 7) & !7)..].to_vec();
            if r.kind == 3 {
                let msg = if body.len() > 4 { String::from_utf8_lossy(&body[4..body.len() - 1]).into_owned() } else { String::new() };
                return Err(io::Error::other(format!("{}: {msg}", r.error.unwrap_or_default())));
            }
            return Ok(body);
        }
    }
}

/// Sets a link's DNS servers and search domains, and makes it eligible for
/// queries outside those domains.
pub async fn set_link(ifindex: u32, dns: &[Ipv4Addr], domains: &[String]) -> io::Result<()> {
    let mut bus = Bus::system().await?;
    let mut b = Body::default();
    b.i32(ifindex as i32).array(8, |b| {
        for d in dns {
            b.struct_start().i32(libc::AF_INET).bytes(&d.octets());
        }
    });
    bus.call(DEST, PATH, IFACE, "SetLinkDNS", "ia(iay)", &b.0).await?;
    let mut b = Body::default();
    b.i32(ifindex as i32).array(8, |b| {
        for d in domains {
            b.struct_start().str(d).bool(false);
        }
    });
    bus.call(DEST, PATH, IFACE, "SetLinkDomains", "ia(sb)", &b.0).await?;
    let mut b = Body::default();
    b.i32(ifindex as i32).bool(true);
    bus.call(DEST, PATH, IFACE, "SetLinkDefaultRoute", "ib", &b.0).await?;
    Ok(())
}

/// Drops everything wifid told resolved about a link.
pub async fn revert_link(ifindex: u32) -> io::Result<()> {
    let mut bus = Bus::system().await?;
    let mut b = Body::default();
    b.i32(ifindex as i32);
    bus.call(DEST, PATH, IFACE, "RevertLink", "i", &b.0).await.map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marshals_dns_array_with_struct_padding() {
        let mut b = Body::default();
        b.i32(3).array(8, |b| {
            b.struct_start().i32(2).bytes(&[1, 1, 1, 1]);
            b.struct_start().i32(2).bytes(&[9, 9, 9, 9]);
        });
        // ifindex, array length, pad to 8, struct 1 (12 bytes), pad, struct 2.
        let want: Vec<u8> = [
            &3i32.to_le_bytes()[..],
            &28u32.to_le_bytes(),
            &[2, 0, 0, 0, 4, 0, 0, 0, 1, 1, 1, 1],
            &[0, 0, 0, 0],
            &[2, 0, 0, 0, 4, 0, 0, 0, 9, 9, 9, 9],
        ]
        .concat();
        assert_eq!(b.0, want);
    }
}
