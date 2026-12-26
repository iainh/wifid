//! A minimal D-Bus connection: EXTERNAL authentication, method calls and
//! replies, signals, and serving method calls. Little-endian only, which
//! is every bus wifid will meet.

use std::io;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

pub const METHOD_CALL: u8 = 1;
pub const METHOD_RETURN: u8 = 2;
pub const ERROR: u8 = 3;
pub const SIGNAL: u8 = 4;
const NO_REPLY_EXPECTED: u8 = 0x1;

/// D-Bus body marshalling. Offsets are relative to the start of the body,
/// which the message builder aligns to 8.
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
    /// A string or object path.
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
    /// Writes an array whose elements align to `align` (8 for structs and
    /// dictionary entries).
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
    /// A variant holding one basic value.
    pub fn variant(&mut self, v: &Value) -> &mut Self {
        match v {
            Value::U32(x) => self.sig("u").u32(*x),
            Value::Bool(x) => self.sig("b").bool(*x),
            Value::Str(x) => self.sig("s").str(x),
        }
    }
}

/// A basic value to send inside a variant.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    U32(u32),
    Bool(bool),
    Str(String),
}

/// Reads a message body.
pub struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, pos: 0 }
    }
    fn align(&mut self, n: usize) {
        self.pos = self.pos.div_ceil(n) * n;
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.align(4);
        let v = u32::from_le_bytes(self.b.get(self.pos..self.pos + 4)?.try_into().ok()?);
        self.pos += 4;
        Some(v)
    }
    pub fn bool(&mut self) -> Option<bool> {
        self.u32().map(|v| v != 0)
    }
    pub fn str(&mut self) -> Option<&'a str> {
        let len = self.u32()? as usize;
        let s = std::str::from_utf8(self.b.get(self.pos..self.pos + len)?).ok()?;
        self.pos += len + 1;
        Some(s)
    }
}

/// A header field to write.
enum Field<'a> {
    /// Object path or string, by field code and type.
    Str(u8, &'static str, &'a str),
    Sig(&'a str),
    U32(u8, u32),
}

fn message(kind: u8, serial: u32, fields: &[Field], body: &[u8]) -> Vec<u8> {
    let mut h = Body::default();
    let flags = if kind == METHOD_CALL { 0 } else { NO_REPLY_EXPECTED };
    h.0.extend_from_slice(&[b'l', kind, flags, 1]);
    h.u32(body.len() as u32).u32(serial);
    h.array(8, |h| {
        for f in fields {
            h.struct_start();
            match *f {
                Field::Str(code, ty, val) => {
                    h.0.push(code);
                    h.sig(ty).str(val);
                }
                Field::Sig(val) => {
                    h.0.push(8);
                    h.sig("g").sig(val);
                }
                Field::U32(code, val) => {
                    h.0.push(code);
                    h.sig("u").u32(val);
                }
            }
        }
    });
    h.pad(8);
    h.0.extend_from_slice(body);
    h.0
}

fn with_sig<'a>(mut fields: Vec<Field<'a>>, sig: &'a str) -> Vec<Field<'a>> {
    if !sig.is_empty() {
        fields.push(Field::Sig(sig));
    }
    fields
}

/// Builds a complete METHOD_CALL message.
pub fn method_call(serial: u32, dest: &str, path: &str, iface: &str, member: &str, sig: &str, body: &[u8]) -> Vec<u8> {
    let fields = vec![Field::Str(1, "o", path), Field::Str(2, "s", iface), Field::Str(3, "s", member), Field::Str(6, "s", dest)];
    message(METHOD_CALL, serial, &with_sig(fields, sig), body)
}

/// A received message.
#[derive(Debug, Default, Clone)]
pub struct Message {
    pub kind: u8,
    pub flags: u8,
    pub serial: u32,
    pub reply_serial: Option<u32>,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error: Option<String>,
    pub sender: Option<String>,
    pub signature: String,
    pub body: Vec<u8>,
}

impl Message {
    pub fn wants_reply(&self) -> bool {
        self.kind == METHOD_CALL && self.flags & NO_REPLY_EXPECTED == 0
    }

    pub fn is(&self, iface: &str, member: &str) -> bool {
        self.interface.as_deref() == Some(iface) && self.member.as_deref() == Some(member)
    }
}

fn le32(b: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
}

fn parse_fields(m: &mut Message, fields: &[u8]) {
    let mut i = 0;
    while i < fields.len() {
        i = (i + 7) & !7;
        let (Some(&code), Some(&siglen)) = (fields.get(i), fields.get(i + 1)) else { break };
        let sig = fields.get(i + 2..i + 2 + siglen as usize).unwrap_or_default().to_vec();
        i += 3 + siglen as usize;
        match sig.as_slice() {
            b"u" => {
                i = (i + 3) & !3;
                if code == 5 {
                    m.reply_serial = fields.get(i..).and_then(le32);
                }
                i += 4;
            }
            b"s" | b"o" => {
                i = (i + 3) & !3;
                let Some(len) = fields.get(i..).and_then(le32) else { break };
                let val = fields.get(i + 4..i + 4 + len as usize).map(|s| String::from_utf8_lossy(s).into_owned());
                match code {
                    1 => m.path = val,
                    2 => m.interface = val,
                    3 => m.member = val,
                    4 => m.error = val,
                    7 => m.sender = val,
                    _ => {}
                }
                i += 4 + len as usize + 1;
            }
            b"g" => {
                let Some(&len) = fields.get(i) else { break };
                if code == 8 {
                    m.signature = String::from_utf8_lossy(fields.get(i + 1..i + 1 + len as usize).unwrap_or_default()).into_owned();
                }
                i += 1 + len as usize + 1;
            }
            _ => break,
        }
    }
}

fn bus_path(var: &str, default: impl FnOnce() -> String) -> String {
    std::env::var(var)
        .ok()
        .and_then(|a| a.strip_prefix("unix:path=").map(|p| p.split(',').next().unwrap_or(p).to_string()))
        .unwrap_or_else(default)
}

pub struct Bus {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    serial: u32,
}

/// The sending half of a connection, for a task that receives elsewhere.
pub struct Sender {
    w: OwnedWriteHalf,
    serial: u32,
}

impl Bus {
    pub async fn system() -> io::Result<Bus> {
        Bus::connect(&bus_path("DBUS_SYSTEM_BUS_ADDRESS", || "/run/dbus/system_bus_socket".into())).await
    }

    #[cfg(test)]
    pub async fn session() -> io::Result<Bus> {
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        Bus::connect(&bus_path("DBUS_SESSION_BUS_ADDRESS", || format!("/run/user/{uid}/bus"))).await
    }

    async fn connect(path: &str) -> io::Result<Bus> {
        let (r, mut w) = UnixStream::connect(path).await?.into_split();
        let mut r = BufReader::new(r);
        // EXTERNAL without an initial response: the bus takes our identity
        // from the socket, which also works inside a user namespace.
        w.write_all(b"\0AUTH EXTERNAL\r\n").await?;
        let mut line = String::new();
        r.read_line(&mut line).await?;
        if line.starts_with("DATA") {
            w.write_all(b"DATA\r\n").await?;
            line.clear();
            r.read_line(&mut line).await?;
        }
        if !line.starts_with("OK ") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("D-Bus auth: {}", line.trim())));
        }
        w.write_all(b"BEGIN\r\n").await?;
        let mut bus = Bus { r, w, serial: 0 };
        bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", &[]).await?;
        Ok(bus)
    }

    /// Receives the next message.
    pub async fn recv(&mut self) -> io::Result<Message> {
        let mut fixed = [0u8; 16];
        self.r.read_exact(&mut fixed).await?;
        read_rest(&mut self.r, fixed).await
    }

    /// Calls a method and waits for its reply, dropping anything else that
    /// arrives meanwhile. Returns the reply body.
    pub async fn call(&mut self, dest: &str, path: &str, iface: &str, member: &str, sig: &str, body: &[u8]) -> io::Result<Vec<u8>> {
        self.serial += 1;
        let serial = self.serial;
        self.w.write_all(&method_call(serial, dest, path, iface, member, sig, body)).await?;
        loop {
            let m = self.recv().await?;
            if m.reply_serial != Some(serial) || !(m.kind == METHOD_RETURN || m.kind == ERROR) {
                continue;
            }
            if m.kind == ERROR {
                let msg = Reader::new(&m.body).str().unwrap_or_default().to_string();
                return Err(io::Error::other(format!("{}: {msg}", m.error.unwrap_or_default())));
            }
            return Ok(m.body);
        }
    }

    /// Splits off the sending half, so one task can receive while another sends.
    pub fn split(self) -> (Sender, Receiver) {
        (Sender { w: self.w, serial: self.serial }, Receiver { r: self.r })
    }

    /// Asks the bus to route matching signals to us.
    pub async fn add_match(&mut self, rule: &str) -> io::Result<()> {
        let mut b = Body::default();
        b.str(rule);
        self.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", &b.0).await.map(drop)
    }

    /// Requests a well-known name. True when we are its primary owner.
    pub async fn request_name(&mut self, name: &str) -> io::Result<bool> {
        let mut b = Body::default();
        b.str(name).u32(4); // DBUS_NAME_FLAG_DO_NOT_QUEUE
        let r = self.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", "su", &b.0).await?;
        Ok(Reader::new(&r).u32() == Some(1))
    }
}

pub struct Receiver {
    r: BufReader<OwnedReadHalf>,
}

impl Receiver {
    pub async fn recv(&mut self) -> io::Result<Message> {
        let mut fixed = [0u8; 16];
        self.r.read_exact(&mut fixed).await?;
        read_rest(&mut self.r, fixed).await
    }
}

async fn read_rest(r: &mut BufReader<OwnedReadHalf>, fixed: [u8; 16]) -> io::Result<Message> {
    if fixed[0] != b'l' {
        return Err(io::Error::other("big-endian D-Bus messages are not supported"));
    }
    let body_len = le32(&fixed[4..]).unwrap_or(0) as usize;
    let fields_len = le32(&fixed[12..]).unwrap_or(0) as usize;
    if body_len + fields_len > 1 << 24 {
        return Err(io::Error::other("D-Bus message too large"));
    }
    let mut rest = vec![0u8; ((fields_len + 7) & !7) + body_len];
    r.read_exact(&mut rest).await?;
    let mut m = Message { kind: fixed[1], flags: fixed[2], serial: le32(&fixed[8..]).unwrap_or(0), ..Default::default() };
    parse_fields(&mut m, &rest[..fields_len]);
    m.body = rest.split_off((fields_len + 7) & !7);
    Ok(m)
}

impl Sender {
    fn next(&mut self) -> u32 {
        self.serial += 1;
        self.serial
    }

    pub async fn reply(&mut self, to: &Message, sig: &str, body: &[u8]) -> io::Result<()> {
        if !to.wants_reply() {
            return Ok(());
        }
        let serial = self.next();
        let mut fields = vec![Field::U32(5, to.serial)];
        if let Some(s) = &to.sender {
            fields.push(Field::Str(6, "s", s));
        }
        self.w.write_all(&message(METHOD_RETURN, serial, &with_sig(fields, sig), body)).await
    }

    pub async fn error(&mut self, to: &Message, name: &str, text: &str) -> io::Result<()> {
        if !to.wants_reply() {
            return Ok(());
        }
        let serial = self.next();
        let mut b = Body::default();
        b.str(text);
        let mut fields = vec![Field::U32(5, to.serial), Field::Str(4, "s", name)];
        if let Some(s) = &to.sender {
            fields.push(Field::Str(6, "s", s));
        }
        self.w.write_all(&message(ERROR, serial, &with_sig(fields, "s"), &b.0)).await
    }

    pub async fn signal(&mut self, path: &str, iface: &str, member: &str, sig: &str, body: &[u8]) -> io::Result<()> {
        let serial = self.next();
        let fields = vec![Field::Str(1, "o", path), Field::Str(2, "s", iface), Field::Str(3, "s", member)];
        self.w.write_all(&message(SIGNAL, serial, &with_sig(fields, sig), body)).await
    }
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

    #[test]
    fn header_fields_round_trip() {
        let mut body = Body::default();
        body.str("hello").bool(true);
        let raw = method_call(7, "org.example", "/a/b", "org.example.I", "Do", "sb", &body.0);
        let fields_len = le32(&raw[12..]).unwrap() as usize;
        let mut m = Message::default();
        parse_fields(&mut m, &raw[16..16 + fields_len]);
        assert_eq!((m.path.as_deref(), m.interface.as_deref(), m.member.as_deref()), (Some("/a/b"), Some("org.example.I"), Some("Do")));
        assert_eq!(m.signature, "sb");
        let mut r = Reader::new(&raw[16 + ((fields_len + 7) & !7)..]);
        assert_eq!((r.str(), r.bool()), (Some("hello"), Some(true)));
    }
}
