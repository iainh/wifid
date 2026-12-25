//! A small netlink layer: sockets, message building, and attribute parsing.
//! rtnetlink and nl80211 build on it.

pub mod genl;
pub mod nl80211;
pub mod rtnl;

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_CREATE: u16 = 0x400;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;
const SOL_NETLINK: i32 = 270;
const NETLINK_ADD_MEMBERSHIP: i32 = 1;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One netlink message, without its 16-byte header.
#[derive(Debug, Clone)]
pub struct Msg {
    pub ty: u16,
    pub seq: u32,
    pub payload: Vec<u8>,
}

/// Builds one netlink message. The header is filled in by `NlSocket`.
pub struct MsgBuilder {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl MsgBuilder {
    pub fn new(ty: u16, flags: u16) -> MsgBuilder {
        let mut buf = vec![0u8; 16];
        buf[4..6].copy_from_slice(&ty.to_ne_bytes());
        buf[6..8].copy_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        MsgBuilder { buf, nests: Vec::new() }
    }

    /// Appends a fixed family header such as ifinfomsg or genlmsghdr.
    pub fn header(mut self, bytes: &[u8]) -> Self {
        self.buf.extend_from_slice(bytes);
        self.buf.resize(align4(self.buf.len()), 0);
        self
    }

    pub fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
        let len = 4 + data.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(align4(self.buf.len()), 0);
        self
    }

    pub fn u8(&mut self, ty: u16, v: u8) -> &mut Self {
        self.attr(ty, &[v])
    }

    pub fn u16(&mut self, ty: u16, v: u16) -> &mut Self {
        self.attr(ty, &v.to_ne_bytes())
    }

    pub fn u32(&mut self, ty: u16, v: u32) -> &mut Self {
        self.attr(ty, &v.to_ne_bytes())
    }

    pub fn flag(&mut self, ty: u16) -> &mut Self {
        self.attr(ty, &[])
    }

    pub fn nest_start(&mut self, ty: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.attr(ty | NLA_F_NESTED, &[])
    }

    pub fn nest_end(&mut self) -> &mut Self {
        let start = self.nests.pop().expect("nest_end without nest_start");
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        self
    }

    pub(crate) fn finish(&mut self, seq: u32) -> &[u8] {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        &self.buf
    }
}

/// Iterates over the attributes in a buffer.
pub struct Attrs<'a>(&'a [u8]);

pub fn attrs(buf: &[u8]) -> Attrs<'_> {
    Attrs(buf)
}

impl<'a> Iterator for Attrs<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([self.0[0], self.0[1]]) as usize;
        let ty = u16::from_ne_bytes([self.0[2], self.0[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > self.0.len() {
            return None;
        }
        let data = &self.0[4..len];
        self.0 = &self.0[align4(len).min(self.0.len())..];
        Some((ty, data))
    }
}

pub fn get_u16(d: &[u8]) -> Option<u16> {
    Some(u16::from_ne_bytes(d.get(..2)?.try_into().ok()?))
}

pub fn get_u32(d: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(d.get(..4)?.try_into().ok()?))
}

pub fn get_i32(d: &[u8]) -> Option<i32> {
    get_u32(d).map(|v| v as i32)
}

pub fn get_str(d: &[u8]) -> String {
    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
    String::from_utf8_lossy(&d[..end]).into_owned()
}

pub fn get_mac(d: &[u8]) -> Option<[u8; 6]> {
    d.get(..6)?.try_into().ok()
}

/// Splits a datagram into messages.
pub fn parse_msgs(mut buf: &[u8]) -> Vec<Msg> {
    let mut out = Vec::new();
    while buf.len() >= 16 {
        let len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        if len < 16 || len > buf.len() {
            break;
        }
        out.push(Msg {
            ty: u16::from_ne_bytes([buf[4], buf[5]]),
            seq: u32::from_ne_bytes(buf[8..12].try_into().unwrap()),
            payload: buf[16..len].to_vec(),
        });
        buf = &buf[align4(len).min(buf.len())..];
    }
    out
}

pub struct NlSocket {
    fd: AsyncFd<OwnedFd>,
    seq: u32,
    buf: Vec<u8>,
}

impl NlSocket {
    pub fn open(protocol: i32) -> io::Result<NlSocket> {
        // SAFETY: plain socket(2) call; the result is checked before use.
        let fd = unsafe {
            libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, protocol)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh, owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // A larger receive buffer avoids ENOBUFS during scan dumps and event bursts.
        let size: libc::c_int = 1 << 20;
        // SAFETY: setsockopt with a valid int option value.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as u32,
            );
        }
        // SAFETY: sockaddr_nl is plain old data; zero is a valid value.
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: sa is a valid sockaddr_nl for the size passed.
        let r = unsafe {
            libc::bind(fd.as_raw_fd(), &sa as *const _ as *const libc::sockaddr, std::mem::size_of_val(&sa) as u32)
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(NlSocket { fd: crate::packet::async_fd(fd)?, seq: 1, buf: vec![0u8; 256 * 1024] })
    }

    pub fn join_group(&self, group: u32) -> io::Result<()> {
        // SAFETY: setsockopt with a valid u32 option value.
        let r = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_ADD_MEMBERSHIP,
                &group as *const _ as *const libc::c_void,
                4,
            )
        };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    async fn send(&mut self, msg: &mut MsgBuilder) -> io::Result<u32> {
        self.seq = self.seq.wrapping_add(1).max(1);
        let seq = self.seq;
        let bytes = msg.finish(seq);
        loop {
            let mut guard = self.fd.writable().await?;
            // SAFETY: bytes is a valid buffer for its length.
            match guard.try_io(|fd| {
                let r = unsafe { libc::send(fd.as_raw_fd(), bytes.as_ptr() as *const _, bytes.len(), 0) };
                if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            }) {
                Ok(r) => return r.map(|_| seq),
                Err(_would_block) => continue,
            }
        }
    }

    /// Receives one datagram and returns the messages in it.
    pub async fn recv(&mut self) -> io::Result<Vec<Msg>> {
        loop {
            let mut guard = self.fd.readable().await?;
            let buf = &mut self.buf;
            // SAFETY: buf is a valid writable buffer for its length.
            match guard.try_io(|fd| {
                let r = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
            }) {
                Ok(Ok(n)) => return Ok(parse_msgs(&self.buf[..n])),
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Sends a request and collects its replies until the kernel acknowledges
    /// it or finishes the dump. A kernel error becomes an io::Error.
    pub async fn request(&mut self, mut msg: MsgBuilder) -> io::Result<Vec<Msg>> {
        let flags = u16::from_ne_bytes([msg.buf[6], msg.buf[7]]);
        if flags & NLM_F_DUMP != NLM_F_DUMP {
            msg.buf[6..8].copy_from_slice(&(flags | NLM_F_ACK).to_ne_bytes());
        }
        let seq = self.send(&mut msg).await?;
        let mut replies = Vec::new();
        loop {
            for m in self.recv().await? {
                if m.seq != seq {
                    continue;
                }
                match m.ty {
                    NLMSG_ERROR => {
                        let err = get_i32(&m.payload).unwrap_or(0);
                        return if err == 0 { Ok(replies) } else { Err(io::Error::from_raw_os_error(-err)) };
                    }
                    NLMSG_DONE => {
                        let err = get_i32(&m.payload).unwrap_or(0);
                        return if err < 0 { Err(io::Error::from_raw_os_error(-err)) } else { Ok(replies) };
                    }
                    _ => replies.push(m),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_nests_and_parser_reads_back() {
        let mut b = MsgBuilder::new(100, 0).header(&[7, 0, 0, 0]);
        b.u32(1, 0xdead_beef).nest_start(2).u8(3, 9).attr(4, b"abc").nest_end().u16(5, 42);
        let bytes = b.finish(77).to_vec();
        let msgs = parse_msgs(&bytes);
        assert_eq!(msgs.len(), 1);
        assert_eq!((msgs[0].ty, msgs[0].seq), (100, 77));
        let a: Vec<_> = attrs(&msgs[0].payload[4..]).collect();
        assert_eq!(a.len(), 3);
        assert_eq!(get_u32(a[0].1), Some(0xdead_beef));
        assert_eq!(a[1].0, 2, "nested flag is masked off the type");
        let inner: Vec<_> = attrs(a[1].1).collect();
        assert_eq!(inner, vec![(3, &[9u8][..]), (4, &b"abc"[..])]);
        assert_eq!(get_u16(a[2].1), Some(42));
    }
}
