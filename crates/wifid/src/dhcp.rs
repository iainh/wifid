//! DHCPv4 client (RFC 2131) over an AF_PACKET socket.
//!
//! Every phase uses the packet socket: before an address is configured the
//! kernel's reverse-path filter would drop replies to a UDP socket, and after
//! that the server's unicast replies still reach the packet socket.

use crate::log;
use crate::packet::PacketSocket;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::time::{Instant, sleep_until, timeout_at};

const ETH_P_IP: u16 = 0x0800;
const BROADCAST_MAC: [u8; 6] = [0xff; 6];
const MAGIC: [u8; 4] = [99, 130, 83, 99];

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;
const NAK: u8 = 6;

#[derive(Debug, Clone, PartialEq)]
pub struct Lease {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub mtu: Option<u16>,
    pub server: Ipv4Addr,
    pub lease_secs: u32,
    pub t1: u32,
    pub t2: u32,
}

#[derive(Debug)]
pub enum Event {
    Bound(Lease),
    /// The lease ran out or the server refused it; the address must go.
    Lost,
}

pub struct Config {
    pub ifindex: u32,
    pub mac: [u8; 6],
    pub hostname: Option<String>,
    /// Address from an earlier lease on this network, tried first (INIT-REBOOT).
    pub previous: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub op: u8,
    pub xid: u32,
    pub yiaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub kind: u8,
    pub server: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub mtu: Option<u16>,
    pub lease: Option<u32>,
    pub t1: Option<u32>,
    pub t2: Option<u32>,
}

impl Message {
    fn lease(&self) -> Option<Lease> {
        // Honour the server's lease; the floor only stops a broken server
        // from making us renew in a tight loop.
        let lease_secs = self.lease.unwrap_or(3600).max(10);
        let prefix = self.mask.map(|m| u32::from(m).leading_ones() as u8).unwrap_or(24);
        Some(Lease {
            addr: self.yiaddr,
            prefix,
            router: self.routers.first().copied(),
            dns: self.dns.clone(),
            domain: self.domain.clone(),
            mtu: self.mtu,
            server: self.server?,
            lease_secs,
            t1: self.t1.filter(|&t| t < lease_secs).unwrap_or(lease_secs / 2),
            t2: self.t2.filter(|&t| t < lease_secs).unwrap_or(lease_secs / 8 * 7),
        })
    }
}

fn ipv4s(d: &[u8]) -> Vec<Ipv4Addr> {
    d.as_chunks::<4>().0.iter().map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3])).collect()
}

fn be32(d: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(..4)?.try_into().ok()?))
}

pub fn parse(p: &[u8]) -> Option<Message> {
    if p.len() < 240 || p[236..240] != MAGIC {
        return None;
    }
    let mut m = Message {
        op: p[0],
        xid: be32(&p[4..])?,
        yiaddr: Ipv4Addr::new(p[16], p[17], p[18], p[19]),
        chaddr: p[28..34].try_into().ok()?,
        kind: 0,
        server: None,
        mask: None,
        routers: vec![],
        dns: vec![],
        domain: None,
        mtu: None,
        lease: None,
        t1: None,
        t2: None,
    };
    let mut o = &p[240..];
    while let Some(&code) = o.first() {
        match code {
            0 => {
                o = &o[1..];
                continue;
            }
            255 => break,
            _ => {}
        }
        let len = *o.get(1)? as usize;
        let d = o.get(2..2 + len)?;
        match code {
            1 => m.mask = ipv4s(d).first().copied(),
            3 => m.routers = ipv4s(d),
            6 => m.dns = ipv4s(d),
            15 => m.domain = std::str::from_utf8(d).ok().map(|s| s.trim_end_matches('\0').to_string()).filter(|s| !s.is_empty()),
            26 => m.mtu = d.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]])),
            51 => m.lease = be32(d),
            53 => m.kind = *d.first()?,
            54 => m.server = ipv4s(d).first().copied(),
            58 => m.t1 = be32(d),
            59 => m.t2 = be32(d),
            _ => {}
        }
        o = &o[2 + len..];
    }
    Some(m)
}

struct Out<'a> {
    kind: u8,
    xid: u32,
    secs: u16,
    ciaddr: Ipv4Addr,
    requested: Option<Ipv4Addr>,
    server: Option<Ipv4Addr>,
    cfg: &'a Config,
}

fn build(o: &Out) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(&o.xid.to_be_bytes());
    p[8..10].copy_from_slice(&o.secs.to_be_bytes());
    if o.ciaddr.is_unspecified() {
        // We cannot receive unicast before configuring the address.
        p[10] = 0x80;
    }
    p[12..16].copy_from_slice(&o.ciaddr.octets());
    p[28..34].copy_from_slice(&o.cfg.mac);
    p[236..240].copy_from_slice(&MAGIC);
    p.extend_from_slice(&[53, 1, o.kind]);
    p.extend_from_slice(&[61, 7, 1]);
    p.extend_from_slice(&o.cfg.mac);
    if let Some(r) = o.requested {
        p.extend_from_slice(&[50, 4]);
        p.extend_from_slice(&r.octets());
    }
    if let Some(s) = o.server {
        p.extend_from_slice(&[54, 4]);
        p.extend_from_slice(&s.octets());
    }
    p.extend_from_slice(&[57, 2, 0x05, 0xdc]);
    if let Some(h) = o.cfg.hostname.as_deref().filter(|h| !h.is_empty() && h.len() < 64) {
        p.extend_from_slice(&[12, h.len() as u8]);
        p.extend_from_slice(h.as_bytes());
    }
    // Subnet mask, router, DNS, hostname, domain, MTU, broadcast, lease, server, T1, T2.
    p.extend_from_slice(&[55, 11, 1, 3, 6, 12, 15, 26, 28, 51, 54, 58, 59]);
    p.push(255);
    // Some servers ignore requests shorter than a BOOTP packet.
    if p.len() < 300 {
        p.resize(300, 0);
    }
    p
}

fn checksum(data: &[u8], mut sum: u32) -> u16 {
    for c in data.chunks(2) {
        sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Wraps a DHCP payload in IPv4 and UDP headers.
fn ip_udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut pkt = vec![0u8; 20 + udp_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let c = checksum(&pkt[..20], 0);
    pkt[10..12].copy_from_slice(&c.to_be_bytes());
    let u = &mut pkt[20..];
    u[0..2].copy_from_slice(&68u16.to_be_bytes());
    u[2..4].copy_from_slice(&67u16.to_be_bytes());
    u[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    u[8..].copy_from_slice(payload);
    let mut pseudo = 0u32;
    for w in [src.octets(), dst.octets()] {
        pseudo += u16::from_be_bytes([w[0], w[1]]) as u32 + u16::from_be_bytes([w[2], w[3]]) as u32;
    }
    pseudo += 17 + udp_len as u32;
    let c = match checksum(u, pseudo) {
        0 => 0xffff,
        c => c,
    };
    u[6..8].copy_from_slice(&c.to_be_bytes());
    pkt
}

/// Extracts the DHCP payload from an IPv4 packet sent to UDP port 68.
fn udp_payload(pkt: &[u8]) -> Option<&[u8]> {
    let ihl = (*pkt.first()? & 0x0f) as usize * 4;
    if pkt[0] >> 4 != 4 || pkt.get(9) != Some(&17) || pkt.len() < ihl + 8 {
        return None;
    }
    let udp = &pkt[ihl..];
    if u16::from_be_bytes([udp[2], udp[3]]) != 68 {
        return None;
    }
    let len = (u16::from_be_bytes([udp[4], udp[5]]) as usize).min(udp.len());
    udp.get(8..len)
}

/// udp and dst port 68, unfragmented.
const FILTER: [libc::sock_filter; 9] = [
    libc::sock_filter { code: 0x30, jt: 0, jf: 0, k: 9 },
    libc::sock_filter { code: 0x15, jt: 0, jf: 6, k: 17 },
    libc::sock_filter { code: 0x28, jt: 0, jf: 0, k: 6 },
    libc::sock_filter { code: 0x45, jt: 4, jf: 0, k: 0x1fff },
    libc::sock_filter { code: 0xb1, jt: 0, jf: 0, k: 0 },
    libc::sock_filter { code: 0x48, jt: 0, jf: 0, k: 2 },
    libc::sock_filter { code: 0x15, jt: 0, jf: 1, k: 68 },
    libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: 0xffff },
    libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: 0 },
];

struct Client {
    sock: PacketSocket,
    cfg: Config,
    started: Instant,
}

/// Where a request goes: broadcast, or unicast to a known server.
#[derive(Clone, Copy)]
struct Dest {
    mac: [u8; 6],
    src: Ipv4Addr,
    dst: Ipv4Addr,
}

const BROADCAST: Dest = Dest { mac: BROADCAST_MAC, src: Ipv4Addr::UNSPECIFIED, dst: Ipv4Addr::BROADCAST };

impl Client {
    /// Sends a request and waits for a reply of one of `kinds`, retransmitting
    /// with exponential backoff (RFC 2131 4.1) until `deadline`.
    async fn exchange(&self, out: &mut Out<'_>, dest: Dest, kinds: &[u8], deadline: Instant) -> Option<([u8; 6], Message)> {
        let mut wait = Duration::from_secs(2);
        loop {
            out.secs = self.started.elapsed().as_secs().min(u16::MAX as u64) as u16;
            let pkt = ip_udp(dest.src, dest.dst, &build(out));
            if let Err(e) = self.sock.send(dest.mac, &pkt).await {
                log::warn!("DHCP send: {e}");
            }
            let jitter = Duration::from_millis(u64::from(crate::wifi::eapol::random::<1>()[0]) * 4);
            let retry_at = (Instant::now() + wait + jitter).min(deadline);
            while let Ok(r) = timeout_at(retry_at, self.sock.recv()).await {
                let Ok((src, pkt)) = r else { break };
                let Some(m) = udp_payload(&pkt).and_then(parse) else { continue };
                if m.op == 2 && m.xid == out.xid && m.chaddr == self.cfg.mac && kinds.contains(&m.kind) {
                    return Some((src, m));
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            wait = (wait * 2).min(Duration::from_secs(32));
        }
    }

    fn out(&self, kind: u8) -> Out<'_> {
        Out {
            kind,
            xid: u32::from_ne_bytes(crate::wifi::eapol::random()),
            secs: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested: None,
            server: None,
            cfg: &self.cfg,
        }
    }

    /// INIT-REBOOT: asks to keep a previous address. Fast when it works.
    async fn reboot(&self, addr: Ipv4Addr) -> Option<([u8; 6], Lease)> {
        let mut out = self.out(REQUEST);
        out.requested = Some(addr);
        let deadline = Instant::now() + Duration::from_secs(4);
        let (mac, m) = self.exchange(&mut out, BROADCAST, &[ACK, NAK], deadline).await?;
        if m.kind == ACK { Some((mac, m.lease()?)) } else { None }
    }

    /// SELECTING and REQUESTING; retries until a server answers.
    async fn discover(&self) -> ([u8; 6], Lease) {
        loop {
            let mut out = self.out(DISCOVER);
            let deadline = Instant::now() + Duration::from_secs(60);
            let Some((_, offer)) = self.exchange(&mut out, BROADCAST, &[OFFER], deadline).await else { continue };
            let xid = out.xid;
            let mut req = self.out(REQUEST);
            req.xid = xid;
            req.requested = Some(offer.yiaddr);
            req.server = offer.server;
            let deadline = Instant::now() + Duration::from_secs(10);
            match self.exchange(&mut req, BROADCAST, &[ACK, NAK], deadline).await {
                Some((mac, m)) if m.kind == ACK => {
                    if let Some(l) = m.lease() {
                        return (mac, l);
                    }
                }
                _ => log::info!("DHCP: no acknowledgement for offered {}; restarting", offer.yiaddr),
            }
        }
    }

    /// RENEWING (unicast to the server) or REBINDING (broadcast).
    async fn extend(&self, lease: &Lease, dest: Dest, deadline: Instant) -> Option<Result<([u8; 6], Lease), ()>> {
        let mut out = self.out(REQUEST);
        out.ciaddr = lease.addr;
        let (mac, m) = self.exchange(&mut out, dest, &[ACK, NAK], deadline).await?;
        Some(if m.kind == ACK { m.lease().map(|l| (mac, l)).ok_or(()) } else { Err(()) })
    }
}

/// Runs DHCP on a link until the task is aborted.
pub async fn run(cfg: Config, emit: impl Fn(Event)) {
    let sock = match PacketSocket::open(cfg.ifindex, ETH_P_IP) {
        Ok(s) => s,
        Err(e) => {
            log::error!("DHCP socket on ifindex {}: {e}", cfg.ifindex);
            return;
        }
    };
    if let Err(e) = sock.attach_filter(&FILTER) {
        log::warn!("DHCP filter: {e}");
    }
    let mut previous = cfg.previous;
    let mut c = Client { sock, cfg, started: Instant::now() };
    loop {
        c.started = Instant::now();
        let rebooted = match previous.take() {
            Some(addr) => c.reboot(addr).await,
            None => None,
        };
        let (mut server_mac, mut lease) = match rebooted {
            Some(r) => r,
            None => c.discover().await,
        };
        loop {
            let bound = Instant::now();
            log::info!("DHCP: bound {}/{} for {}s from {}", lease.addr, lease.prefix, lease.lease_secs, lease.server);
            emit(Event::Bound(lease.clone()));
            let t1 = bound + Duration::from_secs(lease.t1.into());
            let t2 = bound + Duration::from_secs(lease.t2.into());
            let expiry = bound + Duration::from_secs(lease.lease_secs.into());
            sleep_until(t1).await;
            let unicast = Dest { mac: server_mac, src: lease.addr, dst: lease.server };
            let mut result = c.extend(&lease, unicast, t2).await;
            if result.is_none() {
                let rebind = Dest { src: lease.addr, ..BROADCAST };
                result = c.extend(&lease, rebind, expiry).await;
            }
            match result {
                Some(Ok((mac, l))) => {
                    server_mac = mac;
                    lease = l;
                }
                _ => {
                    log::warn!("DHCP: lease on {} lost", lease.addr);
                    emit(Event::Lost);
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(kind: u8, xid: u32, mac: [u8; 6]) -> Vec<u8> {
        let mut p = vec![0u8; 240];
        p[0] = 2;
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[16..20].copy_from_slice(&[10, 0, 0, 7]);
        p[28..34].copy_from_slice(&mac);
        p[236..240].copy_from_slice(&MAGIC);
        p.extend_from_slice(&[53, 1, kind, 0, 1, 4, 255, 255, 240, 0, 3, 8, 10, 0, 0, 1, 10, 0, 0, 2]);
        p.extend_from_slice(&[6, 4, 1, 1, 1, 1, 51, 4, 0, 0, 0x0e, 0x10, 54, 4, 10, 0, 0, 1, 15, 4, b'l', b'a', b'n', 0, 255]);
        p
    }

    #[test]
    fn parses_ack_into_lease() {
        let m = parse(&reply(ACK, 42, [2, 0, 0, 0, 0, 9])).unwrap();
        assert_eq!((m.kind, m.xid), (ACK, 42));
        let l = m.lease().unwrap();
        assert_eq!(l.addr, Ipv4Addr::new(10, 0, 0, 7));
        assert_eq!(l.prefix, 20);
        assert_eq!(l.router, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(l.dns, vec![Ipv4Addr::new(1, 1, 1, 1)]);
        assert_eq!(l.domain.as_deref(), Some("lan"));
        assert_eq!((l.lease_secs, l.t1, l.t2), (3600, 1800, 3150));
    }

    #[test]
    fn builds_request_with_options_and_valid_checksums() {
        let cfg = Config { ifindex: 1, mac: [2, 0, 0, 0, 0, 9], hostname: Some("box".into()), previous: None };
        let out = Out {
            kind: REQUEST,
            xid: 7,
            secs: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested: Some(Ipv4Addr::new(10, 0, 0, 7)),
            server: Some(Ipv4Addr::new(10, 0, 0, 1)),
            cfg: &cfg,
        };
        let payload = build(&out);
        assert!(payload.len() >= 300);
        assert_eq!(payload[10], 0x80, "broadcast flag set without an address");
        let opts = &payload[240..];
        assert!(opts.windows(6).any(|w| w == [50, 4, 10, 0, 0, 7]));
        assert!(opts.windows(6).any(|w| w == [54, 4, 10, 0, 0, 1]));
        assert!(opts.windows(5).any(|w| w == [12, 3, b'b', b'o', b'x']));

        let pkt = ip_udp(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, &payload);
        assert_eq!(checksum(&pkt[..20], 0), 0, "IP header checksum verifies");
        let udp = &pkt[20..];
        let mut pseudo = 0xffffu32 * 2 + 17 + udp.len() as u32;
        pseudo = (pseudo & 0xffff) + (pseudo >> 16);
        assert_eq!(checksum(udp, pseudo), 0, "UDP checksum verifies");
        // Our own parser does not read requests, but the round trip through
        // the UDP framing must hand back the payload unchanged.
        let mut as_reply = pkt.clone();
        as_reply[22..24].copy_from_slice(&68u16.to_be_bytes());
        assert_eq!(udp_payload(&as_reply), Some(&payload[..]));
    }
}
