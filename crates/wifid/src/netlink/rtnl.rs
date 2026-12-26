//! rtnetlink: links, IPv4 addresses, and routes.

use super::{MsgBuilder, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REPLACE, NlSocket, attrs, get_mac, get_str, get_u32};
use std::io;
use std::net::Ipv4Addr;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTMGRP_LINK: u32 = 1;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKMODE: u16 = 17;
const IFLA_LINKINFO: u16 = 18;
const IF_OPER_UP: u8 = 6;
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_BROADCAST: u16 = 4;
const IFA_CACHEINFO: u16 = 6;
const IFA_RT_PRIORITY: u16 = 9;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;

pub const IFF_UP: u32 = 0x1;
pub const IFF_LOWER_UP: u32 = 0x10000;
pub const ARPHRD_ETHER: u16 = 1;
pub const RTPROT_DHCP: u8 = 16;
pub const RTPROT_STATIC: u8 = 4;
const RTNH_F_ONLINK: u32 = 4;

#[derive(Debug, Clone)]
pub struct Link {
    pub ifindex: u32,
    pub name: String,
    pub arphrd: u16,
    pub flags: u32,
    pub mac: Option<[u8; 6]>,
    /// IFLA_INFO_KIND for virtual links such as "veth" or "bridge".
    pub kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    pub ifindex: u32,
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub permanent: bool,
}

#[derive(Debug, Clone)]
pub enum Event {
    NewLink(Link),
    DelLink(u32),
}

fn ifinfomsg(ifindex: u32, flags: u32, change: u32) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[0] = libc::AF_UNSPEC as u8;
    h[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    h[8..12].copy_from_slice(&flags.to_ne_bytes());
    h[12..16].copy_from_slice(&change.to_ne_bytes());
    h
}

fn ifaddrmsg(ifindex: u32, prefix: u8, scope: u8) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0] = libc::AF_INET as u8;
    h[1] = prefix;
    h[3] = scope;
    h[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    h
}

fn parse_link(p: &[u8]) -> Option<Link> {
    if p.len() < 16 {
        return None;
    }
    let mut link = Link {
        arphrd: u16::from_ne_bytes([p[2], p[3]]),
        ifindex: get_u32(&p[4..])?,
        flags: get_u32(&p[8..])?,
        name: String::new(),
        mac: None,
        kind: None,
    };
    for (ty, d) in attrs(&p[16..]) {
        match ty {
            IFLA_IFNAME => link.name = get_str(d),
            IFLA_ADDRESS => link.mac = get_mac(d),
            IFLA_LINKINFO => {
                link.kind = attrs(d).find(|(t, _)| *t == IFLA_INFO_KIND).map(|(_, k)| get_str(k));
            }
            _ => {}
        }
    }
    Some(link)
}

fn parse_addr(p: &[u8]) -> Option<Addr> {
    if p.len() < 8 || p[0] != libc::AF_INET as u8 {
        return None;
    }
    let mut addr = None;
    let mut flags = p[2] as u32;
    for (ty, d) in attrs(&p[8..]) {
        match ty {
            IFA_LOCAL => addr = Some(Ipv4Addr::from(<[u8; 4]>::try_from(d).ok()?)),
            IFA_ADDRESS if addr.is_none() => addr = Some(Ipv4Addr::from(<[u8; 4]>::try_from(d).ok()?)),
            8 /* IFA_FLAGS */ => flags = get_u32(d).unwrap_or(flags),
            _ => {}
        }
    }
    Some(Addr { ifindex: get_u32(&p[4..])?, addr: addr?, prefix: p[1], permanent: flags & 0x80 != 0 })
}

pub fn parse_event(m: &super::Msg) -> Option<Event> {
    match m.ty {
        RTM_NEWLINK => parse_link(&m.payload).map(Event::NewLink),
        RTM_DELLINK => parse_link(&m.payload).map(|l| Event::DelLink(l.ifindex)),
        _ => None,
    }
}

/// A socket subscribed to link changes.
pub fn event_socket() -> io::Result<NlSocket> {
    let s = NlSocket::open(libc::NETLINK_ROUTE)?;
    s.join_group(RTMGRP_LINK.trailing_zeros() + 1)?;
    Ok(s)
}

pub struct Rtnl {
    sock: NlSocket,
}

/// Address configuration to apply to a link.
pub struct AddrConfig {
    pub ifindex: u32,
    pub addr: Ipv4Addr,
    pub prefix: u8,
    /// None for an address that never expires. The kernel removes a DHCP
    /// address on its own when the lease runs out, even if wifid is gone.
    pub lifetime: Option<u32>,
    /// Metric of the prefix route the kernel adds.
    pub metric: u32,
}

impl Rtnl {
    pub fn open() -> io::Result<Rtnl> {
        Ok(Rtnl { sock: NlSocket::open(libc::NETLINK_ROUTE)? })
    }

    pub async fn links(&mut self) -> io::Result<Vec<Link>> {
        let m = MsgBuilder::new(RTM_GETLINK, NLM_F_DUMP).header(&ifinfomsg(0, 0, 0));
        Ok(self.sock.request(m).await?.iter().filter_map(|m| parse_link(&m.payload)).collect())
    }

    pub async fn addrs(&mut self) -> io::Result<Vec<Addr>> {
        let m = MsgBuilder::new(RTM_GETADDR, NLM_F_DUMP).header(&ifaddrmsg(0, 0, 0));
        Ok(self.sock.request(m).await?.iter().filter_map(|m| parse_addr(&m.payload)).collect())
    }

    /// Brings a link up or down. Bringing it up also resets the link mode:
    /// iwd and wpa_supplicant leave Wi-Fi links in dormant mode, where the
    /// kernel reports each association as dormant until the supplicant
    /// marks it up, and systemd-resolved ignores dormant links. wifid
    /// configures addresses only after the handshake, so it needs no
    /// dormant gate: in the default mode the link is up while associated.
    pub async fn set_up(&mut self, ifindex: u32, up: bool) -> io::Result<()> {
        let mut m = MsgBuilder::new(RTM_NEWLINK, 0).header(&ifinfomsg(ifindex, if up { IFF_UP } else { 0 }, IFF_UP));
        if up {
            // The kernel recomputes the state only on the next carrier
            // change; this lifts a current dormant state now. It has no
            // effect without carrier.
            m.u8(IFLA_LINKMODE, 0).u8(IFLA_OPERSTATE, IF_OPER_UP);
        }
        self.sock.request(m).await.map(drop)
    }

    pub async fn add_addr(&mut self, c: &AddrConfig) -> io::Result<()> {
        let mut m = MsgBuilder::new(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE).header(&ifaddrmsg(c.ifindex, c.prefix, 0));
        let a = c.addr.octets();
        m.attr(IFA_LOCAL, &a).attr(IFA_ADDRESS, &a);
        if c.prefix < 31 {
            let host = u32::MAX.checked_shr(c.prefix as u32).unwrap_or(0);
            m.attr(IFA_BROADCAST, &(u32::from(c.addr) | host).to_be_bytes());
        }
        if let Some(lft) = c.lifetime {
            let mut ci = [0u8; 16];
            ci[0..4].copy_from_slice(&lft.to_ne_bytes());
            ci[4..8].copy_from_slice(&lft.to_ne_bytes());
            m.attr(IFA_CACHEINFO, &ci);
        }
        m.u32(IFA_RT_PRIORITY, c.metric);
        self.sock.request(m).await.map(drop)
    }

    pub async fn del_addr(&mut self, ifindex: u32, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
        let mut m = MsgBuilder::new(RTM_DELADDR, 0).header(&ifaddrmsg(ifindex, prefix, 0));
        m.attr(IFA_LOCAL, &addr.octets());
        match self.sock.request(m).await {
            Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => Ok(()),
            r => r.map(drop),
        }
    }

    /// Adds or replaces the IPv4 default route through `gateway` on a link.
    pub async fn add_default_route(&mut self, ifindex: u32, gateway: Ipv4Addr, metric: u32, proto: u8, onlink: bool) -> io::Result<()> {
        let mut rtm = [0u8; 12];
        rtm[0] = libc::AF_INET as u8;
        rtm[4] = libc::RT_TABLE_MAIN;
        rtm[5] = proto;
        rtm[6] = libc::RT_SCOPE_UNIVERSE;
        rtm[7] = libc::RTN_UNICAST;
        if onlink {
            rtm[8..12].copy_from_slice(&RTNH_F_ONLINK.to_ne_bytes());
        }
        let mut m = MsgBuilder::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE).header(&rtm);
        m.attr(RTA_GATEWAY, &gateway.octets()).u32(RTA_OIF, ifindex).u32(RTA_PRIORITY, metric);
        self.sock.request(m).await.map(drop)
    }
}
