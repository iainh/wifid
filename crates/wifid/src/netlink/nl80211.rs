//! nl80211: Wi-Fi interfaces, scanning, connecting, and key installation.

use super::genl::{self, genlmsghdr};
use super::{Msg, MsgBuilder, NLM_F_DUMP, NlSocket, attrs, get_mac, get_str, get_u16, get_u32};
use std::io;

const CMD_GET_WIPHY: u8 = 1;
const CMD_GET_INTERFACE: u8 = 5;
const CMD_NEW_INTERFACE: u8 = 7;
const CMD_DEL_INTERFACE: u8 = 8;
const CMD_NEW_KEY: u8 = 11;
const CMD_GET_STATION: u8 = 17;
const CMD_SET_STATION: u8 = 18;
const CMD_GET_SCAN: u8 = 32;
const CMD_TRIGGER_SCAN: u8 = 33;
const CMD_NEW_SCAN_RESULTS: u8 = 34;
const CMD_SCAN_ABORTED: u8 = 35;
const CMD_CONNECT: u8 = 46;
const CMD_ROAM: u8 = 47;
const CMD_DISCONNECT: u8 = 48;
const CMD_PORT_AUTHORIZED: u8 = 125;

const ATTR_WIPHY: u16 = 1;
const ATTR_IFINDEX: u16 = 3;
const ATTR_IFNAME: u16 = 4;
const ATTR_IFTYPE: u16 = 5;
const ATTR_MAC: u16 = 6;
const ATTR_KEY_DATA: u16 = 7;
const ATTR_KEY_IDX: u16 = 8;
const ATTR_KEY_CIPHER: u16 = 9;
const ATTR_KEY_SEQ: u16 = 10;
const ATTR_STA_INFO: u16 = 21;
const ATTR_WIPHY_FREQ: u16 = 38;
const ATTR_IE: u16 = 42;
const ATTR_SCAN_FREQUENCIES: u16 = 44;
const ATTR_SCAN_SSIDS: u16 = 45;
const ATTR_BSS: u16 = 47;
const ATTR_SSID: u16 = 52;
const ATTR_AUTH_TYPE: u16 = 53;
const ATTR_REASON_CODE: u16 = 54;
const ATTR_KEY_TYPE: u16 = 55;
const ATTR_TIMED_OUT: u16 = 65;
const ATTR_STA_FLAGS2: u16 = 67;
const ATTR_CONTROL_PORT: u16 = 68;
const ATTR_PRIVACY: u16 = 70;
const ATTR_DISCONNECTED_BY_AP: u16 = 71;
const ATTR_STATUS_CODE: u16 = 72;
const ATTR_CIPHER_SUITES_PAIRWISE: u16 = 73;
const ATTR_CIPHER_SUITE_GROUP: u16 = 74;
const ATTR_WPA_VERSIONS: u16 = 75;
const ATTR_AKM_SUITES: u16 = 76;
const ATTR_SPLIT_WIPHY_DUMP: u16 = 174;
const ATTR_EXT_FEATURES: u16 = 217;
const ATTR_SAE_PASSWORD: u16 = 277;
const ATTR_USE_MFP: u16 = 66;

const BSS_BSSID: u16 = 1;
const BSS_FREQUENCY: u16 = 2;
const BSS_CAPABILITY: u16 = 5;
const BSS_INFORMATION_ELEMENTS: u16 = 6;
const BSS_SIGNAL_MBM: u16 = 7;
const BSS_STATUS: u16 = 9;
const BSS_SEEN_MS_AGO: u16 = 10;
const BSS_STATUS_ASSOCIATED: u32 = 1;
const STA_INFO_SIGNAL: u16 = 7;
const STA_FLAG_AUTHORIZED: u32 = 1;
const IFTYPE_STATION: u32 = 2;
const KEYTYPE_GROUP: u32 = 0;
const KEYTYPE_PAIRWISE: u32 = 1;
const WPA_VERSION_2: u32 = 2;
const WPA_VERSION_3: u32 = 4;
const AUTHTYPE_OPEN_SYSTEM: u32 = 0;
const AUTHTYPE_SAE: u32 = 4;
const MFP_REQUIRED: u32 = 1;
const EXT_FEATURE_SAE_OFFLOAD: usize = 38;

#[derive(Debug, Clone)]
pub struct Iface {
    pub ifindex: u32,
    pub name: String,
    pub wiphy: u32,
    pub station: bool,
    pub mac: Option<[u8; 6]>,
}

#[derive(Debug, Clone)]
pub struct Bss {
    pub bssid: [u8; 6],
    pub freq: u32,
    pub signal_mbm: i32,
    pub capability: u16,
    pub ies: Vec<u8>,
    pub associated: bool,
    pub seen_ms_ago: u32,
}

#[derive(Debug, Clone)]
pub enum Event {
    NewInterface(Iface),
    DelInterface(u32),
    ScanStarted(u32),
    ScanDone(u32),
    ScanAborted(u32),
    /// status 0 is success. Timeouts are reported with status u16::MAX.
    Connect { ifindex: u32, bssid: Option<[u8; 6]>, status: u16 },
    Roam { ifindex: u32, bssid: Option<[u8; 6]> },
    Disconnect { ifindex: u32, reason: u16, by_ap: bool },
    /// A driver that runs the key handshake itself finished it.
    PortAuthorized(u32),
}

/// Ciphers and AKM for an RSN (WPA2 or WPA3) connection.
#[derive(Debug, Clone)]
pub struct Rsn {
    pub ie: Vec<u8>,
    pub group: u32,
    pub pairwise: u32,
    pub akm: u32,
    /// Require protected management frames.
    pub mfp: bool,
}

pub struct Connect<'a> {
    pub ssid: &'a [u8],
    pub bssid: [u8; 6],
    pub freq: u32,
    pub rsn: Option<&'a Rsn>,
    /// Hands the passphrase to a driver that runs SAE (WPA3) itself.
    pub sae_password: Option<&'a [u8]>,
}

pub struct Key<'a> {
    pub ifindex: u32,
    pub cipher: u32,
    pub idx: u8,
    pub data: &'a [u8],
    pub seq: Option<&'a [u8]>,
    /// Some for a pairwise key: the peer's address.
    pub peer: Option<[u8; 6]>,
}

fn parse_iface(a: &[u8]) -> Option<Iface> {
    let mut i = Iface { ifindex: 0, name: String::new(), wiphy: 0, station: false, mac: None };
    for (ty, d) in attrs(a) {
        match ty {
            ATTR_IFINDEX => i.ifindex = get_u32(d)?,
            ATTR_IFNAME => i.name = get_str(d),
            ATTR_WIPHY => i.wiphy = get_u32(d)?,
            ATTR_IFTYPE => i.station = get_u32(d) == Some(IFTYPE_STATION),
            ATTR_MAC => i.mac = get_mac(d),
            _ => {}
        }
    }
    (i.ifindex != 0).then_some(i)
}

fn parse_bss(a: &[u8]) -> Option<Bss> {
    let nested = attrs(a).find(|(t, _)| *t == ATTR_BSS)?.1;
    let mut b = Bss { bssid: [0; 6], freq: 0, signal_mbm: -10000, capability: 0, ies: Vec::new(), associated: false, seen_ms_ago: 0 };
    let mut have_bssid = false;
    for (ty, d) in attrs(nested) {
        match ty {
            BSS_BSSID => {
                b.bssid = get_mac(d)?;
                have_bssid = true;
            }
            BSS_FREQUENCY => b.freq = get_u32(d)?,
            BSS_CAPABILITY => b.capability = get_u16(d)?,
            BSS_INFORMATION_ELEMENTS => b.ies = d.to_vec(),
            BSS_SIGNAL_MBM => b.signal_mbm = get_u32(d)? as i32,
            BSS_STATUS => b.associated = get_u32(d) == Some(BSS_STATUS_ASSOCIATED),
            BSS_SEEN_MS_AGO => b.seen_ms_ago = get_u32(d)?,
            _ => {}
        }
    }
    have_bssid.then_some(b)
}

/// Parses a multicast nl80211 message. `family` is the resolved family id.
pub fn parse_event(family: u16, m: &Msg) -> Option<Event> {
    if m.ty != family || m.payload.len() < 4 {
        return None;
    }
    let cmd = m.payload[0];
    let a = &m.payload[4..];
    let ifindex = || attrs(a).find(|(t, _)| *t == ATTR_IFINDEX).and_then(|(_, d)| get_u32(d));
    let mac = || attrs(a).find(|(t, _)| *t == ATTR_MAC).and_then(|(_, d)| get_mac(d));
    let has = |ty: u16| attrs(a).any(|(t, _)| t == ty);
    Some(match cmd {
        CMD_NEW_INTERFACE => Event::NewInterface(parse_iface(a)?),
        CMD_DEL_INTERFACE => Event::DelInterface(ifindex()?),
        CMD_TRIGGER_SCAN => Event::ScanStarted(ifindex()?),
        CMD_NEW_SCAN_RESULTS => Event::ScanDone(ifindex()?),
        CMD_SCAN_ABORTED => Event::ScanAborted(ifindex()?),
        CMD_CONNECT => {
            let status = attrs(a).find(|(t, _)| *t == ATTR_STATUS_CODE).and_then(|(_, d)| get_u16(d));
            let status = if has(ATTR_TIMED_OUT) { u16::MAX } else { status.unwrap_or(u16::MAX) };
            Event::Connect { ifindex: ifindex()?, bssid: mac(), status }
        }
        CMD_ROAM => Event::Roam { ifindex: ifindex()?, bssid: mac() },
        CMD_PORT_AUTHORIZED => Event::PortAuthorized(ifindex()?),
        CMD_DISCONNECT => Event::Disconnect {
            ifindex: ifindex()?,
            reason: attrs(a).find(|(t, _)| *t == ATTR_REASON_CODE).and_then(|(_, d)| get_u16(d)).unwrap_or(0),
            by_ap: has(ATTR_DISCONNECTED_BY_AP),
        },
        _ => return None,
    })
}

fn connect_msg(family: u16, ifindex: u32, c: &Connect<'_>) -> MsgBuilder {
    let mut m = MsgBuilder::new(family, 0).header(&genlmsghdr(CMD_CONNECT));
    m.u32(ATTR_IFINDEX, ifindex)
        .attr(ATTR_SSID, c.ssid)
        .attr(ATTR_MAC, &c.bssid)
        .u32(ATTR_WIPHY_FREQ, c.freq)
        .u32(ATTR_AUTH_TYPE, if c.sae_password.is_some() { AUTHTYPE_SAE } else { AUTHTYPE_OPEN_SYSTEM });
    if let Some(pw) = c.sae_password {
        m.attr(ATTR_SAE_PASSWORD, pw);
    }
    if let Some(rsn) = c.rsn {
        if rsn.mfp {
            m.u32(ATTR_USE_MFP, MFP_REQUIRED);
        }
        let version = if c.sae_password.is_some() { WPA_VERSION_3 } else { WPA_VERSION_2 };
        m.flag(ATTR_PRIVACY)
            .u32(ATTR_WPA_VERSIONS, version)
            .u32(ATTR_CIPHER_SUITES_PAIRWISE, rsn.pairwise)
            .u32(ATTR_CIPHER_SUITE_GROUP, rsn.group)
            .u32(ATTR_AKM_SUITES, rsn.akm)
            .attr(ATTR_IE, &rsn.ie)
            // Keep the port closed to everything but EAPOL until we authorize it.
            .flag(ATTR_CONTROL_PORT);
    }
    m
}

fn ext_feature(bits: &[u8], n: usize) -> bool {
    bits.get(n / 8).is_some_and(|b| b >> (n % 8) & 1 == 1)
}

pub struct Nl80211 {
    sock: NlSocket,
    family: u16,
}

impl Nl80211 {
    /// Opens a command socket and an event socket subscribed to the scan,
    /// MLME, and config groups.
    pub async fn open() -> io::Result<(Nl80211, NlSocket, u16)> {
        let mut sock = NlSocket::open(libc::NETLINK_GENERIC)?;
        let fam = genl::resolve(&mut sock, "nl80211").await?;
        let events = NlSocket::open(libc::NETLINK_GENERIC)?;
        for g in ["scan", "mlme", "config"] {
            if let Some(&id) = fam.groups.get(g) {
                events.join_group(id)?;
            }
        }
        Ok((Nl80211 { sock, family: fam.id }, events, fam.id))
    }

    fn msg(&self, cmd: u8, flags: u16) -> MsgBuilder {
        MsgBuilder::new(self.family, flags).header(&genlmsghdr(cmd))
    }

    pub async fn interfaces(&mut self) -> io::Result<Vec<Iface>> {
        let m = self.msg(CMD_GET_INTERFACE, NLM_F_DUMP);
        Ok(self.sock.request(m).await?.iter().filter_map(|m| parse_iface(m.payload.get(4..)?)).collect())
    }

    /// Whether the wiphy's driver runs SAE itself when given the password
    /// (NL80211_EXT_FEATURE_SAE_OFFLOAD), as FullMAC chips such as brcmfmac do.
    pub async fn sae_offload(&mut self, wiphy: u32) -> io::Result<bool> {
        let mut m = self.msg(CMD_GET_WIPHY, NLM_F_DUMP);
        m.u32(ATTR_WIPHY, wiphy).flag(ATTR_SPLIT_WIPHY_DUMP);
        let replies = self.sock.request(m).await?;
        Ok(replies.iter().any(|r| {
            let Some(a) = r.payload.get(4..) else { return false };
            let this = attrs(a).find(|(t, _)| *t == ATTR_WIPHY).and_then(|(_, d)| get_u32(d)) == Some(wiphy);
            this && attrs(a).any(|(t, d)| t == ATTR_EXT_FEATURES && ext_feature(d, EXT_FEATURE_SAE_OFFLOAD))
        }))
    }

    /// Starts a scan. Results arrive as Event::ScanDone. Probes the wildcard
    /// SSID plus any given hidden SSIDs, on `freqs` only when not empty.
    pub async fn trigger_scan(&mut self, ifindex: u32, ssids: &[&[u8]], freqs: &[u32]) -> io::Result<()> {
        let mut m = self.msg(CMD_TRIGGER_SCAN, 0);
        m.u32(ATTR_IFINDEX, ifindex).nest_start(ATTR_SCAN_SSIDS).attr(1, b"");
        for (i, s) in ssids.iter().enumerate() {
            m.attr(i as u16 + 2, s);
        }
        m.nest_end();
        if !freqs.is_empty() {
            m.nest_start(ATTR_SCAN_FREQUENCIES);
            for (i, f) in freqs.iter().enumerate() {
                m.u32(i as u16 + 1, *f);
            }
            m.nest_end();
        }
        self.sock.request(m).await.map(drop)
    }

    pub async fn scan_results(&mut self, ifindex: u32) -> io::Result<Vec<Bss>> {
        let mut m = self.msg(CMD_GET_SCAN, NLM_F_DUMP);
        m.u32(ATTR_IFINDEX, ifindex);
        Ok(self.sock.request(m).await?.iter().filter_map(|m| parse_bss(m.payload.get(4..)?)).collect())
    }

    pub async fn connect(&mut self, ifindex: u32, c: &Connect<'_>) -> io::Result<()> {
        self.sock.request(connect_msg(self.family, ifindex, c)).await.map(drop)
    }

    /// True means the kernel acknowledged the request. It may have had
    /// nothing to disconnect, in which case no Disconnect event follows.
    pub async fn disconnect(&mut self, ifindex: u32) -> io::Result<bool> {
        let mut m = self.msg(CMD_DISCONNECT, 0);
        m.u32(ATTR_IFINDEX, ifindex).u16(ATTR_REASON_CODE, 3 /* deauth: leaving */);
        match self.sock.request(m).await {
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOLINK) | Some(libc::ENOTCONN)) => Ok(false),
            r => r.map(|_| true),
        }
    }

    pub async fn new_key(&mut self, k: &Key<'_>) -> io::Result<()> {
        let mut m = self.msg(CMD_NEW_KEY, 0);
        m.u32(ATTR_IFINDEX, k.ifindex).attr(ATTR_KEY_DATA, k.data).u8(ATTR_KEY_IDX, k.idx).u32(ATTR_KEY_CIPHER, k.cipher);
        if let Some(seq) = k.seq {
            m.attr(ATTR_KEY_SEQ, seq);
        }
        match k.peer {
            Some(peer) => m.attr(ATTR_MAC, &peer).u32(ATTR_KEY_TYPE, KEYTYPE_PAIRWISE),
            None => m.u32(ATTR_KEY_TYPE, KEYTYPE_GROUP),
        };
        self.sock.request(m).await.map(drop)
    }

    /// Opens the controlled port to the AP once keys are installed.
    pub async fn authorize(&mut self, ifindex: u32, bssid: [u8; 6]) -> io::Result<()> {
        let mut m = self.msg(CMD_SET_STATION, 0);
        let bit = 1u32 << STA_FLAG_AUTHORIZED;
        let mut upd = [0u8; 8];
        upd[0..4].copy_from_slice(&bit.to_ne_bytes());
        upd[4..8].copy_from_slice(&bit.to_ne_bytes());
        m.u32(ATTR_IFINDEX, ifindex).attr(ATTR_MAC, &bssid).attr(ATTR_STA_FLAGS2, &upd);
        self.sock.request(m).await.map(drop)
    }

    /// Signal strength in dBm of the station entry for the AP.
    pub async fn station_signal(&mut self, ifindex: u32, bssid: [u8; 6]) -> io::Result<Option<i8>> {
        let mut m = self.msg(CMD_GET_STATION, 0);
        m.u32(ATTR_IFINDEX, ifindex).attr(ATTR_MAC, &bssid);
        let replies = self.sock.request(m).await?;
        Ok(replies.iter().find_map(|r| {
            let info = attrs(r.payload.get(4..)?).find(|(t, _)| *t == ATTR_STA_INFO)?.1;
            attrs(info).find(|(t, _)| *t == STA_INFO_SIGNAL).and_then(|(_, d)| d.first().map(|&b| b as i8))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{get_u32, parse_msgs};
    use std::collections::HashMap;

    fn attrs_of(c: &Connect) -> HashMap<u16, Vec<u8>> {
        let mut m = connect_msg(30, 7, c);
        let bytes = m.finish(1).to_vec();
        let msg = &parse_msgs(&bytes)[0];
        assert_eq!(msg.payload[0], CMD_CONNECT);
        attrs(&msg.payload[4..]).map(|(t, d)| (t, d.to_vec())).collect()
    }

    #[test]
    fn wpa3_connect_hands_the_driver_sae_and_requires_mfp() {
        let rsn = Rsn { ie: vec![48, 2, 1, 0], group: 0x000f_ac04, pairwise: 0x000f_ac04, akm: 0x000f_ac08, mfp: true };
        let c = Connect { ssid: b"nw", bssid: [2, 0, 0, 0, 0, 1], freq: 5180, rsn: Some(&rsn), sae_password: Some(b"pass word") };
        let a = attrs_of(&c);
        assert_eq!(get_u32(&a[&ATTR_AUTH_TYPE]), Some(AUTHTYPE_SAE));
        assert_eq!(a[&ATTR_SAE_PASSWORD], b"pass word");
        assert_eq!(get_u32(&a[&ATTR_WPA_VERSIONS]), Some(WPA_VERSION_3));
        assert_eq!(get_u32(&a[&ATTR_AKM_SUITES]), Some(0x000f_ac08));
        assert_eq!(get_u32(&a[&ATTR_USE_MFP]), Some(MFP_REQUIRED));
        assert_eq!(a[&ATTR_IE], rsn.ie);
        assert!(a.contains_key(&ATTR_CONTROL_PORT) && a.contains_key(&ATTR_PRIVACY));
    }

    #[test]
    fn wpa2_connect_sends_no_password_or_mfp() {
        let rsn = Rsn { ie: vec![48, 2, 1, 0], group: 0x000f_ac04, pairwise: 0x000f_ac04, akm: 0x000f_ac02, mfp: false };
        let c = Connect { ssid: b"nw", bssid: [2, 0, 0, 0, 0, 1], freq: 2412, rsn: Some(&rsn), sae_password: None };
        let a = attrs_of(&c);
        assert_eq!(get_u32(&a[&ATTR_AUTH_TYPE]), Some(AUTHTYPE_OPEN_SYSTEM));
        assert_eq!(get_u32(&a[&ATTR_WPA_VERSIONS]), Some(WPA_VERSION_2));
        assert!(!a.contains_key(&ATTR_SAE_PASSWORD) && !a.contains_key(&ATTR_USE_MFP));
    }
}
