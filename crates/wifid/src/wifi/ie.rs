//! 802.11 information elements: SSID and RSN parsing, security classification.

use crate::netlink::nl80211::Rsn;
use wifid_proto::Security;

pub const CIPHER_TKIP: u32 = 0x000f_ac02;
pub const CIPHER_CCMP: u32 = 0x000f_ac04;
pub const AKM_8021X: u32 = 0x000f_ac01;
pub const AKM_PSK: u32 = 0x000f_ac02;
pub const AKM_FT_8021X: u32 = 0x000f_ac03;
pub const AKM_FT_PSK: u32 = 0x000f_ac04;
pub const AKM_8021X_SHA256: u32 = 0x000f_ac05;
pub const AKM_PSK_SHA256: u32 = 0x000f_ac06;
pub const AKM_SAE: u32 = 0x000f_ac08;
pub const AKM_FT_SAE: u32 = 0x000f_ac09;
const CAP_PRIVACY: u16 = 0x0010;
const RSN_CAP_MFPR: u16 = 0x0040;
const RSN_CAP_MFPC: u16 = 0x0080;
const EID_SSID: u8 = 0;
const EID_RSN: u8 = 48;
const EID_VENDOR: u8 = 221;

pub fn elements(mut ies: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        if ies.len() < 2 || ies.len() < 2 + ies[1] as usize {
            return None;
        }
        let (id, len) = (ies[0], ies[1] as usize);
        let data = &ies[2..2 + len];
        ies = &ies[2 + len..];
        Some((id, data))
    })
}

pub fn ssid(ies: &[u8]) -> Option<&[u8]> {
    elements(ies).find(|(id, _)| *id == EID_SSID).map(|(_, d)| d)
}

/// Shows an SSID as text. Invalid UTF-8 bytes become \xNN so the result
/// still names one network.
pub fn ssid_display(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => raw
            .iter()
            .map(|&b| if b.is_ascii_graphic() || b == b' ' { (b as char).to_string() } else { format!("\\x{b:02x}") })
            .collect(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsnInfo {
    pub group: u32,
    pub pairwise: Vec<u32>,
    pub akms: Vec<u32>,
    pub capabilities: u16,
    /// Group management cipher; None means the default, BIP-CMAC-128.
    pub group_mgmt: Option<u32>,
}

fn suite(d: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(..4)?.try_into().ok()?))
}

pub fn parse_rsn(d: &[u8]) -> Option<RsnInfo> {
    if d.len() < 2 || u16::from_le_bytes([d[0], d[1]]) != 1 {
        return None;
    }
    let mut r = RsnInfo { group: CIPHER_CCMP, pairwise: vec![CIPHER_CCMP], akms: vec![AKM_8021X], capabilities: 0, group_mgmt: None };
    let mut p = &d[2..];
    if p.len() < 4 {
        return Some(r);
    }
    r.group = suite(p)?;
    p = &p[4..];
    fn list(p: &mut &[u8]) -> Option<Vec<u32>> {
        let n = u16::from_le_bytes(p.get(..2)?.try_into().ok()?) as usize;
        let items = (0..n).map(|i| suite(p.get(2 + i * 4..)?)).collect::<Option<Vec<_>>>()?;
        *p = &p[2 + n * 4..];
        Some(items)
    }
    if p.len() < 2 {
        return Some(r);
    }
    r.pairwise = list(&mut p)?;
    if p.len() < 2 {
        return Some(r);
    }
    r.akms = list(&mut p)?;
    if p.len() < 2 {
        return Some(r);
    }
    r.capabilities = u16::from_le_bytes([p[0], p[1]]);
    p = &p[2..];
    if p.len() >= 2 {
        let pmkids = u16::from_le_bytes([p[0], p[1]]) as usize;
        r.group_mgmt = p.get(2 + pmkids * 16..).and_then(suite);
    }
    Some(r)
}

pub fn rsn_info(ies: &[u8]) -> Option<RsnInfo> {
    elements(ies).find(|(id, _)| *id == EID_RSN).and_then(|(_, d)| parse_rsn(d))
}

fn has_wpa1(ies: &[u8]) -> bool {
    elements(ies).any(|(id, d)| id == EID_VENDOR && d.starts_with(&[0x00, 0x50, 0xf2, 0x01]))
}

pub fn security(capability: u16, ies: &[u8]) -> Security {
    if let Some(rsn) = rsn_info(ies) {
        let any = |set: &[u32]| rsn.akms.iter().any(|a| set.contains(a));
        let psk = any(&[AKM_PSK, AKM_PSK_SHA256, AKM_FT_PSK]);
        let sae = any(&[AKM_SAE, AKM_FT_SAE]);
        return match (psk, sae) {
            (true, true) => Security::Wpa2Wpa3Personal,
            (true, false) => Security::Wpa2Personal,
            (false, true) => Security::Wpa3Personal,
            _ if any(&[AKM_8021X, AKM_FT_8021X, AKM_8021X_SHA256]) => Security::Enterprise,
            _ => Security::Unsupported,
        };
    }
    if has_wpa1(ies) {
        Security::Unsupported
    } else if capability & CAP_PRIVACY != 0 {
        Security::Wep
    } else {
        Security::Open
    }
}

/// Picks ciphers for a WPA2-PSK connection to this AP and builds the RSN
/// element we send. None when the AP offers nothing we support.
pub fn rsn_for_psk(ies: &[u8]) -> Option<Rsn> {
    let ap = rsn_info(ies)?;
    if !ap.akms.contains(&AKM_PSK) || !ap.pairwise.contains(&CIPHER_CCMP) {
        return None;
    }
    if ap.group != CIPHER_CCMP && ap.group != CIPHER_TKIP {
        return None;
    }
    // Management frame protection required: we do not install an IGTK yet.
    if ap.capabilities & RSN_CAP_MFPR != 0 {
        return None;
    }
    let mut ie = vec![EID_RSN, 20, 1, 0];
    ie.extend_from_slice(&ap.group.to_be_bytes());
    ie.extend_from_slice(&[1, 0]);
    ie.extend_from_slice(&CIPHER_CCMP.to_be_bytes());
    ie.extend_from_slice(&[1, 0]);
    ie.extend_from_slice(&AKM_PSK.to_be_bytes());
    ie.extend_from_slice(&[0, 0]);
    Some(Rsn { ie, group: ap.group, pairwise: CIPHER_CCMP, akm: AKM_PSK, mfp: false })
}

/// Builds the RSN element for a WPA3-Personal (SAE) connection, with
/// management frame protection required as WPA3 demands. None when the AP
/// offers no SAE with CCMP.
pub fn rsn_for_sae(ies: &[u8]) -> Option<Rsn> {
    let ap = rsn_info(ies)?;
    if !ap.akms.contains(&AKM_SAE) || !ap.pairwise.contains(&CIPHER_CCMP) || ap.group != CIPHER_CCMP {
        return None;
    }
    // SAE without protected management frames is not WPA3; the AP must at
    // least be capable of them.
    if ap.capabilities & RSN_CAP_MFPC == 0 {
        return None;
    }
    let mut ie = vec![EID_RSN, 0, 1, 0];
    ie.extend_from_slice(&ap.group.to_be_bytes());
    ie.extend_from_slice(&[1, 0]);
    ie.extend_from_slice(&CIPHER_CCMP.to_be_bytes());
    ie.extend_from_slice(&[1, 0]);
    ie.extend_from_slice(&AKM_SAE.to_be_bytes());
    ie.extend_from_slice(&(RSN_CAP_MFPC | RSN_CAP_MFPR).to_le_bytes());
    if let Some(gm) = ap.group_mgmt {
        // No PMKIDs, then the AP's group management cipher.
        ie.extend_from_slice(&[0, 0]);
        ie.extend_from_slice(&gm.to_be_bytes());
    }
    ie[1] = (ie.len() - 2) as u8;
    Some(Rsn { ie, group: ap.group, pairwise: CIPHER_CCMP, akm: AKM_SAE, mfp: true })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A WPA2/WPA3 transition-mode beacon tail: RSN with PSK and SAE, MFP capable.
    const RSN_TRANSITION: [u8; 26] = [
        48, 24, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac,
        8, 0x80, 0,
    ];

    #[test]
    fn classifies_transition_mode_and_builds_psk_ie() {
        let mut ies = vec![0, 4, b'h', b'o', b'm', b'e'];
        ies.extend_from_slice(&RSN_TRANSITION);
        assert_eq!(ssid(&ies), Some(&b"home"[..]));
        assert_eq!(security(0x0011, &ies), Security::Wpa2Wpa3Personal);
        let rsn = rsn_for_psk(&ies).unwrap();
        assert_eq!(rsn.akm, AKM_PSK);
        assert_eq!(rsn.ie.len(), 22);
        assert_eq!(parse_rsn(&rsn.ie[2..]).unwrap().akms, vec![AKM_PSK]);
        assert!(!rsn.mfp);

        let sae = rsn_for_sae(&ies).unwrap();
        assert!(sae.mfp);
        let own = parse_rsn(&sae.ie[2..]).unwrap();
        assert_eq!((own.akms, own.pairwise, own.capabilities, own.group_mgmt), (vec![AKM_SAE], vec![CIPHER_CCMP], 0x00c0, None));
        assert_eq!(sae.ie[1] as usize, sae.ie.len() - 2);
    }

    #[test]
    fn sae_element_carries_the_aps_group_management_cipher() {
        // SAE-only, MFP required, one PMKID, BIP-GMAC-256 (00-0F-AC:12).
        let mut rsn = vec![48, 0, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0, 1, 0];
        rsn.extend_from_slice(&[0x55; 16]);
        rsn.extend_from_slice(&[0, 0x0f, 0xac, 12]);
        rsn[1] = (rsn.len() - 2) as u8;
        assert_eq!(rsn_info(&rsn).unwrap().group_mgmt, Some(0x000f_ac0c));
        let own = rsn_for_sae(&rsn).unwrap();
        let parsed = parse_rsn(&own.ie[2..]).unwrap();
        assert_eq!(parsed.group_mgmt, Some(0x000f_ac0c));
        assert_eq!(own.ie[1] as usize, own.ie.len() - 2);
        // Without MFP capability the AP is not offering WPA3.
        rsn[20] = 0;
        assert!(rsn_for_sae(&rsn).is_none());
    }

    #[test]
    fn classifies_open_wep_enterprise_and_sae_only() {
        assert_eq!(security(0x0001, &[0, 1, b'x']), Security::Open);
        assert_eq!(security(0x0011, &[0, 1, b'x']), Security::Wep);
        let mut ent = RSN_TRANSITION;
        ent[19] = 1; // AKM 802.1X
        ent[23] = 1;
        assert_eq!(security(0x0011, &ent), Security::Enterprise);
        let mut sae = RSN_TRANSITION;
        sae[19] = 8;
        sae[24] = 0xc0; // MFP required
        assert_eq!(security(0x0011, &sae), Security::Wpa3Personal);
        assert!(rsn_for_psk(&sae).is_none());
    }

    #[test]
    fn displays_non_utf8_ssids_distinctly() {
        assert_eq!(ssid_display(b"caf\xe9"), "caf\\xe9");
        assert_eq!(ssid_display("café".as_bytes()), "café");
    }
}
