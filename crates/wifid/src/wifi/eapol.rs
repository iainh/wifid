//! WPA2-Personal supplicant: the EAPOL-Key 4-way and group key handshakes
//! (IEEE 802.11-2020 12.7) for AKM PSK with CCMP, key descriptor version 2.
//!
//! `Supplicant` is a pure state machine: it takes received EAPOL frames and
//! returns frames to send and keys to install. The caller owns the socket and
//! nl80211.

use super::ie::{self, CIPHER_TKIP};
use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;

const KI_VERSION_MASK: u16 = 0x0007;
const KI_VERSION_AES_HMAC_SHA1: u16 = 2;
const KI_PAIRWISE: u16 = 0x0008;
const KI_INSTALL: u16 = 0x0040;
const KI_ACK: u16 = 0x0080;
const KI_MIC: u16 = 0x0100;
const KI_SECURE: u16 = 0x0200;
const KI_ENCRYPTED: u16 = 0x1000;

const HDR: usize = 99;
const OFF_INFO: usize = 5;
const OFF_REPLAY: usize = 9;
const OFF_NONCE: usize = 17;
const OFF_RSC: usize = 65;
const OFF_MIC: usize = 81;
const OFF_DATA_LEN: usize = 97;

const KW_IV: [u8; 8] = [0xa6; 8];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Send(Vec<u8>),
    InstallPtk { tk: [u8; 16] },
    InstallGtk { idx: u8, key: Vec<u8>, rsc: [u8; 6] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Replayed,
    BadMic,
    Unexpected,
    BadKeyData,
    /// The RSN element in message 3 differs from the one the AP advertised.
    RsnMismatch,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "malformed EAPOL-Key frame",
            Error::Replayed => "replayed EAPOL-Key frame",
            Error::BadMic => "EAPOL-Key MIC mismatch",
            Error::Unexpected => "unexpected EAPOL-Key frame",
            Error::BadKeyData => "invalid EAPOL-Key data",
            Error::RsnMismatch => "AP's RSN element changed during the handshake",
        })
    }
}

type HmacSha1 = Hmac<Sha1>;

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut m = HmacSha1::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// PMK from a passphrase (8-63 characters) or a 64-digit hex PSK.
pub fn pmk(passphrase: &str, ssid: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if passphrase.len() == 64 && passphrase.bytes().all(|b| b.is_ascii_hexdigit()) {
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&passphrase[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(out);
    }
    if !(8..=63).contains(&passphrase.len()) {
        return None;
    }
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase.as_bytes(), ssid, 4096, &mut out);
    Some(out)
}

/// The IEEE 802.11 PRF built on HMAC-SHA1.
pub fn prf(key: &[u8], label: &[u8], data: &[u8], out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(20).enumerate() {
        let h = hmac_sha1(key, &[label, &[0], data, &[i as u8]]);
        chunk.copy_from_slice(&h[..chunk.len()]);
    }
}

fn derive_ptk(pmk: &[u8; 32], aa: &[u8; 6], spa: &[u8; 6], anonce: &[u8; 32], snonce: &[u8; 32]) -> [u8; 48] {
    let mut data = Vec::with_capacity(76);
    let (a1, a2) = if aa < spa { (aa, spa) } else { (spa, aa) };
    let (n1, n2) = if anonce < snonce { (anonce, snonce) } else { (snonce, anonce) };
    data.extend_from_slice(a1);
    data.extend_from_slice(a2);
    data.extend_from_slice(n1);
    data.extend_from_slice(n2);
    let mut ptk = [0u8; 48];
    prf(pmk, b"Pairwise key expansion", &data, &mut ptk);
    ptk
}

/// RFC 3394 AES key unwrap.
pub fn aes_unwrap(kek: &[u8], input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 24 || !input.len().is_multiple_of(8) {
        return None;
    }
    let cipher = Aes128::new_from_slice(kek).ok()?;
    let n = input.len() / 8 - 1;
    let mut a: [u8; 8] = input[..8].try_into().unwrap();
    let mut r = input[8..].to_vec();
    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let t = (n * j + i) as u64;
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&(u64::from_be_bytes(a) ^ t).to_be_bytes());
            b[8..].copy_from_slice(&r[(i - 1) * 8..i * 8]);
            let mut block = aes::Block::from(b);
            cipher.decrypt_block(&mut block);
            a.copy_from_slice(&block[..8]);
            r[(i - 1) * 8..i * 8].copy_from_slice(&block[8..]);
        }
    }
    (a == KW_IV).then_some(r)
}

/// RFC 3394 AES key wrap. Only the test authenticator needs it.
#[cfg(test)]
pub fn aes_wrap(kek: &[u8], input: &[u8]) -> Vec<u8> {
    use aes::cipher::BlockCipherEncrypt;
    let cipher = Aes128::new_from_slice(kek).unwrap();
    let n = input.len() / 8;
    let mut a = KW_IV;
    let mut r = input.to_vec();
    for j in 0..6 {
        for i in 1..=n {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&a);
            b[8..].copy_from_slice(&r[(i - 1) * 8..i * 8]);
            let mut block = aes::Block::from(b);
            cipher.encrypt_block(&mut block);
            let t = (n * j + i) as u64;
            a = (u64::from_be_bytes(block[..8].try_into().unwrap()) ^ t).to_be_bytes();
            r[(i - 1) * 8..i * 8].copy_from_slice(&block[8..]);
        }
    }
    [a.to_vec(), r].concat()
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    let mut filled = 0;
    while filled < N {
        // SAFETY: writes at most N - filled bytes into out.
        let r = unsafe { libc::getrandom(out[filled..].as_mut_ptr() as *mut _, N - filled, 0) };
        if r > 0 {
            filled += r as usize;
        }
    }
    out
}

fn key_info(f: &[u8]) -> u16 {
    u16::from_be_bytes([f[OFF_INFO], f[OFF_INFO + 1]])
}

fn replay(f: &[u8]) -> u64 {
    u64::from_be_bytes(f[OFF_REPLAY..OFF_REPLAY + 8].try_into().unwrap())
}

fn mic_ok(kck: &[u8], frame: &[u8]) -> bool {
    let mut copy = frame.to_vec();
    copy[OFF_MIC..OFF_MIC + 16].fill(0);
    let mic = hmac_sha1(kck, &[&copy]);
    // Constant-time comparison.
    mic[..16].iter().zip(&frame[OFF_MIC..OFF_MIC + 16]).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// Builds an EAPOL-Key frame and signs it with `kck` when given.
#[allow(clippy::too_many_arguments)]
pub fn build_key_frame(
    version: u8,
    info: u16,
    key_len: u16,
    replay: u64,
    nonce: &[u8; 32],
    rsc: &[u8; 8],
    data: &[u8],
    kck: Option<&[u8]>,
) -> Vec<u8> {
    let mut f = vec![0u8; HDR + data.len()];
    f[0] = version;
    f[1] = 3;
    f[2..4].copy_from_slice(&((HDR - 4 + data.len()) as u16).to_be_bytes());
    f[4] = 2;
    f[OFF_INFO..OFF_INFO + 2].copy_from_slice(&info.to_be_bytes());
    f[7..9].copy_from_slice(&key_len.to_be_bytes());
    f[OFF_REPLAY..OFF_REPLAY + 8].copy_from_slice(&replay.to_be_bytes());
    f[OFF_NONCE..OFF_NONCE + 32].copy_from_slice(nonce);
    f[OFF_RSC..OFF_RSC + 8].copy_from_slice(rsc);
    f[OFF_DATA_LEN..OFF_DATA_LEN + 2].copy_from_slice(&(data.len() as u16).to_be_bytes());
    f[HDR..].copy_from_slice(data);
    if let Some(kck) = kck {
        let mic = hmac_sha1(kck, &[&f]);
        f[OFF_MIC..OFF_MIC + 16].copy_from_slice(&mic[..16]);
    }
    f
}

pub struct Supplicant {
    pmk: [u8; 32],
    spa: [u8; 6],
    aa: [u8; 6],
    own_rsn: Vec<u8>,
    ap_rsn: Option<ie::RsnInfo>,
    group_cipher: u32,
    snonce: [u8; 32],
    anonce: Option<[u8; 32]>,
    /// Derived from message 1, used once message 3 checks out.
    tptk: Option<[u8; 48]>,
    ptk: Option<[u8; 48]>,
    replay: Option<u64>,
}

impl Supplicant {
    /// `own_rsn` is the RSN element sent in the association request;
    /// `ap_rsn` what the AP advertised in its beacon or probe response.
    pub fn new(pmk: [u8; 32], spa: [u8; 6], aa: [u8; 6], own_rsn: Vec<u8>, ap_rsn: Option<ie::RsnInfo>, group_cipher: u32) -> Self {
        Supplicant { pmk, spa, aa, own_rsn, ap_rsn, group_cipher, snonce: [0; 32], anonce: None, tptk: None, ptk: None, replay: None }
    }

    pub fn aa(&self) -> [u8; 6] {
        self.aa
    }

    /// Handles one EAPOL frame from `src`.
    pub fn handle(&mut self, src: [u8; 6], frame: &[u8]) -> Result<Vec<Action>, Error> {
        if frame.len() < HDR || frame[1] != 3 || frame[4] != 2 {
            return Err(Error::Malformed);
        }
        // Drop Ethernet padding beyond the EAPOL body.
        let body = u16::from_be_bytes([frame[2], frame[3]]) as usize;
        let frame = frame.get(..4 + body).ok_or(Error::Malformed)?;
        let data_len = u16::from_be_bytes([frame[OFF_DATA_LEN], frame[OFF_DATA_LEN + 1]]) as usize;
        if frame.len() < HDR + data_len {
            return Err(Error::Malformed);
        }
        let info = key_info(frame);
        if info & KI_VERSION_MASK != KI_VERSION_AES_HMAC_SHA1 || info & KI_ACK == 0 {
            return Err(Error::Unexpected);
        }
        if self.replay.is_some_and(|r| replay(frame) <= r) {
            return Err(Error::Replayed);
        }
        let data = &frame[HDR..HDR + data_len];
        match (info & KI_PAIRWISE != 0, info & KI_MIC != 0) {
            (true, false) => self.message1(src, frame),
            (true, true) => self.message3(frame, data),
            (false, true) => self.group_message1(frame, data),
            (false, false) => Err(Error::Unexpected),
        }
    }

    fn message1(&mut self, src: [u8; 6], f: &[u8]) -> Result<Vec<Action>, Error> {
        let anonce: [u8; 32] = f[OFF_NONCE..OFF_NONCE + 32].try_into().unwrap();
        // A retransmitted message 1 keeps our nonce so a message 2 in flight stays valid.
        if self.anonce != Some(anonce) || self.aa != src {
            self.snonce = random();
        }
        self.aa = src;
        self.anonce = Some(anonce);
        let ptk = derive_ptk(&self.pmk, &self.aa, &self.spa, &anonce, &self.snonce);
        self.tptk = Some(ptk);
        let info = KI_VERSION_AES_HMAC_SHA1 | KI_PAIRWISE | KI_MIC;
        let msg2 = build_key_frame(f[0], info, 0, replay(f), &self.snonce, &[0; 8], &self.own_rsn, Some(&ptk[..16]));
        Ok(vec![Action::Send(msg2)])
    }

    fn message3(&mut self, f: &[u8], data: &[u8]) -> Result<Vec<Action>, Error> {
        let info = key_info(f);
        let tptk = self.tptk.ok_or(Error::Unexpected)?;
        if info & KI_INSTALL == 0 || info & KI_ENCRYPTED == 0 || self.anonce.as_ref() != Some(f[OFF_NONCE..OFF_NONCE + 32].try_into().unwrap()) {
            return Err(Error::Unexpected);
        }
        if !mic_ok(&tptk[..16], f) {
            return Err(Error::BadMic);
        }
        self.replay = Some(replay(f));
        let plain = aes_unwrap(&tptk[16..32], data).ok_or(Error::BadKeyData)?;
        let mut rsn_ok = self.ap_rsn.is_none();
        let mut gtk = None;
        for (id, d) in ie::elements(&plain) {
            match id {
                48 => rsn_ok = ie::parse_rsn(d).is_some_and(|r| Some(&r) == self.ap_rsn.as_ref() || self.same_suites(&r)),
                0xdd => gtk = gtk.or_else(|| self.parse_gtk(d)),
                _ => {}
            }
        }
        if !rsn_ok {
            return Err(Error::RsnMismatch);
        }
        let (idx, key) = gtk.ok_or(Error::BadKeyData)?;
        self.ptk = Some(tptk);
        let msg4 = build_key_frame(f[0], KI_VERSION_AES_HMAC_SHA1 | KI_PAIRWISE | KI_MIC | KI_SECURE, 0, replay(f), &[0; 32], &[0; 8], &[], Some(&tptk[..16]));
        let tk = tptk[32..48].try_into().unwrap();
        let rsc = f[OFF_RSC..OFF_RSC + 6].try_into().unwrap();
        Ok(vec![Action::Send(msg4), Action::InstallPtk { tk }, Action::InstallGtk { idx, key, rsc }])
    }

    fn group_message1(&mut self, f: &[u8], data: &[u8]) -> Result<Vec<Action>, Error> {
        let ptk = self.ptk.ok_or(Error::Unexpected)?;
        if key_info(f) & KI_ENCRYPTED == 0 {
            return Err(Error::Unexpected);
        }
        if !mic_ok(&ptk[..16], f) {
            return Err(Error::BadMic);
        }
        self.replay = Some(replay(f));
        let plain = aes_unwrap(&ptk[16..32], data).ok_or(Error::BadKeyData)?;
        let (idx, key) = ie::elements(&plain).find_map(|(id, d)| (id == 0xdd).then(|| self.parse_gtk(d)).flatten()).ok_or(Error::BadKeyData)?;
        let reply = build_key_frame(f[0], KI_VERSION_AES_HMAC_SHA1 | KI_MIC | KI_SECURE, 0, replay(f), &[0; 32], &[0; 8], &[], Some(&ptk[..16]));
        let rsc = f[OFF_RSC..OFF_RSC + 6].try_into().unwrap();
        Ok(vec![Action::Send(reply), Action::InstallGtk { idx, key, rsc }])
    }

    /// Beacons and message 3 may differ in optional trailing fields; the
    /// ciphers and AKMs must match.
    fn same_suites(&self, r: &ie::RsnInfo) -> bool {
        self.ap_rsn.as_ref().is_some_and(|a| a.group == r.group && a.pairwise == r.pairwise && a.akms == r.akms)
    }

    fn parse_gtk(&self, d: &[u8]) -> Option<(u8, Vec<u8>)> {
        if d.len() < 6 || d[..4] != [0x00, 0x0f, 0xac, 0x01] {
            return None;
        }
        let want = if self.group_cipher == CIPHER_TKIP { 32 } else { 16 };
        let key = d.get(6..6 + want)?;
        Some((d[4] & 0x03, key.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn pmk_matches_ieee_test_vectors() {
        // IEEE 802.11-2020 J.4.2.
        assert_eq!(pmk("password", b"IEEE").unwrap().to_vec(), hex("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"));
        assert_eq!(
            pmk("ThisIsAPassword", b"ThisIsASSID").unwrap().to_vec(),
            hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af")
        );
        let raw = "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af";
        assert_eq!(pmk(raw, b"anything").unwrap().to_vec(), hex(raw));
        assert!(pmk("short", b"x").is_none());
    }

    #[test]
    fn prf_matches_ieee_test_vector() {
        // IEEE 802.11-2020 J.3.2, test case 1.
        let mut out = [0u8; 64];
        prf(&[0x0b; 20], b"prefix", b"Hi There", &mut out);
        assert_eq!(
            out.to_vec(),
            hex("bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a")
        );
    }

    #[test]
    fn key_wrap_matches_rfc3394() {
        let kek = hex("000102030405060708090a0b0c0d0e0f");
        let plain = hex("00112233445566778899aabbccddeeff");
        let wrapped = hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
        assert_eq!(aes_wrap(&kek, &plain), wrapped);
        assert_eq!(aes_unwrap(&kek, &wrapped).unwrap(), plain);
        let mut bad = wrapped.clone();
        bad[5] ^= 1;
        assert!(aes_unwrap(&kek, &bad).is_none());
    }

    /// A minimal authenticator, written from the standard, that drives the
    /// supplicant through a full handshake and a group rekey.
    struct Ap {
        pmk: [u8; 32],
        aa: [u8; 6],
        anonce: [u8; 32],
        replay: u64,
        rsn_ie: Vec<u8>,
        ptk: Option<[u8; 48]>,
    }

    const SPA: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
    const AA: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    const GTK: [u8; 16] = [0x47; 16];

    fn rsn_ie() -> Vec<u8> {
        let mut ies = vec![0, 2, b'n', b'w'];
        ies.extend_from_slice(&[48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0]);
        ies
    }

    impl Ap {
        fn new(passphrase: &str) -> Ap {
            Ap { pmk: pmk(passphrase, b"nw").unwrap(), aa: AA, anonce: [0x11; 32], replay: 1, rsn_ie: rsn_ie()[4..].to_vec(), ptk: None }
        }

        fn msg1(&self) -> Vec<u8> {
            build_key_frame(2, KI_VERSION_AES_HMAC_SHA1 | KI_PAIRWISE | KI_ACK, 16, self.replay, &self.anonce, &[0; 8], &[], None)
        }

        /// Checks message 2 and derives the PTK, as the AP would.
        fn take_msg2(&mut self, m: &[u8]) -> bool {
            let snonce: [u8; 32] = m[OFF_NONCE..OFF_NONCE + 32].try_into().unwrap();
            let ptk = derive_ptk(&self.pmk, &self.aa, &SPA, &self.anonce, &snonce);
            let ok = mic_ok(&ptk[..16], m) && replay(m) == self.replay;
            if ok {
                self.ptk = Some(ptk);
            }
            ok
        }

        fn wrapped_gtk(&self, idx: u8, gtk: &[u8]) -> Vec<u8> {
            let mut kd = Vec::new();
            kd.extend_from_slice(&self.rsn_ie);
            kd.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, idx, 0]);
            kd.extend_from_slice(gtk);
            if kd.len() % 8 != 0 {
                kd.push(0xdd);
                while kd.len() % 8 != 0 {
                    kd.push(0);
                }
            }
            aes_wrap(&self.ptk.unwrap()[16..32], &kd)
        }

        fn msg3(&mut self) -> Vec<u8> {
            self.replay += 1;
            let ptk = self.ptk.unwrap();
            let info = KI_VERSION_AES_HMAC_SHA1 | KI_PAIRWISE | KI_INSTALL | KI_ACK | KI_MIC | KI_SECURE | KI_ENCRYPTED;
            let rsc = [5, 0, 0, 0, 0, 0, 0, 0];
            build_key_frame(2, info, 16, self.replay, &self.anonce, &rsc, &self.wrapped_gtk(1, &GTK), Some(&ptk[..16]))
        }

        fn group1(&mut self, gtk: &[u8]) -> Vec<u8> {
            self.replay += 1;
            let info = KI_VERSION_AES_HMAC_SHA1 | KI_ACK | KI_MIC | KI_SECURE | KI_ENCRYPTED;
            let kd = self.wrapped_gtk(2, gtk);
            build_key_frame(2, info, 0, self.replay, &[0; 32], &[0; 8], &kd, Some(&self.ptk.unwrap()[..16]))
        }
    }

    fn supplicant(passphrase: &str) -> Supplicant {
        let ies = rsn_ie();
        let own = ie::rsn_for_psk(&ies).unwrap().ie;
        Supplicant::new(pmk(passphrase, b"nw").unwrap(), SPA, AA, own, ie::rsn_info(&ies), ie::CIPHER_CCMP)
    }

    fn sent(actions: &[Action]) -> Vec<u8> {
        match &actions[0] {
            Action::Send(f) => f.clone(),
            a => panic!("expected a frame, got {a:?}"),
        }
    }

    #[test]
    fn completes_4way_and_group_handshake() {
        let mut ap = Ap::new("correct horse");
        let mut sup = supplicant("correct horse");

        let mut msg1 = ap.msg1();
        msg1.extend_from_slice(&[0; 7]); // Ethernet padding
        let msg2 = sent(&sup.handle(AA, &msg1).unwrap());
        assert!(ap.take_msg2(&msg2), "AP accepts message 2");

        let actions = sup.handle(AA, &ap.msg3()).unwrap();
        let msg4 = sent(&actions);
        assert!(mic_ok(&ap.ptk.unwrap()[..16], &msg4));
        assert_eq!(key_info(&msg4) & KI_SECURE, KI_SECURE);
        assert_eq!(actions[1], Action::InstallPtk { tk: ap.ptk.unwrap()[32..48].try_into().unwrap() });
        assert_eq!(actions[2], Action::InstallGtk { idx: 1, key: GTK.to_vec(), rsc: [5, 0, 0, 0, 0, 0] });

        let new_gtk = [0x99u8; 16];
        let actions = sup.handle(AA, &ap.group1(&new_gtk)).unwrap();
        assert!(mic_ok(&ap.ptk.unwrap()[..16], &sent(&actions)));
        assert_eq!(actions[1], Action::InstallGtk { idx: 2, key: new_gtk.to_vec(), rsc: [0; 6] });
    }

    #[test]
    fn wrong_passphrase_is_caught_by_the_ap() {
        let mut ap = Ap::new("correct horse");
        let mut sup = supplicant("wrong horse!");
        let msg2 = sent(&sup.handle(AA, &ap.msg1()).unwrap());
        assert!(!ap.take_msg2(&msg2));
    }

    #[test]
    fn rejects_tampered_and_replayed_message3() {
        let mut ap = Ap::new("correct horse");
        let mut sup = supplicant("correct horse");
        let msg2 = sent(&sup.handle(AA, &ap.msg1()).unwrap());
        ap.take_msg2(&msg2);
        let msg3 = ap.msg3();
        let mut bad = msg3.clone();
        bad[HDR + 3] ^= 0x40;
        assert_eq!(sup.handle(AA, &bad), Err(Error::BadMic));
        assert!(sup.handle(AA, &msg3).is_ok());
        assert_eq!(sup.handle(AA, &msg3), Err(Error::Replayed));
    }

    #[test]
    fn rejects_rsn_downgrade_in_message3() {
        let mut ap = Ap::new("correct horse");
        let mut sup = supplicant("correct horse");
        let msg2 = sent(&sup.handle(AA, &ap.msg1()).unwrap());
        ap.take_msg2(&msg2);
        ap.rsn_ie[7] = 2; // group cipher TKIP instead of CCMP
        assert_eq!(sup.handle(AA, &ap.msg3()), Err(Error::RsnMismatch));
    }
}
