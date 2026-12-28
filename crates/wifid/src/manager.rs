//! The manager owns all device state. It runs as one task that handles one
//! input at a time, so device state never needs locks: netlink events, IPC
//! commands, and reports from the DHCP and supplicant tasks all arrive on
//! one channel.
//!
//! An activation moves a device through these phases:
//!
//! ```text
//! Wi-Fi:    Scanning? -> Associating -> Handshake? -> Configuring -> Connected
//! Ethernet:                              (carrier) -> Configuring -> Connected
//! ```
//!
//! Each phase has a deadline; missing it fails the activation.

use crate::config::Config;
use crate::dhcp::{self, Lease};
use crate::log;
use crate::netlink::nl80211::{self, Bss, Nl80211, Rsn};
use crate::netlink::rtnl::{self, AddrConfig, Rtnl};
use crate::profiles::{Store, Stored};
use crate::wifi::{self, SupplicantEvent, eapol, ie};
use crate::{rfkill, resolved, sd};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use wifid_proto::{Device, DeviceKind, DeviceState, Error, Ipv4, Ipv4Method, Network, Profile, Security, State};

const ASSOC_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A driver that runs SAE and the 4-way handshake itself reports the
/// connection only once both are done, so allow for both.
const OFFLOAD_ASSOC_TIMEOUT: Duration = Duration::from_secs(25);
const DHCP_TIMEOUT: Duration = Duration::from_secs(30);
const SCAN_TIMEOUT: Duration = Duration::from_secs(15);
const SCAN_BACKOFF_MIN: Duration = Duration::from_secs(10);
const SCAN_BACKOFF_MAX: Duration = Duration::from_secs(120);
const SIGNAL_POLL: Duration = Duration::from_secs(30);
const RETRIES_BEFORE_BLOCK: u32 = 3;
const BLOCK_TIME: Duration = Duration::from_secs(300);
const METRIC_ETHERNET: u32 = 100;
const METRIC_WIFI: u32 = 600;

pub type Reply = Result<Value, Error>;

pub enum Command {
    Scan { device: Option<String> },
    Connect { ssid: String, passphrase: Option<String>, hidden: bool, device: Option<String> },
    Activate { profile: String, device: Option<String> },
    Disconnect { device: String },
    SaveProfile { profile: Profile, passphrase: Option<String> },
    DeleteProfile { id: String },
    SetWifiEnabled { enabled: bool },
}

/// Logged at debug level, so passphrases are never printed.
impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secret = |p: &Option<String>| if p.is_some() { "<set>" } else { "<none>" };
        match self {
            Command::Scan { device } => write!(f, "Scan {{ device: {device:?} }}"),
            Command::Connect { ssid, passphrase, hidden, device } => {
                write!(f, "Connect {{ ssid: {ssid:?}, passphrase: {}, hidden: {hidden}, device: {device:?} }}", secret(passphrase))
            }
            Command::Activate { profile, device } => write!(f, "Activate {{ profile: {profile:?}, device: {device:?} }}"),
            Command::Disconnect { device } => write!(f, "Disconnect {{ device: {device:?} }}"),
            Command::SaveProfile { profile, passphrase } => {
                write!(f, "SaveProfile {{ profile: {:?}, passphrase: {} }}", profile.id, secret(passphrase))
            }
            Command::DeleteProfile { id } => write!(f, "DeleteProfile {{ id: {id:?} }}"),
            Command::SetWifiEnabled { enabled } => write!(f, "SetWifiEnabled {{ enabled: {enabled} }}"),
        }
    }
}

pub enum Input {
    Command(Command, oneshot::Sender<Reply>),
    Rtnl(rtnl::Event),
    Wifi(nl80211::Event),
    /// An event socket overflowed; re-read kernel state.
    Resync,
    Rfkill { enabled: bool },
    Dhcp { ifindex: u32, generation: u64, event: dhcp::Event },
    Supplicant { ifindex: u32, generation: u64, event: SupplicantEvent },
    /// The system woke from sleep.
    Resumed,
    Shutdown,
}

struct Waiter {
    tx: oneshot::Sender<Reply>,
    ok: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Scanning,
    Associating,
    Handshake,
    Configuring,
    Connected,
}

struct Activation {
    profile: Stored,
    /// Save the profile once connected: set by Connect for a new network.
    save_on_success: Option<Option<String>>,
    generation: u64,
    phase: Phase,
    deadline: Option<Instant>,
    /// When the activation started and when it entered each phase, for the
    /// connect-time log line.
    started: Instant,
    marks: Vec<(Phase, Instant)>,
    explicit: bool,
    waiters: Vec<Waiter>,
    tasks: Vec<JoinHandle<()>>,
    /// The DHCP client, kept apart so a resume can restart it.
    dhcp: Option<JoinHandle<()>>,
    // Wi-Fi
    ssid_raw: Vec<u8>,
    bss: Option<Bss>,
    rsn: Option<Rsn>,
    /// The driver runs authentication and the key handshake (WPA3 SAE offload).
    offload: bool,
    ptk_installed: bool,
    signal_dbm: Option<i8>,
    // IP
    lease: Option<(Lease, Instant)>,
    applied: Vec<(Ipv4Addr, u8)>,
    gateway: Option<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
    domains: Vec<String>,
    dns_pushed: bool,
}

struct WifiLink {
    scanning: bool,
    scan_waiters: Vec<Waiter>,
    bss: Vec<Bss>,
    next_scan: Option<Instant>,
    backoff: Duration,
    next_signal: Option<Instant>,
    /// Possible local disconnect events from before the next association.
    own_disconnects: u32,
    /// The driver can run WPA3's SAE itself.
    sae_offload: bool,
    /// The next autoconnect scan should first try the channels known
    /// networks were last joined on.
    prefer_quick: bool,
    /// The running or last scan covered only known channels.
    quick: bool,
}

struct Link {
    ifindex: u32,
    name: String,
    mac: [u8; 6],
    kind: DeviceKind,
    flags: u32,
    state: DeviceState,
    reason: Option<String>,
    autoconnect: bool,
    act: Option<Activation>,
    wifi: Option<WifiLink>,
    /// Ethernet: when to retry after a failed activation.
    retry_at: Option<Instant>,
}

impl Link {
    fn carrier(&self) -> bool {
        self.flags & rtnl::IFF_LOWER_UP != 0
    }
}

pub struct Manager {
    cfg: Config,
    rtnl: Rtnl,
    nl: Option<Nl80211>,
    store: Store,
    links: BTreeMap<u32, Link>,
    wifi_enabled: bool,
    tx: mpsc::UnboundedSender<Input>,
    state: watch::Sender<Arc<State>>,
    dirty: bool,
    generation: u64,
    hostname: Option<String>,
    failures: HashMap<String, (u32, Option<Instant>)>,
    watchdog: Option<(Duration, Instant)>,
}

fn fmt_mac(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn quality(mbm: i32) -> u8 {
    ((mbm / 100 + 100) * 2).clamp(0, 100) as u8
}

fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
    u32::from(a) & mask == u32::from(b) & mask
}

fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: buf is writable for its length.
    if unsafe { libc::gethostname(buf.as_mut_ptr() as *mut _, buf.len()) } != 0 {
        return None;
    }
    let s = crate::netlink::get_str(&buf);
    (!s.is_empty() && s != "localhost").then_some(s)
}

fn reply_all(waiters: Vec<Waiter>, r: &Result<(), Error>) {
    for w in waiters {
        let _ = w.tx.send(r.clone().map(|()| w.ok));
    }
}

impl Manager {
    pub async fn new(
        cfg: Config,
        store: Store,
        tx: mpsc::UnboundedSender<Input>,
        state: watch::Sender<Arc<State>>,
    ) -> std::io::Result<Manager> {
        let rtnl = Rtnl::open()?;
        let rtnl_events = rtnl::event_socket()?;
        spawn_reader(rtnl_events, tx.clone(), |m| rtnl::parse_event(m).map(Input::Rtnl));
        let nl = match Nl80211::open().await {
            Ok((nl, events, family)) => {
                spawn_reader(events, tx.clone(), move |m| nl80211::parse_event(family, m).map(Input::Wifi));
                Some(nl)
            }
            Err(e) => {
                log::warn!("nl80211 unavailable ({e}); Wi-Fi disabled");
                None
            }
        };
        let wifi_enabled = match rfkill::Rfkill::open() {
            Ok(mut rf) => {
                let enabled = rf.wifi_enabled();
                let tx = tx.clone();
                tokio::spawn(async move {
                    while rf.changed().await.is_ok() {
                        if tx.send(Input::Rfkill { enabled: rf.wifi_enabled() }).is_err() {
                            return;
                        }
                    }
                });
                enabled
            }
            Err(e) => {
                log::warn!("/dev/rfkill: {e}");
                true
            }
        };
        let resume_tx = tx.clone();
        tokio::spawn(crate::logind::watch(move || {
            let _ = resume_tx.send(Input::Resumed);
        }));
        let watchdog = sd::watchdog_interval().map(|d| (d, Instant::now() + d));
        let send_hostname = cfg.send_hostname;
        let mut m = Manager {
            cfg,
            rtnl,
            nl,
            store,
            links: BTreeMap::new(),
            wifi_enabled,
            tx,
            state,
            dirty: true,
            generation: 0,
            hostname: if send_hostname { hostname() } else { None },
            failures: HashMap::new(),
            watchdog,
        };
        m.resync().await?;
        Ok(m)
    }

    /// Reads all links from the kernel and starts managing new ones.
    async fn resync(&mut self) -> std::io::Result<()> {
        let wifi: HashMap<u32, nl80211::Iface> = match self.nl.as_mut() {
            Some(nl) => nl.interfaces().await?.into_iter().filter(|i| i.station).map(|i| (i.ifindex, i)).collect(),
            None => HashMap::new(),
        };
        for l in self.rtnl.links().await? {
            let is_wifi = wifi.contains_key(&l.ifindex);
            self.link_changed(l, Some(is_wifi)).await;
        }
        for ifindex in self.wifi_ifindexes() {
            self.refresh_scan(ifindex).await;
        }
        Ok(())
    }

    fn wifi_ifindexes(&self) -> Vec<u32> {
        self.links.values().filter(|l| l.kind == DeviceKind::Wifi).map(|l| l.ifindex).collect()
    }

    fn should_manage_ethernet(&self, l: &rtnl::Link) -> bool {
        if l.arphrd != rtnl::ARPHRD_ETHER {
            return false;
        }
        if self.cfg.managed.contains(&l.name) {
            return true;
        }
        let sys = std::path::Path::new("/sys/class/net").join(&l.name);
        l.kind.is_none() && sys.join("device").exists() && !sys.join("wireless").exists() && !sys.join("phy80211").exists()
    }

    /// Handles a new or changed link. `is_wifi` is known during resync.
    async fn link_changed(&mut self, l: rtnl::Link, is_wifi: Option<bool>) {
        if let Some(link) = self.links.get_mut(&l.ifindex) {
            let had_carrier = link.carrier();
            link.flags = l.flags;
            link.name = l.name;
            if link.kind == DeviceKind::Ethernet && had_carrier != link.carrier() {
                self.carrier_changed(l.ifindex).await;
            }
            return;
        }
        if self.cfg.unmanaged.contains(&l.name) {
            return;
        }
        let is_wifi = match is_wifi {
            Some(w) => w,
            None => match self.nl.as_mut() {
                Some(nl) => nl.interfaces().await.unwrap_or_default().iter().any(|i| i.ifindex == l.ifindex && i.station),
                None => false,
            },
        };
        let kind = if is_wifi {
            DeviceKind::Wifi
        } else if self.should_manage_ethernet(&l) {
            DeviceKind::Ethernet
        } else {
            return;
        };
        let Some(mac) = l.mac else { return };
        log::info!("managing {} ({:?}, {})", l.name, kind, fmt_mac(&mac));
        let ifindex = l.ifindex;
        self.links.insert(
            ifindex,
            Link {
                ifindex,
                name: l.name,
                mac,
                kind,
                flags: l.flags,
                state: DeviceState::Disconnected,
                reason: None,
                autoconnect: true,
                act: None,
                wifi: (kind == DeviceKind::Wifi).then(|| WifiLink {
                    scanning: false,
                    scan_waiters: vec![],
                    bss: vec![],
                    next_scan: Some(Instant::now()),
                    backoff: SCAN_BACKOFF_MIN,
                    next_signal: None,
                    own_disconnects: 0,
                    sae_offload: false,
                    prefer_quick: true,
                    quick: false,
                }),
                retry_at: None,
            },
        );
        self.dirty = true;
        self.flush_addresses(ifindex).await;
        if kind == DeviceKind::Wifi {
            self.probe_wiphy(ifindex).await;
            // A previous instance may have left the radio associated.
            if let Some(nl) = self.nl.as_mut()
                && nl.disconnect(ifindex).await.unwrap_or(false)
                    && let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) {
                        w.own_disconnects += 1;
                    }
            if !self.wifi_enabled {
                self.set_state(ifindex, DeviceState::Unavailable, Some("Wi-Fi is disabled".into()));
                return;
            }
        }
        if let Err(e) = self.rtnl.set_up(ifindex, true).await {
            log::warn!("bringing up ifindex {ifindex}: {e}");
        }
        if kind == DeviceKind::Ethernet {
            self.carrier_changed(ifindex).await;
        }
    }

    /// Records what the radio's driver can do.
    async fn probe_wiphy(&mut self, ifindex: u32) {
        let Some(nl) = self.nl.as_mut() else { return };
        let wiphy = nl.interfaces().await.ok().and_then(|i| i.into_iter().find(|i| i.ifindex == ifindex)).map(|i| i.wiphy);
        // WIFID_NO_SAE=1 makes wifid treat the driver as WPA2-only, so a
        // WPA2/WPA3 network exercises wifid's own 4-way handshake.
        let sae = match wiphy {
            _ if std::env::var_os("WIFID_NO_SAE").is_some_and(|v| v == "1") => false,
            Some(w) => nl.sae_offload(w).await.unwrap_or_else(|e| {
                log::warn!("reading wiphy {w}: {e}");
                false
            }),
            None => false,
        };
        let Some(link) = self.links.get_mut(&ifindex) else { return };
        log::info!("{}: WPA3 {}", link.name, if sae { "available (driver runs SAE)" } else { "unavailable with this driver" });
        if let Some(w) = link.wifi.as_mut() {
            w.sae_offload = sae;
        }
    }

    /// Whether wifid can join a network with this security on the link.
    fn can_connect(&self, ifindex: u32, security: Security) -> bool {
        match security {
            Security::Open | Security::Wpa2Personal | Security::Wpa2Wpa3Personal => true,
            Security::Wpa3Personal => self.links.get(&ifindex).and_then(|l| l.wifi.as_ref()).is_some_and(|w| w.sae_offload),
            Security::Enterprise | Security::Wep | Security::Unsupported => false,
        }
    }

    /// Removes IPv4 addresses left by an earlier run on a link we now own.
    async fn flush_addresses(&mut self, ifindex: u32) {
        let Ok(addrs) = self.rtnl.addrs().await else { return };
        for a in addrs.iter().filter(|a| a.ifindex == ifindex && !a.addr.is_link_local()) {
            log::info!("removing stale address {}/{} from ifindex {ifindex}", a.addr, a.prefix);
            let _ = self.rtnl.del_addr(ifindex, a.addr, a.prefix).await;
        }
    }

    async fn carrier_changed(&mut self, ifindex: u32) {
        let Some(link) = self.links.get(&ifindex) else { return };
        if link.carrier() {
            log::info!("{}: carrier up", link.name);
            if link.state == DeviceState::Unavailable {
                self.set_state(ifindex, DeviceState::Disconnected, None);
            }
            self.autoconnect_ethernet(ifindex).await;
        } else {
            log::info!("{}: carrier down", link.name);
            self.teardown(ifindex, Err(Error::ConnectionFailed { reason: "cable unplugged".into() })).await;
            self.set_state(ifindex, DeviceState::Unavailable, Some("cable unplugged".into()));
        }
    }

    fn set_state(&mut self, ifindex: u32, state: DeviceState, reason: Option<String>) {
        if let Some(l) = self.links.get_mut(&ifindex) {
            if l.state != state || l.reason != reason {
                log::info!("{}: {:?}{}", l.name, state, reason.as_deref().map(|r| format!(" ({r})")).unwrap_or_default());
            }
            l.state = state;
            l.reason = reason;
            self.dirty = true;
        }
    }

    fn set_phase(&mut self, ifindex: u32, phase: Phase, timeout: Option<Duration>) {
        let Some(act) = self.links.get_mut(&ifindex).and_then(|l| l.act.as_mut()) else { return };
        // Leaving Connected (a lost lease) times the reconnection afresh.
        if act.phase == Phase::Connected && phase != Phase::Connected {
            act.started = Instant::now();
            act.marks.clear();
        }
        if act.phase != phase || act.marks.is_empty() {
            act.marks.push((phase, Instant::now()));
        }
        act.phase = phase;
        act.deadline = timeout.map(|t| Instant::now() + t);
        let state = match phase {
            Phase::Scanning | Phase::Associating => DeviceState::Connecting,
            Phase::Handshake => DeviceState::Authenticating,
            Phase::Configuring => DeviceState::Configuring,
            Phase::Connected => DeviceState::Connected,
        };
        self.set_state(ifindex, state, None);
    }

    fn blocked(&self, id: &str) -> bool {
        self.failures.get(id).and_then(|f| f.1).is_some_and(|until| until > Instant::now())
    }

    // ----- main loop -----

    pub async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Input>) {
        self.publish();
        loop {
            let deadline = self.next_deadline();
            let input = tokio::select! {
                i = rx.recv() => i,
                _ = sleep_until(deadline) => { self.timers().await; self.publish(); continue; }
            };
            match input {
                None | Some(Input::Shutdown) => break,
                Some(i) => self.handle(i).await,
            }
            self.publish();
        }
        log::info!("shutting down");
        sd::notify("STOPPING=1");
        for ifindex in self.links.keys().copied().collect::<Vec<_>>() {
            self.teardown(ifindex, Err(Error::ConnectionFailed { reason: "wifid is stopping".into() })).await;
        }
    }

    fn publish(&mut self) {
        if std::mem::take(&mut self.dirty) {
            let s = self.snapshot();
            let connected: Vec<_> = s.devices.iter().filter(|d| d.state == DeviceState::Connected).map(|d| d.name.as_str()).collect();
            sd::notify(&format!(
                "STATUS={}",
                if connected.is_empty() { "Not connected".to_string() } else { format!("Connected: {}", connected.join(", ")) }
            ));
            self.state.send_replace(Arc::new(s));
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        let mut d: Vec<Instant> = Vec::new();
        for l in self.links.values() {
            d.extend(l.act.as_ref().and_then(|a| a.deadline));
            d.extend(l.retry_at);
            if let Some(w) = &l.wifi {
                d.extend(w.next_scan.filter(|_| !w.scanning));
                d.extend(w.next_signal);
            }
        }
        d.extend(self.watchdog.map(|w| w.1));
        d.into_iter().min()
    }

    async fn timers(&mut self) {
        let now = Instant::now();
        if let Some((every, at)) = self.watchdog
            && at <= now {
                sd::notify("WATCHDOG=1");
                self.watchdog = Some((every, now + every));
            }
        for ifindex in self.links.keys().copied().collect::<Vec<_>>() {
            let Some(l) = self.links.get_mut(&ifindex) else { continue };
            if let Some(act) = l.act.as_ref().filter(|a| a.deadline.is_some_and(|d| d <= now)) {
                let err = match act.phase {
                    Phase::Scanning => Error::NetworkNotFound { ssid: act.profile.ssid.clone().unwrap_or_default() },
                    Phase::Associating => Error::ConnectionFailed { reason: "the access point did not answer".into() },
                    Phase::Handshake => Error::AuthenticationFailed { reason: "no key handshake; is the passphrase right?".into() },
                    Phase::Configuring => Error::ConnectionFailed { reason: "no DHCP lease".into() },
                    Phase::Connected => continue,
                };
                self.fail(ifindex, err).await;
                continue;
            }
            if l.retry_at.is_some_and(|t| t <= now) {
                l.retry_at = None;
                self.autoconnect_ethernet(ifindex).await;
                continue;
            }
            let Some(w) = l.wifi.as_mut() else { continue };
            if w.next_signal.is_some_and(|t| t <= now) {
                w.next_signal = Some(now + SIGNAL_POLL);
                let bssid = l.act.as_ref().and_then(|a| a.bss.as_ref()).map(|b| b.bssid);
                if let (Some(nl), Some(bssid)) = (self.nl.as_mut(), bssid) {
                    let station = nl.station_signal(ifindex, bssid).await;
                    // A failed station query alone can mean a roam or a driver
                    // without signal reporting. Check cfg80211's current BSS
                    // before treating it as a missed disconnect.
                    if station.is_err() && let Ok(entries) = nl.scan_results(ifindex).await
                        && !entries.iter().any(|b| b.associated) {
                        self.wifi_lost(ifindex, "no longer associated".into()).await;
                        continue;
                    }
                    let sig = station.ok().flatten();
                    if let Some(act) = self.links.get_mut(&ifindex).and_then(|l| l.act.as_mut())
                        && act.signal_dbm != sig {
                            act.signal_dbm = sig;
                            self.dirty = true;
                        }
                }
            }
            let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) else { continue };
            if w.next_scan.is_some_and(|t| t <= now) && !w.scanning {
                w.next_scan = None;
                self.periodic_scan(ifindex).await;
            }
        }
    }

    async fn handle(&mut self, input: Input) {
        match input {
            Input::Command(cmd, tx) => self.command(cmd, tx).await,
            Input::Rtnl(rtnl::Event::NewLink(l)) => self.link_changed(l, None).await,
            Input::Rtnl(rtnl::Event::DelLink(ifindex)) => self.link_removed(ifindex).await,
            Input::Wifi(e) => self.wifi_event(e).await,
            Input::Resync => {
                if let Err(e) = self.resync().await {
                    log::warn!("resync: {e}");
                }
            }
            Input::Rfkill { enabled } => self.rfkill_changed(enabled).await,
            Input::Dhcp { ifindex, generation, event } => {
                if self.current(ifindex, generation) {
                    self.dhcp_event(ifindex, event).await;
                }
            }
            Input::Supplicant { ifindex, generation, event } => {
                if self.current(ifindex, generation) {
                    self.supplicant_event(ifindex, event).await;
                }
            }
            Input::Resumed => self.resumed().await,
            Input::Shutdown => {}
        }
    }

    /// Whether a task report belongs to the activation still on the link.
    fn current(&self, ifindex: u32, generation: u64) -> bool {
        self.links.get(&ifindex).and_then(|l| l.act.as_ref()).is_some_and(|a| a.generation == generation)
    }

    async fn link_removed(&mut self, ifindex: u32) {
        if self.links.contains_key(&ifindex) {
            self.teardown(ifindex, Err(Error::NoSuchDevice { device: ifindex.to_string() })).await;
            if let Some(l) = self.links.remove(&ifindex) {
                log::info!("{} removed", l.name);
                if let Some(w) = l.wifi {
                    reply_all(w.scan_waiters, &Err(Error::NoSuchDevice { device: l.name }));
                }
            }
            self.dirty = true;
        }
    }

    async fn rfkill_changed(&mut self, enabled: bool) {
        if enabled == self.wifi_enabled {
            return;
        }
        self.wifi_enabled = enabled;
        self.dirty = true;
        log::info!("Wi-Fi {}", if enabled { "enabled" } else { "disabled" });
        for ifindex in self.wifi_ifindexes() {
            if enabled {
                self.set_state(ifindex, DeviceState::Disconnected, None);
                // The radio needs a moment after unblocking before it scans.
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Err(e) = self.rtnl.set_up(ifindex, true).await {
                    log::warn!("bringing up ifindex {ifindex}: {e}");
                }
                if let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) {
                    w.backoff = SCAN_BACKOFF_MIN;
                    w.next_scan = Some(Instant::now());
                    w.prefer_quick = true;
                }
            } else {
                self.teardown(ifindex, Err(Error::ConnectionFailed { reason: "Wi-Fi was disabled".into() })).await;
                self.set_state(ifindex, DeviceState::Unavailable, Some("Wi-Fi is disabled".into()));
                if let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) {
                    w.next_scan = None;
                    w.bss.clear();
                }
            }
        }
    }

    // ----- commands -----

    fn find_link(&self, device: Option<&str>, kind: DeviceKind) -> Result<u32, Error> {
        match device {
            Some(name) => self
                .links
                .values()
                .find(|l| l.name == name)
                .map(|l| l.ifindex)
                .ok_or_else(|| Error::NoSuchDevice { device: name.into() }),
            None => self.links.values().find(|l| l.kind == kind).map(|l| l.ifindex).ok_or_else(|| Error::NoSuchDevice {
                device: match kind {
                    DeviceKind::Wifi => "(no Wi-Fi device)".into(),
                    DeviceKind::Ethernet => "(no Ethernet device)".into(),
                },
            }),
        }
    }

    async fn command(&mut self, cmd: Command, tx: oneshot::Sender<Reply>) {
        log::debug!("command {cmd:?}");
        let r = match cmd {
            Command::Scan { device } => match self.find_link(device.as_deref(), DeviceKind::Wifi) {
                Ok(ifindex) => {
                    return self.scan(ifindex, Some(Waiter { tx, ok: json!({}) }), &[]).await;
                }
                Err(e) => Err(e),
            },
            Command::Connect { ssid, passphrase, hidden, device } => {
                return self.connect(ssid, passphrase, hidden, device, tx).await;
            }
            Command::Activate { profile, device } => {
                let implicit = Stored::default_wired();
                let Some(p) = self.store.get(&profile).cloned().or_else(|| (profile == implicit.id).then_some(implicit)) else {
                    let _ = tx.send(Err(Error::NoSuchProfile { profile }));
                    return;
                };
                match self.find_link(device.as_deref().or(p.interface.as_deref()), p.kind) {
                    Ok(ifindex) => {
                        self.failures.remove(&p.id);
                        if let Some(l) = self.links.get_mut(&ifindex) {
                            l.autoconnect = true;
                        }
                        return self.activate(ifindex, p, None, true, Some(Waiter { tx, ok: json!({}) })).await;
                    }
                    Err(e) => Err(e),
                }
            }
            Command::Disconnect { device } => match self.find_link(Some(&device), DeviceKind::Wifi) {
                Ok(ifindex) => {
                    self.teardown(ifindex, Err(Error::ConnectionFailed { reason: "disconnected by request".into() })).await;
                    let l = self.links.get_mut(&ifindex).unwrap();
                    l.autoconnect = false;
                    l.retry_at = None;
                    if l.state != DeviceState::Unavailable {
                        self.set_state(ifindex, DeviceState::Disconnected, None);
                    }
                    self.dirty = true;
                    Ok(json!({}))
                }
                Err(e) => Err(e),
            },
            Command::SaveProfile { profile, passphrase } => {
                let r = self.store.save(&profile, passphrase);
                self.dirty = true;
                r.map(|()| json!({}))
            }
            Command::DeleteProfile { id } => {
                let active: Vec<u32> = self
                    .links
                    .values()
                    .filter(|l| l.act.as_ref().is_some_and(|a| a.profile.id == id))
                    .map(|l| l.ifindex)
                    .collect();
                for ifindex in active {
                    self.teardown(ifindex, Err(Error::NoSuchProfile { profile: id.clone() })).await;
                    self.set_state(ifindex, DeviceState::Disconnected, None);
                }
                self.dirty = true;
                self.store.delete(&id).map(|()| json!({}))
            }
            Command::SetWifiEnabled { enabled } => rfkill::set_wifi_blocked(!enabled)
                .map(|()| json!({}))
                .map_err(|e| Error::NotSupported { reason: format!("rfkill: {e}") }),
        };
        let _ = tx.send(r);
    }

    async fn connect(&mut self, ssid: String, passphrase: Option<String>, hidden: bool, device: Option<String>, tx: oneshot::Sender<Reply>) {
        let ifindex = match self.find_link(device.as_deref(), DeviceKind::Wifi) {
            Ok(i) => i,
            Err(e) => return drop(tx.send(Err(e))),
        };
        if let Some(p) = &passphrase
            && let Err(e) = crate::profiles::validate_passphrase(p) {
                return drop(tx.send(Err(e)));
            }
        let seen = self.best_bss(ifindex, &ssid).map(|b| ie::security(b.capability, &b.ies));
        let existing = self.store.find_wifi(&ssid).cloned();
        let is_new = existing.is_none();
        let mut profile = existing.unwrap_or_else(|| {
            let mut id = ssid.clone();
            let mut n = 2;
            while self.store.get(&id).is_some() {
                id = format!("{ssid} {n}");
                n += 1;
            }
            Stored {
                id,
                kind: DeviceKind::Wifi,
                ssid: Some(ssid.clone()),
                security: seen,
                passphrase: None,
                hidden,
                autoconnect: true,
                priority: 0,
                interface: None,
                secret: None,
                ipv4: Default::default(),
            }
        });
        profile.hidden |= hidden;
        if passphrase.is_some() {
            profile.passphrase = passphrase.clone();
        }
        if seen.is_some() {
            profile.security = seen;
        }
        if profile.security.is_some_and(|s| s.needs_passphrase()) && profile.passphrase.is_none() {
            return drop(tx.send(Err(Error::SecretRequired { ssid })));
        }
        // Save a new network, or a changed passphrase, only once it works.
        let save = (is_new || passphrase.is_some()).then_some(passphrase);
        self.failures.remove(&profile.id);
        if let Some(l) = self.links.get_mut(&ifindex) {
            l.autoconnect = true;
        }
        let id = profile.id.clone();
        self.activate(ifindex, profile, save, true, Some(Waiter { tx, ok: json!({ "profile": id }) })).await;
    }

    // ----- activation -----

    async fn activate(&mut self, ifindex: u32, profile: Stored, save: Option<Option<String>>, explicit: bool, waiter: Option<Waiter>) {
        self.teardown(ifindex, Err(Error::ConnectionFailed { reason: "replaced by a new connection".into() })).await;
        let Some(link) = self.links.get_mut(&ifindex) else { return };
        if link.state == DeviceState::Unavailable {
            let reason = link.reason.clone().unwrap_or_else(|| "device unavailable".into());
            if let Some(w) = waiter {
                let _ = w.tx.send(Err(Error::ConnectionFailed { reason }));
            }
            return;
        }
        log::info!("{}: activating {}", link.name, profile.id);
        self.generation += 1;
        let ssid_raw = profile.ssid.clone().unwrap_or_default().into_bytes();
        link.retry_at = None;
        link.act = Some(Activation {
            profile,
            save_on_success: save,
            generation: self.generation,
            phase: Phase::Scanning,
            deadline: None,
            started: Instant::now(),
            marks: vec![],
            explicit,
            waiters: waiter.into_iter().collect(),
            tasks: vec![],
            dhcp: None,
            ssid_raw,
            bss: None,
            rsn: None,
            offload: false,
            ptk_installed: false,
            signal_dbm: None,
            lease: None,
            applied: vec![],
            gateway: None,
            dns: vec![],
            domains: vec![],
            dns_pushed: false,
        });
        match link.kind {
            DeviceKind::Ethernet => self.start_ip(ifindex).await,
            DeviceKind::Wifi => {
                let act = link.act.as_ref().unwrap();
                let (id, ssid) = (act.profile.id.clone(), act.profile.ssid.clone().unwrap_or_default());
                if self.best_bss(ifindex, &ssid).is_some() {
                    self.associate(ifindex).await;
                } else {
                    // Not in the cached results: scan where it was last seen
                    // first, and probe for it if hidden.
                    let freqs = self.store.cache(&id).map(|c| c.freqs.clone()).unwrap_or_default();
                    self.set_phase(ifindex, Phase::Scanning, Some(SCAN_TIMEOUT));
                    self.scan(ifindex, None, &freqs).await;
                }
            }
        }
    }

    /// The strongest supported BSS for an SSID.
    fn best_bss(&self, ifindex: u32, ssid: &str) -> Option<&Bss> {
        let w = self.links.get(&ifindex)?.wifi.as_ref()?;
        w.bss
            .iter()
            .filter(|b| ie::ssid(&b.ies).map(ie::ssid_display).as_deref() == Some(ssid))
            .max_by_key(|b| (self.can_connect(ifindex, ie::security(b.capability, &b.ies)), b.signal_mbm))
    }

    async fn associate(&mut self, ifindex: u32) {
        let Some(link) = self.links.get(&ifindex) else { return };
        let Some(act) = link.act.as_ref() else { return };
        let ssid = act.profile.ssid.clone().unwrap_or_default();
        let Some(bss) = self.best_bss(ifindex, &ssid).cloned() else {
            return self.fail(ifindex, Error::NetworkNotFound { ssid }).await;
        };
        let (spa, generation) = (link.mac, act.generation);
        let ssid_raw = ie::ssid(&bss.ies).map(<[u8]>::to_vec).unwrap_or_else(|| act.ssid_raw.clone());
        let security = ie::security(bss.capability, &bss.ies);
        let passphrase = act.profile.passphrase.clone();
        let sae_offload = link.wifi.as_ref().is_some_and(|w| w.sae_offload);
        // SAE takes the passphrase itself; a raw 64-digit PSK cannot be used.
        let sae_ok = passphrase.as_deref().is_some_and(|p| !(p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit())));
        let mut rsn = None;
        let mut task = None;
        let mut sae_password = None;
        let use_sae = matches!(security, Security::Wpa3Personal | Security::Wpa2Wpa3Personal)
            && sae_offload
            && sae_ok
            && ie::rsn_for_sae(&bss.ies).is_some();
        match security {
            Security::Open => {}
            _ if use_sae => {
                rsn = ie::rsn_for_sae(&bss.ies);
                sae_password = passphrase.map(String::into_bytes);
            }
            Security::Wpa3Personal => {
                let reason = if passphrase.is_none() {
                    return self.fail(ifindex, Error::SecretRequired { ssid }).await;
                } else if !sae_offload {
                    "this Wi-Fi driver cannot do WPA3 (SAE) yet"
                } else if !sae_ok {
                    "WPA3 needs the passphrase, not a 64-digit PSK"
                } else {
                    "the network's WPA3 settings are not supported"
                };
                return self.fail(ifindex, Error::NotSupported { reason: reason.into() }).await;
            }
            Security::Wpa2Personal | Security::Wpa2Wpa3Personal => {
                let Some(r) = ie::rsn_for_psk(&bss.ies) else {
                    return self.fail(ifindex, Error::NotSupported { reason: "the network requires management frame protection".into() }).await;
                };
                let Some(pmk) = act.profile.passphrase.as_deref().and_then(|p| eapol::pmk(p, &ssid_raw)) else {
                    return self.fail(ifindex, Error::SecretRequired { ssid }).await;
                };
                // Open the EAPOL socket before associating so message 1 cannot be missed.
                let sock = match wifi::open_pae(ifindex) {
                    Ok(s) => s,
                    Err(e) => return self.fail(ifindex, Error::ConnectionFailed { reason: format!("EAPOL socket: {e}") }).await,
                };
                let sup = eapol::Supplicant::new(pmk, spa, bss.bssid, r.ie.clone(), ie::rsn_info(&bss.ies), r.group);
                let tx = self.tx.clone();
                task = Some(tokio::spawn(wifi::run_supplicant(sock, sup, move |event| {
                    let _ = tx.send(Input::Supplicant { ifindex, generation, event });
                })));
                rsn = Some(r);
            }
            other => {
                return self.fail(ifindex, Error::NotSupported { reason: format!("{other:?} networks are not supported yet") }).await;
            }
        }
        let freq = bss.freq;
        let bssid = bss.bssid;
        {
            let act = self.links.get_mut(&ifindex).unwrap().act.as_mut().unwrap();
            act.tasks.extend(task);
            act.ssid_raw = ssid_raw.clone();
            act.bss = Some(bss);
            act.rsn = rsn.clone();
            act.offload = sae_password.is_some();
        }
        let timeout = if sae_password.is_some() { OFFLOAD_ASSOC_TIMEOUT } else { ASSOC_TIMEOUT };
        self.set_phase(ifindex, Phase::Associating, Some(timeout));
        let Some(nl) = self.nl.as_mut() else { return };
        let req = nl80211::Connect { ssid: &ssid_raw, bssid, freq, rsn: rsn.as_ref(), sae_password: sae_password.as_deref() };
        let how = if sae_password.is_some() { "WPA3" } else if rsn.is_some() { "WPA2" } else { "open" };
        log::info!("associating with {} on {freq} MHz ({how})", fmt_mac(&bssid));
        if let Err(e) = nl.connect(ifindex, &req).await {
            self.fail(ifindex, Error::ConnectionFailed { reason: format!("connect: {e}") }).await;
        }
    }

    /// Starts (or restarts) the DHCP client for a link's activation,
    /// seeded with what was last learned on this network.
    fn spawn_dhcp(&mut self, ifindex: u32) {
        let Some(link) = self.links.get_mut(&ifindex) else { return };
        let Some(act) = link.act.as_mut() else { return };
        let cfg = dhcp::Config {
            ifindex,
            mac: link.mac,
            hostname: self.hostname.clone(),
            known: self.store.cache(&act.profile.id).and_then(|c| c.lease.clone()),
        };
        let (tx, generation) = (self.tx.clone(), act.generation);
        if let Some(old) = act.dhcp.take() {
            old.abort();
        }
        act.dhcp = Some(tokio::spawn(dhcp::run(cfg, move |event| {
            let _ = tx.send(Input::Dhcp { ifindex, generation, event });
        })));
    }

    /// After sleep, nothing timed while asleep can be trusted: DHCP timers
    /// stopped, and the network may have changed. Re-check every link.
    async fn resumed(&mut self) {
        for ifindex in self.links.keys().copied().collect::<Vec<_>>() {
            let Some(link) = self.links.get_mut(&ifindex) else { continue };
            if let Some(w) = link.wifi.as_mut() {
                w.backoff = SCAN_BACKOFF_MIN;
                w.prefer_quick = true;
                if link.act.is_none() {
                    w.next_scan = Some(Instant::now());
                } else if w.next_signal.is_some() {
                    // Give queued link events a chance to arrive after wake.
                    w.next_signal = Some(Instant::now() + Duration::from_secs(1));
                }
            }
            link.retry_at = link.retry_at.map(|_| Instant::now());
            let Some(act) = link.act.as_ref() else { continue };
            if act.dhcp.is_none() || !matches!(act.phase, Phase::Configuring | Phase::Connected) {
                continue;
            }
            let id = act.profile.id.clone();
            let expired = self.store.cache(&id).and_then(|c| c.lease.as_ref()).is_none_or(|l| l.expires <= dhcp::unix_now());
            if expired {
                log::info!("{}: lease expired during sleep", link.name);
                self.dhcp_event(ifindex, dhcp::Event::Lost).await;
            }
            // The rejoin confirms the address in milliseconds when the
            // network is the same, and replaces it when it is not.
            self.spawn_dhcp(ifindex);
        }
    }

    async fn start_ip(&mut self, ifindex: u32) {
        let Some(link) = self.links.get_mut(&ifindex) else { return };
        let Some(act) = link.act.as_mut() else { return };
        let metric = if link.kind == DeviceKind::Wifi { METRIC_WIFI } else { METRIC_ETHERNET };
        match act.profile.ipv4.method {
            Ipv4Method::Dhcp => {
                self.spawn_dhcp(ifindex);
                self.set_phase(ifindex, Phase::Configuring, Some(DHCP_TIMEOUT));
            }
            Ipv4Method::Static => {
                let addrs = act.profile.static_addresses();
                let gateway = act.profile.ipv4.gateway.as_deref().and_then(|g| g.parse().ok());
                let dns = act.profile.ipv4.dns.iter().filter_map(|d| d.parse().ok()).collect();
                let domains = act.profile.ipv4.domains.clone();
                self.set_phase(ifindex, Phase::Configuring, Some(DHCP_TIMEOUT));
                if let Err(e) = self.apply_ip(ifindex, &addrs, None, gateway, dns, domains, metric).await {
                    return self.fail(ifindex, e).await;
                }
                self.connected(ifindex);
            }
            Ipv4Method::Disabled => self.connected(ifindex),
        }
    }

    /// Makes the kernel and resolved match the given configuration.
    #[allow(clippy::too_many_arguments)]
    async fn apply_ip(
        &mut self,
        ifindex: u32,
        addrs: &[(Ipv4Addr, u8)],
        lifetime: Option<u32>,
        gateway: Option<Ipv4Addr>,
        dns: Vec<Ipv4Addr>,
        domains: Vec<String>,
        metric: u32,
    ) -> Result<(), Error> {
        let Some(act) = self.links.get_mut(&ifindex).and_then(|l| l.act.as_mut()) else { return Ok(()) };
        let stale: Vec<_> = act.applied.iter().filter(|a| !addrs.contains(a)).copied().collect();
        let dns_changed = !act.dns_pushed || act.dns != dns || act.domains != domains;
        act.applied = addrs.to_vec();
        act.gateway = gateway;
        act.dns = dns.clone();
        act.domains = domains.clone();
        act.dns_pushed = true;
        for (a, p) in stale {
            let _ = self.rtnl.del_addr(ifindex, a, p).await;
        }
        for &(addr, prefix) in addrs {
            let c = AddrConfig { ifindex, addr, prefix, lifetime, metric };
            self.rtnl.add_addr(&c).await.map_err(|e| Error::ConnectionFailed { reason: format!("adding {addr}/{prefix}: {e}") })?;
        }
        if let Some(gw) = gateway {
            let onlink = !addrs.iter().any(|&(a, p)| same_subnet(a, gw, p));
            let proto = if lifetime.is_some() { rtnl::RTPROT_DHCP } else { rtnl::RTPROT_STATIC };
            self.rtnl
                .add_default_route(ifindex, gw, metric, proto, onlink)
                .await
                .map_err(|e| Error::ConnectionFailed { reason: format!("default route via {gw}: {e}") })?;
        }
        if dns_changed {
            tokio::spawn(async move {
                if let Err(e) = resolved::set_link(ifindex, &dns, &domains).await {
                    log::warn!("systemd-resolved: {e}");
                }
            });
        }
        Ok(())
    }

    fn connected(&mut self, ifindex: u32) {
        let Some(link) = self.links.get_mut(&ifindex) else { return };
        let Some(act) = link.act.as_mut() else { return };
        if act.phase == Phase::Connected {
            return;
        }
        let waiters = std::mem::take(&mut act.waiters);
        let id = act.profile.id.clone();
        if let Some(pass) = act.save_on_success.take()
            && let Err(e) = self.store.save(&act.profile.public(), pass.or_else(|| act.profile.passphrase.clone())) {
                log::warn!("saving profile {id}: {e}");
            }
        if let Some(w) = link.wifi.as_mut() {
            w.backoff = SCAN_BACKOFF_MIN;
            w.next_scan = None;
            w.next_signal = Some(Instant::now() + SIGNAL_POLL);
        }
        let mut phases = Vec::new();
        for (i, (phase, at)) in act.marks.iter().enumerate() {
            let end = act.marks.get(i + 1).map(|m| m.1).unwrap_or_else(Instant::now);
            phases.push(format!("{} {}", format!("{phase:?}").to_lowercase(), (end - *at).as_millis()));
        }
        log::info!("{}: connected to {id} in {} ms ({})", link.name, act.started.elapsed().as_millis(), phases.join(", "));
        if let Some(freq) = act.bss.as_ref().map(|b| b.freq) {
            self.store.update_cache(&id, |c| {
                c.freqs.retain(|&f| f != freq);
                c.freqs.insert(0, freq);
                c.freqs.truncate(3);
            });
        }
        self.failures.remove(&id);
        self.set_phase(ifindex, Phase::Connected, None);
        reply_all(waiters, &Ok(()));
    }

    /// Ends the activation on a link, undoing what it configured. Waiting
    /// callers get `result`.
    async fn teardown(&mut self, ifindex: u32, result: Result<(), Error>) {
        let Some(link) = self.links.get_mut(&ifindex) else { return };
        let Some(act) = link.act.take() else { return };
        log::debug!("{}: tearing down {}", link.name, act.profile.id);
        for t in act.tasks.iter().chain(&act.dhcp) {
            t.abort();
        }
        let kind = link.kind;
        self.dirty = true;
        reply_all(act.waiters, &result);
        for (a, p) in &act.applied {
            let _ = self.rtnl.del_addr(ifindex, *a, *p).await;
        }
        if act.dns_pushed {
            tokio::spawn(async move {
                if let Err(e) = resolved::revert_link(ifindex).await {
                    log::debug!("systemd-resolved revert: {e}");
                }
            });
        }
        if kind == DeviceKind::Wifi && act.phase != Phase::Scanning
            && let Some(nl) = self.nl.as_mut()
                && nl.disconnect(ifindex).await.unwrap_or(false)
                    && let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) {
                        w.own_disconnects += 1;
                    }
        if let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) {
            w.next_signal = None;
        }
    }

    async fn fail(&mut self, ifindex: u32, err: Error) {
        let Some(link) = self.links.get(&ifindex) else { return };
        let Some(act) = link.act.as_ref() else { return };
        let id = act.profile.id.clone();
        let explicit = act.explicit;
        log::warn!("{}: activating {id} failed: {err}", link.name);
        let f = self.failures.entry(id).or_insert((0, None));
        f.0 += 1;
        if f.0 >= RETRIES_BEFORE_BLOCK || explicit {
            // A failed explicit attempt is not retried behind the user's back.
            f.1 = Some(Instant::now() + BLOCK_TIME);
        }
        let reason = err.to_string();
        self.teardown(ifindex, Err(err)).await;
        self.set_state(ifindex, DeviceState::Failed, Some(reason));
        let Some(link) = self.links.get_mut(&ifindex) else { return };
        match link.wifi.as_mut() {
            Some(w) => w.next_scan = Some(Instant::now() + w.backoff),
            None => link.retry_at = Some(Instant::now() + SCAN_BACKOFF_MIN * 3),
        }
    }

    // ----- Wi-Fi -----

    /// Scans now, or joins a scan already running. `waiter` gets the result.
    /// A non-empty `freqs` scans only those channels: a quick scan, which
    /// takes tens of milliseconds where a full one takes seconds.
    async fn scan(&mut self, ifindex: u32, waiter: Option<Waiter>, freqs: &[u32]) {
        if !self.wifi_enabled {
            if let Some(w) = waiter {
                let _ = w.tx.send(Err(Error::NotSupported { reason: "Wi-Fi is disabled".into() }));
            }
            return;
        }
        let hidden: Vec<Vec<u8>> = {
            let mut h: Vec<Vec<u8>> = self
                .store
                .list()
                .filter(|p| p.kind == DeviceKind::Wifi && p.hidden)
                .filter_map(|p| p.ssid.clone().map(String::into_bytes))
                .take(3)
                .collect();
            if let Some(act) = self.links.get(&ifindex).and_then(|l| l.act.as_ref()).filter(|a| a.profile.hidden)
                && !h.contains(&act.ssid_raw) {
                    h.insert(0, act.ssid_raw.clone());
                }
            h
        };
        let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) else { return };
        w.scan_waiters.extend(waiter);
        if w.scanning {
            return;
        }
        let Some(nl) = self.nl.as_mut() else { return };
        let refs: Vec<&[u8]> = hidden.iter().map(Vec::as_slice).collect();
        match nl.trigger_scan(ifindex, &refs, freqs).await {
            Ok(()) => {}
            // Someone else's scan is running; its results will do.
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {}
            Err(e) => {
                log::warn!("scan on ifindex {ifindex}: {e}");
                let w = self.links.get_mut(&ifindex).unwrap().wifi.as_mut().unwrap();
                reply_all(std::mem::take(&mut w.scan_waiters), &Err(Error::ConnectionFailed { reason: format!("scan: {e}") }));
                w.next_scan = Some(Instant::now() + w.backoff);
                return;
            }
        }
        let w = self.links.get_mut(&ifindex).unwrap().wifi.as_mut().unwrap();
        w.scanning = true;
        w.quick = !freqs.is_empty();
        if w.quick {
            log::debug!("quick scan on {freqs:?} MHz");
        }
    }

    /// Channels the autoconnect candidates on a link were last joined on.
    fn known_freqs(&self, ifindex: u32) -> Vec<u32> {
        let Some(link) = self.links.get(&ifindex) else { return vec![] };
        let mut freqs: Vec<u32> = self
            .store
            .list()
            .filter(|p| p.kind == DeviceKind::Wifi && p.autoconnect && p.matches_interface(&link.name) && !self.blocked(&p.id))
            .filter_map(|p| self.store.cache(&p.id))
            .flat_map(|c| c.freqs.iter().copied())
            .collect();
        freqs.sort_unstable();
        freqs.dedup();
        freqs
    }

    async fn periodic_scan(&mut self, ifindex: u32) {
        let Some(l) = self.links.get_mut(&ifindex) else { return };
        if l.act.is_some() || l.state == DeviceState::Unavailable || !l.autoconnect {
            return;
        }
        let w = l.wifi.as_mut().unwrap();
        w.next_scan = Some(Instant::now() + w.backoff);
        w.backoff = (w.backoff * 2).min(SCAN_BACKOFF_MAX);
        let quick = std::mem::take(&mut w.prefer_quick);
        let freqs = if quick { self.known_freqs(ifindex) } else { vec![] };
        self.scan(ifindex, None, &freqs).await;
    }

    async fn refresh_scan(&mut self, ifindex: u32) {
        let Some(nl) = self.nl.as_mut() else { return };
        match nl.scan_results(ifindex).await {
            Ok(bss) => {
                if let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) {
                    w.bss = bss;
                    self.dirty = true;
                }
            }
            Err(e) => log::warn!("reading scan results on ifindex {ifindex}: {e}"),
        }
    }

    async fn scan_finished(&mut self, ifindex: u32, ok: bool) {
        if ok {
            self.refresh_scan(ifindex).await;
        }
        let Some(link) = self.links.get_mut(&ifindex) else { return };
        let Some(w) = link.wifi.as_mut() else { return };
        w.scanning = false;
        let quick = std::mem::take(&mut w.quick);
        let r = if ok { Ok(()) } else { Err(Error::Busy) };
        reply_all(std::mem::take(&mut w.scan_waiters), &r);
        match link.act.as_ref().map(|a| (a.phase, a.profile.ssid.clone().unwrap_or_default())) {
            Some((Phase::Scanning, ssid)) => {
                if ok && quick && self.best_bss(ifindex, &ssid).is_none() {
                    log::debug!("{ssid} not on its usual channels; scanning them all");
                    self.scan(ifindex, None, &[]).await;
                } else if ok {
                    self.associate(ifindex).await;
                } else {
                    // Aborted, usually by another scan; try once more.
                    self.scan(ifindex, None, &[]).await;
                }
            }
            None if ok => {
                self.autoconnect_wifi(ifindex).await;
                let idle = self.links.get(&ifindex).is_some_and(|l| l.act.is_none());
                if quick && idle {
                    self.scan(ifindex, None, &[]).await;
                }
            }
            _ => {}
        }
    }

    async fn autoconnect_wifi(&mut self, ifindex: u32) {
        let Some(link) = self.links.get(&ifindex) else { return };
        if link.act.is_some() || !link.autoconnect || link.state == DeviceState::Unavailable {
            return;
        }
        let name = link.name.clone();
        let mut best: Option<(i32, i32, Stored)> = None;
        for p in self.store.list() {
            if p.kind != DeviceKind::Wifi || !p.autoconnect || !p.matches_interface(&name) || self.blocked(&p.id) {
                continue;
            }
            let Some(bss) = self.best_bss(ifindex, p.ssid.as_deref().unwrap_or_default()) else { continue };
            if !self.can_connect(ifindex, ie::security(bss.capability, &bss.ies)) {
                continue;
            }
            let key = (p.priority, bss.signal_mbm);
            if best.as_ref().is_none_or(|b| key > (b.0, b.1)) {
                best = Some((key.0, key.1, p.clone()));
            }
        }
        if let Some((_, _, p)) = best {
            self.activate(ifindex, p, None, false, None).await;
        }
    }

    async fn autoconnect_ethernet(&mut self, ifindex: u32) {
        let Some(link) = self.links.get(&ifindex) else { return };
        if link.act.is_some() || !link.autoconnect || !link.carrier() {
            return;
        }
        let name = link.name.clone();
        let p = self
            .store
            .list()
            .filter(|p| p.kind == DeviceKind::Ethernet && p.autoconnect && p.matches_interface(&name) && !self.blocked(&p.id))
            .max_by_key(|p| p.priority)
            .cloned()
            .unwrap_or_else(Stored::default_wired);
        if self.blocked(&p.id) {
            return;
        }
        self.activate(ifindex, p, None, false, None).await;
    }

    async fn wifi_event(&mut self, e: nl80211::Event) {
        log::debug!("nl80211 {e:?}");
        match e {
            nl80211::Event::NewInterface(i) if i.station => {
                // The rtnetlink event carries flags; fetch it to start managing.
                if let Ok(links) = self.rtnl.links().await
                    && let Some(l) = links.into_iter().find(|l| l.ifindex == i.ifindex) {
                        self.link_changed(l, Some(true)).await;
                    }
            }
            nl80211::Event::NewInterface(_) => {}
            nl80211::Event::DelInterface(ifindex) => self.link_removed(ifindex).await,
            nl80211::Event::ScanStarted(ifindex) => {
                if let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) {
                    w.scanning = true;
                }
            }
            nl80211::Event::ScanDone(ifindex) => self.scan_finished(ifindex, true).await,
            nl80211::Event::ScanAborted(ifindex) => self.scan_finished(ifindex, false).await,
            nl80211::Event::Connect { ifindex, bssid, status } => {
                let Some(link) = self.links.get_mut(&ifindex) else { return };
                let Some(act) = link.act.as_mut() else { return };
                if act.phase != Phase::Associating {
                    return;
                }
                if status != 0 && act.offload {
                    // The driver ran SAE and gave up: almost always the passphrase.
                    let reason = format!("WPA3 authentication failed (status {status}); is the passphrase right?");
                    return self.fail(ifindex, Error::AuthenticationFailed { reason }).await;
                }
                if status != 0 {
                    let reason = if status == u16::MAX { "association timed out".to_string() } else { format!("association rejected (status {status})") };
                    return self.fail(ifindex, Error::ConnectionFailed { reason }).await;
                }
                // cfg80211 can acknowledge a disconnect after a failed join
                // without sending an event. The new association ends any
                // outstanding suppression from the previous one.
                if let Some(w) = link.wifi.as_mut() {
                    w.own_disconnects = 0;
                }
                if let (Some(b), Some(bss)) = (bssid, act.bss.as_mut()) {
                    bss.bssid = b;
                }
                if act.rsn.is_some() {
                    // With offload, the driver reports the port authorized next.
                    self.set_phase(ifindex, Phase::Handshake, Some(HANDSHAKE_TIMEOUT));
                } else {
                    self.start_ip(ifindex).await;
                }
            }
            nl80211::Event::PortAuthorized(ifindex) => {
                let Some(act) = self.links.get(&ifindex).and_then(|l| l.act.as_ref()) else { return };
                if act.offload && act.phase == Phase::Handshake {
                    log::info!("handshake complete (driver)");
                    self.start_ip(ifindex).await;
                }
            }
            nl80211::Event::Roam { ifindex, bssid } => {
                let Some(b) = bssid else { return };
                log::info!("roamed to {}", fmt_mac(&b));
                let found = self.links.get(&ifindex).and_then(|l| l.wifi.as_ref()).and_then(|w| w.bss.iter().find(|x| x.bssid == b).cloned());
                if let Some(act) = self.links.get_mut(&ifindex).and_then(|l| l.act.as_mut()) {
                    act.bss = found.or_else(|| act.bss.clone().map(|mut x| {
                        x.bssid = b;
                        x
                    }));
                    self.dirty = true;
                }
            }
            nl80211::Event::Disconnect { ifindex, reason, by_ap } => {
                let Some(link) = self.links.get_mut(&ifindex) else { return };
                let Some(w) = link.wifi.as_mut() else { return };
                if !by_ap && w.own_disconnects > 0 {
                    w.own_disconnects -= 1;
                    return;
                }
                let Some(phase) = link.act.as_ref().map(|a| a.phase) else { return };
                match phase {
                    Phase::Scanning => {}
                    Phase::Associating => self.fail(ifindex, Error::ConnectionFailed { reason: format!("disconnected (reason {reason})") }).await,
                    Phase::Handshake => {
                        self.fail(ifindex, Error::AuthenticationFailed { reason: "the network rejected the passphrase".into() }).await
                    }
                    Phase::Configuring | Phase::Connected => {
                        let why = if by_ap { format!("disconnected by the access point (reason {reason})") } else { "connection lost".into() };
                        self.wifi_lost(ifindex, why).await;
                    }
                }
            }
        }
    }

    async fn wifi_lost(&mut self, ifindex: u32, why: String) {
        // Marking the phase Scanning makes teardown skip the nl80211 disconnect.
        if let Some(act) = self.links.get_mut(&ifindex).and_then(|l| l.act.as_mut()) {
            act.phase = Phase::Scanning;
        }
        self.teardown(ifindex, Err(Error::ConnectionFailed { reason: why.clone() })).await;
        self.set_state(ifindex, DeviceState::Disconnected, Some(why));
        if let Some(w) = self.links.get_mut(&ifindex).and_then(|l| l.wifi.as_mut()) {
            w.backoff = SCAN_BACKOFF_MIN;
            w.next_scan = Some(Instant::now());
            w.prefer_quick = true;
        }
    }

    async fn supplicant_event(&mut self, ifindex: u32, e: SupplicantEvent) {
        let Some(act) = self.links.get(&ifindex).and_then(|l| l.act.as_ref()) else { return };
        let Some(rsn) = act.rsn.clone() else { return };
        let phase = act.phase;
        let Some(nl) = self.nl.as_mut() else { return };
        match e {
            SupplicantEvent::InstallPtk { aa, tk } => {
                let key = nl80211::Key { ifindex, cipher: rsn.pairwise, idx: 0, data: &tk, seq: None, peer: Some(aa) };
                if let Err(e) = nl.new_key(&key).await {
                    return self.fail(ifindex, Error::ConnectionFailed { reason: format!("installing pairwise key: {e}") }).await;
                }
                if let Some(act) = self.links.get_mut(&ifindex).and_then(|l| l.act.as_mut()) {
                    act.ptk_installed = true;
                    if let Some(b) = act.bss.as_mut() {
                        b.bssid = aa;
                    }
                }
            }
            SupplicantEvent::InstallGtk { idx, key, rsc } => {
                let k = nl80211::Key { ifindex, cipher: rsn.group, idx, data: &key, seq: Some(&rsc), peer: None };
                if let Err(e) = nl.new_key(&k).await {
                    return self.fail(ifindex, Error::ConnectionFailed { reason: format!("installing group key: {e}") }).await;
                }
                let Some(act) = self.links.get(&ifindex).and_then(|l| l.act.as_ref()) else { return };
                if phase == Phase::Handshake && act.ptk_installed {
                    let bssid = act.bss.as_ref().map(|b| b.bssid).unwrap_or_default();
                    if let Err(e) = nl.authorize(ifindex, bssid).await {
                        return self.fail(ifindex, Error::ConnectionFailed { reason: format!("opening the port: {e}") }).await;
                    }
                    log::info!("handshake complete");
                    self.start_ip(ifindex).await;
                }
            }
        }
    }

    async fn dhcp_event(&mut self, ifindex: u32, e: dhcp::Event) {
        let Some(link) = self.links.get(&ifindex) else { return };
        let metric = if link.kind == DeviceKind::Wifi { METRIC_WIFI } else { METRIC_ETHERNET };
        let Some(act) = link.act.as_ref() else { return };
        match e {
            dhcp::Event::Bound(lease) => {
                let p = &act.profile.ipv4;
                let dns = if p.dns.is_empty() { lease.dns.clone() } else { p.dns.iter().filter_map(|d| d.parse().ok()).collect() };
                let domains = if p.domains.is_empty() { lease.domain.clone().into_iter().collect() } else { p.domains.clone() };
                let r = self.apply_ip(ifindex, &[(lease.addr, lease.prefix)], Some(lease.lease_secs), lease.router, dns, domains, metric).await;
                if let Err(e) = r {
                    return self.fail(ifindex, e).await;
                }
                if let Some(act) = self.links.get_mut(&ifindex).and_then(|l| l.act.as_mut()) {
                    act.lease = Some((lease, Instant::now()));
                }
                self.dirty = true;
                self.connected(ifindex);
            }
            dhcp::Event::Lost => {
                let (applied, phase) = (act.applied.clone(), act.phase);
                for (a, p) in applied {
                    let _ = self.rtnl.del_addr(ifindex, a, p).await;
                }
                if let Some(act) = self.links.get_mut(&ifindex).and_then(|l| l.act.as_mut()) {
                    act.applied.clear();
                    act.lease = None;
                }
                // The DHCP task keeps trying. A first connect keeps its
                // deadline; a lost lease waits without one.
                if phase != Phase::Configuring {
                    self.set_phase(ifindex, Phase::Configuring, None);
                }
            }
            dhcp::Event::Learned(saved) => {
                let id = act.profile.id.clone();
                self.store.update_cache(&id, |c| c.lease = Some(saved));
            }
        }
    }

    // ----- state for clients -----

    fn snapshot(&self) -> State {
        let mut devices = Vec::new();
        let mut networks = Vec::new();
        for l in self.links.values() {
            let act = l.act.as_ref();
            let bss = act.and_then(|a| a.bss.as_ref());
            let ipv4 = act.filter(|a| !a.applied.is_empty() || a.phase == Phase::Connected).map(|a| Ipv4 {
                addresses: a.applied.iter().map(|(ad, p)| format!("{ad}/{p}")).collect(),
                gateway: a.gateway.map(|g| g.to_string()),
                dns: a.dns.iter().map(Ipv4Addr::to_string).collect(),
                domains: a.domains.clone(),
                lease_seconds: a.lease.as_ref().map(|(l, at)| u64::from(l.lease_secs).saturating_sub(at.elapsed().as_secs())),
            });
            devices.push(Device {
                name: l.name.clone(),
                ifindex: l.ifindex,
                kind: l.kind,
                mac: fmt_mac(&l.mac),
                state: l.state,
                reason: l.reason.clone(),
                profile: act.map(|a| a.profile.id.clone()),
                ssid: act.and_then(|a| a.profile.ssid.clone()),
                bssid: bss.map(|b| fmt_mac(&b.bssid)),
                frequency: bss.map(|b| b.freq),
                signal: act
                    .and_then(|a| a.signal_dbm)
                    .map(|d| quality(i32::from(d) * 100))
                    .or_else(|| bss.map(|b| quality(b.signal_mbm))),
                security: act.filter(|a| a.bss.is_some()).map(|a| match (&a.rsn, a.offload) {
                    (None, _) => Security::Open,
                    (Some(_), true) => Security::Wpa3Personal,
                    (Some(_), false) => Security::Wpa2Personal,
                }),
                ipv4,
                autoconnect: l.autoconnect,
            });
            let Some(w) = &l.wifi else { continue };
            let mut by_ssid: BTreeMap<String, Network> = BTreeMap::new();
            for b in &w.bss {
                let Some(raw) = ie::ssid(&b.ies).filter(|s| !s.is_empty() && s.iter().any(|&c| c != 0)) else { continue };
                let ssid = ie::ssid_display(raw);
                let security = ie::security(b.capability, &b.ies);
                let connected = l.state == DeviceState::Connected && act.and_then(|a| a.profile.ssid.as_deref()) == Some(ssid.as_str());
                let n = by_ssid.entry(ssid.clone()).or_insert_with(|| Network {
                    device: l.name.clone(),
                    known: self.store.find_wifi(&ssid).is_some(),
                    ssid,
                    security,
                    signal: 0,
                    frequency: b.freq,
                    access_points: 0,
                    connected,
                });
                n.access_points += 1;
                let q = quality(b.signal_mbm);
                if q > n.signal {
                    n.signal = q;
                    n.frequency = b.freq;
                    n.security = security;
                }
            }
            networks.extend(by_ssid.into_values());
        }
        networks.sort_by(|a, b| b.connected.cmp(&a.connected).then(b.signal.cmp(&a.signal)).then(a.ssid.cmp(&b.ssid)));
        State { wifi_enabled: self.wifi_enabled, devices, networks, profiles: self.store.list().map(Stored::public).collect() }
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

fn spawn_reader(
    mut sock: crate::netlink::NlSocket,
    tx: mpsc::UnboundedSender<Input>,
    parse: impl Fn(&crate::netlink::Msg) -> Option<Input> + Send + 'static,
) {
    tokio::spawn(async move {
        loop {
            match sock.recv().await {
                Ok(msgs) => {
                    for m in &msgs {
                        if let Some(i) = parse(m)
                            && tx.send(i).is_err() {
                                return;
                            }
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    log::warn!("netlink event queue overflowed; resyncing");
                    let _ = tx.send(Input::Resync);
                }
                Err(e) => {
                    log::error!("netlink events: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_join_does_not_hide_disconnect_after_retry() {
        // No radio, addresses or DHCP: feed the manager the events from a
        // failed offloaded join, a successful retry and a local suspend.
        let dir = std::env::temp_dir().join(format!("wifid-test-retry-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let store = Store::load(&dir, crate::secrets::Vault::plaintext()).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        let mut m = Manager {
            cfg: Config::default(), rtnl: Rtnl::open().unwrap(), nl: None, store,
            links: BTreeMap::new(), wifi_enabled: true, tx: mpsc::unbounded_channel().0,
            state: watch::channel(Arc::new(State::default())).0, dirty: false, generation: 0,
            hostname: None, failures: HashMap::new(), watchdog: None,
        };
        let ifindex = 42;
        m.links.insert(ifindex, Link {
            ifindex, name: "test0".into(), mac: [0; 6], kind: DeviceKind::Wifi, flags: 0,
            state: DeviceState::Disconnected, reason: None, autoconnect: true, act: None, retry_at: None,
            wifi: Some(WifiLink {
                scanning: false, scan_waiters: vec![], bss: vec![], next_scan: None,
                backoff: SCAN_BACKOFF_MIN, next_signal: None, own_disconnects: 0,
                sae_offload: true, prefer_quick: false, quick: false,
            }),
        });
        for status in [16, 0] {
            let mut profile = Stored::default_wired();
            profile.id = "test".into();
            profile.kind = DeviceKind::Wifi;
            profile.ssid = Some("test".into());
            profile.ipv4.method = Ipv4Method::Disabled;
            m.activate(ifindex, profile, None, false, None).await;
            m.set_phase(ifindex, Phase::Associating, None);
            let act = m.links.get_mut(&ifindex).unwrap().act.as_mut().unwrap();
            act.offload = true;
            act.rsn = Some(Rsn { ie: vec![], group: 0, pairwise: 0, akm: 0, mfp: true });
            m.wifi_event(nl80211::Event::Connect { ifindex, bssid: None, status }).await;
            if status != 0 {
                assert_eq!(m.links[&ifindex].state, DeviceState::Failed);
                // cfg80211 acknowledged teardown without emitting an event.
                m.links.get_mut(&ifindex).unwrap().wifi.as_mut().unwrap().own_disconnects = 1;
            }
        }
        m.wifi_event(nl80211::Event::PortAuthorized(ifindex)).await;
        assert_eq!(m.links[&ifindex].state, DeviceState::Connected);
        m.wifi_event(nl80211::Event::Disconnect { ifindex, reason: 3, by_ap: false }).await;
        m.resumed().await;
        let link = &m.links[&ifindex];
        assert_eq!(link.state, DeviceState::Disconnected);
        assert!(link.wifi.as_ref().unwrap().next_scan.is_some_and(|at| at <= Instant::now()));
    }

    #[test]
    fn command_debug_never_shows_passphrases() {
        let c = Command::Connect { ssid: "nw".into(), passphrase: Some("hunter2hunter2".into()), hidden: false, device: None };
        let shown = format!("{c:?}");
        assert!(!shown.contains("hunter2") && shown.contains("<set>"), "{shown}");
    }

    #[test]
    fn signal_quality_matches_networkmanager_scale() {
        assert_eq!(quality(-5000), 100);
        assert_eq!(quality(-7000), 60);
        assert_eq!(quality(-10000), 0);
        assert_eq!(quality(-12000), 0);
    }

    #[test]
    fn onlink_gateway_detection() {
        let a = Ipv4Addr::new(192, 168, 1, 20);
        assert!(same_subnet(a, Ipv4Addr::new(192, 168, 1, 1), 24));
        assert!(!same_subnet(a, Ipv4Addr::new(192, 168, 2, 1), 24));
        assert!(same_subnet(a, Ipv4Addr::new(10, 0, 0, 1), 0));
    }
}
