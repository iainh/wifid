//! Answers the part of NetworkManager's D-Bus API that desktop apps use to
//! ask whether the machine is online: the State, Connectivity, and Wi-Fi
//! properties on /org/freedesktop/NetworkManager, the state() and
//! CheckConnectivity() methods, and the StateChanged and PropertiesChanged
//! signals. GLib's GNetworkMonitor and Qt's QNetworkInformation read these.
//!
//! Every other call fails with UnknownMethod, so a full NetworkManager
//! client (nmcli, a settings app) sees a NetworkManager it cannot use
//! instead of hanging. Configuring wifid goes through io.wifid.

use crate::dbus::{Body, Bus, Message, METHOD_CALL, Reader, Sender, Value};
use crate::log;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use wifid_proto::{DeviceKind, DeviceState, State};

const NAME: &str = "org.freedesktop.NetworkManager";
const PATH: &str = "/org/freedesktop/NetworkManager";
const PROPS: &str = "org.freedesktop.DBus.Properties";

const INTROSPECTION: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
 <interface name="org.freedesktop.NetworkManager">
  <method name="state"><arg name="state" type="u" direction="out"/></method>
  <method name="CheckConnectivity"><arg name="connectivity" type="u" direction="out"/></method>
  <signal name="StateChanged"><arg name="state" type="u"/></signal>
  <property name="State" type="u" access="read"/>
  <property name="Connectivity" type="u" access="read"/>
  <property name="ConnectivityCheckAvailable" type="b" access="read"/>
  <property name="ConnectivityCheckEnabled" type="b" access="read"/>
  <property name="NetworkingEnabled" type="b" access="read"/>
  <property name="WirelessEnabled" type="b" access="read"/>
  <property name="WirelessHardwareEnabled" type="b" access="read"/>
  <property name="Metered" type="u" access="read"/>
  <property name="PrimaryConnectionType" type="s" access="read"/>
  <property name="Startup" type="b" access="read"/>
  <property name="Version" type="s" access="read"/>
 </interface>
 <interface name="org.freedesktop.DBus.Properties">
  <method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
  <method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method>
  <signal name="PropertiesChanged"><arg type="s"/><arg type="a{sv}"/><arg type="as"/></signal>
 </interface>
 <interface name="org.freedesktop.DBus.Introspectable">
  <method name="Introspect"><arg type="s" direction="out"/></method>
 </interface>
 <interface name="org.freedesktop.DBus.Peer">
  <method name="Ping"/>
 </interface>
</node>"#;

// NMState and NMConnectivityState values.
const DISCONNECTED: u32 = 20;
const CONNECTING: u32 = 40;
const CONNECTED_LOCAL: u32 = 50;
const CONNECTED_GLOBAL: u32 = 70;
const CONNECTIVITY_NONE: u32 = 1;
const CONNECTIVITY_FULL: u32 = 4;

type Props = Vec<(&'static str, Value)>;

/// NetworkManager's properties for a wifid state. Like NetworkManager with
/// its connectivity check off, a default route counts as full connectivity.
fn props(s: &State) -> Props {
    let routed = s.devices.iter().find(|d| d.state == DeviceState::Connected && d.ipv4.as_ref().is_some_and(|i| i.gateway.is_some()));
    let state = if routed.is_some() {
        CONNECTED_GLOBAL
    } else if s.devices.iter().any(|d| d.state == DeviceState::Connected) {
        CONNECTED_LOCAL
    } else if s.devices.iter().any(|d| matches!(d.state, DeviceState::Connecting | DeviceState::Authenticating | DeviceState::Configuring)) {
        CONNECTING
    } else {
        DISCONNECTED
    };
    let primary = match routed.map(|d| d.kind) {
        Some(DeviceKind::Wifi) => "802-11-wireless",
        Some(DeviceKind::Ethernet) => "802-3-ethernet",
        None => "",
    };
    vec![
        ("State", Value::U32(state)),
        ("Connectivity", Value::U32(if routed.is_some() { CONNECTIVITY_FULL } else { CONNECTIVITY_NONE })),
        ("ConnectivityCheckAvailable", Value::Bool(false)),
        ("ConnectivityCheckEnabled", Value::Bool(false)),
        ("NetworkingEnabled", Value::Bool(true)),
        ("WirelessEnabled", Value::Bool(s.wifi_enabled)),
        ("WirelessHardwareEnabled", Value::Bool(true)),
        ("Metered", Value::U32(0)),
        ("PrimaryConnectionType", Value::Str(primary.into())),
        ("Startup", Value::Bool(false)),
        ("Version", Value::Str("1.46.0".into())),
    ]
}

fn get(p: &Props, name: &str) -> Option<Value> {
    p.iter().find(|(k, _)| *k == name).map(|(_, v)| v.clone())
}

fn dict(b: &mut Body, p: &[(&'static str, Value)]) {
    b.array(8, |b| {
        for (k, v) in p {
            b.struct_start().str(k).variant(v);
        }
    });
}

/// Serves the API on the system bus for as long as wifid runs, coming back
/// after the bus restarts. Gives up quietly when another process owns the
/// name or the bus policy does not let wifid take it.
pub async fn serve(state: watch::Receiver<Arc<State>>) {
    loop {
        match run(state.clone()).await {
            Ok(()) => return,
            Err(e) => log::debug!("NetworkManager API: {e}; retrying"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn run(mut state: watch::Receiver<Arc<State>>) -> std::io::Result<()> {
    let mut bus = Bus::system().await?;
    match bus.request_name(NAME).await {
        Ok(true) => {}
        Ok(false) => {
            log::info!("{NAME} is taken; not offering NetworkManager's D-Bus API");
            return Ok(());
        }
        Err(e) => {
            log::info!("not offering NetworkManager's D-Bus API: {e}");
            return Ok(());
        }
    }
    log::info!("answering NetworkManager's online-state queries on D-Bus");
    let (mut tx, mut rx) = bus.split();
    // Reading a message is not cancel-safe, so a task owns the reading half.
    let (msg_tx, mut msgs) = mpsc::channel(16);
    let reader = tokio::spawn(async move {
        while let Ok(m) = rx.recv().await {
            if msg_tx.send(m).await.is_err() {
                break;
            }
        }
    });
    let mut current = props(&state.borrow_and_update());
    let result = loop {
        tokio::select! {
            m = msgs.recv() => match m {
                Some(m) if m.kind == METHOD_CALL => {
                    if let Err(e) = answer(&mut tx, &m, &current).await {
                        break Err(e);
                    }
                }
                Some(_) => {}
                None => break Err(std::io::Error::other("bus connection closed")),
            },
            changed = state.changed() => {
                if changed.is_err() {
                    break Ok(());
                }
                let next = props(&state.borrow_and_update());
                if let Err(e) = announce(&mut tx, &current, &next).await {
                    break Err(e);
                }
                current = next;
            }
        }
    };
    reader.abort();
    result
}

async fn answer(tx: &mut Sender, m: &Message, p: &Props) -> std::io::Result<()> {
    let mut b = Body::default();
    let iface = m.interface.as_deref().unwrap_or_default();
    let member = m.member.as_deref().unwrap_or_default();
    if m.path.as_deref() != Some(PATH) {
        return tx.error(m, "org.freedesktop.DBus.Error.UnknownObject", "wifid offers only /org/freedesktop/NetworkManager").await;
    }
    match (iface, member) {
        (PROPS, "Get") => {
            let mut r = Reader::new(&m.body);
            let (want_iface, name) = (r.str().unwrap_or_default(), r.str().unwrap_or_default());
            match get(p, name).filter(|_| want_iface == NAME) {
                Some(v) => {
                    b.variant(&v);
                    tx.reply(m, "v", &b.0).await
                }
                None => tx.error(m, "org.freedesktop.DBus.Error.InvalidArgs", &format!("no property {want_iface}.{name}")).await,
            }
        }
        (PROPS, "GetAll") => {
            let all = Reader::new(&m.body).str() == Some(NAME);
            dict(&mut b, if all { p } else { &[] });
            tx.reply(m, "a{sv}", &b.0).await
        }
        (PROPS, "Set") => tx.error(m, "org.freedesktop.DBus.Error.PropertyReadOnly", "change settings through io.wifid").await,
        (NAME | "", "state" | "CheckConnectivity") => {
            let key = if member == "state" { "State" } else { "Connectivity" };
            let Some(Value::U32(v)) = get(p, key) else { unreachable!("{key} is always a u32") };
            b.u32(v);
            tx.reply(m, "u", &b.0).await
        }
        ("org.freedesktop.DBus.Introspectable" | "", "Introspect") => {
            b.str(INTROSPECTION);
            tx.reply(m, "s", &b.0).await
        }
        ("org.freedesktop.DBus.Peer" | "", "Ping") => tx.reply(m, "", &[]).await,
        _ => tx.error(m, "org.freedesktop.DBus.Error.UnknownMethod", &format!("wifid does not implement {iface}.{member}")).await,
    }
}

async fn announce(tx: &mut Sender, old: &Props, new: &Props) -> std::io::Result<()> {
    let changed: Props = new.iter().filter(|(k, v)| get(old, k).as_ref() != Some(v)).cloned().collect();
    if changed.is_empty() {
        return Ok(());
    }
    if let Some((_, Value::U32(s))) = changed.iter().find(|(k, _)| *k == "State") {
        let mut b = Body::default();
        b.u32(*s);
        tx.signal(PATH, NAME, "StateChanged", "u", &b.0).await?;
    }
    let mut b = Body::default();
    b.str(NAME);
    dict(&mut b, &changed);
    b.array(4, |_| {});
    tx.signal(PATH, PROPS, "PropertiesChanged", "sa{sv}as", &b.0).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifid_proto::{Device, Ipv4};

    fn device(kind: DeviceKind, state: DeviceState, gateway: Option<&str>) -> Device {
        Device {
            name: "wlan0".into(),
            ifindex: 2,
            kind,
            mac: String::new(),
            state,
            reason: None,
            profile: None,
            ssid: None,
            bssid: None,
            frequency: None,
            signal: None,
            security: None,
            ipv4: Some(Ipv4 { gateway: gateway.map(Into::into), ..Default::default() }),
            autoconnect: true,
        }
    }

    fn summary(devices: Vec<Device>) -> (Option<Value>, Option<Value>, Option<Value>) {
        let p = props(&State { wifi_enabled: true, devices, ..Default::default() });
        (get(&p, "State"), get(&p, "Connectivity"), get(&p, "PrimaryConnectionType"))
    }

    #[test]
    fn online_needs_a_connected_device_with_a_gateway() {
        use DeviceKind::*;
        use DeviceState::*;
        let s = |v: &str| Some(Value::Str(v.into()));
        let u = |v| Some(Value::U32(v));
        assert_eq!(summary(vec![]), (u(DISCONNECTED), u(CONNECTIVITY_NONE), s("")));
        assert_eq!(summary(vec![device(Wifi, Configuring, None)]), (u(CONNECTING), u(CONNECTIVITY_NONE), s("")));
        // Addressed but no default route: local only, like a direct cable.
        assert_eq!(summary(vec![device(Ethernet, Connected, None)]), (u(CONNECTED_LOCAL), u(CONNECTIVITY_NONE), s("")));
        // The routed device names the primary connection, not the first one listed.
        assert_eq!(
            summary(vec![device(Ethernet, Connected, None), device(Wifi, Connected, Some("192.168.4.1"))]),
            (u(CONNECTED_GLOBAL), u(CONNECTIVITY_FULL), s("802-11-wireless"))
        );
        // A gateway left over from a link still configuring does not count.
        assert_eq!(summary(vec![device(Wifi, Configuring, Some("192.168.4.1"))]), (u(CONNECTING), u(CONNECTIVITY_NONE), s("")));
    }

    /// Runs against the real session bus, standing in for the system bus:
    /// reads State through Properties.Get, then changes wifid's state and
    /// expects StateChanged.
    #[tokio::test(flavor = "current_thread")]
    #[ignore]
    async fn serves_state_and_signals_changes() {
        // SAFETY: getuid has no preconditions; the variable is set before
        // any other thread reads the environment.
        let uid = unsafe { libc::getuid() };
        unsafe { std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", format!("unix:path=/run/user/{uid}/bus")) };
        let (state_tx, state_rx) = watch::channel(Arc::new(State::default()));
        let server = tokio::spawn(serve(state_rx));
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut client = Bus::system().await.unwrap();
        let mut b = Body::default();
        b.str(NAME).str("State");
        let reply = client.call(NAME, PATH, PROPS, "Get", "ss", &b.0).await.unwrap();
        // Variant: signature "u", padding, then the value.
        assert_eq!(reply, [1, b'u', 0, 0, DISCONNECTED as u8, 0, 0, 0]);
        let err = client.call(NAME, "/org/freedesktop", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", "", &[]).await.unwrap_err();
        assert!(err.to_string().contains("UnknownObject"), "{err}");

        client.add_match(&format!("type='signal',sender='{NAME}',interface='{NAME}',member='StateChanged'")).await.unwrap();
        let online = State { devices: vec![device(DeviceKind::Wifi, DeviceState::Connected, Some("10.0.0.1"))], ..Default::default() };
        state_tx.send(Arc::new(online)).unwrap();
        let m = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let m = client.recv().await.unwrap();
                if m.is(NAME, "StateChanged") {
                    return m;
                }
            }
        })
        .await
        .expect("StateChanged within 2 s");
        assert_eq!(Reader::new(&m.body).u32(), Some(CONNECTED_GLOBAL));
        server.abort();
    }
}
