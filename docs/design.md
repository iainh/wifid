# wifid design

wifid replaces NetworkManager for the common case: Ethernet with DHCP or a
static address, and WPA2-Personal or open Wi-Fi, on systemd machines. It is
one small daemon with no runtime dependencies besides the kernel and
systemd-resolved. It does not use wpa_supplicant, iwd, or a DHCP client.

## Scope

In scope today:

- Ethernet: carrier detection, DHCPv4 (with INIT-REBOOT, renew, rebind) or
  static IPv4, default route, DNS through systemd-resolved.
- Wi-Fi station: nl80211 scanning (including hidden SSIDs), open and
  WPA2-PSK/CCMP networks (the 4-way and group handshakes are built in),
  autoconnect by priority and signal, roaming notifications, rfkill.
- WPA3-Personal on drivers that run SAE themselves (FullMAC chips such as
  brcmfmac, which advertise `SAE_OFFLOAD`). wifid hands the passphrase to
  the driver with protected management frames required, and waits for
  the driver to report the port authorized. On mixed WPA2/WPA3 networks
  wifid uses WPA3 when the driver supports it, and never falls back to
  WPA2 on its own after a WPA3 failure.
- `wifictl wait-online` and `wifid-wait-online.service` for
  `network-online.target`.
- Profiles stored as TOML, one file per network, readable only by root,
  with passphrases encrypted at rest (see below).
- Fast rejoin of known networks: quick scans of remembered channels and
  macOS-style network recognition for DHCP (see below).
- Suspend and resume through logind (see below).
- NetworkManager's online-state D-Bus API, so desktop apps that ask
  NetworkManager whether the machine is online keep working (see below).
- A Varlink API that both `wifictl` and the future GUI use.

Planned, in rough order: WPA3 on SoftMAC (mac80211) drivers such as
Intel, MediaTek, and Atheros, which needs SAE and PMF key handling in
wifid itself; IPv6 (SLAAC through the kernel plus DHCPv6); 802.1X/EAP-PEAP. Out of scope: VPNs, bridges, bonds, VLANs, modems, and
hotspot mode. Use systemd-networkd or dedicated tools for those.

## How the daemon works

```
 rtnetlink ─┐                 ┌─► DHCP task (per link) ──┐
 nl80211   ─┼─► Manager task ─┼─► supplicant task ───────┼─► back to Manager
 rfkill    ─┤   (owns state)  └─► rtnl / nl80211 calls   │
 IPC cmds  ─┘        │                                   │
                     └─► watch channel ─► GetState / Monitor clients
```

- **One owner.** The manager is a single task that processes one input at
  a time. Kernel events, IPC commands, and reports from per-link tasks all
  arrive on one channel, so device state has no locks and no races.
- **Generations.** Each activation has a generation number. Reports from
  a DHCP or supplicant task that belongs to an older activation are
  dropped, so a slow task cannot corrupt a newer connection.
- **Deadlines.** Every activation phase (scan, associate, handshake, DHCP)
  has a deadline; missing it fails the activation with a specific reason.
  Repeated autoconnect failures block a profile for five minutes, and a
  failed explicit connect is never retried behind the user's back.
- **The kernel holds state that must outlive us.** DHCP addresses carry
  the lease lifetime, so the kernel removes them if wifid dies. On start,
  wifid flushes stale addresses and disconnects stale associations. It
  also resets the dormant link mode iwd and wpa_supplicant leave behind,
  since systemd-resolved ignores links the kernel reports as dormant.
- **Readers never touch the manager.** The manager publishes an immutable
  snapshot after each input. `GetState` and `Monitor` read it directly, so
  a slow GUI cannot stall networking.

## systemd integration

- `make` builds as your user; `sudo make install` copies the binaries,
  units, D-Bus policy, and this document under `PREFIX` (default `/usr`)
  and never runs cargo. Then `systemctl enable --now wifid.service`.
  `Conflicts=` and ordering against NetworkManager, iwd, wpa_supplicant,
  and systemd-networkd make systemd stop them before wifid starts.
- `Type=notify` with `READY=1`, `STATUS=` (shown by `systemctl status`),
  and the watchdog. wifid pings it from the manager loop, so a stalled
  manager gets the service restarted.
- Socket activation: `wifid.socket` owns `/run/wifid/io.wifid`, so clients
  that connect during a restart wait instead of failing.
- DNS goes to systemd-resolved per link over D-Bus (`SetLinkDNS`,
  `SetLinkDomains`, `SetLinkDefaultRoute`, and `RevertLink` on teardown).
- wifid refuses to start while NetworkManager, iwd, wpa_supplicant, or
  systemd-networkd runs, since it would tear down their links. `--force`
  overrides this; the tests use it inside a private network namespace.
- Logs go to stderr with `<N>` priority prefixes, which journald maps to
  priorities. `WIFID_LOG=debug` turns on debug output. `WIFID_NO_SAE=1`
  hides the driver's WPA3 support, so a mixed WPA2/WPA3 network runs
  wifid's own WPA2 handshake (for testing).
- wifid warns at start-up when `/etc/resolv.conf` does not point to
  systemd-resolved, since programs that read it would keep a previous
  network manager's servers. Link it to
  `/run/systemd/resolve/stub-resolv.conf`.
- The unit runs with only `CAP_NET_ADMIN` and `CAP_NET_RAW` and a strict
  sandbox (`systemd-analyze security` exposure 3.1).

## Passphrases are encrypted at rest

wifid holds one random 256-bit key and seals each passphrase with
AES-256-GCM, bound to its profile id, so a profile file reveals nothing
and cannot be moved to another profile. The key is stored only as a
systemd credential, `/var/lib/wifid/secrets.cred`: wifid asks systemd's
credential service (`io.systemd.Credentials`, systemd 257 or later) to
encrypt it on first start and to decrypt it at each start, over Varlink.
systemd binds it to the machine's host key and, where there is one, the
TPM. wifid needs no TPM access and its sandbox is unchanged.

Without the credential service, wifid stores passphrases as root-only
plaintext, as NetworkManager and iwd do, and says so in the log. Existing
plaintext profiles are encrypted the next time wifid starts with the
service available. If the key cannot be decrypted, for example after the
TPM was cleared, the sealed passphrases stay in their files and wifid asks
for each one again.

## Rejoining known networks quickly

wifid remembers, per network, the channels it last joined it on and its
last lease, including the router's hardware address (`cache.toml`).

- **Quick scan.** The first scan after start-up, wake, or losing a
  connection covers only the remembered channels, which takes tens of
  milliseconds where a full scan takes seconds. A full scan follows only
  if no known network is found.
- **Network recognition (DNAv4, RFC 4436), as macOS does.** When the
  cached lease still has time left, wifid sends a unicast ARP to the
  remembered router while asking the DHCP server to confirm the address
  (INIT-REBOOT). If the router answers from the same hardware address, the
  cached lease is used at once; DHCP confirms it, or replaces it if the
  server refuses. If no server answers, the lease is kept until it
  expires, as RFC 2131 allows.
- **Prompt retransmission.** DHCP retries after one second, then backs
  off, rather than waiting the RFC's four seconds after a first packet
  that a just-opened Wi-Fi link often drops.

The log records each connection's time and its phases, for example
`wlan0: connected to home in 640 ms (scanning 60, associating 450,
handshake 5, configuring 125)`.

## Suspend and resume

wifid follows logind's `PrepareForSleep` signal, accepting it only from
`org.freedesktop.login1`. It takes no sleep inhibitor and leaves links
as they are, so a connection the firmware kept across sleep is back at
once. Its timers stop during sleep, so on resume it re-checks instead of
trusting them:

- Scan backoff resets, and the next scan covers the remembered channels
  first.
- Connected Wi-Fi links get a signal check one second after wake. If a
  station query fails, wifid checks the kernel's association list without
  starting a scan. It reconnects if the kernel reports no association.
- A lease that expired while asleep is dropped.
- DHCP restarts on each connected link with network recognition: on the
  same network the address comes back after one ARP round trip; on a
  different network the server refuses it and wifid gets a new one; with
  no server, the unexpired lease is kept.

## NetworkManager compatibility

Desktop apps often ask NetworkManager whether the machine is online
(GLib's `GNetworkMonitor`, Qt's `QNetworkInformation`). wifid takes the
`org.freedesktop.NetworkManager` bus name and answers just that: `State`,
`Connectivity`, `PrimaryConnectionType`, `WirelessEnabled`, and a few
constant properties through `org.freedesktop.DBus.Properties`, the
`state()` and `CheckConnectivity()` methods, and the `StateChanged` and
`PropertiesChanged` signals. A connected device with a default route
counts as full connectivity, as in NetworkManager with its connectivity
check off.

Every other call fails with `UnknownMethod` or `UnknownObject`, so a full
NetworkManager client such as nmcli, or a settings app that calls
`GetManagedObjects`, reports NetworkManager as unusable instead of
hanging. Settings apps talk to wifid through io.wifid instead.
`/usr/share/dbus-1/system.d/wifid.conf` lets root own the name; while
NetworkManager runs, wifid refuses to start, so the two never compete.

## Waiting for the network at boot

`wifid-wait-online.service` runs `wifictl wait-online --timeout 30`
before `network-online.target`. The command follows the Monitor stream
and exits 0 as soon as any device is `connected`, which wifid reports only
once addresses and routes are in place. `--interface DEV` (repeatable)
waits for those devices instead. It exits 1 after the timeout or if wifid
stops; like NetworkManager's equivalent, that delays units ordered after
`network-online.target` but does not fail the boot. Enable it with
`systemctl enable wifid-wait-online.service`; only units that want
`network-online.target` wait on it.

## The client boundary

The GUI is a plain client of the same API that `wifictl` uses. It never
reads profile files, never talks to the kernel, and needs no privileges.

**Transport.** Varlink: a Unix stream socket at `/run/wifid/io.wifid`
carrying JSON messages, each ended by a NUL byte. Varlink was chosen over
D-Bus because a client needs only a socket and a JSON parser, which Zig's
standard library already provides. systemd's own `varlinkctl` can call and
introspect it, for example
`varlinkctl introspect unix:/run/wifid/io.wifid io.wifid`.

**Contract.** [`proto/io.wifid.varlink`](../proto/io.wifid.varlink) is the
source of truth. The Rust types in `wifid-proto` and the Zig types in
[`clients/zig/wifid.zig`](../clients/zig/wifid.zig) mirror it. Clients
ignore unknown fields, so adding a field is never a breaking change;
removing or renaming one is.

**State down, intents up.** The API has two halves:

- `Monitor` (with `"more": true`) streams the complete `State` once
  immediately, then after every change, at most every 100 ms. The GUI
  renders whatever the latest `State` says and keeps no model of its own.
  A full snapshot is a few kilobytes, so diffs aren't worth the
  complexity.
- Commands (`Connect`, `Activate`, `Disconnect`, `Scan`, `SaveProfile`,
  `DeleteProfile`, `SetWifiEnabled`) run on a second connection. They
  return when the outcome is known, such as connected or failed, with
  typed errors. The GUI can await a command for a spinner while the
  monitor stream shows the same progress (`connecting`,
  `authenticating`, `configuring`).

**Secrets.** wifid never returns passphrases; profiles report only
`hasSecret`. When `Connect` needs one, it fails with `SecretRequired`. The
GUI prompts the user and calls `Connect` again with the passphrase. No
secret agent or callback into the GUI is needed.

**Authorization.** Any local user may read state. Commands need root or
membership in `admin_group` from `/etc/wifid/wifid.toml` (default
`wheel`); wifid checks the caller's `SO_PEERCRED` and supplementary
groups on every call. Others get `PermissionDenied`, which the GUI shows
as a read-only view. polkit support can be added later behind the same
error without changing clients.

**Suggested GUI structure (Zig + wstk).**

```
 UI thread (wstk)            network thread
 ───────────────             ──────────────
 render(latest State) ◄────  Monitor loop: parse State, swap pointer, wake UI
 on click ─────────────────► command queue ─► second Client.call(...)
 show error / prompt  ◄────  typed error reply
```

`clients/zig/wifid.zig` is a working starting point. It connects, calls
`GetState` or `Monitor`, and parses the state into typed structs. It
builds with Zig 0.17.1 and has been run against the daemon.

## Files

wifid uses `basic-toml` for settings, profiles, and the network cache.
In double-quoted strings, use `\u00HH` instead of `\xHH` and `\u001B`
instead of `\e`. The parser doesn't support these TOML 1.1 short escapes.

| Path | Contents |
| --- | --- |
| `/etc/wifid/wifid.toml` | daemon settings: `admin_group`, `managed`, `unmanaged`, `send_hostname` |
| `/var/lib/wifid/profiles/*.toml` | one profile per file, mode 0600 |
| `/var/lib/wifid/secrets.cred` | the passphrase key, as a systemd credential |
| `/var/lib/wifid/cache.toml` | per network: last channels and lease |
| `/run/wifid/io.wifid` | the Varlink socket |
| `/usr/share/dbus-1/system.d/wifid.conf` | lets wifid own `org.freedesktop.NetworkManager` |
