//! Hands per-link DNS to systemd-resolved over D-Bus. It opens a
//! connection per update, which keeps it stateless across resolved
//! restarts; updates happen only when a lease changes.

use crate::dbus::{Body, Bus};
use std::io;
use std::net::Ipv4Addr;

const DEST: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const IFACE: &str = "org.freedesktop.resolve1.Manager";

/// Sets a link's DNS servers and search domains, and makes it eligible for
/// queries outside those domains.
pub async fn set_link(ifindex: u32, dns: &[Ipv4Addr], domains: &[String]) -> io::Result<()> {
    let mut bus = Bus::system().await?;
    let mut b = Body::default();
    b.i32(ifindex as i32).array(8, |b| {
        for d in dns {
            b.struct_start().i32(libc::AF_INET).bytes(&d.octets());
        }
    });
    bus.call(DEST, PATH, IFACE, "SetLinkDNS", "ia(iay)", &b.0).await?;
    let mut b = Body::default();
    b.i32(ifindex as i32).array(8, |b| {
        for d in domains {
            b.struct_start().str(d).bool(false);
        }
    });
    bus.call(DEST, PATH, IFACE, "SetLinkDomains", "ia(sb)", &b.0).await?;
    let mut b = Body::default();
    b.i32(ifindex as i32).bool(true);
    bus.call(DEST, PATH, IFACE, "SetLinkDefaultRoute", "ib", &b.0).await?;
    Ok(())
}

/// Warns when /etc/resolv.conf bypasses resolved, such as a file another
/// network manager wrote: programs that read it would keep its old servers.
pub fn check_resolv_conf() {
    let path = std::path::Path::new("/etc/resolv.conf");
    let target = std::fs::canonicalize(path).unwrap_or_default();
    let text = std::fs::read_to_string(path).unwrap_or_default();
    if !target.starts_with("/run/systemd/resolve") && !text.lines().any(|l| l.trim() == "nameserver 127.0.0.53") {
        crate::log::warn!(
            "/etc/resolv.conf does not point to systemd-resolved, so programs that read it get stale DNS servers; \
             link it to /run/systemd/resolve/stub-resolv.conf"
        );
    }
}

/// Drops everything wifid told resolved about a link.
pub async fn revert_link(ifindex: u32) -> io::Result<()> {
    let mut bus = Bus::system().await?;
    let mut b = Body::default();
    b.i32(ifindex as i32);
    bus.call(DEST, PATH, IFACE, "RevertLink", "i", &b.0).await.map(drop)
}
