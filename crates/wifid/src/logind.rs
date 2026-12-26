//! Follows suspend and resume through logind's PrepareForSleep signal.
//!
//! wifid takes no sleep inhibitor: it leaves links as they are, so a
//! connection the firmware keeps across sleep comes back at once. Its
//! timers run on CLOCK_MONOTONIC, which stops during sleep, so on resume
//! the manager re-checks each link instead of trusting them.

use crate::dbus::{Bus, Reader, SIGNAL};
use crate::log;
use std::time::Duration;

const MATCH: &str = "type='signal',sender='org.freedesktop.login1',path='/org/freedesktop/login1',\
                     interface='org.freedesktop.login1.Manager',member='PrepareForSleep'";

/// Calls `resumed` after each resume, reconnecting to the bus as needed.
pub async fn watch(resumed: impl Fn()) {
    loop {
        if let Err(e) = follow(&resumed).await {
            log::debug!("logind: {e}; retrying");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn follow(resumed: &impl Fn()) -> std::io::Result<()> {
    let mut bus = Bus::system().await?;
    bus.add_match(MATCH).await?;
    loop {
        let m = bus.recv().await?;
        if m.kind == SIGNAL && m.is("org.freedesktop.login1.Manager", "PrepareForSleep") {
            match Reader::new(&m.body).bool() {
                Some(true) => log::info!("system is going to sleep"),
                Some(false) => {
                    log::info!("system resumed");
                    resumed();
                }
                None => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::Body;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    /// Runs against the real session bus: one connection takes logind's
    /// name and emits PrepareForSleep; a spoofed signal from another name
    /// must be ignored.
    #[tokio::test(flavor = "current_thread")]
    #[ignore]
    async fn reacts_to_resume_from_logind_only() {
        // SAFETY: set before any other thread reads the environment.
        let uid = unsafe { libc::getuid() };
        unsafe { std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", format!("unix:path=/run/user/{uid}/bus")) };
        let count = Arc::new(AtomicU32::new(0));
        let c = count.clone();
        let listener = tokio::spawn(async move { follow(&move || { c.fetch_add(1, Ordering::SeqCst); }).await });
        tokio::time::sleep(Duration::from_millis(200)).await;

        let emit = |sleeping: bool| {
            let mut b = Body::default();
            b.bool(sleeping);
            b.0
        };
        let mut spoof = Bus::session().await.unwrap().split().0;
        spoof.signal("/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", "b", &emit(false)).await.unwrap();
        let mut logind = Bus::session().await.unwrap();
        assert!(logind.request_name("org.freedesktop.login1").await.unwrap());
        let mut logind = logind.split().0;
        logind.signal("/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", "b", &emit(true)).await.unwrap();
        logind.signal("/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", "b", &emit(false)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1, "one real resume, the spoof ignored");
        listener.abort();
    }
}
