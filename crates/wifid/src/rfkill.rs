//! Wi-Fi radio switches through /dev/rfkill.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use tokio::io::unix::AsyncFd;

const TYPE_WLAN: u8 = 1;
const OP_ADD: u8 = 0;
const OP_DEL: u8 = 1;
const OP_CHANGE: u8 = 2;
const OP_CHANGE_ALL: u8 = 3;

/// Tracks the block state of every Wi-Fi radio.
pub struct Rfkill {
    dev: AsyncFd<File>,
    radios: HashMap<u32, (bool, bool)>,
}

impl Rfkill {
    pub fn open() -> io::Result<Rfkill> {
        let f = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open("/dev/rfkill")?;
        let mut r = Rfkill { dev: crate::packet::async_fd(f)?, radios: HashMap::new() };
        // The kernel replays one ADD event per existing radio on open.
        while r.read_one()?.is_some() {}
        Ok(r)
    }

    /// True unless some Wi-Fi radio is blocked in software or hardware.
    pub fn wifi_enabled(&self) -> bool {
        self.radios.values().all(|&(soft, hard)| !soft && !hard)
    }

    fn read_one(&mut self) -> io::Result<Option<()>> {
        let mut ev = [0u8; 8];
        match self.dev.get_mut().read(&mut ev) {
            Ok(n) if n >= 8 => {
                let idx = u32::from_ne_bytes(ev[0..4].try_into().unwrap());
                let (ty, op, soft, hard) = (ev[4], ev[5], ev[6] != 0, ev[7] != 0);
                if ty == TYPE_WLAN {
                    match op {
                        OP_ADD | OP_CHANGE => drop(self.radios.insert(idx, (soft, hard))),
                        OP_DEL => drop(self.radios.remove(&idx)),
                        _ => {}
                    }
                }
                Ok(Some(()))
            }
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Waits for the next change in radio state.
    pub async fn changed(&mut self) -> io::Result<()> {
        loop {
            let mut guard = self.dev.readable_mut().await?;
            guard.clear_ready();
            drop(guard);
            let mut any = false;
            while self.read_one()?.is_some() {
                any = true;
            }
            if any {
                return Ok(());
            }
        }
    }
}

/// Soft-blocks or unblocks every Wi-Fi radio.
pub fn set_wifi_blocked(blocked: bool) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open("/dev/rfkill")?;
    f.write_all(&[0, 0, 0, 0, TYPE_WLAN, OP_CHANGE_ALL, blocked as u8, 0])
}
