//! Wi-Fi station support: IE parsing, the WPA2 supplicant, and the EAPOL
//! socket that carries its frames.

pub mod eapol;
pub mod ie;

use crate::log;
use crate::packet::PacketSocket;
use eapol::{Action, Supplicant};

const ETH_P_PAE: u16 = 0x888e;

/// What the supplicant task reports to the manager.
#[derive(Debug)]
pub enum SupplicantEvent {
    InstallPtk { aa: [u8; 6], tk: [u8; 16] },
    InstallGtk { idx: u8, key: Vec<u8>, rsc: [u8; 6] },
}

pub fn open_pae(ifindex: u32) -> std::io::Result<PacketSocket> {
    PacketSocket::open(ifindex, ETH_P_PAE)
}

/// Runs the supplicant on an already-open EAPOL socket until aborted.
/// Frames that fail checks are dropped, as the standard requires; the
/// manager's handshake timeout catches a handshake that never completes.
pub async fn run_supplicant(sock: PacketSocket, mut sup: Supplicant, emit: impl Fn(SupplicantEvent)) {
    loop {
        let (src, frame) = match sock.recv().await {
            Ok(r) => r,
            Err(e) => {
                log::warn!("EAPOL socket: {e}");
                return;
            }
        };
        match sup.handle(src, &frame) {
            Ok(actions) => {
                for a in actions {
                    match a {
                        Action::Send(f) => {
                            if let Err(e) = sock.send(sup.aa(), &f).await {
                                log::warn!("sending EAPOL frame: {e}");
                            }
                        }
                        Action::InstallPtk { tk } => emit(SupplicantEvent::InstallPtk { aa: sup.aa(), tk }),
                        Action::InstallGtk { idx, key, rsc } => emit(SupplicantEvent::InstallGtk { idx, key, rsc }),
                    }
                }
            }
            Err(e) => log::debug!("dropping EAPOL frame: {e}"),
        }
    }
}
