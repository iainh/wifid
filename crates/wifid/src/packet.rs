//! AF_PACKET datagram sockets bound to one interface and EtherType.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;

/// Registers an owned descriptor with the tokio reactor.
pub fn async_fd<T: AsRawFd>(inner: T) -> io::Result<AsyncFd<T>> {
    // SAFETY: `inner` owns its descriptor, which therefore stays open and
    // unchanged for as long as the AsyncFd holds it.
    Ok(unsafe { AsyncFd::register(inner) }?)
}

pub struct PacketSocket {
    fd: AsyncFd<OwnedFd>,
    ifindex: u32,
    proto: u16,
}

impl PacketSocket {
    pub fn open(ifindex: u32, proto: u16) -> io::Result<PacketSocket> {
        // SAFETY: plain socket(2) call; the result is checked.
        let fd = unsafe {
            libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, proto.to_be() as i32)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is fresh and owned.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let sa = sockaddr(ifindex, proto, None);
        // SAFETY: sa is a valid sockaddr_ll.
        let r = unsafe { libc::bind(fd.as_raw_fd(), &sa as *const _ as *const libc::sockaddr, size_of_val(&sa) as u32) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PacketSocket { fd: async_fd(fd)?, ifindex, proto })
    }

    /// Attaches a classic BPF program so the kernel drops frames we would
    /// ignore anyway.
    pub fn attach_filter(&self, prog: &[libc::sock_filter]) -> io::Result<()> {
        let fprog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut _ };
        // SAFETY: fprog points at prog, which outlives the call; the kernel copies it.
        let r = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                &fprog as *const _ as *const libc::c_void,
                size_of_val(&fprog) as u32,
            )
        };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Receives one frame payload and its source hardware address.
    pub async fn recv(&self) -> io::Result<([u8; 6], Vec<u8>)> {
        let mut buf = vec![0u8; 2048];
        loop {
            let mut guard = self.fd.readable().await?;
            // SAFETY: zeroed sockaddr_ll is valid; buf is writable for its length.
            let res = guard.try_io(|fd| unsafe {
                let mut sa: libc::sockaddr_ll = std::mem::zeroed();
                let mut len = size_of_val(&sa) as u32;
                let n = libc::recvfrom(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                    0,
                    &mut sa as *mut _ as *mut libc::sockaddr,
                    &mut len,
                );
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok((n as usize, sa)) }
            });
            match res {
                Ok(Ok((n, sa))) => {
                    // Skip frames we sent ourselves.
                    if sa.sll_pkttype == libc::PACKET_OUTGOING {
                        continue;
                    }
                    let mut src = [0u8; 6];
                    src.copy_from_slice(&sa.sll_addr[..6]);
                    buf.truncate(n);
                    return Ok((src, buf));
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn send(&self, dst: [u8; 6], payload: &[u8]) -> io::Result<()> {
        let sa = sockaddr(self.ifindex, self.proto, Some(dst));
        loop {
            let mut guard = self.fd.writable().await?;
            // SAFETY: payload and sa are valid for the sizes passed.
            let res = guard.try_io(|fd| unsafe {
                let n = libc::sendto(
                    fd.as_raw_fd(),
                    payload.as_ptr() as *const _,
                    payload.len(),
                    0,
                    &sa as *const _ as *const libc::sockaddr,
                    size_of_val(&sa) as u32,
                );
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            });
            match res {
                Ok(r) => return r,
                Err(_would_block) => continue,
            }
        }
    }
}

fn sockaddr(ifindex: u32, proto: u16, dst: Option<[u8; 6]>) -> libc::sockaddr_ll {
    // SAFETY: sockaddr_ll is plain old data.
    let mut sa: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sa.sll_family = libc::AF_PACKET as u16;
    sa.sll_protocol = proto.to_be();
    sa.sll_ifindex = ifindex as i32;
    if let Some(d) = dst {
        sa.sll_halen = 6;
        sa.sll_addr[..6].copy_from_slice(&d);
    }
    sa
}
