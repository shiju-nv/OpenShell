// SPDX-License-Identifier: Apache-2.0

//! Network interface helpers.

#![allow(unsafe_code)]

use std::io;

/// Bring up `lo` in the calling process's current network namespace.
pub fn loopback_up() -> io::Result<()> {
    // SAFETY: AF_INET datagram socket used only for `lo` SIOCGIFFLAGS/SIOCSIFFLAGS.
    unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if socket < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut request: libc::ifreq = std::mem::zeroed();
        for (slot, byte) in request.ifr_name.iter_mut().zip(b"lo\0") {
            *slot = libc::c_char::from_ne_bytes([*byte]);
        }
        #[allow(clippy::cast_possible_truncation, trivial_numeric_casts)]
        let mut rc = libc::ioctl(socket, libc::SIOCGIFFLAGS as libc::Ioctl, &raw mut request);
        if rc == 0 {
            #[allow(clippy::cast_possible_truncation)]
            {
                request.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            }
            #[allow(clippy::cast_possible_truncation, trivial_numeric_casts)]
            {
                rc = libc::ioctl(
                    socket,
                    libc::SIOCSIFFLAGS as libc::Ioctl,
                    &raw const request,
                );
            }
        }
        let err = io::Error::last_os_error();
        libc::close(socket);
        if rc != 0 {
            return Err(err);
        }
    }
    Ok(())
}
