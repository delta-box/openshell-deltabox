// SPDX-License-Identifier: Apache-2.0

//! POSIX PTY allocation, resize, and process-group signal helpers for macOS.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Allocated POSIX pseudo-terminal pair.
pub struct PtyPair {
    pub master: OwnedFd,
    pub slave: OwnedFd,
}

impl PtyPair {
    pub fn open(rows: u16, cols: u16) -> io::Result<Self> {
        let mut master_fd: RawFd = -1;
        let mut slave_fd: RawFd = -1;
        let ws = libc::winsize {
            ws_row: if rows == 0 { 24 } else { rows },
            ws_col: if cols == 0 { 80 } else { cols },
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let ret = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &ws as *const libc::winsize as *mut libc::winsize,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok(Self {
            master: unsafe { OwnedFd::from_raw_fd(master_fd) },
            slave: unsafe { OwnedFd::from_raw_fd(slave_fd) },
        })
    }

    pub fn resize_master(master: &File, rows: u16, cols: u16) -> io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let ret = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Send a POSIX signal to an entire process group (`-pgid`).
pub fn signal_process_group(pgid: i32, sig: i32) {
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, sig);
        }
    }
}
