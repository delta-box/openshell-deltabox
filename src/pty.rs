// SPDX-License-Identifier: Apache-2.0

//! POSIX PTY allocation, resize, process-group signals, and `setrlimit` helpers.

#![allow(unsafe_code)]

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
        // SAFETY: `master_fd`, `slave_fd`, and `ws` are valid stack pointers;
        // `name` and `termp` are permitted to be null by POSIX `openpty`.
        let ret = unsafe {
            libc::openpty(
                &raw mut master_fd,
                &raw mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                (&raw const ws).cast_mut(),
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openpty` returned 0 so both file descriptors are valid and open.
        unsafe {
            libc::fcntl(master_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            Ok(Self {
                master: OwnedFd::from_raw_fd(master_fd),
                slave: OwnedFd::from_raw_fd(slave_fd),
            })
        }
    }

    pub fn resize_master(master: &File, rows: u16, cols: u16) -> io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `master` is a live PTY master descriptor and `ws` is valid for `TIOCSWINSZ`.
        let ret = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Send a POSIX signal to an entire process group (`-pgid`).
pub fn signal_process_group(pgid: i32, sig: i32) {
    if pgid > 0 {
        // SAFETY: sending a signal to a valid negative process-group ID has no
        // memory-safety preconditions.
        unsafe {
            libc::kill(-pgid, sig);
        }
    }
}

/// Apply an optional memory (`RLIMIT_AS`) limit in a `pre_exec` hook.
pub fn apply_memory_limit(max_memory_bytes: Option<u64>) -> io::Result<()> {
    let Some(bytes) = max_memory_bytes else {
        return Ok(());
    };
    let limit = libc::rlimit {
        rlim_cur: bytes,
        rlim_max: bytes,
    };
    // SAFETY: `limit` is a valid stack `libc::rlimit`.
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &raw const limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
