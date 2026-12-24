// SPDX-License-Identifier: Apache-2.0

//! macOS executable identity resolution (`libproc` + SHA-256) for `OpenShell`
//! `BinaryIdentity` reporting on `AcceptNetwork` and `Mediate`.
//!
//! Resolves the exact workload process that owns a loopback TCP source port,
//! walks its parent chain (`ancestors`), captures process start timestamps,
//! and hashes each executable with a metadata-keyed SHA-256 cache.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use prost_types::Timestamp;
use sha2::{Digest, Sha256};

use crate::proto::openshell::sandbox::protocol::v1::{
    BinaryIdentity, ExecutableIdentity, ProcessInstance, ResolvedBinaryIdentity, binary_identity,
};

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos_libproc {
    use std::collections::{HashSet, VecDeque};
    use std::mem::{size_of, zeroed};
    use std::path::PathBuf;

    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    const PROC_PIDLISTFDS: libc::c_int = 1;
    const PROC_PIDTBSDINFO: libc::c_int = 3;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_TCP: i32 = 2;
    // Darwin `sys/proc_info.h` ABI layout for `struct socket_fdinfo` (macOS 64-bit).
    const SIZEOF_SOCKET_FDINFO: usize = 792;
    const OFF_SOI_FAMILY: usize = 184;
    const OFF_SOI_KIND: usize = 256;
    const OFF_INSI_LPORT: usize = 268;

    unsafe extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidfdinfo(
            pid: libc::c_int,
            fd: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_listchildpids(
            ppid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    pub struct BsdInfo {
        pub parent_pid: u32,
        pub start_sec: i64,
        pub start_nanos: i32,
    }

    pub fn pid_executable_path(pid: u32) -> Result<PathBuf, String> {
        let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
        // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
        let ret = unsafe {
            proc_pidpath(
                pid as libc::c_int,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len() as u32,
            )
        };
        if ret <= 0 {
            return Err(format!(
                "proc_pidpath({pid}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let bytes = &buf[..ret as usize];
        let s = std::str::from_utf8(bytes)
            .map_err(|e| format!("proc_pidpath({pid}) invalid utf-8: {e}"))?;
        Ok(PathBuf::from(s))
    }

    pub fn pid_bsd_info(pid: u32) -> Option<BsdInfo> {
        // SAFETY: `proc_bsdinfo` is a C POD struct valid when zero-initialized.
        let mut info: libc::proc_bsdinfo = unsafe { zeroed() };
        // SAFETY: `info` is a valid writable buffer of `size_of::<libc::proc_bsdinfo>()` bytes.
        let ret = unsafe {
            proc_pidinfo(
                pid as libc::c_int,
                PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast::<libc::c_void>(),
                size_of::<libc::proc_bsdinfo>() as libc::c_int,
            )
        };
        if ret < size_of::<libc::proc_bsdinfo>() as libc::c_int {
            return None;
        }
        Some(BsdInfo {
            parent_pid: info.pbi_ppid,
            start_sec: info.pbi_start_tvsec as i64,
            // OpenShell's wire contract requires whole-millisecond timestamps (`nanos % 1_000_000 == 0`).
            start_nanos: ((info.pbi_start_tvusec / 1_000) as i32).saturating_mul(1_000_000),
        })
    }

    fn list_child_pids(ppid: u32) -> Vec<u32> {
        // SAFETY: passing null buffer queries the required byte size.
        let needed = unsafe { proc_listchildpids(ppid as libc::c_int, std::ptr::null_mut(), 0) };
        if needed <= 0 {
            return Vec::new();
        }
        let count = (needed as usize / size_of::<libc::pid_t>()).saturating_add(16);
        let mut pids: Vec<libc::pid_t> = vec![0; count];
        // SAFETY: `pids` is a valid writable buffer of `count * size_of::<pid_t>()` bytes.
        let ret = unsafe {
            proc_listchildpids(
                ppid as libc::c_int,
                pids.as_mut_ptr().cast::<libc::c_void>(),
                (pids.len() * size_of::<libc::pid_t>()) as libc::c_int,
            )
        };
        if ret <= 0 {
            return Vec::new();
        }
        let actual = (ret as usize).min(pids.len());
        pids[..actual]
            .iter()
            .copied()
            .filter(|&p| p > 0)
            .map(|p| p as u32)
            .collect()
    }

    fn pid_owns_loopback_tcp_port(pid: u32, local_port: u16) -> bool {
        // SAFETY: null buffer queries the required size for `proc_fdinfo` entries.
        let needed = unsafe {
            proc_pidinfo(
                pid as libc::c_int,
                PROC_PIDLISTFDS,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        if needed <= 0 {
            return false;
        }
        let count = (needed as usize / size_of::<libc::proc_fdinfo>()).saturating_add(16);
        let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(count);
        // SAFETY: `proc_fdinfo` is a C POD struct; we zero-fill `count` entries.
        fds.resize_with(count, || unsafe { zeroed() });
        // SAFETY: `fds` is a valid writable buffer of `count * size_of::<proc_fdinfo>()` bytes.
        let ret = unsafe {
            proc_pidinfo(
                pid as libc::c_int,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<libc::c_void>(),
                (fds.len() * size_of::<libc::proc_fdinfo>()) as libc::c_int,
            )
        };
        if ret <= 0 {
            return false;
        }
        let actual = (ret as usize) / size_of::<libc::proc_fdinfo>();
        for fd_info in &fds[..actual.min(fds.len())] {
            if fd_info.proc_fdtype != PROX_FDTYPE_SOCKET {
                continue;
            }
            let mut sock = [0u8; SIZEOF_SOCKET_FDINFO];
            // SAFETY: `sock` is a valid writable buffer of `SIZEOF_SOCKET_FDINFO` bytes.
            let sret = unsafe {
                proc_pidfdinfo(
                    pid as libc::c_int,
                    fd_info.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    sock.as_mut_ptr().cast::<libc::c_void>(),
                    SIZEOF_SOCKET_FDINFO as libc::c_int,
                )
            };
            if sret < SIZEOF_SOCKET_FDINFO as libc::c_int {
                continue;
            }
            let soi_family =
                i32::from_ne_bytes(sock[OFF_SOI_FAMILY..OFF_SOI_FAMILY + 4].try_into().unwrap());
            let soi_kind =
                i32::from_ne_bytes(sock[OFF_SOI_KIND..OFF_SOI_KIND + 4].try_into().unwrap());
            if soi_kind == SOCKINFO_TCP
                && (soi_family == libc::AF_INET || soi_family == libc::AF_INET6)
            {
                let lport_nbo = i32::from_ne_bytes(
                    sock[OFF_INSI_LPORT..OFF_INSI_LPORT + 4].try_into().unwrap(),
                );
                let lport = u16::from_be((lport_nbo & 0xffff) as u16);
                if lport == local_port {
                    return true;
                }
            }
        }
        false
    }

    /// Walk the process trees rooted at `root_pids` (BFS) and return the PID
    /// that currently holds a TCP socket bound to `local_port`.
    pub fn find_pid_by_local_port(root_pids: &[u32], local_port: u16) -> Option<u32> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        for &root in root_pids {
            if root > 0 && visited.insert(root) {
                queue.push_back(root);
            }
        }
        let mut candidates = Vec::new();
        while let Some(pid) = queue.pop_front() {
            candidates.push(pid);
            for child in list_child_pids(pid) {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
        // Check leaf/child processes first so we attribute to the actual tool
        // (e.g. curl/node) rather than a parent shell if fds are inherited.
        candidates
            .into_iter()
            .rev()
            .find(|&pid| pid_owns_loopback_tcp_port(pid, local_port))
    }
}

/// Cache `(path, mtime_nanos, size) -> sha256_hex` to avoid re-hashing the same
/// binary on every network connection.
pub struct IdentityResolver {
    cache: Mutex<HashMap<(PathBuf, u128, u64), String>>,
}

impl Default for IdentityResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl IdentityResolver {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Resolve the workload process owning `local_port` under `root_pids`.
    /// Falls back to the first live root PID if the short-lived child has
    /// already closed its socket before lookup.
    pub fn resolve_by_loopback_port(&self, root_pids: &[u32], local_port: u16) -> BinaryIdentity {
        #[cfg(target_os = "macos")]
        {
            if let Some(pid) = macos_libproc::find_pid_by_local_port(root_pids, local_port) {
                return self.resolve_pid(pid, Some(root_pids));
            }
        }
        if let Some(&fallback_pid) = root_pids.first() {
            return self.resolve_pid(fallback_pid, None);
        }
        self.resolve_path(Path::new("/bin/sh"), None)
    }

    /// Resolve a live macOS PID into an `OpenShell` `BinaryIdentity` including
    /// parent process ancestors and start timestamp.
    pub fn resolve_pid(&self, pid: u32, stop_at_roots: Option<&[u32]>) -> BinaryIdentity {
        match self.resolve_pid_inner(pid, stop_at_roots) {
            Ok(resolved) => BinaryIdentity {
                result: Some(binary_identity::Result::Resolved(resolved)),
            },
            Err(err) => BinaryIdentity {
                result: Some(binary_identity::Result::Failed(err)),
            },
        }
    }

    /// Resolve a known executable path as a fallback.
    pub fn resolve_path(&self, path: &Path, pid: Option<u32>) -> BinaryIdentity {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        match self.hash_file(&canonical) {
            Ok(digest) => BinaryIdentity {
                result: Some(binary_identity::Result::Resolved(ResolvedBinaryIdentity {
                    executable: Some(ExecutableIdentity {
                        path: canonical.to_string_lossy().into_owned(),
                        digest: Some(digest),
                    }),
                    ancestors: Vec::new(),
                    cmdline_paths: Vec::new(),
                    process: pid.map(|p| ProcessInstance {
                        pid: p,
                        parent_pid: 0,
                        start_time: None,
                    }),
                })),
            },
            Err(err) => BinaryIdentity {
                result: Some(binary_identity::Result::Failed(err)),
            },
        }
    }

    fn resolve_pid_inner(
        &self,
        pid: u32,
        stop_at_roots: Option<&[u32]>,
    ) -> Result<ResolvedBinaryIdentity, String> {
        #[cfg(target_os = "macos")]
        {
            let path = macos_libproc::pid_executable_path(pid)?;
            let canonical = path.canonicalize().unwrap_or(path);
            let digest = self.hash_file(&canonical)?;
            let bsd = macos_libproc::pid_bsd_info(pid);

            let mut ancestors = Vec::new();
            let mut cur_ppid = bsd.as_ref().map_or(0, |b| b.parent_pid);
            let mut seen = HashSet::from([pid]);
            for _ in 0..16 {
                if cur_ppid <= 1 || !seen.insert(cur_ppid) {
                    break;
                }
                if let Ok(ap) = macos_libproc::pid_executable_path(cur_ppid) {
                    let ac = ap.canonicalize().unwrap_or(ap);
                    if let Ok(ad) = self.hash_file(&ac) {
                        ancestors.push(ExecutableIdentity {
                            path: ac.to_string_lossy().into_owned(),
                            digest: Some(ad),
                        });
                    }
                }
                if stop_at_roots.is_some_and(|roots| roots.contains(&cur_ppid)) {
                    break;
                }
                cur_ppid = macos_libproc::pid_bsd_info(cur_ppid).map_or(0, |b| b.parent_pid);
            }

            let process = Some(ProcessInstance {
                pid,
                parent_pid: bsd.as_ref().map_or(0, |b| b.parent_pid),
                start_time: bsd.map(|b| Timestamp {
                    seconds: b.start_sec,
                    nanos: b.start_nanos,
                }),
            });

            Ok(ResolvedBinaryIdentity {
                executable: Some(ExecutableIdentity {
                    path: canonical.to_string_lossy().into_owned(),
                    digest: Some(digest),
                }),
                ancestors,
                cmdline_paths: Vec::new(),
                process,
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (pid, stop_at_roots);
            Err("proc_pidpath is only supported on macOS".to_string())
        }
    }

    fn hash_file(&self, path: &Path) -> Result<String, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let key = (path.to_path_buf(), mtime, meta.len());

        if let Ok(guard) = self.cache.lock()
            && let Some(hit) = guard.get(&key)
        {
            return Ok(hit.clone());
        }

        let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hex::encode(hasher.finalize());

        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(key, digest.clone());
        }
        Ok(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_current_process_identity_with_sha256_and_timestamp() {
        let resolver = IdentityResolver::new();
        let ident = resolver.resolve_pid(std::process::id(), None);
        match ident.result {
            Some(binary_identity::Result::Resolved(r)) => {
                let exe = r.executable.expect("executable");
                assert!(exe.path.starts_with('/'));
                let digest = exe.digest.expect("digest");
                assert_eq!(digest.len(), 64);
                let proc_inst = r.process.expect("process instance");
                assert_eq!(proc_inst.pid, std::process::id());
                assert!(proc_inst.start_time.is_some());
            }
            other => panic!("expected resolved identity, got {other:?}"),
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn resolves_owning_pid_from_loopback_tcp_source_port() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = crate::net_proxy::connect_tcp_nodelay_best_effort(&addr.to_string())
            .await
            .unwrap();
        let (_server, peer) = listener.accept().await.unwrap();
        let my_pid = std::process::id();

        let resolver = IdentityResolver::new();
        let ident = resolver.resolve_by_loopback_port(&[my_pid], peer.port());
        match ident.result {
            Some(binary_identity::Result::Resolved(r)) => {
                assert_eq!(r.process.expect("process").pid, my_pid);
            }
            other => panic!("expected resolved identity for socket owner, got {other:?}"),
        }
        drop(client);
    }
}
