// SPDX-License-Identifier: Apache-2.0

//! macOS executable identity resolution (`proc_pidpath` + SHA-256) for OpenShell
//! `BinaryIdentity` reporting on `AcceptNetwork` and `Mediate`.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

use crate::proto::openshell::sandbox::protocol::v1::{
    BinaryIdentity, ExecutableIdentity, ProcessInstance, ResolvedBinaryIdentity, binary_identity,
};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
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

    /// Resolve a live macOS PID into an OpenShell `BinaryIdentity`.
    pub fn resolve_pid(&self, pid: u32) -> BinaryIdentity {
        match self.resolve_pid_inner(pid) {
            Ok(resolved) => BinaryIdentity {
                result: Some(binary_identity::Result::Resolved(resolved)),
            },
            Err(err) => BinaryIdentity {
                result: Some(binary_identity::Result::Failed(err)),
            },
        }
    }

    /// Resolve a known executable path (used as fallback when a loopback socket
    /// peer PID cannot be looked up, e.g. short-lived connection).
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

    fn resolve_pid_inner(&self, pid: u32) -> Result<ResolvedBinaryIdentity, String> {
        let path = pid_executable_path(pid)?;
        let canonical = path.canonicalize().unwrap_or(path);
        let digest = self.hash_file(&canonical)?;
        Ok(ResolvedBinaryIdentity {
            executable: Some(ExecutableIdentity {
                path: canonical.to_string_lossy().into_owned(),
                digest: Some(digest),
            }),
            ancestors: Vec::new(),
            cmdline_paths: Vec::new(),
            process: Some(ProcessInstance {
                pid,
                parent_pid: 0,
                start_time: None,
            }),
        })
    }

    fn hash_file(&self, path: &Path) -> Result<String, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("stat {}: {e}", path.display()))?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let key = (path.to_path_buf(), mtime, meta.len());

        if let Ok(guard) = self.cache.lock() {
            if let Some(hit) = guard.get(&key) {
                return Ok(hit.clone());
            }
        }

        let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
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

#[cfg(target_os = "macos")]
fn pid_executable_path(pid: u32) -> Result<PathBuf, String> {
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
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

#[cfg(not(target_os = "macos"))]
fn pid_executable_path(_pid: u32) -> Result<PathBuf, String> {
    Err("proc_pidpath is only supported on macOS".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_current_process_identity_with_sha256() {
        let resolver = IdentityResolver::new();
        let ident = resolver.resolve_pid(std::process::id());
        match ident.result {
            Some(binary_identity::Result::Resolved(r)) => {
                let exe = r.executable.expect("executable");
                assert!(exe.path.starts_with('/'));
                let digest = exe.digest.expect("digest");
                assert_eq!(digest.len(), 64);
            }
            other => panic!("expected resolved identity, got {other:?}"),
        }
    }
}
