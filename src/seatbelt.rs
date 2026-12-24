// SPDX-License-Identifier: Apache-2.0

//! macOS Seatbelt (`sandbox-exec`) profile generator for OpenShell policies.
//!
//! Translates OpenShell `SandboxPolicy` (filesystem read_only/read_write,
//! workdir, and network mode) into a deny-by-default Seatbelt profile.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::proto::openshell::sandbox::protocol::v1::{NetworkMode, SandboxPolicy};

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Default host secret patterns denied inside workloads.
const DEFAULT_DENY_PATTERNS: &[&str] = &[
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    ".ssh",
    ".aws",
    ".gnupg",
    ".git-credentials",
    "Library/Keychains",
    "Keychains",
    "id_rsa",
    "id_ed25519",
];

#[derive(Debug, Clone)]
pub struct SeatbeltInput {
    pub workdir: PathBuf,
    pub runtime_dir: PathBuf,
    pub protected_paths: Vec<PathBuf>,
    /// Local loopback capture proxy port allowed when `network == Proxy`.
    pub capture_proxy_port: Option<u16>,
    /// Optional CA bundle file path injected into the workload.
    pub ca_bundle_path: Option<PathBuf>,
}

/// Build a deny-by-default macOS Seatbelt profile from an OpenShell `SandboxPolicy`.
pub fn build_profile(policy: &SandboxPolicy, input: &SeatbeltInput) -> Result<String, String> {
    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process-exec process-fork)".to_string(),
        "(allow process-info* signal (target same-sandbox))".to_string(),
        "(allow system-sched (target self))".to_string(),
        "(allow mach-priv-task-port (target same-sandbox))".to_string(),
        "(allow user-preference-read)".to_string(),
        "(allow ipc-posix-shm ipc-posix-sem ipc-sysv-shm ipc-sysv-sem)".to_string(),
        "(allow distributed-notification-post)".to_string(),
        "(allow iokit-get-properties)".to_string(),
        "(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))"
            .to_string(),
        "(allow mach-lookup (global-name \"com.apple.FontObjectsServer\") (global-name \"com.apple.fonts\") (global-name \"com.apple.logd\") (global-name \"com.apple.lsd.mapdb\") (global-name \"com.apple.system.logger\") (global-name \"com.apple.system.notification_center\") (global-name \"com.apple.system.opendirectoryd.libinfo\") (global-name \"com.apple.system.opendirectoryd.membership\") (global-name \"com.apple.bsd.dirhelper\") (global-name \"com.apple.securityd.xpc\") (global-name \"com.apple.SecurityServer\"))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow file-read* (literal \"/\"))".to_string(),
        "(allow file-read-metadata (vnode-type DIRECTORY))".to_string(),
        "(allow file-read* (literal \"/etc\") (literal \"/tmp\") (literal \"/var\"))".to_string(),
    ];

    // Standard macOS read-only system & toolchain roots.
    for path in [
        "/System",
        "/Library",
        "/usr",
        "/bin",
        "/sbin",
        "/opt/homebrew",
        "/usr/local",
        "/etc",
        "/var/select",
        "/private/etc",
        "/private/var/db",
        "/private/var/select",
        "/dev",
    ] {
        lines.push(format!("(allow file-read* (subpath {}))", quote(path)));
    }

    // Policy read-only paths.
    for raw in &policy.read_only {
        if let Some(resolved) = resolve_policy_path(raw, &input.workdir) {
            lines.push(format!(
                "(allow file-read* (subpath {}))",
                quote_path(&resolved)
            ));
        }
    }

    // Policy read-write paths.
    for raw in &policy.read_write {
        if let Some(resolved) = resolve_policy_path(raw, &input.workdir) {
            lines.push(format!(
                "(allow file-read* file-write* (subpath {}))",
                quote_path(&resolved)
            ));
        }
    }

    // Workdir access (default allowed when include_workdir is true).
    if policy.include_workdir {
        lines.push(format!(
            "(allow file-read* file-write* (subpath {}))",
            quote_path(&input.workdir)
        ));
    }

    // Per-sandbox scratch runtime directory (home, tmp, ca certs).
    lines.push(format!(
        "(allow file-read* file-write* (subpath {}))",
        quote_path(&input.runtime_dir)
    ));
    if let Some(ca_path) = &input.ca_bundle_path {
        lines.push(format!(
            "(allow file-read* (literal {}))",
            quote_path(ca_path)
        ));
    }

    // PTY and standard device nodes.
    lines.push(
        "(allow file-ioctl file-read-data file-write-data (literal \"/dev/null\") (literal \"/dev/tty\"))"
            .into(),
    );
    lines.push(
        "(allow file-read-data file-write-data file-ioctl (regex \"^/dev/ttys[0-9]+$\"))".into(),
    );
    lines.push(
        "(allow file-read-data (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\"))"
            .into(),
    );

    // Deny host secret patterns under workdir.
    for pattern in DEFAULT_DENY_PATTERNS {
        let filter = deny_filter(&input.workdir, pattern);
        lines.push(format!("(deny file-read* file-write* {filter})"));
        lines.push(format!(
            "(deny file-write-create file-write-unlink {filter})"
        ));
    }

    // Protected driver/supervisor state and control sockets.
    let mut anchors = BTreeSet::new();
    for protected in &input.protected_paths {
        let filter = format!("(subpath {})", quote_path(protected));
        lines.push(format!("(deny file-read* file-write* {filter})"));
        lines.push(format!(
            "(deny network* (local unix-socket (subpath {})))",
            quote_path(protected)
        ));
        lines.push(format!(
            "(deny network* (remote unix-socket (subpath {})))",
            quote_path(protected)
        ));
        anchors.extend(protected.ancestors().map(Path::to_path_buf));
    }
    for anchor in anchors {
        lines.push(format!(
            "(deny file-write-unlink (literal {}))",
            quote_path(&anchor)
        ));
    }

    // Network enforcement.
    let mode = NetworkMode::try_from(policy.network).unwrap_or(NetworkMode::Block);
    match mode {
        NetworkMode::Allow => {
            lines.push("(allow network*)".into());
        }
        NetworkMode::Proxy => {
            if let Some(port) = input.capture_proxy_port {
                lines.push(format!(
                    "(allow network-outbound (remote ip \"localhost:{port}\"))"
                ));
            }
        }
        NetworkMode::Block | NetworkMode::Unspecified => {
            // Deny all outbound network by default.
        }
    }

    Ok(lines.join("\n"))
}

fn resolve_policy_path(raw: &str, workdir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = Path::new(trimmed);
    if path == Path::new(".") || trimmed == "/sandbox" {
        return Some(workdir.to_path_buf());
    }
    if let Some(rest) = trimmed.strip_prefix("/sandbox/") {
        return Some(workdir.join(rest));
    }
    if path.is_absolute() {
        Some(path.to_path_buf())
    } else {
        Some(workdir.join(path))
    }
}

fn deny_filter(root: &Path, pattern: &str) -> String {
    if pattern.contains('/') && !pattern.contains('*') && !pattern.contains('?') {
        let path = root.join(pattern.trim_end_matches('/'));
        return format!("(subpath {})", quote_path(&path));
    }
    let mut regex = regex_escape(&root.to_string_lossy());
    regex.push('/');
    if !pattern.trim_end_matches('/').contains('/') {
        regex.push_str("(.*/)?");
    }
    for ch in pattern.chars() {
        match ch {
            '*' => regex.push_str("[^/]*"),
            '?' => regex.push_str("[^/]"),
            _ => regex.push_str(&regex_escape(&ch.to_string())),
        }
    }
    regex.push_str("(/.*)?$");
    format!("(regex {})", quote(&format!("^{regex}")))
}

fn regex_escape(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if matches!(
            ch,
            '.' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn quote_path(path: &Path) -> String {
    quote(&path.to_string_lossy())
}

fn quote(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_mode_allows_only_capture_port_and_denies_protected() {
        let policy = SandboxPolicy {
            version: 1,
            read_only: vec!["/opt/tools".into()],
            read_write: vec!["/sandbox/out".into()],
            include_workdir: true,
            network: NetworkMode::Proxy as i32,
            proxy_addr: None,
            landlock: 0,
            run_as_user: None,
            run_as_group: None,
        };
        let input = SeatbeltInput {
            workdir: PathBuf::from("/tmp/sb-1/workdir"),
            runtime_dir: PathBuf::from("/tmp/sb-1/runtime"),
            protected_paths: vec![PathBuf::from("/tmp/sb-1/control")],
            capture_proxy_port: Some(45678),
            ca_bundle_path: None,
        };
        let profile = build_profile(&policy, &input).unwrap();
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:45678\"))"));
        assert!(!profile.contains("(allow network*)"));
        assert!(profile.contains("(allow file-read* file-write* (subpath \"/tmp/sb-1/workdir\"))"));
        assert!(profile.contains("(deny file-read* file-write* (subpath \"/tmp/sb-1/control\"))"));
    }

    #[test]
    fn block_mode_emits_no_network_allow() {
        let policy = SandboxPolicy {
            version: 1,
            read_only: vec![],
            read_write: vec![],
            include_workdir: true,
            network: NetworkMode::Block as i32,
            proxy_addr: None,
            landlock: 0,
            run_as_user: None,
            run_as_group: None,
        };
        let input = SeatbeltInput {
            workdir: PathBuf::from("/tmp/sb-2/workdir"),
            runtime_dir: PathBuf::from("/tmp/sb-2/runtime"),
            protected_paths: vec![],
            capture_proxy_port: Some(45678),
            ca_bundle_path: None,
        };
        let profile = build_profile(&policy, &input).unwrap();
        assert!(!profile.contains("allow network"));
    }
}
