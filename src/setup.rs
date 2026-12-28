// SPDX-License-Identifier: Apache-2.0

//! `install` / `uninstall` / `status`: register the driver with a local
//! `OpenShell` gateway (either Homebrew `openshell-gateway` or Desktop
//! `openshelld`) through a `gateway.d` drop-in and a per-user launchd agent.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;

use crate::isolation_backend::BACKEND_NAME;

const LAUNCHD_LABEL: &str = "io.github.delta-box.openshell-deltabox";
const DROP_IN_NAME: &str = "50-deltabox.toml";
/// Default local gateway endpoint and CLI registration name.
const LOCAL_GATEWAY_ENDPOINT: &str = "https://localhost:17670";
const LOCAL_GATEWAY_NAME: &str = "openshell";
const READY_TIMEOUT: Duration = Duration::from_mins(1);

/// Which local `OpenShell` gateway host to integrate with.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum GatewayHostArg {
    /// Auto-detect Homebrew `openshell-gateway` or Desktop `openshelld`.
    #[default]
    Auto,
    /// Official Homebrew `openshell-gateway` service.
    Homebrew,
    /// `OpenShell` Desktop `openshelld` daemon.
    Desktop,
}

/// Per-user file layout shared by `serve` defaults and `install`.
pub struct Layout {
    pub state_dir: PathBuf,
    pub compute_socket: PathBuf,
    pub isolation_socket: PathBuf,
    log_file: PathBuf,
}

impl Layout {
    pub fn for_current_user() -> Result<Self> {
        let state_dir = xdg_state_home()?.join("openshell-deltabox");
        // The compute driver denies the workload access to `<state>/sockets`.
        let sockets = state_dir.join("sockets");
        Ok(Self {
            compute_socket: sockets.join("compute.sock"),
            isolation_socket: sockets.join("isolation.sock"),
            log_file: state_dir.join("openshell-deltabox.log"),
            state_dir,
        })
    }
}

#[derive(Clone, Debug)]
enum HostKind {
    Homebrew { brew: PathBuf },
    Desktop { brew: Option<PathBuf> },
}

/// Discovered local `OpenShell` gateway host (Homebrew `openshell-gateway` or Desktop `openshelld`).
#[derive(Clone, Debug)]
struct GatewayHost {
    kind: HostKind,
    gateway_bin: PathBuf,
    openshell_bin: PathBuf,
    tls_ca: PathBuf,
    drop_in_dir: PathBuf,
}

impl GatewayHost {
    fn discover(target: GatewayHostArg) -> Result<Self> {
        match target {
            GatewayHostArg::Homebrew => Self::discover_homebrew(),
            GatewayHostArg::Desktop => Self::discover_desktop(),
            GatewayHostArg::Auto => Self::discover_homebrew()
                .or_else(|_| Self::discover_desktop())
                .context(
                    "neither Homebrew `openshell-gateway` nor Desktop `openshelld` was found; install OpenShell first:\n  curl -LsSf https://raw.githubusercontent.com/ai-openshell/openshell/main/install.sh | OPENSHELL_VERSION=v0.1.14 sh",
                ),
        }
    }

    fn discover_homebrew() -> Result<Self> {
        let brew = which("brew").context("Homebrew not found")?;
        let prefix = PathBuf::from(capture(Command::new(&brew).arg("--prefix"))?.trim());
        let bin = prefix.join("bin");
        let gateway_bin = bin.join("openshell-gateway");
        if !gateway_bin.is_file() {
            bail!("openshell-gateway not found in {}", bin.display());
        }
        // The formula's service runs the XDG config when present, otherwise the
        // prefix config; the gateway reads `gateway.d` beside that base file.
        let xdg_config = config_home()?.join("openshell/gateway.toml");
        let base = if xdg_config.is_file() {
            xdg_config
        } else {
            prefix.join("var/openshell/gateway.toml")
        };
        let drop_in_dir = base
            .parent()
            .context("gateway config has no parent directory")?
            .join("gateway.d");
        Ok(Self {
            kind: HostKind::Homebrew { brew },
            gateway_bin,
            openshell_bin: bin.join("openshell"),
            tls_ca: prefix.join("var/openshell/tls/ca.crt"),
            drop_in_dir,
        })
    }

    fn discover_desktop() -> Result<Self> {
        let gateway_bin = which("openshelld").context("openshelld not found on PATH")?;
        let openshell_bin = which("openshell").unwrap_or_else(|| PathBuf::from("openshell"));
        let tls_ca = desktop_tls_ca_path()?;
        let drop_in_dir = desktop_drop_in_dir()?;
        Ok(Self {
            kind: HostKind::Desktop {
                brew: which("brew"),
            },
            gateway_bin,
            openshell_bin,
            tls_ca,
            drop_in_dir,
        })
    }

    fn label(&self) -> &'static str {
        match self.kind {
            HostKind::Homebrew { .. } => "homebrew (openshell-gateway)",
            HostKind::Desktop { .. } => "desktop (openshelld)",
        }
    }

    /// Restart the host gateway service when managed; returns `true` if a
    /// managed service was restarted, or `false` if the user runs `openshelld` manually.
    fn restart_gateway(&self) -> Result<bool> {
        match &self.kind {
            HostKind::Homebrew { brew } => {
                run(Command::new(brew).args(["services", "restart", "openshell"]))?;
                Ok(true)
            }
            HostKind::Desktop { brew } => {
                if let Some(brew) = brew
                    && let Ok(list) = capture(Command::new(brew).args(["services", "list"]))
                {
                    for svc in ["openshell-desktop", "openshelld", "openshell"] {
                        if list
                            .lines()
                            .any(|line| line.split_whitespace().next() == Some(svc))
                        {
                            run(Command::new(brew).args(["services", "restart", svc]))?;
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
        }
    }

    fn openshell(&self) -> Command {
        Command::new(&self.openshell_bin)
    }
}

fn desktop_tls_ca_path() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("OPENSHELL_LOCAL_TLS_DIR")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir).join("ca.crt"));
    }
    Ok(xdg_state_home()?.join("openshell/tls/ca.crt"))
}

fn desktop_drop_in_dir() -> Result<PathBuf> {
    Ok(config_home()?.join("openshell/gateway.d"))
}

pub fn install(target: GatewayHostArg) -> Result<()> {
    let host = GatewayHost::discover(target)?;
    let layout = Layout::for_current_user()?;
    let exe = std::env::current_exe().context("resolve openshell-deltabox path")?;
    let supervisor = supervisor_bin();
    warn_if_version_mismatch(&host, &supervisor)?;

    std::fs::create_dir_all(layout.compute_socket.parent().unwrap_or(&layout.state_dir))
        .with_context(|| format!("create {}", layout.state_dir.display()))?;

    let plist = launch_agent_path()?;
    write_file(
        &plist,
        &render_plist(&exe, &supervisor, &host.tls_ca, &layout),
    )?;
    let _ = launchctl(&["bootout", &launchd_target()]);
    launchctl(&["bootstrap", &launchd_domain(), &plist.to_string_lossy()])?;
    wait_for(|| layout.compute_socket.exists() && layout.isolation_socket.exists())
        .with_context(|| format!("driver did not start; see {}", layout.log_file.display()))?;

    write_file(
        &host.drop_in_dir.join(DROP_IN_NAME),
        &render_drop_in(&layout),
    )?;
    let restarted = host.restart_gateway()?;
    if restarted {
        ensure_cli_gateway(&host)?;
        wait_for(|| gateway_uses_deltabox(&host))
            .context("gateway did not activate the deltabox driver; check gateway logs")?;
        println!(
            "openshell-deltabox is installed ({}).\n\nTry it:\n  openshell sandbox create -- /bin/zsh\n\nLogs: {}",
            host.label(),
            layout.log_file.display()
        );
    } else {
        println!(
            "openshell-deltabox is configured for {}.\nRestart `openshelld` to load {}, then run:\n  openshell gateway info\n  openshell sandbox create -- /bin/zsh\n\nLogs: {}",
            host.label(),
            host.drop_in_dir.join(DROP_IN_NAME).display(),
            layout.log_file.display()
        );
    }
    Ok(())
}

pub fn uninstall(target: GatewayHostArg) -> Result<()> {
    let host = GatewayHost::discover(target)?;
    let layout = Layout::for_current_user()?;
    let drop_in = host.drop_in_dir.join(DROP_IN_NAME);
    if drop_in.exists() {
        std::fs::remove_file(&drop_in).with_context(|| format!("remove {}", drop_in.display()))?;
    }
    let _ = host.restart_gateway();
    let _ = launchctl(&["bootout", &launchd_target()]);
    let _ = std::fs::remove_file(&layout.compute_socket);
    let _ = std::fs::remove_file(&layout.isolation_socket);
    let plist = launch_agent_path()?;
    if plist.exists() {
        std::fs::remove_file(&plist).with_context(|| format!("remove {}", plist.display()))?;
    }
    println!(
        "openshell-deltabox is uninstalled; the gateway is back on its default driver.\nSandbox workspaces are kept in {}",
        layout.state_dir.display()
    );
    Ok(())
}

pub fn status(target: GatewayHostArg) -> Result<()> {
    let layout = Layout::for_current_user()?;
    let plist = launch_agent_path()?;
    let agent_loaded = Command::new("/bin/launchctl")
        .args(["print", &launchd_target()])
        .output()
        .is_ok_and(|out| out.status.success());
    let sockets_ready = layout.compute_socket.exists() && layout.isolation_socket.exists();

    println!(
        "LaunchAgent: {} ({})",
        if agent_loaded { "loaded" } else { "not loaded" },
        plist.display()
    );
    println!(
        "Sockets:     {} ({})",
        if sockets_ready { "ready" } else { "missing" },
        layout.state_dir.join("sockets").display()
    );
    match GatewayHost::discover(target) {
        Ok(host) => {
            let drop_in = host.drop_in_dir.join(DROP_IN_NAME);
            println!("Host:        {}", host.label());
            println!(
                "Drop-in:     {} ({})",
                if drop_in.is_file() {
                    "installed"
                } else {
                    "not installed"
                },
                drop_in.display()
            );
            println!(
                "Gateway:     {}",
                if gateway_uses_deltabox(&host) {
                    "active (deltabox)"
                } else {
                    "not using deltabox"
                }
            );
        }
        Err(err) => {
            println!("Gateway:     unavailable ({err})");
        }
    }
    println!("Log file:    {}", layout.log_file.display());
    Ok(())
}

/// `openshell-supervisor` shipped next to this binary, else the one on `PATH`.
pub fn supervisor_bin() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("openshell-supervisor")))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("openshell-supervisor"))
}

/// Verify `openshell-supervisor` is runnable and warn (non-fatal) if its version
/// differs from the detected gateway binary.
fn warn_if_version_mismatch(host: &GatewayHost, supervisor: &Path) -> Result<()> {
    let supervisor_version = version_of(Command::new(supervisor).arg("--version"))
        .with_context(|| format!("run {} --version", supervisor.display()))?;
    if let Ok(gateway_version) = version_of(Command::new(&host.gateway_bin).arg("--version"))
        && gateway_version != supervisor_version
    {
        eprintln!(
            "warning: {} reports version {gateway_version} while openshell-supervisor is {supervisor_version}; continuing anyway",
            host.gateway_bin.display()
        );
    }
    Ok(())
}

fn version_of(cmd: &mut Command) -> Result<String> {
    let out = capture(cmd)?;
    out.split_whitespace()
        .last()
        .map(str::to_string)
        .with_context(|| format!("unexpected version output: {out}"))
}

fn ensure_cli_gateway(host: &GatewayHost) -> Result<()> {
    let listed = capture(host.openshell().args(["gateway", "list"]))?;
    if !listed
        .split_whitespace()
        .any(|word| word == LOCAL_GATEWAY_NAME)
    {
        run(host.openshell().args([
            "gateway",
            "add",
            LOCAL_GATEWAY_ENDPOINT,
            "--local",
            "--name",
            LOCAL_GATEWAY_NAME,
        ]))?;
    }
    run(host
        .openshell()
        .args(["gateway", "select", LOCAL_GATEWAY_NAME]))
}

fn gateway_uses_deltabox(host: &GatewayHost) -> bool {
    host.openshell()
        .args(["gateway", "info"])
        .output()
        .is_ok_and(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).contains("openshell-deltabox")
        })
}

fn render_drop_in(layout: &Layout) -> String {
    format!(
        r#"# Managed by `openshell-deltabox install`; removed by `openshell-deltabox uninstall`.
[openshell]
version = 2

[openshell.gateway]
compute_driver = "{BACKEND_NAME}"

[openshell.drivers.{BACKEND_NAME}]
socket_path = "{compute}"
isolation_backend = "{BACKEND_NAME}"

[[openshell.supervisor.isolation_backends]]
name = "{BACKEND_NAME}"
endpoint = {{ kind = "unix", socket_path = "{isolation}" }}
"#,
        compute = layout.compute_socket.display(),
        isolation = layout.isolation_socket.display(),
    )
}

fn render_plist(exe: &Path, supervisor: &Path, tls_ca: &Path, layout: &Layout) -> String {
    let mut args = String::new();
    for arg in [
        exe.to_string_lossy(),
        "serve".into(),
        "--supervisor-bin".into(),
        supervisor.to_string_lossy(),
        "--gateway-tls-ca".into(),
        tls_ca.to_string_lossy(),
    ] {
        let _ = writeln!(args, "    <string>{}</string>", xml_escape(&arg));
    }
    // launchd starts agents with a minimal PATH; keep the installing shell's so
    // sandboxed commands resolve the same tools as the user's terminal.
    let path = std::env::var("PATH").unwrap_or_default();
    let log = xml_escape(&layout.log_file.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>{path}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
        path = xml_escape(&path),
    )
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn launch_agent_path() -> Result<PathBuf> {
    Ok(home_dir()?.join(format!("Library/LaunchAgents/{LAUNCHD_LABEL}.plist")))
}

fn launchd_domain() -> String {
    #[allow(unsafe_code)]
    // SAFETY: `getuid` is a thread-safe POSIX syscall with no preconditions.
    let uid = unsafe { libc::getuid() };
    format!("gui/{uid}")
}

fn launchd_target() -> String {
    format!("{}/{LAUNCHD_LABEL}", launchd_domain())
}

fn launchctl(args: &[&str]) -> Result<()> {
    run(Command::new("/bin/launchctl").args(args))
}

fn wait_for(mut ready: impl FnMut() -> bool) -> Result<()> {
    let deadline = Instant::now() + READY_TIMEOUT;
    while Instant::now() < deadline {
        if ready() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    bail!("timed out after {}s", READY_TIMEOUT.as_secs())
}

fn write_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    std::fs::write(path, contents).with_context(|| format!("write {}", path.display()))
}

fn run(cmd: &mut Command) -> Result<()> {
    capture(cmd).map(drop)
}

fn capture(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .output()
        .with_context(|| format!("run {}", cmd.get_program().to_string_lossy()))?;
    if !out.status.success() {
        bail!(
            "{} failed: {}",
            cmd.get_program().to_string_lossy(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .chain([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ])
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

fn config_home() -> Result<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map_or_else(|| home_dir().map(|h| h.join(".config")), |p| Ok(p.into()))
}

fn xdg_state_home() -> Result<PathBuf> {
    std::env::var_os("XDG_STATE_HOME").map_or_else(
        || home_dir().map(|h| h.join(".local/state")),
        |p| Ok(p.into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Layout {
        let state_dir = PathBuf::from("/Users/a/.local/state/openshell-deltabox");
        Layout {
            compute_socket: state_dir.join("sockets/compute.sock"),
            isolation_socket: state_dir.join("sockets/isolation.sock"),
            log_file: state_dir.join("openshell-deltabox.log"),
            state_dir,
        }
    }

    #[test]
    fn drop_in_registers_driver_and_isolation_backend() {
        let text = render_drop_in(&layout());
        let doc: toml::Table = text.parse().unwrap();
        assert_eq!(doc["openshell"]["version"].as_integer(), Some(2));
        assert_eq!(
            doc["openshell"]["gateway"]["compute_driver"].as_str(),
            Some("deltabox")
        );
        assert_eq!(
            doc["openshell"]["drivers"]["deltabox"]["socket_path"].as_str(),
            Some("/Users/a/.local/state/openshell-deltabox/sockets/compute.sock")
        );
        let backend = &doc["openshell"]["supervisor"]["isolation_backends"][0];
        assert_eq!(backend["name"].as_str(), Some("deltabox"));
        assert_eq!(
            backend["endpoint"]["socket_path"].as_str(),
            Some("/Users/a/.local/state/openshell-deltabox/sockets/isolation.sock")
        );
    }

    #[test]
    fn plist_runs_serve_with_supervisor_and_gateway_ca() {
        let plist = render_plist(
            Path::new("/opt/homebrew/bin/openshell-deltabox"),
            Path::new("/opt/homebrew/bin/openshell-supervisor"),
            Path::new("/opt/homebrew/var/openshell/tls/ca.crt"),
            &layout(),
        );
        assert!(plist.contains("<string>serve</string>"));
        assert!(plist.contains("<string>/opt/homebrew/bin/openshell-supervisor</string>"));
        assert!(plist.contains("<string>/opt/homebrew/var/openshell/tls/ca.crt</string>"));
        assert!(plist.contains(LAUNCHD_LABEL));
    }

    #[test]
    fn desktop_paths_follow_xdg_conventions() {
        let ca = desktop_tls_ca_path().unwrap();
        assert!(ca.ends_with("ca.crt"));
        let drop_in = desktop_drop_in_dir().unwrap();
        assert!(drop_in.ends_with("openshell/gateway.d"));
    }
}
