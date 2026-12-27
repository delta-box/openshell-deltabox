# openshell-deltabox

macOS host-native Seatbelt (`sandbox-exec`) compute driver and isolation backend for [OpenShell](https://github.com/ai-openshell/openshell).

Run OpenShell sandboxes directly on Apple Silicon macOS with sub-second startup — no Docker, Podman, or MicroVM required — while keeping OpenShell's gateway, OPA network policy, binary identity verification, OCSF audit logs, SSH/PTY, and SFTP file transfer.

## Install

1. Install [OpenShell](https://github.com/ai-openshell/openshell) on macOS (if not already installed):

```shell
curl -LsSf https://raw.githubusercontent.com/ai-openshell/openshell/main/install.sh | sh
```

2. Install `openshell-deltabox` (includes the matching macOS `openshell-supervisor`):

```shell
brew install delta-box/tap/openshell-deltabox
openshell-deltabox install
```

3. Verify and try a sandbox:

```shell
# Confirm the gateway is using deltabox
openshell gateway info

# Start an interactive macOS Seatbelt sandbox
openshell sandbox create --name demo -- /bin/zsh
```

Inside the sandbox, you can quickly verify isolation:

```shell
ls /Users/$USER/.ssh         # blocked by Seatbelt (Operation not permitted)
curl -i http://example.com   # blocked by OpenShell OPA policy (403 Forbidden)
```

Check status or switch back to your previous driver anytime:

```shell
openshell-deltabox status
openshell-deltabox uninstall
```

## How It Works

`openshell-deltabox install` integrates with the Homebrew-managed OpenShell gateway without modifying OpenShell itself:

1. Registers a per-user `launchd` agent (`~/Library/LaunchAgents/io.github.delta-box.openshell-deltabox.plist`) running `openshell-deltabox serve`.
2. Writes a drop-in config (`gateway.d/50-deltabox.toml`) next to the active OpenShell `gateway.toml` selecting `compute_driver = "deltabox"` and registering the TLS 1.3 `IsolationBackend` socket.
3. Restarts the Homebrew `openshell` gateway service and verifies `openshell gateway info` reports `deltabox`.

> **Note:** OpenShell's gateway uses one compute driver at a time. While `deltabox` is installed, sandboxes run with macOS Seatbelt instead of Docker/Podman/VM. Run `openshell-deltabox uninstall` to restore the default driver (sandbox workspaces under `~/.local/state/openshell-deltabox` are preserved).

## Version Compatibility

Each `openshell-deltabox` release bundles a macOS `openshell-supervisor` built from a matching OpenShell release tag (`v0.1.14` for `v0.1.0`). `openshell-deltabox install` verifies that `openshell-gateway --version` matches the bundled `openshell-supervisor --version` before making changes.

## Build From Source

```shell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

Requires macOS (`/usr/bin/sandbox-exec`), `protoc`, and Rust 2024 edition (`rustc 1.85+`).

## Troubleshooting

- **Driver logs:** `~/.local/state/openshell-deltabox/openshell-deltabox.log`
- **Gateway logs:** `brew services info openshell` and `$(brew --prefix)/var/log/openshell/openshell-gateway.err.log`
- **Per-sandbox supervisor OCSF logs:** `~/.local/state/openshell-deltabox/sandboxes/<id>/control/supervisor.log`

## License

Apache-2.0
