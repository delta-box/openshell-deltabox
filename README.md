# openshell-deltabox

External macOS host-native compute driver and isolation backend for [OpenShell](https://github.com/ai-openshell/openshell), powered by macOS Seatbelt (`sandbox-exec`).

Runs OpenShell sandboxes directly on macOS without Docker, Podman, or a MicroVM while aligning with OpenShell's official extension contracts:

- **Compute Driver (`openshell.compute.v1.ComputeDriver`)**: served over a private Unix domain socket (`0600`), advertises `openshell.compute.contract`, `openshell.compute.isolation-backend`, `openshell.compute.launch-authentication`, and `memory.limit_supported`, persists sandbox state (`sandbox.json`) across driver restarts, stages per-sandbox directories and supervisor launch files, and spawns `openshell-supervisor` on the host.
- **Isolation Backend (`openshell.sandbox.backend.v1.IsolationBackend` + `openshell.sandbox.protocol.v1.SandboxProtocol`)**: served over TLS 1.3 (ALPN `h2`) on a Unix domain socket with EdDSA Sandbox JWT verification (`openshell-sandbox-session+jwt`), `DiscoverPolicy -> Attach -> Confirm -> StartAgent` admission, `openshell.sandbox.process-events` OCSF process launch/exit streaming, `request_id` idempotent replay caching, `provider_files` atomic staging, in-process `russh-sftp` SFTP v3 server confined to `workdir`, supervisor-disconnect fail-closed freeze (`SIGSTOP` / `SIGCONT` / recovery timeout kill), POSIX PTY and piped `Exec`, `RLIMIT_AS` memory limit enforcement, and loopback HTTP/CONNECT egress capture bridged to `Mediate` (DNS) and `AcceptNetwork` with per-socket macOS `libproc` PID + ancestor chain + SHA-256 binary identity resolution.

## Build & Lint

```shell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

Requires macOS with `/usr/bin/sandbox-exec`, `protoc`, and Rust 2024 edition (`rustc 1.85+`).

## Quickstart (Local OpenShell Gateway)

1. Generate local TLS and JWT signing keys:

```shell
openshell-gateway generate-certs --output-dir /tmp/openshell-deltabox/tls
```

2. Start `openshell-deltabox`:

```shell
./target/release/openshell-deltabox serve \
  --compute-socket /tmp/openshell-deltabox/compute.sock \
  --isolation-socket /tmp/openshell-deltabox/iso.sock \
  --state-dir /tmp/openshell-deltabox/state \
  --supervisor-bin /path/to/openshell-supervisor \
  --gateway-endpoint https://127.0.0.1:18443 \
  --gateway-tls-ca /tmp/openshell-deltabox/tls/ca.crt \
  --gateway-tls-server-name localhost
```

3. Start `openshell-gateway` with `examples/gateway.example.toml`:

```shell
openshell-gateway \
  --config examples/gateway.example.toml \
  --bind-address 127.0.0.1 \
  --port 18443 \
  --tls-cert /tmp/openshell-deltabox/tls/server/tls.crt \
  --tls-key /tmp/openshell-deltabox/tls/server/tls.key \
  --db-url "sqlite:///tmp/openshell-deltabox/state/gateway.db?mode=rwc"
```

4. Connect with `openshell` CLI:

```shell
openshell --gateway-endpoint https://127.0.0.1:18443 --gateway-insecure gateway info
openshell --gateway-endpoint https://127.0.0.1:18443 --gateway-insecure sandbox create --name demo --detach -- /bin/sh -c "echo hello > hello.txt; sleep 60"
openshell --gateway-endpoint https://127.0.0.1:18443 --gateway-insecure sandbox exec demo -- cat hello.txt
openshell --gateway-endpoint https://127.0.0.1:18443 --gateway-insecure sandbox stop demo
openshell --gateway-endpoint https://127.0.0.1:18443 --gateway-insecure sandbox start demo
openshell --gateway-endpoint https://127.0.0.1:18443 --gateway-insecure sandbox delete demo
```

## Architecture & Scope

| Component | Module | Responsibility |
|---|---|---|
| Compute Driver | `src/compute_driver.rs` | UDS gRPC server, capability negotiation, persistence, memory limits, supervisor lifecycle |
| Isolation Backend | `src/isolation_backend.rs` | TLS 1.3 h2 UDS server, JWT auth, admission, `process-events`, idempotency, fail-closed freeze, PTY/stdio |
| In-Process SFTP | `src/sftp.rs` | `russh-sftp` v3 server strictly confined to `workdir` for `RuntimeHelper::Sftp` |
| Seatbelt Policy | `src/seatbelt.rs` | Translates OpenShell `SandboxPolicy` to deny-by-default `sandbox-exec` profiles |
| Network Capture | `src/net_proxy.rs` | Loopback HTTP/CONNECT proxy bridged to `Mediate` DNS & `AcceptNetwork` (`TCP_NODELAY`) |
| Binary Identity | `src/identity.rs` | macOS `libproc` per-socket PID, ancestor chain, start timestamp, and SHA-256 identity resolution |
| Auth & TLS | `src/auth.rs` | EdDSA Sandbox JWT verifier, provisioning evidence digest, ephemeral TLS 1.3 CA |

### Current Limitations (v0.1)

- macOS host-native only (no Linux/Windows driver in this repository).
- `SuspendBoundary` / `ResumeBoundary` and live supervisor takeover are not implemented.
- Network mediation in `NETWORK_MODE_PROXY` captures HTTP/HTTPS proxy traffic via the loopback capture port allowed by Seatbelt; raw non-proxy TCP is blocked.

## License

Apache-2.0
