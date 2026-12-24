# openshell-deltabox

External macOS host-native compute driver and isolation backend for [OpenShell](https://github.com/ai-openshell/openshell), powered by macOS Seatbelt (`sandbox-exec`).

Runs OpenShell sandboxes directly on macOS without Docker, Podman, or a MicroVM while aligning with OpenShell's official extension contracts:

- **Compute Driver (`openshell.compute.v1.ComputeDriver`)**: served over a private Unix domain socket (`0600`), advertises `openshell.compute.contract`, `openshell.compute.isolation-backend`, and `openshell.compute.launch-authentication`, stages per-sandbox directories and supervisor launch files, and spawns `openshell-supervisor` on the host.
- **Isolation Backend (`openshell.sandbox.backend.v1.IsolationBackend` + `openshell.sandbox.protocol.v1.SandboxProtocol`)**: served over TLS 1.3 (ALPN `h2`) on a Unix domain socket with EdDSA Sandbox JWT verification (`openshell-sandbox-session+jwt`), `DiscoverPolicy -> Attach -> Confirm -> StartAgent` admission, POSIX PTY and piped `Exec`, `Wait`/`Signal`/`Resize`/`Terminate`, and loopback HTTP/CONNECT egress capture bridged to `Mediate` (DNS) and `AcceptNetwork` with macOS `proc_pidpath` + SHA-256 binary identity resolution.

## Build

```shell
cargo build --release
cargo test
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
  --gateway-endpoint http://127.0.0.1:18080
```

3. Start `openshell-gateway` with `examples/gateway.example.toml`:

```shell
OPENSHELL_LOCAL_TLS_DIR=/tmp/openshell-deltabox/tls \
openshell-gateway \
  --config examples/gateway.example.toml \
  --disable-tls \
  --port 18080
```

4. Connect with `openshell` CLI:

```shell
openshell gateway add http://127.0.0.1:18080 --name deltabox-local
openshell gateway info
openshell sandbox create --name demo --detach -- /bin/sh -c "echo hello > hello.txt; sleep 60"
openshell sandbox list
openshell sandbox delete demo
```

## Architecture & Scope

| Component | Module | Responsibility |
|---|---|---|
| Compute Driver | `src/compute_driver.rs` | UDS gRPC server, capability negotiation, supervisor launch & lifecycle |
| Isolation Backend | `src/isolation_backend.rs` | TLS 1.3 h2 UDS server, JWT auth, admission, PTY/stdio process control |
| Seatbelt Policy | `src/seatbelt.rs` | Translates OpenShell `SandboxPolicy` to deny-by-default `sandbox-exec` profiles |
| Network Capture | `src/net_proxy.rs` | Loopback HTTP/CONNECT proxy bridged to `Mediate` DNS & `AcceptNetwork` |
| Binary Identity | `src/identity.rs` | macOS `proc_pidpath` + SHA-256 identity resolution |
| Auth & TLS | `src/auth.rs` | EdDSA Sandbox JWT verifier, provisioning evidence digest, ephemeral TLS 1.3 CA |

### Current Limitations (v0.1)

- macOS host-native only (no Linux/Windows driver in this repository).
- `SuspendBoundary` / `ResumeBoundary` and supervisor takeover are not implemented.
- Network mediation in `NETWORK_MODE_PROXY` captures HTTP/HTTPS proxy traffic via the loopback capture port allowed by Seatbelt; raw non-proxy TCP is blocked.

## License

Apache-2.0
