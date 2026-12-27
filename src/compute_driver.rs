// SPDX-License-Identifier: Apache-2.0

//! External `OpenShell` `ComputeDriver` gRPC server (over Unix domain socket)
//! for macOS host-native Seatbelt sandboxes.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result};
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use tokio::net::UnixListener;
use tokio::sync::{RwLock, broadcast, mpsc};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::{Request, Response, Status};
use tracing::{info, warn};
use uuid::Uuid;

use crate::auth::{
    SandboxLaunchAuthentication, SupervisorAuthBundleMeta, compute_provisioning_evidence_digest,
};
use crate::isolation_backend::{BACKEND_NAME, BoundaryRegistry, ProvisionedBoundary};
use crate::proto::openshell::compute::v1::compute_driver_server::{
    ComputeDriver, ComputeDriverServer,
};
use crate::proto::openshell::compute::v1::{
    AuthenticateSandboxRequest, AuthenticateSandboxResponse, CreateSandboxRequest,
    CreateSandboxResponse, DeleteSandboxRequest, DeleteSandboxResponse, DeleteWorkspaceRequest,
    DeleteWorkspaceResponse, DriverCondition, DriverResourceRequirements, DriverSandbox,
    DriverSandboxSpec, DriverSandboxStatus, DriverSandboxTemplate, EnsureWorkspaceRequest,
    EnsureWorkspaceResponse, GetCapabilitiesRequest, GetCapabilitiesResponse, GetSandboxRequest,
    GetSandboxResponse, ListSandboxesRequest, ListSandboxesResponse, MemoryResourceCapabilities,
    ResourceCapabilities, StartSandboxRequest, StartSandboxResponse, StopSandboxRequest,
    StopSandboxResponse, SuspendSandboxRequest, SuspendSandboxResponse,
    ValidateSandboxCreateRequest, ValidateSandboxCreateResponse, WatchSandboxesDeletedEvent,
    WatchSandboxesEvent, WatchSandboxesRequest, WatchSandboxesSandboxEvent, watch_sandboxes_event,
};
use crate::proto::openshell::extension::v1::{PeerMetadata, ProtocolVersion};
use crate::proto::openshell::sandbox::protocol::v1::ResolvedWorkloadIdentity as ProtoWorkloadIdentity;

const COMPUTE_CONTRACT_CAP: &str = "openshell.compute.contract";
const COMPUTE_ISOLATION_BACKEND_CAP: &str = "openshell.compute.isolation-backend";
const COMPUTE_LAUNCH_AUTH_CAP: &str = "openshell.compute.launch-authentication";

/// Default gateway admission policy acknowledgement string.
pub const DEFAULT_ADMISSION_POLICY_ACK: &str = r#"v1:{"allow_driver_config":false,"resource_admission":{"enabled":true,"required_labels":{"openshell.ai/sandbox-attachable":"true","openshell.ai/sandbox-attachable-workspace":"${workspace}"}}}"#;

#[derive(Clone)]
pub struct ComputeDriverConfig {
    pub driver_name: String,
    pub state_dir: PathBuf,
    pub isolation_socket_path: PathBuf,
    pub supervisor_bin: PathBuf,
    pub gateway_endpoint: String,
    pub gateway_tls_ca: Option<PathBuf>,
    pub gateway_tls_server_name: Option<String>,
    pub isolation_tls_server_name: String,
    pub isolation_tls_ca_pem: String,
    pub resource_admission_policy: String,
}

struct ManagedSandbox {
    sandbox: DriverSandbox,
    runtime_identity: String,
    sandbox_dir: PathBuf,
    short_sock_dir: PathBuf,
    supervisor_child: Option<Child>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedSandbox {
    id: String,
    name: String,
    namespace: String,
    workspace: String,
    runtime_identity: String,
    instance_id: String,
    command: Vec<String>,
    tty: bool,
    await_main_process_attachment: bool,
    log_level: String,
    memory_limit: String,
    supervisor_pid: Option<u32>,
}

impl ManagedSandbox {
    fn stop_supervisor(&mut self) {
        if let Some(mut child) = self.supervisor_child.take() {
            if let Ok(pid) = i32::try_from(child.id()) {
                #[allow(unsafe_code)]
                // SAFETY: `pid` is a valid positive PID of a child process owned by this process.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            for _ in 0..20 {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn persist(&self) {
        let spec = self.sandbox.spec.as_ref();
        let memory_limit = spec
            .and_then(|s| s.template.as_ref())
            .and_then(|t| t.resources.as_ref())
            .map(|r| r.memory_limit.clone())
            .unwrap_or_default();
        let record = PersistedSandbox {
            id: self.sandbox.id.clone(),
            name: self.sandbox.name.clone(),
            namespace: self.sandbox.namespace.clone(),
            workspace: self.sandbox.workspace.clone(),
            runtime_identity: self.runtime_identity.clone(),
            instance_id: self
                .sandbox
                .status
                .as_ref()
                .map(|s| s.instance_id.clone())
                .unwrap_or_default(),
            command: spec.map(|s| s.command.clone()).unwrap_or_default(),
            tty: spec.is_some_and(|s| s.tty),
            await_main_process_attachment: spec.is_some_and(|s| s.await_main_process_attachment),
            log_level: spec.map(|s| s.log_level.clone()).unwrap_or_default(),
            memory_limit,
            supervisor_pid: self.supervisor_child.as_ref().map(Child::id),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&record) {
            let path = self.sandbox_dir.join("sandbox.json");
            if let Err(err) = write_private_file(&path, &bytes) {
                warn!(sandbox_id = %self.sandbox.id, error = %err, "failed to persist sandbox.json");
            }
        }
    }
}

impl Drop for ManagedSandbox {
    fn drop(&mut self) {
        self.stop_supervisor();
    }
}

#[derive(Clone)]
pub struct DeltaboxComputeDriver {
    config: ComputeDriverConfig,
    registry: BoundaryRegistry,
    sandboxes: Arc<RwLock<HashMap<String, ManagedSandbox>>>,
    events_tx: broadcast::Sender<WatchSandboxesEvent>,
}

impl DeltaboxComputeDriver {
    #[must_use]
    pub fn new(config: ComputeDriverConfig, registry: BoundaryRegistry) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        let initial = load_persisted_sandboxes(&config.state_dir);
        if !initial.is_empty() {
            info!(
                count = initial.len(),
                "loaded persisted deltabox sandbox records"
            );
        }
        Self {
            config,
            registry,
            sandboxes: Arc::new(RwLock::new(initial)),
            events_tx,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch_generation(
        &self,
        sandbox_id: &str,
        sandbox_name: &str,
        sandbox_dir: &Path,
        launch_auth_bytes: &[u8],
        command: &[String],
        tty: bool,
        await_attachment: bool,
        log_level: &str,
        memory_limit_bytes: Option<u64>,
        isolation_backend_socket: Option<PathBuf>,
    ) -> Result<(String, PathBuf, Child), Status> {
        if launch_auth_bytes.is_empty() {
            return Err(Status::invalid_argument(
                "launch_authentication is required (enable gateway JWT signing)",
            ));
        }

        let launch_auth: SandboxLaunchAuthentication = serde_json::from_slice(launch_auth_bytes)
            .map_err(|e| Status::invalid_argument(format!("invalid launch_authentication: {e}")))?;
        let bundle_meta: SupervisorAuthBundleMeta =
            serde_json::from_value(launch_auth.supervisor.clone()).map_err(|e| {
                Status::invalid_argument(format!("invalid supervisor auth bundle: {e}"))
            })?;

        let workdir = sandbox_dir.join("workdir");
        let runtime_dir = sandbox_dir.join("runtime");
        let control_dir = sandbox_dir.join("control");
        let proxy_tls_dir = control_dir.join("proxy-tls");
        for dir in [&workdir, &runtime_dir, &control_dir, &proxy_tls_dir] {
            std::fs::create_dir_all(dir)
                .map_err(|e| Status::internal(format!("mkdir {}: {e}", dir.display())))?;
        }
        // Canonicalize paths so macOS Seatbelt matches `/private/tmp/...` instead of `/tmp/...`.
        let workdir = workdir.canonicalize().unwrap_or(workdir);
        let runtime_dir = runtime_dir.canonicalize().unwrap_or(runtime_dir);
        let control_dir = control_dir.canonicalize().unwrap_or(control_dir);
        let proxy_tls_dir = proxy_tls_dir.canonicalize().unwrap_or(proxy_tls_dir);

        #[allow(unsafe_code)]
        // SAFETY: `geteuid` and `getegid` are thread-safe POSIX syscalls with no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if uid == 0 || gid == 0 {
            return Err(Status::failed_precondition(
                "refusing to run deltabox workload as uid/gid 0",
            ));
        }

        let generation = bundle_meta.runtime_generation.clone();
        let session_id = bundle_meta.session_id.clone();
        let native_evidence = format!("macos-seatbelt:{sandbox_id}:{generation}");
        let evidence_digest =
            compute_provisioning_evidence_digest(&generation, native_evidence.as_bytes());
        let resource_digest =
            compute_provisioning_evidence_digest("macos-host", b"seatbelt-host-runtime");
        let boundary_id = format!("dbx-{}", Uuid::new_v4().simple());
        let driver_descriptor =
            format!("deltabox:{sandbox_id}:{generation}:{session_id}").into_bytes();

        let proto_identity = ProtoWorkloadIdentity {
            uid,
            gid,
            supplementary_gids: Vec::new(),
            source: "policy".to_string(),
            resource_digest: resource_digest.clone(),
        };

        let iso_socket =
            isolation_backend_socket.unwrap_or_else(|| self.config.isolation_socket_path.clone());

        let short_id = &sandbox_id[..sandbox_id.len().min(12)];
        let short_sock_dir = PathBuf::from(format!("/tmp/dbx-{uid}/{short_id}"));
        std::fs::create_dir_all(&short_sock_dir)
            .map_err(|e| Status::internal(format!("mkdir {}: {e}", short_sock_dir.display())))?;
        let short_sock_dir = short_sock_dir.canonicalize().unwrap_or(short_sock_dir);

        let mut protected_paths = vec![
            control_dir.clone(),
            short_sock_dir.clone(),
            self.config.state_dir.join("sockets"),
        ];
        if let Some(parent) = iso_socket.parent() {
            protected_paths.push(parent.to_path_buf());
        }

        self.registry
            .register(ProvisionedBoundary {
                boundary_id: boundary_id.clone(),
                sandbox_id: sandbox_id.to_string(),
                generation: generation.clone(),
                session_id: session_id.clone(),
                gateway_id: launch_auth.gateway_id.clone(),
                verification_keys: launch_auth.verification_keys.clone(),
                driver_descriptor: driver_descriptor.clone(),
                workdir: workdir.clone(),
                runtime_dir: runtime_dir.clone(),
                protected_paths,
                evidence_digest: evidence_digest.clone(),
                resource_claims: HashMap::new(),
                workload_identity: proto_identity,
                memory_limit_bytes,
            })
            .await;

        // Stage supervisor launch files inside `control_dir` (denied to workload by Seatbelt).
        let auth_bundle_file = control_dir.join("auth-bundle.json");
        let descriptor_file = control_dir.join("backend-descriptor.bin");
        let backends_file = control_dir.join("isolation-backends.json");
        let boundary_launch_file = control_dir.join("boundary-launch.json");
        let health_socket = short_sock_dir.join("h.sock");
        let ssh_socket = short_sock_dir.join("s.sock");

        write_private_file(
            &auth_bundle_file,
            &serde_json::to_vec(&launch_auth.supervisor)
                .map_err(|e| Status::internal(format!("serialize auth bundle: {e}")))?,
        )?;
        write_private_file(&descriptor_file, &driver_descriptor)?;

        let backends_json = serde_json::to_vec(&serde_json::json!({
            "backends": [{
                "name": BACKEND_NAME,
                "endpoint": {
                    "kind": "unix",
                    "socket_path": iso_socket,
                },
            }],
        }))
        .map_err(|e| Status::internal(format!("serialize isolation-backends: {e}")))?;
        write_private_file(&backends_file, &backends_json)?;

        let launch_json = serde_json::to_vec(&serde_json::json!({
            "backend_name": BACKEND_NAME,
            "sandbox_id": sandbox_id,
            "generation": generation,
            "session_id": session_id,
            "workload_identity": {
                "uid": uid,
                "gid": gid,
                "supplementary_gids": Vec::<u32>::new(),
                "source": "policy",
                "resource_digest": resource_digest,
            },
            "tls": {
                "server_name": self.config.isolation_tls_server_name,
                "trust_anchor_pem": self.config.isolation_tls_ca_pem,
            },
            "resource_claims": HashMap::<String, String>::new(),
            "provisioning_evidence": {
                "generation": generation,
                "evidence_digest": evidence_digest,
            },
        }))
        .map_err(|e| Status::internal(format!("serialize boundary-launch: {e}")))?;
        write_private_file(&boundary_launch_file, &launch_json)?;

        let main_spec = serde_json::json!({
            "version": 1,
            "command": command,
            "tty": tty,
            "await_main_process_attachment": await_attachment,
        });

        let supervisor_log = std::fs::File::create(control_dir.join("supervisor.log"))
            .map_err(|e| Status::internal(format!("create supervisor.log: {e}")))?;
        let supervisor_err = supervisor_log
            .try_clone()
            .map_err(|e| Status::internal(format!("clone supervisor.log: {e}")))?;

        let mut cmd = Command::new(&self.config.supervisor_bin);
        cmd.arg("--role=isolation-backend")
            .arg("--isolation-backends-file")
            .arg(&backends_file)
            .arg("--boundary-launch-file")
            .arg(&boundary_launch_file)
            .arg("--backend-descriptor-file")
            .arg(&descriptor_file)
            .arg("--auth-bundle-file")
            .arg(&auth_bundle_file)
            .arg("--workdir")
            .arg(&workdir)
            .arg("--health-socket-path")
            .arg(&health_socket)
            .arg("--health-port")
            .arg("0")
            .env("OPENSHELL_ADMITTED_ISOLATION_BACKEND", BACKEND_NAME)
            .env("OPENSHELL_ENDPOINT", &self.config.gateway_endpoint)
            .env("OPENSHELL_SANDBOX_ID", sandbox_id)
            .env("OPENSHELL_SANDBOX", sandbox_name)
            .env("OPENSHELL_MAIN_PROCESS_SPEC", main_spec.to_string())
            .env("OPENSHELL_PROXY_TLS_DIR", &proxy_tls_dir)
            .env("OPENSHELL_SSH_SOCKET_PATH", &ssh_socket)
            .env(
                "OPENSHELL_LOG_LEVEL",
                if log_level.is_empty() {
                    "info"
                } else {
                    log_level
                },
            )
            .env("OPENSHELL_TELEMETRY_ENABLED", "false")
            .stdin(Stdio::null())
            .stdout(Stdio::from(supervisor_log))
            .stderr(Stdio::from(supervisor_err));

        if let Some(ca) = &self.config.gateway_tls_ca {
            cmd.env("OPENSHELL_TLS_CA", ca);
        }
        if let Some(sni) = &self.config.gateway_tls_server_name {
            cmd.env("OPENSHELL_GATEWAY_TLS_SERVER_NAME", sni);
        }

        let child = cmd.spawn().map_err(|e| {
            Status::internal(format!(
                "spawn openshell-supervisor ({}): {e}",
                self.config.supervisor_bin.display()
            ))
        })?;

        info!(
            sandbox_id,
            supervisor_pid = child.id(),
            boundary_id = %boundary_id,
            "launched host openshell-supervisor for deltabox sandbox"
        );
        Ok((boundary_id, short_sock_dir, child))
    }

    fn emit_upsert(&self, sandbox: &DriverSandbox) {
        let _ = self.events_tx.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Sandbox(
                WatchSandboxesSandboxEvent {
                    sandbox: Some(sandbox.clone()),
                },
            )),
        });
    }

    fn emit_deleted(&self, sandbox_id: &str) {
        let _ = self.events_tx.send(WatchSandboxesEvent {
            payload: Some(watch_sandboxes_event::Payload::Deleted(
                WatchSandboxesDeletedEvent {
                    sandbox_id: sandbox_id.to_string(),
                },
            )),
        });
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), Status> {
    std::fs::write(path, bytes)
        .map_err(|e| Status::internal(format!("write {}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| Status::internal(format!("chmod {}: {e}", path.display())))?;
    Ok(())
}

fn ready_status(name: &str, instance_id: &str) -> DriverSandboxStatus {
    DriverSandboxStatus {
        name: name.to_string(),
        instance_id: instance_id.to_string(),
        agent_fd: String::new(),
        sandbox_fd: String::new(),
        conditions: vec![DriverCondition {
            r#type: "Ready".to_string(),
            status: "True".to_string(),
            reason: "SeatbeltReady".to_string(),
            message: "macOS Seatbelt sandbox provisioned".to_string(),
            transition_time: None,
        }],
        deleting: false,
        resolved_identity: None,
        fence_evidence: None,
        runtime_termination: None,
    }
}

fn stopped_status(name: &str, instance_id: &str) -> DriverSandboxStatus {
    DriverSandboxStatus {
        name: name.to_string(),
        instance_id: instance_id.to_string(),
        agent_fd: String::new(),
        sandbox_fd: String::new(),
        conditions: vec![DriverCondition {
            r#type: "Ready".to_string(),
            status: "False".to_string(),
            reason: "Stopped".to_string(),
            message: "sandbox stopped".to_string(),
            transition_time: None,
        }],
        deleting: false,
        resolved_identity: None,
        fence_evidence: None,
        runtime_termination: None,
    }
}

#[tonic::async_trait]
impl ComputeDriver for DeltaboxComputeDriver {
    type WatchSandboxesStream =
        Pin<Box<dyn Stream<Item = Result<WatchSandboxesEvent, Status>> + Send>>;

    async fn get_capabilities(
        &self,
        _request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        Ok(Response::new(GetCapabilitiesResponse {
            driver_name: self.config.driver_name.clone(),
            driver_version: env!("CARGO_PKG_VERSION").to_string(),
            default_image: "deltabox/macos-seatbelt:local".to_string(),
            gateway_manages_lifecycle: true,
            supports_sandbox_authentication: false,
            driver_reports_runtime_readiness: false,
            resource_capabilities: Some(ResourceCapabilities {
                cpu: None,
                memory: Some(MemoryResourceCapabilities {
                    limit_supported: true,
                }),
                gpu: None,
            }),
            rootfs_tar_staging_dir: String::new(),
            rootfs_tar_max_bytes: 0,
            extension: Some(PeerMetadata {
                protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
                implementation_name: "openshell-deltabox".to_string(),
                implementation_version: env!("CARGO_PKG_VERSION").to_string(),
                supported_capabilities: vec![
                    COMPUTE_CONTRACT_CAP.to_string(),
                    COMPUTE_ISOLATION_BACKEND_CAP.to_string(),
                    COMPUTE_LAUNCH_AUTH_CAP.to_string(),
                ],
                required_capabilities: vec![COMPUTE_CONTRACT_CAP.to_string()],
            }),
            resource_admission_policy: self.config.resource_admission_policy.clone(),
        }))
    }

    async fn authenticate_sandbox(
        &self,
        _request: Request<AuthenticateSandboxRequest>,
    ) -> Result<Response<AuthenticateSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "supports_sandbox_authentication is false",
        ))
    }

    async fn validate_sandbox_create(
        &self,
        request: Request<ValidateSandboxCreateRequest>,
    ) -> Result<Response<ValidateSandboxCreateResponse>, Status> {
        let sb = request
            .into_inner()
            .sandbox
            .ok_or_else(|| Status::invalid_argument("missing sandbox"))?;
        if let Some(spec) = &sb.spec {
            if let Some(reg) = &spec.isolation_backend
                && !reg.name.is_empty()
                && reg.name != BACKEND_NAME
            {
                return Err(Status::invalid_argument(format!(
                    "unsupported isolation backend '{}'; expected '{BACKEND_NAME}'",
                    reg.name
                )));
            }
            if let Some(limit) = spec
                .template
                .as_ref()
                .and_then(|t| t.resources.as_ref())
                .map(|r| r.memory_limit.as_str())
                .filter(|s| !s.is_empty())
            {
                let _ = parse_memory_quantity(limit)?;
            }
        }
        Ok(Response::new(ValidateSandboxCreateResponse {}))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        let req = request.into_inner();
        let guard = self.sandboxes.read().await;
        let found = guard
            .get(&req.sandbox_id)
            .or_else(|| guard.values().find(|m| m.sandbox.name == req.name))
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", req.sandbox_id)))?;
        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(found.sandbox.clone()),
        }))
    }

    async fn list_sandboxes(
        &self,
        _request: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        let sandboxes = self
            .sandboxes
            .read()
            .await
            .values()
            .map(|m| m.sandbox.clone())
            .collect();
        Ok(Response::new(ListSandboxesResponse { sandboxes }))
    }

    async fn create_sandbox(
        &self,
        request: Request<CreateSandboxRequest>,
    ) -> Result<Response<CreateSandboxResponse>, Status> {
        let mut sb = request
            .into_inner()
            .sandbox
            .ok_or_else(|| Status::invalid_argument("missing sandbox"))?;
        let sandbox_id = sb.id.clone();
        if sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox.id is required"));
        }
        let spec = sb
            .spec
            .clone()
            .ok_or_else(|| Status::invalid_argument("sandbox.spec is required"))?;

        let iso_socket = spec
            .isolation_backend
            .as_ref()
            .and_then(|reg| match &reg.endpoint {
                Some(crate::proto::openshell::compute::v1::isolation_backend_registration::Endpoint::UnixSocketPath(p)) => {
                    Some(PathBuf::from(p))
                }
                _ => None,
            });

        let memory_limit_bytes = spec
            .template
            .as_ref()
            .and_then(|t| t.resources.as_ref())
            .map(|r| r.memory_limit.as_str())
            .filter(|s| !s.is_empty())
            .map(parse_memory_quantity)
            .transpose()?;

        let sandbox_dir = self.config.state_dir.join("sandboxes").join(&sandbox_id);
        let (instance_id, short_sock_dir, child) = self
            .launch_generation(
                &sandbox_id,
                &sb.name,
                &sandbox_dir,
                &spec.launch_authentication,
                &spec.command,
                spec.tty,
                spec.await_main_process_attachment,
                &spec.log_level,
                memory_limit_bytes,
                iso_socket,
            )
            .await?;

        sb.status = Some(ready_status(&sb.name, &instance_id));
        let runtime_identity = format!("deltabox:{sandbox_id}");

        let managed = ManagedSandbox {
            sandbox: sb.clone(),
            runtime_identity: runtime_identity.clone(),
            sandbox_dir,
            short_sock_dir,
            supervisor_child: Some(child),
        };
        managed.persist();
        self.sandboxes
            .write()
            .await
            .insert(sandbox_id.clone(), managed);
        self.emit_upsert(&sb);

        Ok(Response::new(CreateSandboxResponse { runtime_identity }))
    }

    async fn stop_sandbox(
        &self,
        request: Request<StopSandboxRequest>,
    ) -> Result<Response<StopSandboxResponse>, Status> {
        let req = request.into_inner();
        self.registry.remove_by_sandbox(&req.sandbox_id).await;
        let mut guard = self.sandboxes.write().await;
        if let Some(managed) = guard.get_mut(&req.sandbox_id) {
            managed.stop_supervisor();
            let _ = std::fs::remove_dir_all(&managed.short_sock_dir);
            let instance_id = managed
                .sandbox
                .status
                .as_ref()
                .map(|s| s.instance_id.clone())
                .unwrap_or_default();
            managed.sandbox.status = Some(stopped_status(&managed.sandbox.name, &instance_id));
            managed.persist();
        }
        Ok(Response::new(StopSandboxResponse {}))
    }

    async fn start_sandbox(
        &self,
        request: Request<StartSandboxRequest>,
    ) -> Result<Response<StartSandboxResponse>, Status> {
        let req = request.into_inner();
        let (sandbox_name, sandbox_dir, command, tty, await_att, log_level, memory_limit_bytes) = {
            let guard = self.sandboxes.read().await;
            let managed = guard.get(&req.sandbox_id).ok_or_else(|| {
                Status::not_found(format!("sandbox {} not found", req.sandbox_id))
            })?;
            let spec = managed.sandbox.spec.clone().unwrap_or_default();
            let mem = spec
                .template
                .as_ref()
                .and_then(|t| t.resources.as_ref())
                .map(|r| r.memory_limit.as_str())
                .filter(|s| !s.is_empty())
                .map(parse_memory_quantity)
                .transpose()?;
            (
                managed.sandbox.name.clone(),
                managed.sandbox_dir.clone(),
                spec.command,
                spec.tty,
                spec.await_main_process_attachment,
                spec.log_level,
                mem,
            )
        };

        let iso_socket = req
            .isolation_backend
            .as_ref()
            .and_then(|reg| match &reg.endpoint {
                Some(crate::proto::openshell::compute::v1::isolation_backend_registration::Endpoint::UnixSocketPath(p)) => {
                    Some(PathBuf::from(p))
                }
                _ => None,
            });

        let (instance_id, short_sock_dir, child) = self
            .launch_generation(
                &req.sandbox_id,
                &sandbox_name,
                &sandbox_dir,
                &req.launch_authentication,
                &command,
                tty,
                await_att,
                &log_level,
                memory_limit_bytes,
                iso_socket,
            )
            .await?;

        let mut guard = self.sandboxes.write().await;
        let managed = guard
            .get_mut(&req.sandbox_id)
            .ok_or_else(|| Status::not_found("sandbox removed during start"))?;
        managed.stop_supervisor();
        managed.short_sock_dir = short_sock_dir;
        managed.supervisor_child = Some(child);
        managed.sandbox.status = Some(ready_status(&sandbox_name, &instance_id));
        managed.persist();
        let runtime_identity = managed.runtime_identity.clone();
        self.emit_upsert(&managed.sandbox);

        Ok(Response::new(StartSandboxResponse { runtime_identity }))
    }

    async fn suspend_sandbox(
        &self,
        _request: Request<SuspendSandboxRequest>,
    ) -> Result<Response<SuspendSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "suspend is not supported by deltabox macOS driver",
        ))
    }

    async fn delete_sandbox(
        &self,
        request: Request<DeleteSandboxRequest>,
    ) -> Result<Response<DeleteSandboxResponse>, Status> {
        let req = request.into_inner();
        self.registry.remove_by_sandbox(&req.sandbox_id).await;
        let removed = self.sandboxes.write().await.remove(&req.sandbox_id);
        let existed = if let Some(mut managed) = removed {
            managed.stop_supervisor();
            let _ = std::fs::remove_dir_all(&managed.short_sock_dir);
            let _ = std::fs::remove_dir_all(&managed.sandbox_dir);
            self.emit_deleted(&req.sandbox_id);
            true
        } else {
            false
        };
        Ok(Response::new(DeleteSandboxResponse { deleted: existed }))
    }

    async fn watch_sandboxes(
        &self,
        _request: Request<WatchSandboxesRequest>,
    ) -> Result<Response<Self::WatchSandboxesStream>, Status> {
        let (tx, rx) = mpsc::channel(64);
        let initial: Vec<DriverSandbox> = self
            .sandboxes
            .read()
            .await
            .values()
            .map(|m| m.sandbox.clone())
            .collect();
        let mut sub = self.events_tx.subscribe();

        tokio::spawn(async move {
            for sb in initial {
                let ev = WatchSandboxesEvent {
                    payload: Some(watch_sandboxes_event::Payload::Sandbox(
                        WatchSandboxesSandboxEvent { sandbox: Some(sb) },
                    )),
                };
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
            loop {
                match sub.recv().await {
                    Ok(ev) => {
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("watch_sandboxes subscriber lagged by {n} events");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn ensure_workspace(
        &self,
        _request: Request<EnsureWorkspaceRequest>,
    ) -> Result<Response<EnsureWorkspaceResponse>, Status> {
        Ok(Response::new(EnsureWorkspaceResponse {}))
    }

    async fn delete_workspace(
        &self,
        _request: Request<DeleteWorkspaceRequest>,
    ) -> Result<Response<DeleteWorkspaceResponse>, Status> {
        Ok(Response::new(DeleteWorkspaceResponse {}))
    }
}

/// Serve `ComputeDriver` over a plaintext Unix domain socket (mode 0600).
pub async fn serve_uds(socket_path: PathBuf, driver: DeltaboxComputeDriver) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).context("create compute socket parent dir")?;
    }
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("bind compute driver UDS {}", socket_path.display()))?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

    info!(socket = %socket_path.display(), "serving ComputeDriver (UDS)");
    tonic::transport::Server::builder()
        .add_service(ComputeDriverServer::new(driver))
        .serve_with_incoming(UnixListenerStream::new(listener))
        .await?;
    Ok(())
}

/// Parse a Kubernetes-style memory quantity string (e.g. `"512Mi"`, `"4Gi"`, `"1000M"`, `"65536"`)
/// into bytes.
#[allow(clippy::result_large_err)]
fn parse_memory_quantity(raw: &str) -> Result<u64, Status> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Status::invalid_argument("empty memory quantity"));
    }
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let num_str = &trimmed[..split];
    let suffix = &trimmed[split..];
    let base: u64 = num_str
        .parse()
        .map_err(|_| Status::invalid_argument(format!("invalid memory quantity '{raw}'")))?;
    let multiplier: u64 = match suffix {
        "" => 1,
        "Ki" => 1024,
        "Mi" => 1024 * 1024,
        "Gi" => 1024 * 1024 * 1024,
        "Ti" => 1024 * 1024 * 1024 * 1024,
        "K" | "k" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        _ => {
            return Err(Status::invalid_argument(format!(
                "unsupported memory quantity suffix in '{raw}'"
            )));
        }
    };
    let bytes = base
        .checked_mul(multiplier)
        .ok_or_else(|| Status::invalid_argument(format!("memory quantity overflow in '{raw}'")))?;
    if bytes == 0 {
        return Err(Status::invalid_argument(
            "memory limit must be greater than zero",
        ));
    }
    Ok(bytes)
}

fn load_persisted_sandboxes(state_dir: &Path) -> HashMap<String, ManagedSandbox> {
    let mut out = HashMap::new();
    let sandboxes_dir = state_dir.join("sandboxes");
    let Ok(entries) = std::fs::read_dir(&sandboxes_dir) else {
        return out;
    };

    #[allow(unsafe_code)]
    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
    let uid = unsafe { libc::geteuid() };

    for entry in entries.flatten() {
        let sandbox_dir = entry.path();
        if !sandbox_dir.is_dir() {
            continue;
        }
        let meta_path = sandbox_dir.join("sandbox.json");
        let Ok(bytes) = std::fs::read(&meta_path) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<PersistedSandbox>(&bytes) else {
            warn!(path = %meta_path.display(), "ignoring unreadable persisted sandbox.json");
            continue;
        };

        let alive = record.supervisor_pid.is_some_and(|pid| {
            i32::try_from(pid).is_ok_and(|p| {
                #[allow(unsafe_code)]
                // SAFETY: `kill(pid, 0)` only probes process existence without sending a signal.
                unsafe {
                    libc::kill(p, 0) == 0
                }
            })
        });

        let status = if alive {
            ready_status(&record.name, &record.instance_id)
        } else {
            stopped_status(&record.name, &record.instance_id)
        };
        let template = if record.memory_limit.is_empty() {
            None
        } else {
            Some(DriverSandboxTemplate {
                resources: Some(DriverResourceRequirements {
                    memory_limit: record.memory_limit,
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        let sandbox = DriverSandbox {
            id: record.id.clone(),
            name: record.name,
            namespace: record.namespace,
            workspace: record.workspace,
            spec: Some(DriverSandboxSpec {
                command: record.command,
                tty: record.tty,
                await_main_process_attachment: record.await_main_process_attachment,
                log_level: record.log_level,
                template,
                ..Default::default()
            }),
            status: Some(status),
        };
        let short_id = &record.id[..record.id.len().min(12)];
        let short_sock_dir = PathBuf::from(format!("/tmp/dbx-{uid}/{short_id}"));
        out.insert(
            record.id,
            ManagedSandbox {
                sandbox,
                runtime_identity: record.runtime_identity,
                sandbox_dir,
                short_sock_dir,
                supervisor_child: None,
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kubernetes_memory_quantities() {
        assert_eq!(parse_memory_quantity("512Mi").unwrap(), 512 * 1024 * 1024);
        assert_eq!(
            parse_memory_quantity("4Gi").unwrap(),
            4 * 1024 * 1024 * 1024
        );
        assert_eq!(parse_memory_quantity("1000M").unwrap(), 1_000_000_000);
        assert_eq!(parse_memory_quantity("65536").unwrap(), 65536);
        assert!(parse_memory_quantity("0").is_err());
        assert!(parse_memory_quantity("128Xi").is_err());
        assert!(parse_memory_quantity("").is_err());
    }
}
