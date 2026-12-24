// SPDX-License-Identifier: Apache-2.0

//! External `OpenShell` `IsolationBackend` and `SandboxProtocol` gRPC server
//! enforcing macOS Seatbelt (`sandbox-exec`) boundaries over TLS 1.3 + h2 UDS.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use futures_core::Stream;
use prost_types::Timestamp;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, RwLock, mpsc, oneshot, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status, Streaming};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::auth::{VerificationKeyRecord, verify_sandbox_jwt};
use crate::identity::IdentityResolver;
use crate::net_proxy::{
    CaptureProxy, PendingDnsQuery, PendingNetworkConnection, RelayChannels,
    connect_tcp_nodelay_best_effort,
};
use crate::proto::openshell::extension::v1::{PeerMetadata, ProtocolVersion};
use crate::proto::openshell::sandbox::backend::v1::isolation_backend_server::{
    IsolationBackend, IsolationBackendServer,
};
use crate::proto::openshell::sandbox::backend::v1::{
    DescribeIsolationBackendRequest, DescribeIsolationBackendResponse, OpenBoundaryRequest,
    OpenBoundaryResponse, ResumeBoundaryRequest, SuspendBoundaryRequest, SuspendBoundaryResponse,
    open_boundary_response,
};
use crate::proto::openshell::sandbox::protocol::v1::sandbox_protocol_server::{
    SandboxProtocol, SandboxProtocolServer,
};
use crate::proto::openshell::sandbox::protocol::v1::{
    Attached, BoundaryConfirmation, BoundaryErrorKind, BoundarySignal, BoundaryTerminated,
    Confirmed, DnsResponse, Error as ProtoBoundaryError, ExecSpec, ExecStarted, ExitStatus, Exited,
    ImagePolicy, LoopbackConnected, MediateFrame, MediationReady, NetworkConnected, NetworkMode,
    OutputWindow, ProcessAttached, ProcessEvent, ProcessEvents, ProcessInstance, ProcessKind,
    ProcessLaunched, ProcessSnapshot, ProviderEnvironmentUpdated, RequestEnvelope, Resized,
    ResolvedWorkloadIdentity, ResponseEnvelope, RuntimeHelper, SandboxPolicy, SessionSnapshot,
    Signaled, Started, Terminated, exchange_frame, exit_status, mediate_frame, process_event,
    request_envelope, response_envelope, tcp_open_decision,
};
use crate::pty::{PtyPair, apply_memory_limit, signal_process_group};
use crate::seatbelt::{SANDBOX_EXEC, SeatbeltInput, build_profile};

pub const BACKEND_NAME: &str = "deltabox";
const SANDBOX_PROTOCOL_CAPABILITY: &str = "openshell.sandbox.protocol";
const PROCESS_EVENTS_CAPABILITY: &str = "openshell.sandbox.process-events";
const DEFAULT_RECOVERY_TIMEOUT_SECS: u64 = 30;
const MAX_RETAINED_EVENTS: usize = 512;
const MAX_RETAINED_REPLAYS: usize = 256;
const MAX_RETAINED_OUTPUT_BYTES: usize = 64 * 1024;

/// Provisioned boundary registered by the compute driver before launching the supervisor.
#[derive(Clone)]
pub struct ProvisionedBoundary {
    pub boundary_id: String,
    pub sandbox_id: String,
    pub generation: String,
    pub session_id: String,
    pub gateway_id: String,
    pub verification_keys: Vec<VerificationKeyRecord>,
    pub driver_descriptor: Vec<u8>,
    pub workdir: PathBuf,
    pub runtime_dir: PathBuf,
    pub protected_paths: Vec<PathBuf>,
    pub evidence_digest: String,
    pub resource_claims: HashMap<String, String>,
    pub workload_identity: ResolvedWorkloadIdentity,
    pub memory_limit_bytes: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LifecyclePhase {
    Opened,
    Attached,
    Confirmed,
    Running,
    Terminated,
}

enum ProcessStdin {
    Pty(Arc<StdMutex<File>>),
    Pipe(Mutex<Option<mpsc::Sender<Vec<u8>>>>),
}

enum OutputChunk {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

struct ManagedProcess {
    process_id: String,
    kind: ProcessKind,
    pid: u32,
    pty_master: Option<Arc<StdMutex<File>>>,
    stdin: ProcessStdin,
    output_rx: Mutex<Option<mpsc::Receiver<OutputChunk>>>,
    retained_bytes: Arc<StdMutex<Vec<u8>>>,
    exit_rx: watch::Receiver<Option<ExitStatus>>,
}

struct ProcessEventLog {
    next_seq: u64,
    last_acked: u64,
    lost: u64,
    events: VecDeque<ProcessEvent>,
}

impl ProcessEventLog {
    fn new() -> Self {
        Self {
            next_seq: 1,
            last_acked: 0,
            lost: 0,
            events: VecDeque::new(),
        }
    }

    fn push(&mut self, pid: u32, executable: String, ev: process_event::Event) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.events.len() >= MAX_RETAINED_EVENTS {
            self.events.pop_front();
            self.lost += 1;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ts = Timestamp {
            seconds: now.as_secs() as i64,
            // OpenShell's wire contract requires whole-millisecond timestamps (`nanos % 1_000_000 == 0`).
            nanos: (now.subsec_millis() * 1_000_000) as i32,
        };
        self.events.push_back(ProcessEvent {
            sequence: seq,
            process: Some(ProcessInstance {
                pid,
                parent_pid: 0,
                start_time: Some(ts),
            }),
            executable,
            event: Some(ev),
            time: Some(ts),
        });
    }

    fn read(&mut self, after_sequence: Option<u64>) -> ProcessEvents {
        if let Some(after) = after_sequence {
            self.last_acked = self.last_acked.max(after);
            while self
                .events
                .front()
                .is_some_and(|e| e.sequence <= self.last_acked)
            {
                self.events.pop_front();
            }
        }
        let cursor = after_sequence.unwrap_or(self.last_acked);
        let events: Vec<ProcessEvent> = self
            .events
            .iter()
            .filter(|e| e.sequence > cursor)
            .cloned()
            .collect();
        let lost = self.lost;
        self.lost = 0;
        ProcessEvents { events, lost }
    }
}

struct BoundaryState {
    provisioned: ProvisionedBoundary,
    phase: Mutex<LifecyclePhase>,
    policy: RwLock<Option<SandboxPolicy>>,
    seatbelt_profile: RwLock<Option<String>>,
    ca_bundle_path: RwLock<Option<PathBuf>>,
    provider_env: RwLock<HashMap<String, String>>,
    provider_files_written: Mutex<Vec<PathBuf>>,
    provider_env_revision: Mutex<u64>,
    provider_env_generation: Mutex<u64>,
    processes: RwLock<HashMap<String, Arc<ManagedProcess>>>,
    capture_proxy: Mutex<Option<CaptureProxy>>,
    net_tx: mpsc::Sender<PendingNetworkConnection>,
    net_rx: Mutex<mpsc::Receiver<PendingNetworkConnection>>,
    dns_tx: mpsc::Sender<PendingDnsQuery>,
    dns_rx: Mutex<mpsc::Receiver<PendingDnsQuery>>,
    replays: Mutex<HashMap<String, response_envelope::Response>>,
    events: Arc<StdMutex<ProcessEventLog>>,
    events_notify: Arc<Notify>,
    recovery_timeout_secs: AtomicU64,
    freeze_cancel: Mutex<Option<oneshot::Sender<()>>>,
}

impl BoundaryState {
    fn new(provisioned: ProvisionedBoundary) -> Self {
        let (net_tx, net_rx) = mpsc::channel(128);
        let (dns_tx, dns_rx) = mpsc::channel(128);
        Self {
            provisioned,
            phase: Mutex::new(LifecyclePhase::Opened),
            policy: RwLock::new(None),
            seatbelt_profile: RwLock::new(None),
            ca_bundle_path: RwLock::new(None),
            provider_env: RwLock::new(HashMap::new()),
            provider_files_written: Mutex::new(Vec::new()),
            provider_env_revision: Mutex::new(0),
            provider_env_generation: Mutex::new(0),
            processes: RwLock::new(HashMap::new()),
            capture_proxy: Mutex::new(None),
            net_tx,
            net_rx: Mutex::new(net_rx),
            dns_tx,
            dns_rx: Mutex::new(dns_rx),
            replays: Mutex::new(HashMap::new()),
            events: Arc::new(StdMutex::new(ProcessEventLog::new())),
            events_notify: Arc::new(Notify::new()),
            recovery_timeout_secs: AtomicU64::new(DEFAULT_RECOVERY_TIMEOUT_SECS),
            freeze_cancel: Mutex::new(None),
        }
    }

    async fn record_replay(&self, request_id: &str, response: &response_envelope::Response) {
        if request_id.is_empty() {
            return;
        }
        let mut replays = self.replays.lock().await;
        if replays.len() >= MAX_RETAINED_REPLAYS {
            replays.clear();
        }
        replays.insert(request_id.to_string(), response.clone());
    }

    async fn lookup_replay(&self, request_id: &str) -> Option<response_envelope::Response> {
        if request_id.is_empty() {
            return None;
        }
        self.replays.lock().await.get(request_id).cloned()
    }

    async fn active_pids(&self) -> Vec<u32> {
        self.processes
            .read()
            .await
            .values()
            .filter(|p| p.exit_rx.borrow().is_none())
            .map(|p| p.pid)
            .collect()
    }

    async fn freeze_for_recovery(self: &Arc<Self>) {
        if *self.phase.lock().await != LifecyclePhase::Running {
            return;
        }
        let pids = self.active_pids().await;
        if pids.is_empty() {
            return;
        }
        warn!(
            sandbox_id = %self.provisioned.sandbox_id,
            procs = pids.len(),
            "supervisor stream lost; freezing workload process groups (fail-closed)"
        );
        for pid in pids {
            signal_process_group(pid as i32, libc::SIGSTOP);
        }
        let timeout = Duration::from_secs(self.recovery_timeout_secs.load(Ordering::Relaxed));
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let prev = self.freeze_cancel.lock().await.replace(cancel_tx);
        if let Some(prev) = prev {
            let _ = prev.send(());
        }
        let state = Arc::clone(self);
        tokio::spawn(async move {
            tokio::select! {
                _ = cancel_rx => {}
                () = tokio::time::sleep(timeout) => {
                    warn!(
                        sandbox_id = %state.provisioned.sandbox_id,
                        timeout_secs = timeout.as_secs(),
                        "supervisor recovery deadline expired; terminating frozen workload"
                    );
                    state.terminate_all().await;
                }
            }
        });
    }

    async fn resume_from_freeze(&self) {
        let cancel = self.freeze_cancel.lock().await.take();
        if let Some(cancel) = cancel {
            let _ = cancel.send(());
            let pids = self.active_pids().await;
            for pid in pids {
                signal_process_group(pid as i32, libc::SIGCONT);
            }
            info!(
                sandbox_id = %self.provisioned.sandbox_id,
                "supervisor reconnected; resumed frozen workload"
            );
        }
    }

    async fn apply_provider_files(&self, files: &HashMap<String, String>) -> Result<(), String> {
        let base = self.provisioned.runtime_dir.join("provider-files");
        std::fs::create_dir_all(&base).map_err(|e| format!("mkdir provider-files: {e}"))?;

        let mut next_paths = Vec::with_capacity(files.len());
        for (rel, content) in files {
            let target = safe_join(&base, rel)?;
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
            let tmp = target.with_extension("tmp");
            std::fs::write(&tmp, content).map_err(|e| format!("write provider file: {e}"))?;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            std::fs::rename(&tmp, &target).map_err(|e| format!("rename provider file: {e}"))?;
            next_paths.push(target);
        }

        let mut prev = self.provider_files_written.lock().await;
        for old in prev.iter() {
            if !next_paths.contains(old) {
                let _ = std::fs::remove_file(old);
            }
        }
        *prev = next_paths;
        Ok(())
    }

    async fn terminate_all(&self) {
        let cancel = self.freeze_cancel.lock().await.take();
        if let Some(cancel) = cancel {
            let _ = cancel.send(());
        }
        *self.phase.lock().await = LifecyclePhase::Terminated;
        *self.capture_proxy.lock().await = None;
        let procs: Vec<Arc<ManagedProcess>> =
            self.processes.read().await.values().cloned().collect();
        for p in &procs {
            signal_process_group(p.pid as i32, libc::SIGCONT);
            signal_process_group(p.pid as i32, libc::SIGTERM);
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        for p in procs {
            if p.exit_rx.borrow().is_none() {
                signal_process_group(p.pid as i32, libc::SIGKILL);
            }
        }
    }
}

/// Shared registry linking the `ComputeDriver` and the `IsolationBackend` in-process.
#[derive(Clone, Default)]
pub struct BoundaryRegistry {
    by_id: Arc<RwLock<HashMap<String, Arc<BoundaryState>>>>,
    by_session: Arc<RwLock<HashMap<String, String>>>,
}

impl BoundaryRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(&self, provisioned: ProvisionedBoundary) -> String {
        let id = provisioned.boundary_id.clone();
        let session = provisioned.session_id.clone();
        let state = Arc::new(BoundaryState::new(provisioned));
        self.by_id.write().await.insert(id.clone(), state);
        self.by_session.write().await.insert(session, id.clone());
        id
    }

    pub async fn remove_by_sandbox(&self, sandbox_id: &str) {
        let matching: Vec<Arc<BoundaryState>> = self
            .by_id
            .read()
            .await
            .values()
            .filter(|b| b.provisioned.sandbox_id == sandbox_id)
            .cloned()
            .collect();
        for b in matching {
            b.terminate_all().await;
            self.by_id.write().await.remove(&b.provisioned.boundary_id);
            self.by_session
                .write()
                .await
                .remove(&b.provisioned.session_id);
        }
    }

    async fn get(&self, boundary_id: &str) -> Option<Arc<BoundaryState>> {
        self.by_id.read().await.get(boundary_id).cloned()
    }

    async fn get_by_session(&self, session_id: &str) -> Option<Arc<BoundaryState>> {
        let id = self.by_session.read().await.get(session_id)?.clone();
        self.get(&id).await
    }
}

#[derive(Clone)]
pub struct DeltaboxIsolationBackend {
    registry: BoundaryRegistry,
    identity: Arc<IdentityResolver>,
}

impl DeltaboxIsolationBackend {
    pub fn new(registry: BoundaryRegistry) -> Self {
        Self {
            registry,
            identity: Arc::new(IdentityResolver::new()),
        }
    }

    fn extract_bearer<T>(req: &Request<T>) -> Result<&str, Status> {
        let raw = req
            .metadata()
            .get("authorization")
            .ok_or_else(|| Status::unauthenticated("missing authorization header"))?
            .to_str()
            .map_err(|_| Status::unauthenticated("invalid authorization header"))?;
        raw.strip_prefix("Bearer ")
            .ok_or_else(|| Status::unauthenticated("expected Bearer authorization"))
    }
}

#[tonic::async_trait]
impl IsolationBackend for DeltaboxIsolationBackend {
    async fn describe(
        &self,
        _request: Request<DescribeIsolationBackendRequest>,
    ) -> Result<Response<DescribeIsolationBackendResponse>, Status> {
        Ok(Response::new(DescribeIsolationBackendResponse {
            backend: Some(PeerMetadata {
                protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
                implementation_name: "openshell-deltabox".to_string(),
                implementation_version: env!("CARGO_PKG_VERSION").to_string(),
                supported_capabilities: vec![
                    SANDBOX_PROTOCOL_CAPABILITY.to_string(),
                    PROCESS_EVENTS_CAPABILITY.to_string(),
                ],
                required_capabilities: vec![SANDBOX_PROTOCOL_CAPABILITY.to_string()],
            }),
        }))
    }

    async fn open_boundary(
        &self,
        request: Request<OpenBoundaryRequest>,
    ) -> Result<Response<OpenBoundaryResponse>, Status> {
        let token = Self::extract_bearer(&request)?.to_string();
        let req = request.into_inner();
        if req.backend_name != BACKEND_NAME {
            return Err(Status::invalid_argument(format!(
                "unexpected backend_name: {}",
                req.backend_name
            )));
        }
        let state = self
            .registry
            .get_by_session(&req.session_id)
            .await
            .ok_or_else(|| Status::not_found(format!("unknown session_id: {}", req.session_id)))?;

        if state.provisioned.driver_descriptor != req.driver_descriptor {
            return Err(Status::permission_denied("driver_descriptor mismatch"));
        }

        verify_sandbox_jwt(
            &token,
            &state.provisioned.gateway_id,
            &state.provisioned.sandbox_id,
            &state.provisioned.generation,
            &state.provisioned.verification_keys,
        )
        .map_err(|e| Status::unauthenticated(format!("sandbox JWT rejected: {e}")))?;

        info!(
            boundary_id = %state.provisioned.boundary_id,
            sandbox_id = %state.provisioned.sandbox_id,
            "OpenBoundary accepted"
        );
        Ok(Response::new(OpenBoundaryResponse {
            boundary_id: state.provisioned.boundary_id.clone(),
            outcome: open_boundary_response::LaunchOutcome::Fresh as i32,
        }))
    }

    async fn suspend_boundary(
        &self,
        _request: Request<SuspendBoundaryRequest>,
    ) -> Result<Response<SuspendBoundaryResponse>, Status> {
        Err(Status::unimplemented(
            "suspend/resume is not supported by deltabox macOS backend",
        ))
    }

    async fn resume_boundary(
        &self,
        _request: Request<ResumeBoundaryRequest>,
    ) -> Result<Response<OpenBoundaryResponse>, Status> {
        Err(Status::unimplemented(
            "suspend/resume is not supported by deltabox macOS backend",
        ))
    }
}

type ExchangeBoxStream = Pin<
    Box<
        dyn Stream<
                Item = Result<
                    crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame,
                    Status,
                >,
            > + Send,
    >,
>;

#[tonic::async_trait]
impl SandboxProtocol for DeltaboxIsolationBackend {
    type ExchangeStream = ExchangeBoxStream;
    type MediateStream = Pin<Box<dyn Stream<Item = Result<MediateFrame, Status>> + Send>>;

    async fn exchange(
        &self,
        request: Request<Streaming<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame>>,
    ) -> Result<Response<Self::ExchangeStream>, Status> {
        let token = Self::extract_bearer(&request)?.to_string();
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(64);
        let registry = self.registry.clone();
        let identity = Arc::clone(&self.identity);

        tokio::spawn(async move {
            if let Err(err) =
                handle_exchange_stream(&mut inbound, tx.clone(), &token, registry, identity).await
            {
                debug!("exchange stream ended with error: {err}");
                let _ = tx.send(Err(err)).await;
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn mediate(
        &self,
        request: Request<Streaming<MediateFrame>>,
    ) -> Result<Response<Self::MediateStream>, Status> {
        let token = Self::extract_bearer(&request)?.to_string();
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(64);
        let registry = self.registry.clone();

        tokio::spawn(async move {
            if let Err(err) =
                handle_mediate_stream(&mut inbound, tx.clone(), &token, registry).await
            {
                debug!("mediate stream ended: {err}");
                let _ = tx.send(Err(err)).await;
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

async fn handle_mediate_stream(
    inbound: &mut Streaming<MediateFrame>,
    tx: mpsc::Sender<Result<MediateFrame, Status>>,
    token: &str,
    registry: BoundaryRegistry,
) -> Result<(), Status> {
    let first = inbound
        .next()
        .await
        .ok_or_else(|| Status::invalid_argument("empty mediate stream"))??;
    let Some(mediate_frame::Payload::BoundaryId(boundary_id)) = first.payload else {
        return Err(Status::invalid_argument(
            "first mediate frame must be boundary_id",
        ));
    };
    let state = registry
        .get(&boundary_id)
        .await
        .ok_or_else(|| Status::not_found("unknown boundary_id"))?;
    verify_sandbox_jwt(
        token,
        &state.provisioned.gateway_id,
        &state.provisioned.sandbox_id,
        &state.provisioned.generation,
        &state.provisioned.verification_keys,
    )
    .map_err(|e| Status::unauthenticated(format!("sandbox JWT rejected: {e}")))?;

    let second = inbound
        .next()
        .await
        .ok_or_else(|| Status::invalid_argument("missing OpenMediation frame"))??;
    let Some(mediate_frame::Payload::Request(req_env)) = second.payload else {
        return Err(Status::invalid_argument("expected OpenMediation request"));
    };
    if !matches!(
        req_env.request,
        Some(request_envelope::Request::OpenMediation(_))
    ) {
        return Err(Status::invalid_argument(
            "mediate only accepts OpenMediation",
        ));
    }

    state.resume_from_freeze().await;

    let _ = tx
        .send(Ok(MediateFrame {
            payload: Some(mediate_frame::Payload::Response(ResponseEnvelope {
                request_id: req_env.request_id,
                response: Some(response_envelope::Response::MediationReady(
                    MediationReady {},
                )),
            })),
        }))
        .await;

    let inflight: Arc<Mutex<HashMap<u64, oneshot::Sender<DnsResponse>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let inflight_recv = Arc::clone(&inflight);

    let mut dns_rx = state.dns_rx.lock().await;
    loop {
        tokio::select! {
            maybe_query = dns_rx.recv() => {
                let Some(pending) = maybe_query else { break; };
                let id = pending.query.stream_id;
                inflight.lock().await.insert(id, pending.reply_tx);
                if tx.send(Ok(MediateFrame {
                    payload: Some(mediate_frame::Payload::DnsQuery(pending.query)),
                })).await.is_err() {
                    break;
                }
            }
            maybe_in = inbound.next() => {
                match maybe_in {
                    Some(Ok(frame)) => {
                        if let Some(mediate_frame::Payload::DnsResponse(resp)) = frame.payload
                            && let Some(reply_tx) = inflight_recv.lock().await.remove(&resp.stream_id)
                        {
                            let _ = reply_tx.send(resp);
                        }
                    }
                    _ => break,
                }
            }
        }
    }
    drop(dns_rx);

    // Fail-closed: if the supervisor mediation stream disconnects while running,
    // freeze all workload process groups until reconnect or recovery timeout.
    state.freeze_for_recovery().await;
    Ok(())
}

async fn handle_exchange_stream(
    inbound: &mut Streaming<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame>,
    tx: mpsc::Sender<Result<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame, Status>>,
    token: &str,
    registry: BoundaryRegistry,
    identity: Arc<IdentityResolver>,
) -> Result<(), Status> {
    use crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame;

    let first = inbound
        .next()
        .await
        .ok_or_else(|| Status::invalid_argument("empty exchange stream"))??;
    let Some(exchange_frame::Payload::BoundaryId(boundary_id)) = first.payload else {
        return Err(Status::invalid_argument(
            "first exchange frame must be boundary_id",
        ));
    };
    let state = registry
        .get(&boundary_id)
        .await
        .ok_or_else(|| Status::not_found(format!("unknown boundary_id: {boundary_id}")))?;

    verify_sandbox_jwt(
        token,
        &state.provisioned.gateway_id,
        &state.provisioned.sandbox_id,
        &state.provisioned.generation,
        &state.provisioned.verification_keys,
    )
    .map_err(|e| Status::unauthenticated(format!("sandbox JWT rejected: {e}")))?;

    let second = inbound
        .next()
        .await
        .ok_or_else(|| Status::invalid_argument("missing request frame"))??;
    let Some(exchange_frame::Payload::Request(RequestEnvelope {
        request_id,
        request,
    })) = second.payload
    else {
        return Err(Status::invalid_argument(
            "second exchange frame must be request",
        ));
    };
    let req = request.ok_or_else(|| Status::invalid_argument("empty request oneof"))?;

    let send_resp = |resp: response_envelope::Response| {
        let tx = tx.clone();
        let req_id = request_id.clone();
        async move {
            let _ = tx
                .send(Ok(ExchangeFrame {
                    payload: Some(exchange_frame::Payload::Response(ResponseEnvelope {
                        request_id: req_id,
                        response: Some(resp),
                    })),
                }))
                .await;
        }
    };

    // Idempotent replay for retried mutation requests.
    if is_replayable(&req)
        && let Some(cached) = state.lookup_replay(&request_id).await
    {
        send_resp(cached).await;
        return Ok(());
    }

    match req {
        request_envelope::Request::DiscoverPolicy(_) => {
            send_resp(response_envelope::Response::ImagePolicy(ImagePolicy {
                yaml: None,
                invalid: false,
            }))
            .await;
        }

        request_envelope::Request::Attach(attach) => {
            if let Some(dur) = attach.supervisor_recovery_timeout {
                let secs = dur.seconds;
                if !(10..=300).contains(&secs) {
                    send_resp(err_resp(
                        BoundaryErrorKind::Invalid,
                        format!("supervisor_recovery_timeout {secs}s outside 10..=300s"),
                    ))
                    .await;
                    return Ok(());
                }
                state
                    .recovery_timeout_secs
                    .store(secs as u64, Ordering::Relaxed);
            }
            let policy = attach.policy.unwrap_or_default();
            *state.policy.write().await = Some(policy.clone());
            let mut phase = state.phase.lock().await;
            if *phase == LifecyclePhase::Opened {
                *phase = LifecyclePhase::Attached;
            }
            drop(phase);
            state.resume_from_freeze().await;

            let snapshots = collect_process_snapshots(&state).await;
            let resp = response_envelope::Response::Attached(Attached {
                snapshot: Some(SessionSnapshot {
                    generation: state.provisioned.generation.clone(),
                    processes: snapshots,
                    bound_policy: Some(policy),
                }),
            });
            state.record_replay(&request_id, &resp).await;
            send_resp(resp).await;
        }

        request_envelope::Request::Confirm(_) => {
            if !Path::new(SANDBOX_EXEC).is_file() {
                send_resp(err_resp(
                    BoundaryErrorKind::Unavailable,
                    "/usr/bin/sandbox-exec is unavailable on this host",
                ))
                .await;
                return Ok(());
            }
            let mut phase = state.phase.lock().await;
            if *phase == LifecyclePhase::Attached {
                *phase = LifecyclePhase::Confirmed;
            }
            drop(phase);

            let resp = response_envelope::Response::Confirmed(Confirmed {
                confirmation: Some(BoundaryConfirmation {
                    generation: state.provisioned.generation.clone(),
                    identity: Some(state.provisioned.workload_identity.clone()),
                    session_id: state.provisioned.session_id.clone(),
                    resource_claims: state.provisioned.resource_claims.clone(),
                    backend_audit: br#"{"mechanism":"macos-seatbelt"}"#.to_vec(),
                    provisioning_evidence_digest: state.provisioned.evidence_digest.clone(),
                }),
            });
            state.record_replay(&request_id, &resp).await;
            send_resp(resp).await;
        }

        request_envelope::Request::StartAgent(start) => {
            let Some(spec) = start.spec else {
                send_resp(err_resp(
                    BoundaryErrorKind::Invalid,
                    "StartAgent missing spec",
                ))
                .await;
                return Ok(());
            };
            let policy = state.policy.read().await.clone().unwrap_or_default();

            if let Err(e) = state.apply_provider_files(&start.provider_files).await {
                send_resp(err_resp(BoundaryErrorKind::Invalid, e)).await;
                return Ok(());
            }

            let ca_path = if let Some(pem) = start.ca_bundle.or(start.ca_cert) {
                let p = state.provisioned.runtime_dir.join("ca-bundle.pem");
                if let Err(e) = std::fs::write(&p, pem) {
                    send_resp(err_resp(
                        BoundaryErrorKind::Unavailable,
                        format!("write CA: {e}"),
                    ))
                    .await;
                    return Ok(());
                }
                *state.ca_bundle_path.write().await = Some(p.clone());
                Some(p)
            } else {
                None
            };

            let capture_port = if NetworkMode::try_from(policy.network) == Ok(NetworkMode::Proxy) {
                let id_resolver = Arc::clone(&identity);
                let state_ref = Arc::clone(&state);
                let id_fn = Arc::new(move |peer: std::net::SocketAddr| {
                    let roots: Vec<u32> = state_ref
                        .processes
                        .try_read()
                        .map(|g| {
                            g.values()
                                .filter(|p| p.exit_rx.borrow().is_none())
                                .map(|p| p.pid)
                                .collect()
                        })
                        .unwrap_or_default();
                    id_resolver.resolve_by_loopback_port(&roots, peer.port())
                });
                match CaptureProxy::start(state.net_tx.clone(), state.dns_tx.clone(), id_fn).await {
                    Ok(proxy) => {
                        let port = proxy.port;
                        *state.capture_proxy.lock().await = Some(proxy);
                        Some(port)
                    }
                    Err(e) => {
                        send_resp(err_resp(
                            BoundaryErrorKind::Unavailable,
                            format!("start capture proxy: {e}"),
                        ))
                        .await;
                        return Ok(());
                    }
                }
            } else {
                None
            };

            let seatbelt_input = SeatbeltInput {
                workdir: state.provisioned.workdir.clone(),
                runtime_dir: state.provisioned.runtime_dir.clone(),
                protected_paths: state.provisioned.protected_paths.clone(),
                capture_proxy_port: capture_port,
                ca_bundle_path: ca_path.clone(),
            };
            let profile = build_profile(&policy, &seatbelt_input);
            *state.seatbelt_profile.write().await = Some(profile.clone());

            *state.provider_env.write().await = start.provider_env.clone();
            *state.provider_env_revision.lock().await = start.provider_env_revision;
            *state.provider_env_generation.lock().await = 1;

            let workdir = resolve_workdir(spec.workdir.as_deref(), &state.provisioned.workdir);
            let proc_id = format!("main-{}", Uuid::new_v4().simple());
            match spawn_sandboxed_process(
                &proc_id,
                ProcessKind::Main,
                &profile,
                &spec.program,
                &spec.args,
                &workdir,
                &state.provisioned.runtime_dir,
                &start.provider_env,
                &[],
                capture_port,
                ca_path.as_deref(),
                spec.interactive,
                state.provisioned.memory_limit_bytes,
                Arc::clone(&state.events),
                Arc::clone(&state.events_notify),
            ) {
                Ok(managed) => {
                    state
                        .processes
                        .write()
                        .await
                        .insert(proc_id.clone(), Arc::new(managed));
                    *state.phase.lock().await = LifecyclePhase::Running;
                    let resp = response_envelope::Response::Started(Started {
                        process_id: proc_id,
                        provider_env_revision: start.provider_env_revision,
                        provider_env_generation: 1,
                    });
                    state.record_replay(&request_id, &resp).await;
                    send_resp(resp).await;
                }
                Err(e) => {
                    send_resp(err_resp(BoundaryErrorKind::Process, e)).await;
                }
            }
        }

        request_envelope::Request::UpdateProviderEnvironment(upd) => {
            if let Err(e) = state.apply_provider_files(&upd.provider_files).await {
                send_resp(err_resp(BoundaryErrorKind::Invalid, e)).await;
                return Ok(());
            }
            *state.provider_env.write().await = upd.provider_env;
            *state.provider_env_revision.lock().await = upd.revision;
            *state.provider_env_generation.lock().await = upd.generation;
            let resp = response_envelope::Response::ProviderEnvironmentUpdated(
                ProviderEnvironmentUpdated {
                    revision: upd.revision,
                    generation: upd.generation,
                    applied: true,
                },
            );
            state.record_replay(&request_id, &resp).await;
            send_resp(resp).await;
        }

        request_envelope::Request::AttachProcess(att) => {
            let Some(proc_handle) = state.processes.read().await.get(&att.process_id).cloned()
            else {
                send_resp(err_resp(
                    BoundaryErrorKind::Process,
                    format!("unknown process_id: {}", att.process_id),
                ))
                .await;
                return Ok(());
            };
            let terminal = proc_handle.exit_rx.borrow().is_some();
            send_resp(response_envelope::Response::ProcessAttached(
                ProcessAttached { terminal },
            ))
            .await;
            pump_process_io(proc_handle, inbound, tx, true).await;
        }

        request_envelope::Request::Exec(exec_req) => {
            let Some(spec) = exec_req.spec else {
                send_resp(err_resp(BoundaryErrorKind::Invalid, "Exec missing spec")).await;
                return Ok(());
            };
            if spec.runtime_helper == Some(RuntimeHelper::Sftp as i32) {
                if spec.pty {
                    send_resp(err_resp(
                        BoundaryErrorKind::Invalid,
                        "SFTP runtime helper does not support PTY",
                    ))
                    .await;
                    return Ok(());
                }
                if spec.workdir.as_deref().is_some_and(|w| !w.is_empty()) {
                    send_resp(err_resp(
                        BoundaryErrorKind::Invalid,
                        "SFTP runtime helper does not accept a working directory override",
                    ))
                    .await;
                    return Ok(());
                }
                let proc_id = format!("sftp-{}", Uuid::new_v4().simple());
                send_resp(response_envelope::Response::ExecStarted(ExecStarted {
                    process_id: proc_id,
                    pty: false,
                }))
                .await;
                serve_sftp_over_exchange(state.provisioned.workdir.clone(), inbound, tx).await;
                return Ok(());
            }
            let Some(profile) = state.seatbelt_profile.read().await.clone() else {
                send_resp(err_resp(
                    BoundaryErrorKind::Unavailable,
                    "boundary not running",
                ))
                .await;
                return Ok(());
            };
            let (program, args) = resolve_exec_command(&spec);
            let workdir = resolve_workdir(spec.workdir.as_deref(), &state.provisioned.workdir);
            let provider_env = state.provider_env.read().await.clone();
            let capture_port = state.capture_proxy.lock().await.as_ref().map(|p| p.port);
            let ca_path = state.ca_bundle_path.read().await.clone();
            let extra_env: Vec<(String, String)> = spec
                .env
                .iter()
                .map(|e| (e.name.clone(), e.value.clone()))
                .collect();
            let proc_id = format!("exec-{}", Uuid::new_v4().simple());

            match spawn_sandboxed_process(
                &proc_id,
                ProcessKind::Exec,
                &profile,
                &program,
                &args,
                &workdir,
                &state.provisioned.runtime_dir,
                &provider_env,
                &extra_env,
                capture_port,
                ca_path.as_deref(),
                spec.pty,
                state.provisioned.memory_limit_bytes,
                Arc::clone(&state.events),
                Arc::clone(&state.events_notify),
            ) {
                Ok(managed) => {
                    let proc_handle = Arc::new(managed);
                    state
                        .processes
                        .write()
                        .await
                        .insert(proc_id.clone(), Arc::clone(&proc_handle));
                    send_resp(response_envelope::Response::ExecStarted(ExecStarted {
                        process_id: proc_id,
                        pty: spec.pty,
                    }))
                    .await;
                    pump_process_io(proc_handle, inbound, tx, false).await;
                }
                Err(e) => {
                    send_resp(err_resp(BoundaryErrorKind::Process, e)).await;
                }
            }
        }

        request_envelope::Request::Wait(w) => {
            let Some(proc_handle) = state.processes.read().await.get(&w.process_id).cloned() else {
                send_resp(err_resp(
                    BoundaryErrorKind::Process,
                    format!("unknown process_id: {}", w.process_id),
                ))
                .await;
                return Ok(());
            };
            let mut exit_rx = proc_handle.exit_rx.clone();
            let status = loop {
                let current = *exit_rx.borrow();
                if let Some(st) = current {
                    break st;
                }
                if exit_rx.changed().await.is_err() {
                    break ExitStatus {
                        status: Some(exit_status::Status::Exited(1)),
                    };
                }
            };
            send_resp(response_envelope::Response::Exited(Exited {
                status: Some(status),
            }))
            .await;
        }

        request_envelope::Request::Signal(sig) => {
            let proc_handle = state.processes.read().await.get(&sig.process_id).cloned();
            if let Some(proc_handle) = proc_handle {
                let posix = match BoundarySignal::try_from(sig.signal) {
                    Ok(BoundarySignal::Kill) => libc::SIGKILL,
                    Ok(BoundarySignal::Int) => libc::SIGINT,
                    Ok(BoundarySignal::Hup) => libc::SIGHUP,
                    _ => libc::SIGTERM,
                };
                signal_process_group(proc_handle.pid as i32, posix);
                let resp = response_envelope::Response::Signaled(Signaled {});
                state.record_replay(&request_id, &resp).await;
                send_resp(resp).await;
            } else {
                send_resp(err_resp(
                    BoundaryErrorKind::Process,
                    format!("unknown process_id: {}", sig.process_id),
                ))
                .await;
            }
        }

        request_envelope::Request::Terminate(term) => {
            let proc_handle = state.processes.read().await.get(&term.process_id).cloned();
            if let Some(proc_handle) = proc_handle {
                signal_process_group(proc_handle.pid as i32, libc::SIGTERM);
            }
            let resp = response_envelope::Response::Terminated(Terminated {});
            state.record_replay(&request_id, &resp).await;
            send_resp(resp).await;
        }

        request_envelope::Request::TerminateBoundary(_) => {
            state.terminate_all().await;
            let resp = response_envelope::Response::BoundaryTerminated(BoundaryTerminated {});
            state.record_replay(&request_id, &resp).await;
            send_resp(resp).await;
        }

        request_envelope::Request::Resize(r) => {
            let proc_handle = state.processes.read().await.get(&r.process_id).cloned();
            if let Some(proc_handle) = proc_handle {
                if let Some(master) = &proc_handle.pty_master {
                    if let Ok(file) = master.lock() {
                        let _ = PtyPair::resize_master(&file, r.rows as u16, r.cols as u16);
                    }
                    signal_process_group(proc_handle.pid as i32, libc::SIGWINCH);
                }
                let resp = response_envelope::Response::Resized(Resized {});
                state.record_replay(&request_id, &resp).await;
                send_resp(resp).await;
            } else {
                send_resp(err_resp(
                    BoundaryErrorKind::Process,
                    format!("unknown process_id: {}", r.process_id),
                ))
                .await;
            }
        }

        request_envelope::Request::LoopbackConnect(lc) => {
            let addr = format!("{}:{}", lc.host, lc.port);
            match connect_tcp_nodelay_best_effort(&addr).await {
                Ok(stream) => {
                    send_resp(response_envelope::Response::LoopbackConnected(
                        LoopbackConnected {},
                    ))
                    .await;
                    relay_tcp_over_exchange(stream, inbound, tx).await;
                }
                Err(e) => {
                    send_resp(err_resp(
                        BoundaryErrorKind::Unavailable,
                        format!("loopback connect {addr}: {e}"),
                    ))
                    .await;
                }
            }
        }

        request_envelope::Request::AcceptNetwork(_) => {
            let pending = {
                let mut rx = state.net_rx.lock().await;
                rx.recv().await
            };
            let Some(conn) = pending else {
                send_resp(err_resp(
                    BoundaryErrorKind::Terminated,
                    "boundary network queue closed",
                ))
                .await;
                return Ok(());
            };

            send_resp(response_envelope::Response::NetworkConnected(
                NetworkConnected {
                    identity: Some(conn.identity),
                    destination: conn.destination,
                    socket: None,
                    policy_generation: 0,
                    timing: None,
                },
            ))
            .await;

            let Some(Ok(decision_frame)) = inbound.next().await else {
                let _ = conn.decision_tx.send(Err("supervisor disconnected".into()));
                return Ok(());
            };
            let Some(exchange_frame::Payload::TcpOpenDecision(decision)) = decision_frame.payload
            else {
                let _ = conn
                    .decision_tx
                    .send(Err("expected TcpOpenDecision".into()));
                return Ok(());
            };
            match decision.decision {
                Some(tcp_open_decision::Decision::RelayReady(_)) => {
                    let (to_sup_tx, mut to_sup_rx) = mpsc::channel::<Vec<u8>>(64);
                    let (from_sup_tx, from_sup_rx) = mpsc::channel::<Vec<u8>>(64);
                    if conn
                        .decision_tx
                        .send(Ok(RelayChannels {
                            to_supervisor: to_sup_tx,
                            from_supervisor: from_sup_rx,
                        }))
                        .is_err()
                    {
                        return Ok(());
                    }

                    let tx_out = tx.clone();
                    let upload = tokio::spawn(async move {
                        while let Some(chunk) = to_sup_rx.recv().await {
                            if tx_out
                                .send(Ok(ExchangeFrame {
                                    payload: Some(exchange_frame::Payload::RelayData(chunk)),
                                }))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });

                    while let Some(Ok(frame)) = inbound.next().await {
                        if let Some(exchange_frame::Payload::RelayData(data)) = frame.payload
                            && from_sup_tx.send(data).await.is_err()
                        {
                            break;
                        }
                    }
                    drop(from_sup_tx);
                    let _ = upload.await;
                }
                Some(tcp_open_decision::Decision::Denied(code)) => {
                    let _ = conn
                        .decision_tx
                        .send(Err(format!("denied by policy (code={code})")));
                }
                None => {
                    let _ = conn.decision_tx.send(Err("empty TcpOpenDecision".into()));
                }
            }
        }

        request_envelope::Request::OpenMediation(_) => {
            send_resp(err_resp(
                BoundaryErrorKind::Invalid,
                "OpenMediation must use Mediate RPC",
            ))
            .await;
        }

        request_envelope::Request::ReadProcessEvents(rpe) => {
            let mut batch = state.events.lock().map_or_else(
                |_| ProcessEvents::default(),
                |mut l| l.read(rpe.after_sequence),
            );
            if batch.events.is_empty() && rpe.wait {
                let _ = tokio::time::timeout(
                    Duration::from_millis(250),
                    state.events_notify.notified(),
                )
                .await;
                batch = state.events.lock().map_or_else(
                    |_| ProcessEvents::default(),
                    |mut l| l.read(rpe.after_sequence),
                );
            }
            send_resp(response_envelope::Response::ProcessEvents(batch)).await;
        }
    }

    Ok(())
}

fn is_replayable(req: &request_envelope::Request) -> bool {
    matches!(
        req,
        request_envelope::Request::Attach(_)
            | request_envelope::Request::Confirm(_)
            | request_envelope::Request::StartAgent(_)
            | request_envelope::Request::UpdateProviderEnvironment(_)
            | request_envelope::Request::Signal(_)
            | request_envelope::Request::Terminate(_)
            | request_envelope::Request::TerminateBoundary(_)
            | request_envelope::Request::Resize(_)
    )
}

fn safe_join(base: &Path, rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel.trim_start_matches('/'));
    let mut out = base.to_path_buf();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            _ => return Err(format!("invalid provider_files path: {rel}")),
        }
    }
    if out == base {
        return Err(format!("empty provider_files path: {rel}"));
    }
    Ok(out)
}

fn err_resp(kind: BoundaryErrorKind, message: impl Into<String>) -> response_envelope::Response {
    response_envelope::Response::Error(ProtoBoundaryError {
        kind: kind as i32,
        message: message.into(),
    })
}

async fn collect_process_snapshots(state: &BoundaryState) -> Vec<ProcessSnapshot> {
    state
        .processes
        .read()
        .await
        .values()
        .map(|p| {
            let status = *p.exit_rx.borrow();
            let len = p.retained_bytes.lock().map_or(0, |b| b.len() as u64);
            ProcessSnapshot {
                process_id: p.process_id.clone(),
                kind: p.kind as i32,
                terminal: status.is_some(),
                status,
                retained_output: Some(OutputWindow {
                    first_sequence: 0,
                    next_sequence: len,
                    truncated: false,
                }),
            }
        })
        .collect()
}

fn resolve_workdir(requested: Option<&str>, default_workdir: &Path) -> PathBuf {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("/sandbox" | ".") => default_workdir.to_path_buf(),
        Some(path) if path.starts_with("/sandbox/") => {
            default_workdir.join(path.trim_start_matches("/sandbox/"))
        }
        Some(path) => {
            let p = Path::new(path);
            if p.is_absolute() && p.is_dir() {
                p.to_path_buf()
            } else {
                default_workdir.to_path_buf()
            }
        }
    }
}

fn resolve_exec_command(spec: &ExecSpec) -> (String, Vec<String>) {
    if !spec.program.is_empty() {
        return (spec.program.clone(), spec.args.clone());
    }
    if let Some(shell) = &spec.shell {
        let mut args = Vec::new();
        if shell.login {
            args.push("-l".to_string());
        }
        if let Some(cmd) = &shell.command {
            args.push("-c".to_string());
            args.push(cmd.clone());
        }
        return ("/bin/sh".to_string(), args);
    }
    ("/bin/sh".to_string(), Vec::new())
}

#[allow(clippy::too_many_arguments, unsafe_code)]
fn spawn_sandboxed_process(
    process_id: &str,
    kind: ProcessKind,
    profile: &str,
    program: &str,
    args: &[String],
    workdir: &Path,
    runtime_dir: &Path,
    provider_env: &HashMap<String, String>,
    extra_env: &[(String, String)],
    capture_proxy_port: Option<u16>,
    ca_bundle_path: Option<&Path>,
    use_pty: bool,
    memory_limit_bytes: Option<u64>,
    events: Arc<StdMutex<ProcessEventLog>>,
    events_notify: Arc<Notify>,
) -> Result<ManagedProcess, String> {
    let home = runtime_dir.join("home");
    let tmp = runtime_dir.join("tmp");
    let _ = std::fs::create_dir_all(&home);
    let _ = std::fs::create_dir_all(&tmp);

    let mut cmd = Command::new(SANDBOX_EXEC);
    cmd.arg("-p")
        .arg(profile)
        .arg(program)
        .args(args)
        .current_dir(workdir)
        .env_clear();

    for key in ["LANG", "LC_ALL", "LC_CTYPE", "PATH", "TERM", "TZ", "USER"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("HOME", &home);
    cmd.env("TMPDIR", &tmp);
    cmd.env("TERM", "xterm-256color");

    if let Some(port) = capture_proxy_port {
        let url = format!("http://127.0.0.1:{port}");
        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env(k, &url);
        }
    }
    if let Some(ca) = ca_bundle_path {
        for k in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"] {
            cmd.env(k, ca);
        }
    }
    for (k, v) in provider_env {
        cmd.env(k, v);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let (out_tx, out_rx) = mpsc::channel::<OutputChunk>(128);
    let (exit_tx, exit_rx) = watch::channel::<Option<ExitStatus>>(None);
    let retained_bytes = Arc::new(StdMutex::new(Vec::<u8>::new()));
    let program_name = program.to_string();

    if use_pty {
        let pair = PtyPair::open(24, 80).map_err(|e| format!("openpty: {e}"))?;
        let slave_fd = pair.slave.as_raw_fd();
        // SAFETY: `slave_fd` is a valid open PTY slave descriptor.
        let stdin_fd = unsafe { libc::dup(slave_fd) };
        // SAFETY: `slave_fd` is a valid open PTY slave descriptor.
        let stdout_fd = unsafe { libc::dup(slave_fd) };
        // SAFETY: `slave_fd` is a valid open PTY slave descriptor.
        let stderr_fd = unsafe { libc::dup(slave_fd) };
        if stdin_fd < 0 || stdout_fd < 0 || stderr_fd < 0 {
            return Err("dup PTY slave failed".into());
        }
        // SAFETY: `stdin_fd`, `stdout_fd`, `stderr_fd` are newly dup'd valid fds;
        // `pre_exec` invokes only async-signal-safe POSIX calls (`setsid`, `ioctl`, `setrlimit`).
        unsafe {
            cmd.stdin(Stdio::from_raw_fd(stdin_fd))
                .stdout(Stdio::from_raw_fd(stdout_fd))
                .stderr(Stdio::from_raw_fd(stderr_fd));
            cmd.pre_exec(move || {
                libc::setsid();
                libc::ioctl(0, libc::c_ulong::from(libc::TIOCSCTTY), 0);
                apply_memory_limit(memory_limit_bytes)?;
                Ok(())
            });
        }
        let mut child = cmd.spawn().map_err(|e| format!("spawn {program}: {e}"))?;
        let pid = child.id();
        drop(pair.slave);

        if let Ok(mut log) = events.lock() {
            log.push(
                pid,
                program_name.clone(),
                process_event::Event::Launched(ProcessLaunched {}),
            );
            events_notify.notify_waiters();
        }

        // SAFETY: `pair.master` transfers exclusive fd ownership to `File`.
        let master_file = unsafe { File::from_raw_fd(pair.master.into_raw_fd()) };
        let master_read = master_file
            .try_clone()
            .map_err(|e| format!("clone pty master: {e}"))?;
        let master_arc = Arc::new(StdMutex::new(master_file));
        let retained_writer = Arc::clone(&retained_bytes);

        std::thread::spawn(move || {
            let mut f = master_read;
            let mut buf = [0u8; 16 * 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let slice = &buf[..n];
                        append_retained(&retained_writer, slice);
                        if out_tx
                            .blocking_send(OutputChunk::Stdout(slice.to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        std::thread::spawn(move || {
            let status = child.wait().map_or(
                ExitStatus {
                    status: Some(exit_status::Status::Exited(1)),
                },
                to_proto_exit_status,
            );
            if let Ok(mut log) = events.lock() {
                log.push(pid, program_name, process_event::Event::Exited(status));
                events_notify.notify_waiters();
            }
            let _ = exit_tx.send(Some(status));
        });

        Ok(ManagedProcess {
            process_id: process_id.to_string(),
            kind,
            pid,
            pty_master: Some(Arc::clone(&master_arc)),
            stdin: ProcessStdin::Pty(master_arc),
            output_rx: Mutex::new(Some(out_rx)),
            retained_bytes,
            exit_rx,
        })
    } else {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.process_group(0);
        if memory_limit_bytes.is_some() {
            // SAFETY: `setrlimit` is async-signal-safe in `pre_exec`.
            unsafe {
                cmd.pre_exec(move || apply_memory_limit(memory_limit_bytes));
            }
        }

        let mut child = cmd.spawn().map_err(|e| format!("spawn {program}: {e}"))?;
        let pid = child.id();

        if let Ok(mut log) = events.lock() {
            log.push(
                pid,
                program_name.clone(),
                process_event::Event::Launched(ProcessLaunched {}),
            );
            events_notify.notify_waiters();
        }

        let mut child_stdin = child.stdin.take().expect("piped stdin");
        let mut child_stdout = child.stdout.take().expect("piped stdout");
        let mut child_stderr = child.stderr.take().expect("piped stderr");

        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(64);
        std::thread::spawn(move || {
            while let Some(data) = stdin_rx.blocking_recv() {
                if child_stdin.write_all(&data).is_err() {
                    break;
                }
                let _ = child_stdin.flush();
            }
        });

        let out_tx_stdout = out_tx.clone();
        let retained_writer = Arc::clone(&retained_bytes);
        std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match child_stdout.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let slice = &buf[..n];
                        append_retained(&retained_writer, slice);
                        if out_tx_stdout
                            .blocking_send(OutputChunk::Stdout(slice.to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match child_stderr.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx
                            .blocking_send(OutputChunk::Stderr(buf[..n].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        std::thread::spawn(move || {
            let status = child.wait().map_or(
                ExitStatus {
                    status: Some(exit_status::Status::Exited(1)),
                },
                to_proto_exit_status,
            );
            if let Ok(mut log) = events.lock() {
                log.push(pid, program_name, process_event::Event::Exited(status));
                events_notify.notify_waiters();
            }
            let _ = exit_tx.send(Some(status));
        });

        Ok(ManagedProcess {
            process_id: process_id.to_string(),
            kind,
            pid,
            pty_master: None,
            stdin: ProcessStdin::Pipe(Mutex::new(Some(stdin_tx))),
            output_rx: Mutex::new(Some(out_rx)),
            retained_bytes,
            exit_rx,
        })
    }
}

fn append_retained(retained: &StdMutex<Vec<u8>>, chunk: &[u8]) {
    if let Ok(mut buf) = retained.lock() {
        buf.extend_from_slice(chunk);
        if buf.len() > MAX_RETAINED_OUTPUT_BYTES {
            let overflow = buf.len() - MAX_RETAINED_OUTPUT_BYTES;
            buf.drain(..overflow);
        }
    }
}

fn to_proto_exit_status(st: std::process::ExitStatus) -> ExitStatus {
    st.code().map_or_else(
        || {
            st.signal().map_or(
                ExitStatus {
                    status: Some(exit_status::Status::Exited(1)),
                },
                |sig| ExitStatus {
                    status: Some(exit_status::Status::Signaled(sig)),
                },
            )
        },
        |code| ExitStatus {
            status: Some(exit_status::Status::Exited(code)),
        },
    )
}

async fn pump_process_io(
    proc_handle: Arc<ManagedProcess>,
    inbound: &mut Streaming<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame>,
    tx: mpsc::Sender<Result<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame, Status>>,
    replay_retained: bool,
) {
    use crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame;

    let maybe_out_rx = proc_handle.output_rx.lock().await.take();
    let mut exit_rx = proc_handle.exit_rx.clone();
    let initial_bytes = if replay_retained && maybe_out_rx.is_none() {
        proc_handle
            .retained_bytes
            .lock()
            .map_or_else(|_| Vec::new(), |b| b.clone())
    } else {
        Vec::new()
    };

    let tx_out = tx.clone();
    let output_task = tokio::spawn(async move {
        if !initial_bytes.is_empty() {
            let _ = tx_out
                .send(Ok(ExchangeFrame {
                    payload: Some(exchange_frame::Payload::Stdout(initial_bytes)),
                }))
                .await;
        }
        if let Some(mut out_rx) = maybe_out_rx {
            while let Some(chunk) = out_rx.recv().await {
                let payload = match chunk {
                    OutputChunk::Stdout(b) => exchange_frame::Payload::Stdout(b),
                    OutputChunk::Stderr(b) => exchange_frame::Payload::Stderr(b),
                };
                if tx_out
                    .send(Ok(ExchangeFrame {
                        payload: Some(payload),
                    }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
        let status = loop {
            let current = *exit_rx.borrow();
            if let Some(st) = current {
                break st;
            }
            if exit_rx.changed().await.is_err() {
                break ExitStatus {
                    status: Some(exit_status::Status::Exited(0)),
                };
            }
        };
        let _ = tx_out
            .send(Ok(ExchangeFrame {
                payload: Some(exchange_frame::Payload::Exit(status)),
            }))
            .await;
    });

    while let Some(Ok(frame)) = inbound.next().await {
        match frame.payload {
            Some(exchange_frame::Payload::Stdin(bytes)) => match &proc_handle.stdin {
                ProcessStdin::Pty(master) => {
                    if let Ok(mut f) = master.lock() {
                        let _ = f.write_all(&bytes);
                        let _ = f.flush();
                    }
                }
                ProcessStdin::Pipe(pipe_slot) => {
                    let tx_opt = pipe_slot.lock().await.clone();
                    if let Some(pipe_tx) = tx_opt {
                        let _ = pipe_tx.send(bytes).await;
                    }
                }
            },
            Some(exchange_frame::Payload::StdinClosed(_)) => {
                if let ProcessStdin::Pipe(pipe_slot) = &proc_handle.stdin {
                    let _ = pipe_slot.lock().await.take();
                }
                break;
            }
            _ => {}
        }
    }
    if let ProcessStdin::Pipe(pipe_slot) = &proc_handle.stdin {
        let _ = pipe_slot.lock().await.take();
    }

    let _ = output_task.await;
}

async fn serve_sftp_over_exchange(
    workdir: PathBuf,
    inbound: &mut Streaming<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame>,
    tx: mpsc::Sender<Result<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame, Status>>,
) {
    use crate::proto::openshell::sandbox::protocol::v1::{ExchangeFrame, ExitStatus};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let (mut client_read, mut client_write) = tokio::io::split(client_io);

    let server_task = tokio::spawn(async move {
        crate::sftp::serve(server_io, workdir).await;
    });

    let tx_out = tx.clone();
    let output_task = tokio::spawn(async move {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = client_read.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if tx_out
                .send(Ok(ExchangeFrame {
                    payload: Some(exchange_frame::Payload::Stdout(buf[..n].to_vec())),
                }))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    while let Some(Ok(frame)) = inbound.next().await {
        match frame.payload {
            Some(exchange_frame::Payload::Stdin(data)) => {
                if client_write.write_all(&data).await.is_err() {
                    break;
                }
            }
            Some(exchange_frame::Payload::StdinClosed(_)) => {
                let _ = client_write.shutdown().await;
                break;
            }
            _ => {}
        }
    }
    drop(client_write);
    let _ = server_task.await;
    let _ = output_task.await;

    let _ = tx
        .send(Ok(ExchangeFrame {
            payload: Some(exchange_frame::Payload::Exit(ExitStatus {
                status: Some(exit_status::Status::Exited(0)),
            })),
        }))
        .await;
}

async fn relay_tcp_over_exchange(
    stream: TcpStream,
    inbound: &mut Streaming<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame>,
    tx: mpsc::Sender<Result<crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame, Status>>,
) {
    use crate::proto::openshell::sandbox::protocol::v1::ExchangeFrame;

    let (mut rd, mut wr) = stream.into_split();
    let tx_out = tx.clone();
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx_out
                        .send(Ok(ExchangeFrame {
                            payload: Some(exchange_frame::Payload::RelayData(buf[..n].to_vec())),
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    while let Some(Ok(frame)) = inbound.next().await {
        if let Some(exchange_frame::Payload::RelayData(data)) = frame.payload
            && wr.write_all(&data).await.is_err()
        {
            break;
        }
    }
    let _ = wr.shutdown().await;
    let _ = read_task.await;
}

/// Wrapper implementing `tonic::transport::server::Connected` for `TlsStream<UnixStream>`.
struct TlsUnixStream(TlsStream<UnixStream>);

impl Connected for TlsUnixStream {
    type ConnectInfo = ();

    fn connect_info(&self) -> Self::ConnectInfo {}
}

impl AsyncRead for TlsUnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsUnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Serve `IsolationBackend` + `SandboxProtocol` over TLS 1.3 (ALPN h2) on a Unix socket.
pub async fn serve_tls_uds(
    socket_path: PathBuf,
    server_config: Arc<rustls::ServerConfig>,
    backend: DeltaboxIsolationBackend,
) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

    let acceptor = TlsAcceptor::from(server_config);
    let (conn_tx, conn_rx) = mpsc::channel::<Result<TlsUnixStream, std::io::Error>>(64);

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((unix_stream, _)) => {
                    let acceptor = acceptor.clone();
                    let tx = conn_tx.clone();
                    tokio::spawn(async move {
                        match acceptor.accept(unix_stream).await {
                            Ok(tls_stream) => {
                                let _ = tx.send(Ok(TlsUnixStream(tls_stream))).await;
                            }
                            Err(err) => {
                                warn!("isolation backend TLS handshake failed: {err}");
                            }
                        }
                    });
                }
                Err(err) => {
                    warn!("isolation backend UDS accept error: {err}");
                    break;
                }
            }
        }
    });

    info!(socket = %socket_path.display(), "serving IsolationBackend + SandboxProtocol (TLS 1.3 h2 UDS)");
    tonic::transport::Server::builder()
        .add_service(IsolationBackendServer::new(backend.clone()))
        .add_service(SandboxProtocolServer::new(backend))
        .serve_with_incoming(ReceiverStream::new(conn_rx))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_join_rejects_traversal() {
        let base = Path::new("/tmp/pf");
        assert_eq!(
            safe_join(base, "aws/config").unwrap(),
            PathBuf::from("/tmp/pf/aws/config")
        );
        assert!(safe_join(base, "../etc/passwd").is_err());
        assert!(safe_join(base, "").is_err());
    }

    #[test]
    fn process_event_log_tracks_sequence_and_ack() {
        let mut log = ProcessEventLog::new();
        log.push(
            100,
            "/bin/sh".into(),
            process_event::Event::Launched(ProcessLaunched {}),
        );
        log.push(
            100,
            "/bin/sh".into(),
            process_event::Event::Exited(ExitStatus {
                status: Some(exit_status::Status::Exited(0)),
            }),
        );
        let first = log.read(None);
        assert_eq!(first.events.len(), 2);
        assert_eq!(first.events[0].sequence, 1);
        assert_eq!(first.events[1].sequence, 2);

        let second = log.read(Some(1));
        assert_eq!(second.events.len(), 1);
        assert_eq!(second.events[0].sequence, 2);
    }
}
