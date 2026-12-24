// SPDX-License-Identifier: Apache-2.0

//! `openshell-deltabox` — external macOS Seatbelt compute driver and isolation
//! backend for `OpenShell`.

mod auth;
mod compute_driver;
mod identity;
mod isolation_backend;
mod net_proxy;
mod proto;
mod pty;
mod seatbelt;
mod sftp;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::auth::EphemeralTlsBundle;
use crate::compute_driver::{
    ComputeDriverConfig, DEFAULT_ADMISSION_POLICY_ACK, DeltaboxComputeDriver,
};
use crate::isolation_backend::{BoundaryRegistry, DeltaboxIsolationBackend};

#[derive(Parser, Debug)]
#[command(
    name = "openshell-deltabox",
    version,
    about = "External macOS Seatbelt compute driver & isolation backend for OpenShell"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Serve both the `ComputeDriver` UDS and the TLS 1.3 `IsolationBackend` UDS.
    Serve(ServeArgs),
}

#[derive(clap::Args, Debug)]
struct ServeArgs {
    /// Driver name reported to `OpenShell` gateway (must match gateway.toml).
    #[arg(
        long,
        default_value = "deltabox",
        env = "OPENSHELL_DELTABOX_DRIVER_NAME"
    )]
    driver_name: String,

    /// Unix socket path for the `ComputeDriver` gRPC service.
    #[arg(long, env = "OPENSHELL_DELTABOX_COMPUTE_SOCKET")]
    compute_socket: PathBuf,

    /// Unix socket path for the TLS 1.3 `IsolationBackend` + `SandboxProtocol` service.
    #[arg(long, env = "OPENSHELL_DELTABOX_ISOLATION_SOCKET")]
    isolation_socket: PathBuf,

    /// Directory where per-sandbox workdirs, runtimes, and supervisor launch files live.
    #[arg(long, env = "OPENSHELL_DELTABOX_STATE_DIR")]
    state_dir: PathBuf,

    /// Path to the `openshell-supervisor` binary to launch per sandbox.
    #[arg(
        long,
        default_value = "openshell-supervisor",
        env = "OPENSHELL_SUPERVISOR_BIN"
    )]
    supervisor_bin: PathBuf,

    /// `OpenShell` gateway gRPC endpoint passed to each launched supervisor.
    #[arg(
        long,
        default_value = "http://127.0.0.1:8080",
        env = "OPENSHELL_GATEWAY_ENDPOINT"
    )]
    gateway_endpoint: String,

    /// Optional gateway TLS CA certificate file passed to each supervisor.
    #[arg(long, env = "OPENSHELL_GATEWAY_TLS_CA")]
    gateway_tls_ca: Option<PathBuf>,

    /// Optional gateway TLS server name passed to each supervisor.
    #[arg(long, env = "OPENSHELL_GATEWAY_TLS_SERVER_NAME")]
    gateway_tls_server_name: Option<String>,

    /// Resource admission policy acknowledgement string (empty if disabled on gateway).
    #[arg(
        long,
        default_value = DEFAULT_ADMISSION_POLICY_ACK,
        env = "OPENSHELL_DELTABOX_ADMISSION_POLICY"
    )]
    resource_admission_policy: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => run_serve(args).await,
    }
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    std::fs::create_dir_all(&args.state_dir)
        .with_context(|| format!("create state dir {}", args.state_dir.display()))?;

    let tls_bundle = EphemeralTlsBundle::generate("openshell-deltabox.local")?;
    let registry = BoundaryRegistry::new();
    let iso_backend = DeltaboxIsolationBackend::new(registry.clone());

    let compute_driver = DeltaboxComputeDriver::new(
        ComputeDriverConfig {
            driver_name: args.driver_name,
            state_dir: args.state_dir,
            isolation_socket_path: args.isolation_socket.clone(),
            supervisor_bin: args.supervisor_bin,
            gateway_endpoint: args.gateway_endpoint,
            gateway_tls_ca: args.gateway_tls_ca,
            gateway_tls_server_name: args.gateway_tls_server_name,
            isolation_tls_server_name: tls_bundle.server_name,
            isolation_tls_ca_pem: tls_bundle.ca_cert_pem,
            resource_admission_policy: args.resource_admission_policy,
        },
        registry,
    );

    info!("starting openshell-deltabox services");
    let iso_task = tokio::spawn(isolation_backend::serve_tls_uds(
        args.isolation_socket,
        tls_bundle.server_config,
        iso_backend,
    ));
    let compute_task = tokio::spawn(compute_driver::serve_uds(
        args.compute_socket,
        compute_driver,
    ));

    tokio::select! {
        res = iso_task => {
            res??;
        }
        res = compute_task => {
            res??;
        }
        _ = tokio::signal::ctrl_c() => {
            info!("received ctrl-c, shutting down openshell-deltabox");
        }
    }

    Ok(())
}
