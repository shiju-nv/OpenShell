// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! SSH connection and proxy utilities.

mod upload;

use crate::color::Colorize;
use crate::tls::{
    GrpcClient, TlsOptions, grpc_client, owner_replica, retry_unrouted, routed_to, with_owner_hint,
};
use miette::{IntoDiagnostic, Report, Result, WrapErr};
#[cfg(unix)]
use nix::sys::signal::Signal;
use openshell_core::forward::{
    ForwardSpec, SandboxProxyCommand, format_gateway_url, resolve_ssh_gateway, sandbox_ssh_args,
    shell_escape, supports_direct_ssh, validate_ssh_session_response, write_forward_pid,
};
use openshell_core::proto::{
    CreateSshSessionRequest, CreateSshSessionResponse, GetSandboxRequest, SandboxPhase,
    SshRelayTarget, TcpForwardFrame, TcpForwardInit, tcp_forward_init,
};
use openshell_core::ssh_handoff::{
    PreparedProxy, RelayAuthorization, SshAdmissionError, SshCleanup, SshTarget,
};
use openshell_core::ssh_host_key::{
    HostKeyCheck, HostKeyExpectation, HostKeyGate, KnownHostsPin, SandboxSshTarget,
    host_key_alias as host_alias, permit_unverified,
};
use openshell_core::upload::{
    DestinationKind as UploadDestinationKind, ExpectedDestination, UploadPlan,
};
use openshell_core::{ObjectId, driver_mounts};
use std::fs;
use std::future::Future;
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command as TokioCommand};
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::AsciiMetadataValue;

/// Time budget for the local listener to become reachable after `ssh` starts.
/// This is a user-visible readiness deadline for both foreground and background
/// forwards, not a soft cleanup grace period.
const FORWARD_LISTENER_READINESS_TIMEOUT: Duration = Duration::from_secs(10);
/// Delay between listener/PID probes within the configured timeout.
const FORWARD_LISTENER_PROBE_INTERVAL: Duration = Duration::from_millis(50);
/// Per-attempt connect timeout, so one hung probe cannot consume the whole
/// grace period.
const FORWARD_LISTENER_CONNECT_TIMEOUT: Duration = Duration::from_millis(200);
/// Time budget for the supervisor relay to register after a fast canonical
/// command has already reported its terminal result.
const TERMINAL_RELAY_REGISTRATION_TIMEOUT: Duration = Duration::from_secs(5);
/// An SSH client that remained alive for this long was attached successfully,
/// rather than failing during initial authentication or setup.
const CONNECT_ESTABLISHED_DURATION: Duration = Duration::from_secs(2);
/// Briefly wait for the gateway lifecycle projection to catch up with an SSH
/// exit status before treating status 255 as a transport failure.
const CONNECT_TERMINAL_STATUS_TIMEOUT: Duration = Duration::from_millis(500);
const CONNECT_TERMINAL_STATUS_INTERVAL: Duration = Duration::from_millis(50);
/// Time allowed to restore an established canonical-main attachment after its
/// transport is lost.
const CONNECT_RECOVERY_TIMEOUT: Duration = Duration::from_mins(1);
const CONNECT_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(250);
const CONNECT_RETRY_MAX_DELAY: Duration = Duration::from_secs(5);
const CONNECT_CHILD_TERMINATION_TIMEOUT: Duration = Duration::from_secs(5);
const SSH_TRANSPORT_FAILURE_EXIT_CODE: i32 = 255;
const SYNC_RETRY_ATTEMPTS: usize = 4;
const SYNC_RETRY_DELAY: Duration = Duration::from_secs(2);
static DEFAULT_SSH_LOG_LEVEL: OnceLock<&'static str> = OnceLock::new();

/// Set the SSH log level derived from CLI verbosity before starting commands.
pub fn set_default_ssh_log_level(level: &'static str) {
    DEFAULT_SSH_LOG_LEVEL
        .set(level)
        .expect("SSH log level is configured only once");
}

#[derive(Clone, Copy, Debug)]
pub enum Editor {
    Vscode,
    Cursor,
}

impl Editor {
    fn binary(self) -> &'static str {
        match self {
            Self::Vscode => "code",
            Self::Cursor => "cursor",
        }
    }

    fn remote_target(host_alias: &str) -> String {
        format!("ssh-remote+{host_alias}")
    }

    fn label(self) -> &'static str {
        match self {
            Self::Vscode => "VS Code",
            Self::Cursor => "Cursor",
        }
    }
}

struct SshSessionConfig {
    target: SshTarget,
    client: GrpcClient,
    main_terminal: bool,
}

impl SshSessionConfig {
    async fn prepare(&self) -> Result<PreparedProxy> {
        self.prepare_within(None).await
    }

    async fn prepare_within(
        &self,
        registration_timeout: Option<Duration>,
    ) -> Result<PreparedProxy> {
        let proxy = self
            .target
            .prepare(self.client.clone(), registration_timeout)
            .await?;
        if let Some(warning) = proxy.command().unverified_warning() {
            eprintln!("{warning}");
        }
        Ok(proxy)
    }
}

async fn ssh_session_config(
    server: &str,
    name: &str,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<SshSessionConfig> {
    let mut client = grpc_client(server, tls).await?;

    let (sandbox, replica, direct_ssh) = lookup_ssh_sandbox(&mut client, name, workspace).await?;
    let gateway_name = tls
        .gateway_name()
        .ok_or_else(|| miette::miette!("gateway name is required to build SSH proxy command"))?;
    let mut target = SshTarget::new(server, gateway_name, name, workspace, sandbox.object_id());
    target.direct_ssh = Some(direct_ssh);
    target
        .host_key_fingerprint
        .clone_from(&sandbox.host_key_fingerprint);
    target.gateway_insecure = tls.gateway_insecure;
    target.replica = replica
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    Ok(SshSessionConfig {
        target,
        client,
        main_terminal: sandbox.spec.as_ref().is_none_or(|spec| spec.tty),
    })
}

fn ssh_base_command(proxy_command: &SandboxProxyCommand) -> Command {
    // An explicit environment override wins over the CLI verbosity default.
    let ssh_log_level = std::env::var("OPENSHELL_SSH_LOG_LEVEL").unwrap_or_else(|_| {
        DEFAULT_SSH_LOG_LEVEL
            .get()
            .copied()
            .unwrap_or("ERROR")
            .to_string()
    });

    let mut command = Command::new("ssh");
    // Nested ProxyCommand processes inherit the effective verbosity too.
    command.env("OPENSHELL_SSH_LOG_LEVEL", &ssh_log_level);
    command
        .args(sandbox_ssh_args(proxy_command, &ssh_log_level))
        // Detect a dead relay within ~45s. The relay rides on a TCP connection
        // that the client has no way to observe silently dropping (gateway
        // restart, supervisor restart, cluster failover), so fall back to
        // SSH-level keepalives instead of hanging forever.
        .arg("-o")
        .arg("ServerAliveInterval=15")
        .arg("-o")
        .arg("ServerAliveCountMax=3");
    command
}

#[derive(Debug, thiserror::Error, miette::Diagnostic)]
enum SshSpawnError {
    #[error("could not find the `ssh` client")]
    #[diagnostic(help("Install an OpenSSH client or put `ssh` on PATH."))]
    NotFound(#[source] std::io::Error),
    #[error("could not start the `ssh` client")]
    Other(#[source] std::io::Error),
}

fn spawn_ssh(command: &mut TokioCommand) -> Result<Child, SshSpawnError> {
    command.spawn().map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => SshSpawnError::NotFound(error),
        _ => SshSpawnError::Other(error),
    })
}

async fn wait_for_ssh(command: Command) -> Result<i32> {
    // Catch terminal signals in the parent while SSH receives the same signals
    // from the foreground process group. Unlike SIG_IGN, caught dispositions
    // reset to their defaults when the child execs, so SSH stays interruptible.
    #[cfg(unix)]
    let mut signals = if std::io::stdin().is_terminal() {
        Some(TerminationSignals::new()?)
    } else {
        None
    };
    let mut child = spawn_ssh(TokioCommand::from(command).kill_on_drop(true))?;
    #[cfg(unix)]
    if let Some(signals) = signals.as_mut() {
        loop {
            tokio::select! {
                status = child.wait() => return Ok(process_exit_code(status.into_diagnostic()?)),
                _ = signals.recv() => {}
            }
        }
    }
    Ok(process_exit_code(child.wait().await.into_diagnostic()?))
}

fn main_attach_command(proxy: &PreparedProxy, main_terminal: bool) -> Command {
    let mut command = ssh_base_command(proxy.command());
    if main_terminal {
        command.arg("-tt").arg("-o").arg("RequestTTY=force");
    } else {
        command.arg("-T");
    }
    command
        .arg("-o")
        .arg("SetEnv=TERM=xterm-256color")
        .arg("-s")
        .arg("sandbox")
        .arg("openshell-main")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    command
}

fn process_exit_code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

#[cfg(unix)]
struct TerminationSignals {
    interrupt: tokio::signal::unix::Signal,
    quit: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl TerminationSignals {
    fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};

        Ok(Self {
            interrupt: signal(SignalKind::interrupt()).into_diagnostic()?,
            quit: signal(SignalKind::quit()).into_diagnostic()?,
            terminate: signal(SignalKind::terminate()).into_diagnostic()?,
        })
    }

    async fn recv(&mut self) -> Signal {
        tokio::select! {
            _ = self.interrupt.recv() => Signal::SIGINT,
            _ = self.quit.recv() => Signal::SIGQUIT,
            _ = self.terminate.recv() => Signal::SIGTERM,
        }
    }
}

struct ConnectCancellation {
    #[cfg(unix)]
    signals: TerminationSignals,
}

impl ConnectCancellation {
    // Unix signal registration is fallible; retain the shared API on Windows.
    #[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
    fn new() -> Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            signals: TerminationSignals::new()?,
        })
    }

    // Waiting consumes mutable signal state only on Unix.
    #[cfg_attr(not(unix), allow(clippy::needless_pass_by_ref_mut))]
    async fn wait<F, T>(&mut self, future: F) -> std::result::Result<T, i32>
    where
        F: Future<Output = T>,
    {
        #[cfg(unix)]
        {
            tokio::select! {
                biased;
                result = future => Ok(result),
                signal = self.signals.recv() => Err(128 + signal as i32),
            }
        }

        #[cfg(not(unix))]
        {
            Ok(future.await)
        }
    }
}

#[cfg(unix)]
fn forward_signal_to_child(child: &Child, signal: Signal) -> Result<()> {
    let Some(pid) = child.id() else {
        return Ok(());
    };
    let pid = i32::try_from(pid).into_diagnostic()?;
    match nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal) {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
        Err(error) => Err(error).into_diagnostic(),
    }
}

#[cfg(unix)]
async fn terminate_and_reap_child(child: &mut Child, signal: Signal) -> Result<i32> {
    forward_signal_to_child(child, signal)?;
    if let Ok(status) = tokio::time::timeout(CONNECT_CHILD_TERMINATION_TIMEOUT, child.wait()).await
    {
        status.into_diagnostic()?;
    } else {
        child.kill().await.into_diagnostic()?;
        child.wait().await.into_diagnostic()?;
    }
    Ok(128 + signal as i32)
}

// The shared cancellation state is mutated by the Unix signal receiver.
#[cfg_attr(not(unix), allow(clippy::needless_pass_by_ref_mut))]
async fn run_main_attach_supervised(
    command: Command,
    cancellation: &mut ConnectCancellation,
) -> Result<i32> {
    #[cfg(not(unix))]
    let _ = cancellation;

    let mut child = spawn_ssh(TokioCommand::from(command).kill_on_drop(true))?;

    #[cfg(unix)]
    {
        tokio::select! {
            biased;
            status = child.wait() => Ok(process_exit_code(status.into_diagnostic()?)),
            signal = cancellation.signals.recv() => terminate_and_reap_child(&mut child, signal).await,
        }
    }

    #[cfg(not(unix))]
    {
        Ok(process_exit_code(child.wait().await.into_diagnostic()?))
    }
}

async fn await_before_recovery_deadline<F, T>(
    deadline: Option<Instant>,
    future: F,
) -> std::result::Result<T, ()>
where
    F: Future<Output = T>,
{
    let Some(deadline) = deadline else {
        return Ok(future.await);
    };
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future)
        .await
        .map_err(|_| ())
}

fn print_connect_recovery_timeout() {
    eprintln!(
        "Unable to restore the sandbox connection within {} seconds.",
        CONNECT_RECOVERY_TIMEOUT.as_secs()
    );
}

fn should_recover_connect(
    exit_code: i32,
    attached_for: Duration,
    recovery_active: bool,
    main_has_terminal_result: bool,
) -> bool {
    !main_has_terminal_result
        && exit_code == SSH_TRANSPORT_FAILURE_EXIT_CODE
        && (recovery_active || attached_for >= CONNECT_ESTABLISHED_DURATION)
}

async fn canonical_main_has_terminal_result(
    server: &str,
    name: &str,
    tls: &TlsOptions,
    workspace: &str,
) -> bool {
    let probe = async {
        let Ok(mut client) = grpc_client(server, tls).await else {
            return false;
        };
        loop {
            let Ok(response) = client
                .get_sandbox(GetSandboxRequest {
                    name: name.to_string(),
                    workspace_scope: Some(openshell_core::proto::workspace_selector(
                        workspace.to_string(),
                    )),
                })
                .await
            else {
                return false;
            };
            let Some(sandbox) = response.into_inner().sandbox else {
                return false;
            };
            let phase = SandboxPhase::try_from(sandbox.phase()).unwrap_or(SandboxPhase::Unknown);
            if sandbox
                .status
                .as_ref()
                .is_some_and(|status| status.exit_code.is_some())
                || matches!(
                    phase,
                    SandboxPhase::Completed
                        | SandboxPhase::Error
                        | SandboxPhase::Stopping
                        | SandboxPhase::Stopped
                        | SandboxPhase::Suspending
                        | SandboxPhase::Suspended
                        | SandboxPhase::Deleting
                )
            {
                return true;
            }
            tokio::time::sleep(CONNECT_TERMINAL_STATUS_INTERVAL).await;
        }
    };

    tokio::time::timeout(CONNECT_TERMINAL_STATUS_TIMEOUT, probe)
        .await
        .unwrap_or(false)
}

fn should_start_connect_recovery_window(attached_for: Duration, recovery_active: bool) -> bool {
    !recovery_active || attached_for >= CONNECT_RECOVERY_TIMEOUT
}

fn next_connect_retry_delay(delay: Duration) -> Duration {
    std::cmp::min(delay.saturating_mul(2), CONNECT_RETRY_MAX_DELAY)
}

fn connect_error_is_retryable(error: &Report) -> bool {
    if let Some(error) = error.downcast_ref::<SshAdmissionError>() {
        return error.is_retryable();
    }
    let message = format!("{error:?}").to_ascii_lowercase();
    [
        "broken pipe",
        "connection aborted",
        "connection closed",
        "connection refused",
        "connection reset",
        "deadline exceeded",
        "h2 protocol",
        "http2",
        "reset before headers",
        "service is currently unavailable",
        "timed out",
        "timeout",
        "transport error",
        "unexpected eof",
        "unavailable",
        "upstream connect error",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

async fn sandbox_connect_supervised(
    server: &str,
    name: &str,
    tls: &TlsOptions,
    workspace: &str,
    cleanup: &SshCleanup,
) -> Result<i32> {
    let mut selected_id = None;
    let mut require_direct = false;
    let mut recovery_deadline = None;
    let mut retry_delay = CONNECT_RETRY_INITIAL_DELAY;
    let mut cancellation = ConnectCancellation::new()?;

    loop {
        if recovery_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            print_connect_recovery_timeout();
            return Ok(SSH_TRANSPORT_FAILURE_EXIT_CODE);
        }

        let session_attempt = match Box::pin(cancellation.wait(await_before_recovery_deadline(
            recovery_deadline,
            async {
                let mut session = ssh_session_config(server, name, tls, workspace).await?;
                session.target.cleanup.clone_from(cleanup);
                if selected_id.get_or_insert_with(|| session.target.id.clone())
                    != &session.target.id
                {
                    return Err(miette::miette!("sandbox was replaced before reconnecting"));
                }
                if require_direct && session.target.direct_ssh != Some(true) {
                    return Err(SshAdmissionError::CapabilityLost.into());
                }
                require_direct = session.target.direct_ssh == Some(true);
                Ok((session.prepare().await?, session.main_terminal))
            },
        )))
        .await
        {
            Ok(attempt) => attempt,
            Err(exit_code) => return Ok(exit_code),
        };
        let (proxy, main_terminal) = match session_attempt {
            Err(()) => {
                print_connect_recovery_timeout();
                return Ok(SSH_TRANSPORT_FAILURE_EXIT_CODE);
            }
            Ok(Ok(session)) => session,
            Ok(Err(error))
                if recovery_deadline.is_some_and(|deadline| Instant::now() < deadline)
                    && connect_error_is_retryable(&error) =>
            {
                tracing::warn!(
                    sandbox = name,
                    error = %error,
                    "failed to create replacement SSH session; retrying"
                );
                let now = Instant::now();
                let delay = recovery_deadline
                    .map_or(retry_delay, |deadline| retry_delay.min(deadline - now));
                if let Err(exit_code) = cancellation.wait(tokio::time::sleep(delay)).await {
                    return Ok(exit_code);
                }
                retry_delay = next_connect_retry_delay(retry_delay);
                continue;
            }
            Ok(Err(error)) => return Err(error),
        };

        let command = main_attach_command(&proxy, main_terminal);
        let ((exit_code, elapsed), revocation_wait) = proxy
            .run_with_admission(async {
                let started = Instant::now();
                let code = run_main_attach_supervised(command, &mut cancellation).await?;
                Ok((code, started.elapsed()))
            })
            .await?;
        let recovery_active = recovery_deadline.is_some();
        if revocation_wait.is_none() && !recovery_active {
            return Ok(exit_code);
        }
        let attached_for =
            revocation_wait.map_or(Duration::ZERO, |wait| elapsed.saturating_sub(wait));
        let main_has_terminal_result = if exit_code == SSH_TRANSPORT_FAILURE_EXIT_CODE {
            match cancellation
                .wait(canonical_main_has_terminal_result(
                    server, name, tls, workspace,
                ))
                .await
            {
                Ok(has_result) => has_result,
                Err(exit_code) => return Ok(exit_code),
            }
        } else {
            false
        };

        if !should_recover_connect(
            exit_code,
            attached_for,
            recovery_active,
            main_has_terminal_result,
        ) {
            return Ok(exit_code);
        }

        // Once a replacement attachment survives the full recovery interval,
        // treat a later failure as a new interruption. Keeping the existing
        // deadline for shorter attempts prevents SSH connect timeouts from
        // extending recovery forever.
        if should_start_connect_recovery_window(attached_for, recovery_active) {
            recovery_deadline = Some(Instant::now() + CONNECT_RECOVERY_TIMEOUT);
            retry_delay = CONNECT_RETRY_INITIAL_DELAY;
            eprintln!(
                "Connection to sandbox lost; reconnecting. To disconnect, press Ctrl-D or Ctrl-P then Ctrl-Q after reattachment; press Ctrl-C while retrying to cancel."
            );
        }

        let Some(deadline) = recovery_deadline else {
            return Ok(exit_code);
        };
        let now = Instant::now();
        if now >= deadline {
            print_connect_recovery_timeout();
            return Ok(exit_code);
        }

        if let Err(exit_code) = cancellation
            .wait(tokio::time::sleep(std::cmp::min(
                retry_delay,
                deadline - now,
            )))
            .await
        {
            return Ok(exit_code);
        }
        retry_delay = next_connect_retry_delay(retry_delay);
    }
}

/// Connect to a sandbox via SSH.
pub async fn sandbox_connect(
    server: &str,
    name: &str,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<i32> {
    let cleanup = SshCleanup::default();
    let result = sandbox_connect_supervised(server, name, tls, workspace, &cleanup).await;
    cleanup.drain().await;
    result
}

pub(crate) async fn sandbox_connect_without_exec(
    server: &str,
    name: &str,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<i32> {
    let session = ssh_session_config(server, name, tls, workspace).await?;
    let proxy = session.prepare().await?;
    let command = main_attach_command(&proxy, session.main_terminal);
    proxy.run(wait_for_ssh(command)).await
}

pub(crate) async fn sandbox_connect_terminal_main(
    server: &str,
    name: &str,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<i32> {
    let session = ssh_session_config(server, name, tls, workspace).await?;
    let proxy = session
        .prepare_within(Some(TERMINAL_RELAY_REGISTRATION_TIMEOUT))
        .await?;
    let command = main_attach_command(&proxy, session.main_terminal);
    proxy.run(wait_for_ssh(command)).await
}

pub async fn sandbox_connect_editor(
    server: &str,
    gateway: &str,
    name: &str,
    editor: Editor,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<()> {
    let session = ssh_session_config(server, name, tls, workspace).await?;
    let workspace_root = discover_workspace_root(&session).await?;

    let host_alias = host_alias(name, workspace);
    install_ssh_config(gateway, name, workspace)?;
    launch_editor(editor, &host_alias, &workspace_root)?;
    eprintln!(
        "{} Opened {} for sandbox {}",
        "✓".green().bold(),
        editor.label(),
        name
    );
    Ok(())
}

/// Forward a local port to a sandbox via SSH.
///
/// Background mode keeps the spawned `ssh -N` child alive and records that PID
/// for later management via [`stop_forward`] or [`list_forwards`].
pub async fn sandbox_forward(
    server: &str,
    name: &str,
    spec: &ForwardSpec,
    background: bool,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<()> {
    openshell_core::forward::check_port_available(spec)?;

    let session = ssh_session_config(server, name, tls, workspace).await?;

    let proxy = session.prepare().await?;
    let command = TokioCommand::from(ssh_forward_command(
        proxy.command(),
        &session.target.id,
        spec,
    ));
    proxy
        .run(run_forward(
            command,
            name,
            workspace,
            &session.target.id,
            spec,
            background,
        ))
        .await
}

async fn run_forward(
    mut command: TokioCommand,
    name: &str,
    workspace: &str,
    sandbox_id: &str,
    spec: &ForwardSpec,
    background: bool,
) -> Result<()> {
    if background {
        command
            .kill_on_drop(false)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    } else {
        command
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    }

    let port = spec.port;
    let mut cancellation = ConnectCancellation::new()?;
    let mut child = spawn_ssh(&mut command)?;
    let readiness = cancellation
        .wait(wait_for_forward_start(&mut child, spec))
        .await
        .unwrap_or_else(|_| Err(miette::miette!("forward interrupted")));
    if let Err(error) = readiness {
        terminate_owned_forward_child(&mut child).await;
        return if background {
            Err(error).wrap_err("ssh process started but local forward listener was not reachable")
        } else {
            Err(error)
        };
    }

    if background {
        let Some(pid) = child.id() else {
            terminate_owned_forward_child(&mut child).await;
            return Err(miette::miette!(
                "ssh process did not expose a PID for background tracking"
            ));
        };
        let tracked = track_background_forward_or_cleanup(
            workspace,
            name,
            port,
            pid,
            sandbox_id,
            &spec.bind_addr,
            || {
                let _ = child.start_kill();
            },
        );
        if tracked.is_err() {
            let _ = child.wait().await;
        }
        tracked?;
        return Ok(());
    }

    eprintln!("{}", foreground_forward_started_message(name, spec));
    let Ok(status) = cancellation.wait(child.wait()).await else {
        terminate_owned_forward_child(&mut child).await;
        return Err(miette::miette!("forward interrupted"));
    };
    let status = status.into_diagnostic()?;
    if !status.success() {
        return Err(miette::miette!("ssh exited with status {status}"));
    }

    Ok(())
}

/// A forward must stay owned by the process we spawn so it can be reaped or
/// tracked by PID. User SSH config may otherwise fork it into the background.
fn ssh_forward_command(
    proxy_command: &SandboxProxyCommand,
    sandbox_id: &str,
    spec: &ForwardSpec,
) -> Command {
    let mut command = ssh_base_command(proxy_command);
    command
        .arg("-o")
        .arg("ForkAfterAuthentication=no")
        .arg("-N")
        .arg("-o")
        .arg("ExitOnForwardFailure=yes")
        .arg("-o")
        .arg(format!("SetEnv=OPENSHELL_FORWARD_SANDBOX_ID={sandbox_id}"))
        .arg("-L")
        .arg(spec.ssh_forward_arg())
        .arg("sandbox");
    command
}

/// Wait for the local listener, racing the probe against the `ssh` child
/// exiting. An early exit (e.g. `ExitOnForwardFailure=yes` tearing down the
/// session) means forwarding never came up, so it errors instead of waiting
/// out the grace period.
async fn wait_for_forward_start(child: &mut Child, spec: &ForwardSpec) -> Result<()> {
    let listener = wait_for_forward_listener(spec, FORWARD_LISTENER_READINESS_TIMEOUT);
    tokio::pin!(listener);
    tokio::select! {
        result = &mut listener => result,
        status = child.wait() => {
            let status = status.into_diagnostic()?;
            if status.success() {
                Err(miette::miette!(
                    "ssh exited before local forward listener opened on {}:{}",
                    forward_probe_host(spec),
                    spec.port,
                ))
            } else {
                Err(miette::miette!(
                    "ssh exited with status {status} before local forward listener opened on {}:{}",
                    forward_probe_host(spec),
                    spec.port,
                ))
            }
        }
    }?;

    if let Some(status) = child.try_wait().into_diagnostic()? {
        return Err(miette::miette!(
            "ssh exited with status {status} after local forward listener opened on {}:{}",
            forward_probe_host(spec),
            spec.port,
        ));
    }
    Ok(())
}

/// Poll the local endpoint until a connect succeeds or `wait_for` elapses. The
/// last probe error is folded into the timeout diagnostic, so a failure reports
/// why the listener never opened, not just that it timed out.
async fn wait_for_forward_listener(spec: &ForwardSpec, wait_for: Duration) -> Result<()> {
    wait_for_forward_listener_with_probe(spec, wait_for, |spec| async move {
        probe_forward_listener(&spec).await
    })
    .await
}

async fn wait_for_forward_listener_with_probe<F, Fut>(
    spec: &ForwardSpec,
    wait_for: Duration,
    mut probe: F,
) -> Result<()>
where
    F: FnMut(ForwardSpec) -> Fut,
    Fut: Future<Output = std::result::Result<(), String>>,
{
    let deadline = tokio::time::Instant::now() + wait_for;
    loop {
        let probe_error = match probe(spec.clone()).await {
            Ok(()) => return Ok(()),
            Err(err) => err,
        };

        if tokio::time::Instant::now() >= deadline {
            return Err(miette::miette!(
                "local forward listener did not open on {}:{} within {}ms: last probe failed with {probe_error}",
                forward_probe_host(spec),
                spec.port,
                wait_for.as_millis(),
            ));
        }

        tokio::time::sleep(FORWARD_LISTENER_PROBE_INTERVAL).await;
    }
}

/// One bounded TCP connect to the forward endpoint. Returns a `String` error
/// rather than a `miette` diagnostic to stay cheap in the poll loop. The
/// connection only proves reachability and is dropped at once; SSH forwards
/// this throwaway connect to the sandbox-side target.
async fn probe_forward_listener(spec: &ForwardSpec) -> std::result::Result<(), String> {
    match tokio::time::timeout(
        FORWARD_LISTENER_CONNECT_TIMEOUT,
        openshell_core::net::connect_tcp_nodelay_best_effort((forward_probe_host(spec), spec.port)),
    )
    .await
    {
        Ok(Ok(stream)) => {
            drop(stream);
            Ok(())
        }
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err(format!(
            "connect timed out after {}ms",
            FORWARD_LISTENER_CONNECT_TIMEOUT.as_millis()
        )),
    }
}

/// Resolve the bind address to a connectable host. Wildcard binds (`0.0.0.0`,
/// `::`, empty) are "any-address" listeners, not valid connect targets, so they
/// map to the matching loopback. Specific addresses are probed as-is.
fn forward_probe_host(spec: &ForwardSpec) -> &str {
    match spec.bind_addr.as_str() {
        "" | "0.0.0.0" => "127.0.0.1",
        "::" => "::1",
        host => host,
    }
}

/// Best-effort cleanup for the SSH child this process spawned. `kill` waits for
/// the child to exit, so failed startup cannot leave an unreaped process.
async fn terminate_owned_forward_child(child: &mut Child) {
    let _ = child.kill().await;
}

/// Track a verified background forward, cleaning it up if PID-file persistence fails.
fn track_background_forward_or_cleanup(
    workspace: &str,
    name: &str,
    port: u16,
    pid: u32,
    sandbox_id: &str,
    bind_addr: &str,
    cleanup: impl FnOnce(),
) -> Result<()> {
    if let Err(err) = write_forward_pid(workspace, name, port, pid, sandbox_id, bind_addr) {
        cleanup();
        return Err(err)
            .wrap_err("local forward listener was reachable but tracking the SSH process failed");
    }
    Ok(())
}

fn foreground_forward_started_message(name: &str, spec: &ForwardSpec) -> String {
    format!(
        "{} Forwarding port {} to sandbox {name}\n  Access at: {}\n  Press Ctrl+C to stop\n  {}",
        "✓".green().bold(),
        spec.port,
        spec.access_url(),
        "Hint: pass --background to start forwarding without blocking your terminal".dimmed(),
    )
}

/// Exit status returned by a sandbox command run through OpenSSH.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
#[error("ssh exited with status {code}")]
pub struct SshCommandExit {
    pub code: i32,
}

/// Execute a sandbox command and return a `SshCommandExit` on a nonzero exit.
pub async fn sandbox_exec(
    server: &str,
    name: &str,
    command: &[String],
    tty: bool,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<()> {
    if command.is_empty() {
        return Err(miette::miette!("no command provided"));
    }

    let session = ssh_session_config(server, name, tls, workspace).await?;
    let proxy = session.prepare().await?;
    let mut ssh = ssh_base_command(proxy.command());

    if tty {
        ssh.arg("-tt")
            .arg("-o")
            .arg("RequestTTY=force")
            .arg("-o")
            .arg("SetEnv=TERM=xterm-256color");
    } else {
        ssh.arg("-T").arg("-o").arg("RequestTTY=no");
    }

    let command_str = command
        .iter()
        .map(|arg| shell_escape(arg))
        .collect::<Vec<_>>()
        .join(" ");

    ssh.arg("sandbox")
        .arg(command_str)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let code = proxy.run(wait_for_ssh(ssh)).await?;
    if code != 0 {
        return Err(Report::new(SshCommandExit { code }));
    }
    Ok(())
}

/// What to pack into the tar archive streamed to the sandbox.
#[derive(Clone)]
enum UploadSource {
    /// A single local file or directory.  `tar_name` controls the entry name
    /// inside the archive (e.g. the target basename for file-to-file uploads).
    SinglePath {
        local_path: PathBuf,
        tar_name: std::ffi::OsString,
    },
    /// A set of files relative to a base directory (git-filtered uploads).
    FileList {
        base_dir: PathBuf,
        files: Vec<String>,
        archive_prefix: Option<PathBuf>,
    },
}

fn write_upload_archive<W: Write>(writer: W, source: UploadSource) -> Result<()> {
    let mut archive = tar::Builder::new(writer);
    match source {
        UploadSource::SinglePath {
            local_path,
            tar_name,
        } => {
            append_upload_path(&mut archive, &local_path, Path::new(&tar_name), false)?;
        }
        UploadSource::FileList {
            base_dir,
            files,
            archive_prefix,
        } => {
            for file in &files {
                let full_path = base_dir.join(file);
                let archive_path = archive_prefix
                    .as_ref()
                    .map_or_else(|| PathBuf::from(file), |prefix| prefix.join(file));
                append_upload_path(&mut archive, &full_path, &archive_path, true)?;
            }
        }
    }
    archive.finish().into_diagnostic()?;
    Ok(())
}

fn append_upload_path<W: Write>(
    archive: &mut tar::Builder<W>,
    local_path: &Path,
    archive_path: &Path,
    skip_missing: bool,
) -> Result<()> {
    let metadata = match fs::symlink_metadata(local_path) {
        Ok(metadata) => metadata,
        Err(err) if skip_missing && err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err)
                .into_diagnostic()
                .wrap_err_with(|| format!("failed to stat {}", local_path.display()));
        }
    };
    let file_type = metadata.file_type();

    if file_type.is_file() {
        archive
            .append_path_with_name(local_path, archive_path)
            .into_diagnostic()
            .wrap_err_with(|| format!("failed to add {} to tar archive", archive_path.display()))?;
        return Ok(());
    }

    if file_type.is_dir() {
        let dir_archive_path = upload_archive_dir_entry_path(archive_path);
        archive
            .append_dir(&dir_archive_path, local_path)
            .into_diagnostic()
            .wrap_err_with(|| {
                format!(
                    "failed to add directory {} to tar archive",
                    archive_path.display()
                )
            })?;
        append_upload_dir_contents(archive, local_path, archive_path)?;
        return Ok(());
    }

    if file_type.is_symlink() {
        append_upload_symlink(archive, local_path, archive_path, &metadata)?;
        return Ok(());
    }

    Err(miette::miette!(
        "unsupported file type for upload: {}",
        local_path.display()
    ))
}

fn upload_archive_dir_entry_path(archive_path: &Path) -> PathBuf {
    let mut path = archive_path.as_os_str().to_os_string();
    path.push("/");
    PathBuf::from(path)
}

fn append_upload_dir_contents<W: Write>(
    archive: &mut tar::Builder<W>,
    local_path: &Path,
    archive_path: &Path,
) -> Result<()> {
    let mut entries = fs::read_dir(local_path)
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to read directory {}", local_path.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to read directory {}", local_path.display()))?;
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let child_local_path = entry.path();
        let child_archive_path = archive_path.join(entry.file_name());
        append_upload_path(archive, &child_local_path, &child_archive_path, false)?;
    }

    Ok(())
}

fn append_upload_symlink<W: Write>(
    archive: &mut tar::Builder<W>,
    local_path: &Path,
    archive_path: &Path,
    metadata: &fs::Metadata,
) -> Result<()> {
    let target = fs::read_link(local_path)
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to read symlink {}", local_path.display()))?;
    let mut header = tar::Header::new_gnu();
    header.set_metadata(metadata);
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    header.set_cksum();
    archive
        .append_link(&mut header, archive_path, target)
        .into_diagnostic()
        .wrap_err_with(|| {
            format!(
                "failed to add symlink {} to tar archive",
                archive_path.display()
            )
        })?;
    Ok(())
}

fn local_upload_path_is_file_like(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        let file_type = metadata.file_type();
        file_type.is_file() || file_type.is_symlink()
    })
}

fn file_upload_destination_needs_probe(path: &str) -> bool {
    // Keep the existing /name heuristic: a top-level path means a directory.
    !path.ends_with('/') && split_sandbox_path(path).0 != "/"
}

fn build_upload_destination_probe_cmd(path: &str) -> String {
    openshell_core::upload::build_destination_probe(path)
}

fn parse_upload_destination_kind(output: &str) -> Result<UploadDestinationKind> {
    match output {
        "directory" => Ok(UploadDestinationKind::Directory),
        "file" => Ok(UploadDestinationKind::File),
        "missing" => Ok(UploadDestinationKind::Missing),
        _ => Err(miette::miette!(
            "unexpected upload destination probe output: {output:?}"
        )),
    }
}

/// Existing directories receive the source basename. Everything else keeps
/// filename-renaming semantics, including dangling destination symlinks.
fn resolve_file_upload_destination<'a>(
    path: &'a str,
    source_basename: &std::ffi::OsStr,
    kind: UploadDestinationKind,
) -> (&'a str, std::ffi::OsString) {
    if kind == UploadDestinationKind::Directory {
        (path, source_basename.to_os_string())
    } else {
        let (parent, basename) = split_sandbox_path(path);
        (parent, basename.into())
    }
}

#[cfg(test)]
fn build_upload_extract_cmd(
    dest_dir: &str,
    expected_destination: Option<(&str, UploadDestinationKind)>,
) -> String {
    openshell_core::upload::build_extract_command(&UploadPlan {
        destination_directory: dest_dir.to_string(),
        expected_destination: expected_destination.map(|(path, kind)| ExpectedDestination {
            path: path.to_string(),
            kind,
        }),
    })
    .expect("test upload destination is valid")
}

/// Stream an archive into the sandbox and return its final destination.
///
/// Single files and symlinks use the remote destination type to choose between
/// placing the source inside a directory and renaming it. File-list uploads
/// retain their directory-only placement and return that directory.
async fn ssh_tar_upload(
    session: &SshSessionConfig,
    dest: Option<&str>,
    mut source: UploadSource,
) -> Result<String> {
    let mut dest_dir = dest.unwrap_or(".");
    let expected_destination = if let Some(path) = dest
        && let UploadSource::SinglePath {
            local_path,
            tar_name,
        } = &mut source
        && local_upload_path_is_file_like(local_path)
        && file_upload_destination_needs_probe(path)
    {
        let output = ssh_run_capture_stdout(session, &build_upload_destination_probe_cmd(path))
            .await
            .map_err(|error| {
                if error.is::<SshSpawnError>() || sync_error_is_retryable(&error) {
                    error
                } else {
                    Report::new(upload::UploadError::Remote(error.to_string()))
                }
            })
            .wrap_err_with(|| format!("failed to inspect upload destination '{path}'"))?;
        let kind = parse_upload_destination_kind(&output)
            .map_err(|error| Report::new(upload::UploadError::Protocol(error.to_string())))?;
        let (directory, basename) = resolve_file_upload_destination(path, tar_name, kind);
        dest_dir = directory;
        *tar_name = basename;
        Some((path, kind))
    } else {
        None
    };
    let final_path = match &source {
        UploadSource::SinglePath { tar_name, .. } => {
            format!(
                "{}/{}",
                dest_dir.trim_end_matches('/'),
                tar_name.to_string_lossy()
            )
        }
        UploadSource::FileList { .. } => dest_dir.to_string(),
    };

    let proxy = session.prepare().await?;
    let ssh = ssh_upload_command(proxy.command());
    let plan = UploadPlan {
        destination_directory: dest_dir.to_string(),
        expected_destination: expected_destination.map(|(path, kind)| ExpectedDestination {
            path: path.to_string(),
            kind,
        }),
    };
    proxy
        .run(async move {
            upload::run(ssh, plan, move |writer| {
                write_upload_archive(writer, source)
            })
            .await
            .map_err(Report::new)
        })
        .await?;

    Ok(final_path)
}

/// Upload EOF marks a complete archive and the SSH exit status reports
/// extraction, so the session must stay in the process we spawn. User SSH
/// config may otherwise fork it into the background.
fn ssh_upload_command(proxy_command: &SandboxProxyCommand) -> Command {
    let mut command = ssh_base_command(proxy_command);
    command
        .arg("-o")
        .arg("ForkAfterAuthentication=no")
        .arg("-T")
        .arg("-o")
        .arg("RequestTTY=no")
        .arg("-s")
        .arg("sandbox")
        .arg(openshell_core::upload::SUBSYSTEM);
    command
}

/// Split a sandbox path into (`parent_directory`, basename).
///
/// Examples:
///   `"/sandbox/.bashrc"`  -> `("/sandbox", ".bashrc")`
///   `"/sandbox/sub/file"` -> `("/sandbox/sub", "file")`
///   `"file.txt"`          -> `(".", "file.txt")`
fn split_sandbox_path(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(0) => ("/", &path[1..]),
        Some(pos) => (&path[..pos], &path[pos + 1..]),
        None => (".", path),
    }
}

/// Lexically clean a POSIX-style absolute path by resolving `.` and `..`
/// components, collapsing repeated separators, and stripping any trailing
/// slash. Returns `None` if the input is empty or relative — the caller is
/// expected to reject those before reaching this helper.
///
/// This is *lexical* only: it does not consult the filesystem and so cannot
/// follow symlinks. That trade-off is intentional — the function is used
/// client-side to refuse obvious path-traversal attempts before issuing the
/// SSH command. Symlink-based escapes inside the sandbox must be addressed
/// server-side.
fn lexical_clean_absolute_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return Some("/".to_string());
    }
    let mut out = String::with_capacity(path.len());
    for component in stack {
        out.push('/');
        out.push_str(component);
    }
    Some(out)
}

/// Resolve a sandbox-side source path passed to `sandbox download` under the
/// sandbox writable root.
///
/// Returns the cleaned, traversal-resolved path on success. Refuses any
/// path that lexically escapes the discovered workspace root with a user-facing
/// error. Relative paths are interpreted from the workspace root.
///
/// This is a lexical guard only — it does not follow symlinks. Call
/// `resolve_sandbox_source_path` after this on any path that will be passed
/// to a subsequent SSH I/O operation, so a workspace symlink to `/etc` cannot
/// leak files outside the workspace.
fn validate_sandbox_source_path(workspace_root: &str, path: &str) -> Result<String> {
    if path.is_empty() {
        return Err(miette::miette!("sandbox source path is empty"));
    }
    let candidate = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{workspace_root}/{path}")
    };
    let cleaned = lexical_clean_absolute_path(&candidate)
        .ok_or_else(|| miette::miette!("sandbox source path is invalid (got '{path}')"))?;
    if !driver_mounts::path_is_or_under(Path::new(&cleaned), Path::new(workspace_root)) {
        return Err(miette::miette!(
            "sandbox source path '{path}' is outside the sandbox workspace ({workspace_root})"
        ));
    }
    Ok(cleaned)
}

/// Name a downloaded file takes on the host when the destination is a
/// directory: the last component of the path the user typed, after lexical
/// cleaning.
///
/// The name must come from the request and never from the sandbox. The
/// resolved path reported by the sandbox is only good for the workspace
/// boundary check and for telling the sandbox what to archive; using its
/// basename on the host would let the sandbox pick which host file is written.
/// Returns `None` when the request names no file, such as `.` or `dir/..`.
fn requested_source_basename(sandbox_path: &str) -> Option<String> {
    let cleaned = lexical_clean_absolute_path(&format!("/{sandbox_path}"))?;
    let (_, basename) = split_sandbox_path(&cleaned);
    (!basename.is_empty()).then(|| basename.to_string())
}

/// Build the remote probe that prints the workspace root, then the resolved
/// path if it exists. Uses only POSIX `[` and bare `realpath`, because busybox
/// `realpath` has no `-e` and treats `--` as a file name.
fn resolve_probe_command(sandbox_path: &str) -> String {
    let operand = if sandbox_path.starts_with('/') {
        sandbox_path.to_string()
    } else {
        format!("./{sandbox_path}")
    };
    let path = shell_escape(&operand);
    format!("pwd -P && if [ -e {path} ]; then realpath {path}; fi")
}

/// Discover the workspace root and resolve every symlink in `sandbox_path` in
/// one SSH probe, then refuse the result if it lands outside the workspace.
///
/// The lexical guard in `validate_sandbox_source_path` cannot see symlinks; a
/// workspace path through `etc-link -> /etc` clears the lexical check but
/// would still leak `/etc/passwd` once `tar -C` follows the link. Resolving
/// symlinks on the remote side and re-validating closes that gap. The returned
/// fully-resolved path is what the caller should hand to probe and tar
/// invocations. It comes from the sandbox, so it must not name anything on the
/// host; see `requested_source_basename`. Combining discovery and resolution
/// also keeps downloads within the gateway's three-connection limit: this
/// probe, the type probe, and tar.
async fn resolve_sandbox_source_path(
    session: &SshSessionConfig,
    sandbox_path: &str,
) -> Result<String> {
    let resolve_cmd = resolve_probe_command(sandbox_path);
    let output = ssh_run_capture_stdout(session, &resolve_cmd)
        .await
        .wrap_err_with(|| format!("failed to resolve sandbox source path '{sandbox_path}'"))?;
    let (workspace_root, resolved) = output.split_once('\n').ok_or_else(|| {
        miette::miette!("unexpected response while resolving sandbox source path '{sandbox_path}'")
    })?;
    if resolved.contains('\n') {
        return Err(miette::miette!(
            "unexpected response while resolving sandbox source path '{sandbox_path}'"
        ));
    }

    let workspace_root = validate_discovered_workspace_root(workspace_root)?;
    validate_sandbox_source_path(&workspace_root, sandbox_path)?;
    if resolved.is_empty() {
        return Err(miette::miette!(
            "sandbox source path '{sandbox_path}' does not exist"
        ));
    }
    if !driver_mounts::path_is_or_under(Path::new(resolved), Path::new(&workspace_root)) {
        return Err(miette::miette!(
            "sandbox source path '{sandbox_path}' resolves to '{resolved}', outside the sandbox workspace ({workspace_root})"
        ));
    }
    Ok(resolved.to_string())
}

/// Resolve the host-side target path for a downloaded *file*, following
/// `cp`-style semantics.
///
/// - If `dest_str` ends with `/` or already exists as a directory, the file is
///   placed inside it as `<dest>/<source_basename>`.
/// - Otherwise `dest_str` is treated as the exact file path to write.
///
/// `dest_exists_as_dir` is taken as a parameter (rather than queried inside)
/// so this function stays pure and unit-testable; the caller performs the
/// filesystem check.
fn resolve_file_download_target(
    dest_str: &str,
    source_basename: &str,
    dest_exists_as_dir: bool,
) -> PathBuf {
    let trailing_slash = dest_str.ends_with('/');
    let dest_path = Path::new(dest_str);
    if trailing_slash || dest_exists_as_dir {
        dest_path.join(source_basename)
    } else {
        dest_path.to_path_buf()
    }
}

/// Pick the host path for a downloaded file from the destination and the
/// basename of the path the user requested.
///
/// A destination directory needs a name from the request. When the request
/// has none, the download is refused instead of falling back to a name
/// reported by the sandbox.
fn file_download_final_path(
    dest: &str,
    requested_basename: Option<&str>,
    dest_exists_as_dir: bool,
) -> Result<PathBuf> {
    let dest_is_directory = dest.ends_with('/') || dest_exists_as_dir;
    if !dest_is_directory {
        return Ok(PathBuf::from(dest));
    }
    let Some(basename) = requested_basename else {
        return Err(miette::miette!(
            "the requested sandbox path is a file but does not name one; pass the destination file path instead of the directory '{dest}'"
        ));
    };
    if !is_single_host_path_component(basename, cfg!(windows)) {
        return Err(miette::miette!(
            "the requested name '{}' is not a plain file name on this host; rename the file in the sandbox and download it again",
            basename.escape_debug()
        ));
    }
    Ok(resolve_file_download_target(
        dest,
        basename,
        dest_exists_as_dir,
    ))
}

/// Whether `name` is exactly one plain path component on the host, so that
/// joining it to a directory cannot leave that directory.
///
/// Sandbox paths are split on `/` only. On Windows a name can still hold `\`,
/// a drive prefix, or `..` segments behind a backslash, and `Path::join` then
/// replaces or climbs out of the base. Windows also gives some plain-looking
/// names another meaning: `:` starts a drive-relative path or an alternate
/// data stream, a trailing dot or space is dropped so the name aliases another
/// one, and device names such as `NUL` or `COM1.txt` open a device. All of
/// these are refused there. `windows` is a parameter so both rule sets are
/// covered by tests on every host.
fn is_single_host_path_component(name: &str, windows: bool) -> bool {
    if name.is_empty() || name.contains(['/', '\0']) {
        return false;
    }
    if windows && !is_plain_windows_file_name(name) {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(only)), None) if only == std::ffi::OsStr::new(name)
    )
}

/// The Windows-only part of `is_single_host_path_component`.
fn is_plain_windows_file_name(name: &str) -> bool {
    const DEVICES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    const PORT_DIGITS: [&str; 12] = [
        "1", "2", "3", "4", "5", "6", "7", "8", "9", "\u{b9}", "\u{b2}", "\u{b3}",
    ];
    if name.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
        || name.chars().any(char::is_control)
        || name.ends_with(['.', ' '])
    {
        return false;
    }
    // The device meaning survives an extension and trailing spaces: `NUL.txt`.
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    let numbered_port = ["COM", "LPT"].iter().any(|port| {
        stem.strip_prefix(port)
            .is_some_and(|digit| PORT_DIGITS.contains(&digit))
    });
    !(numbered_port || DEVICES.contains(&stem.as_str()))
}

/// Whether `dest` is an existing directory on the host right now.
///
/// A download asks this once, before its first attempt. Something else can
/// create `dest` between two attempts, and a retry that looked again would
/// place the same source one level deeper than the first attempt would have.
fn dest_is_existing_directory(dest: &str) -> bool {
    fs::symlink_metadata(Path::new(dest)).is_ok_and(|m| m.is_dir())
}

/// Pick the host directory a downloaded *directory* is extracted into.
///
/// - If `dest` ends with `/` or already exists as a directory, the contents
///   land in `<dest>/<requested_basename>`, like `cp -r`.
/// - Otherwise `dest` becomes the directory.
///
/// Whether a path is a file or a directory is the sandbox's answer, and so
/// are the entry names in the archive. Extracting into an existing directory
/// would let the sandbox write files there that the user never named, so the
/// entries stay below the name from the request. A request without a name,
/// such as `.`, asks for the workspace contents and extracts into `dest`.
fn directory_download_target(
    dest: &str,
    requested_basename: Option<&str>,
    dest_exists_as_dir: bool,
) -> Result<PathBuf> {
    let Some(basename) = requested_basename else {
        return Ok(PathBuf::from(dest));
    };
    if !(dest.ends_with('/') || dest_exists_as_dir) {
        return Ok(PathBuf::from(dest));
    }
    if !is_single_host_path_component(basename, cfg!(windows)) {
        return Err(miette::miette!(
            "the requested name '{}' is not a plain directory name on this host; pass a destination path that does not exist yet instead of the directory '{dest}'",
            basename.escape_debug()
        ));
    }
    Ok(resolve_file_download_target(
        dest,
        basename,
        dest_exists_as_dir,
    ))
}

/// Whether `target`, the choice of [`directory_download_target`], must not be
/// there when the entries are written.
///
/// That is so when `dest` was no directory at the start and becomes one. The
/// sandbox names everything in it, so it must not turn out to be a directory
/// with files of the user: `dir/missing/..` does not exist and is `dir` a
/// moment later, and another program can make `dest` during the download.
fn target_must_be_new(target: &Path, dest: &str, dest_exists_as_dir: bool) -> bool {
    !dest_exists_as_dir && target == Path::new(dest)
}

/// Push a list of files from a local directory into a sandbox using tar-over-SSH.
///
/// Files are streamed as a tar archive to `ssh ... tar xf - -C <dest>` on
/// the sandbox side.  When `dest` is `None`, files are uploaded to the
/// SSH session's working directory.
#[allow(clippy::too_many_arguments)]
pub async fn sandbox_sync_up_files(
    server: &str,
    name: &str,
    base_dir: &Path,
    files: &[String],
    local_path: &Path,
    dest: Option<&str>,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<()> {
    sandbox_upload_planned(
        crate::run::SandboxUploadPlan::GitAware {
            base_dir: base_dir.to_owned(),
            files: files.to_vec(),
        },
        server,
        name,
        None,
        local_path,
        dest,
        tls,
        workspace,
    )
    .await
    .map(|_| ())
}

/// Push a local path (file or directory) into a sandbox using tar-over-SSH.
///
/// When `sandbox_path` is `None`, files are uploaded to the SSH session's
/// working directory. A single file or symlink goes inside an existing remote
/// directory, even without a trailing slash. Other nested no-slash destinations
/// rename the source. Returns the final path after a successful upload.
pub async fn sandbox_sync_up(
    server: &str,
    name: &str,
    local_path: &Path,
    sandbox_path: Option<&str>,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<String> {
    upload_source(
        server,
        name,
        sandbox_path,
        path_upload_source(local_path)?,
        tls,
        workspace,
        None,
    )
    .await
}

fn path_upload_source(local_path: &Path) -> Result<UploadSource> {
    let local_path_is_file_like = local_upload_path_is_file_like(local_path);
    let tar_name = if local_path_is_file_like {
        local_path
            .file_name()
            .ok_or_else(|| miette::miette!("path has no file name"))?
            .to_os_string()
    } else {
        // For directories, wrap contents under the source basename so uploads
        // land at `<dest>/<dirname>/...` — matches `scp -r` and `cp -r`. Falls
        // back to "." for paths with no meaningful basename (`.`, `/`), which
        // preserves the legacy flatten behavior in those edge cases.
        directory_upload_prefix(local_path)
    };

    Ok(UploadSource::SinglePath {
        local_path: local_path.to_owned(),
        tar_name,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn sandbox_upload_planned(
    plan: crate::run::SandboxUploadPlan,
    server: &str,
    name: &str,
    expected_id: Option<&str>,
    local_path: &Path,
    dest: Option<&str>,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<Option<String>> {
    use crate::run::SandboxUploadPlan;
    let source = match plan {
        SandboxUploadPlan::GitFilteredFile {
            local_path,
            git_basename,
        } => UploadSource::SinglePath {
            local_path,
            tar_name: git_basename.into(),
        },
        SandboxUploadPlan::GitAware { files, .. } if files.is_empty() => return Ok(None),
        SandboxUploadPlan::GitAware { base_dir, files } => UploadSource::FileList {
            base_dir,
            files,
            archive_prefix: file_list_archive_prefix(local_path),
        },
        SandboxUploadPlan::Regular => path_upload_source(local_path)?,
    };
    let single_path = matches!(source, UploadSource::SinglePath { .. });
    let uploaded = upload_source(server, name, dest, source, tls, workspace, expected_id).await?;
    Ok(single_path.then_some(uploaded))
}

async fn upload_source(
    server: &str,
    name: &str,
    dest: Option<&str>,
    source: UploadSource,
    tls: &TlsOptions,
    workspace: &str,
    expected_id: Option<&str>,
) -> Result<String> {
    let selected = tokio::sync::OnceCell::new();
    let result = retry_sandbox_upload(|| async {
        let session = selected
            .get_or_try_init(|| async {
                let selected = ssh_session_config(server, name, tls, workspace).await?;
                if expected_id.is_some_and(|id| id != selected.target.id) {
                    return Err(miette::miette!(
                        "sandbox was replaced before uploading files"
                    ));
                }
                Ok::<_, Report>(selected)
            })
            .await?;
        ssh_tar_upload(session, dest, source.clone()).await
    })
    .await;
    if let Some(session) = selected.get() {
        session.target.cleanup.drain().await;
    }
    result
}

/// Compute the tar entry prefix for a directory upload.
///
/// Returns the directory's basename for any path with a meaningful basename;
/// callers extracting at `<dest>` will see contents wrapped under
/// `<dest>/<basename>/...`. Returns `"."` for paths without a basename
/// (e.g. `.` or `/`), which produces flat extraction at `<dest>`.
fn directory_upload_prefix(local_path: &Path) -> std::ffi::OsString {
    local_path
        .file_name()
        .map_or_else(|| ".".into(), std::ffi::OsStr::to_os_string)
}

fn file_list_archive_prefix(local_path: &Path) -> Option<PathBuf> {
    if !local_path.is_dir() {
        return None;
    }

    let prefix = directory_upload_prefix(local_path);
    if prefix == "." {
        None
    } else {
        Some(PathBuf::from(prefix))
    }
}

/// Run a small command on the sandbox over SSH and capture its stdout.
///
/// Used by the download flow to probe whether the source path is a regular
/// file or a directory before streaming the tar archive.
async fn ssh_run_capture_stdout(session: &SshSessionConfig, command: &str) -> Result<String> {
    let proxy = session.prepare().await?;
    let ssh = ssh_base_command(proxy.command());
    proxy.run(run_ssh_probe(ssh, command)).await
}

async fn run_ssh_probe(mut ssh: Command, command: &str) -> Result<String> {
    ssh.arg("-T")
        .arg("-o")
        .arg("RequestTTY=no")
        .arg("sandbox")
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = spawn_ssh(TokioCommand::from(ssh).kill_on_drop(true))?
        .wait_with_output()
        .await
        .into_diagnostic()?;
    if !output.status.success() {
        return Err(miette::miette!(
            "ssh probe exited with status {}",
            output.status
        ));
    }
    decode_ssh_probe_stdout(output.stdout)
}

fn decode_ssh_probe_stdout(stdout: Vec<u8>) -> Result<String> {
    let stdout = String::from_utf8(stdout)
        .map_err(|error| miette::miette!("ssh probe returned non-UTF-8 output: {error}"))?;
    let stdout = stdout.strip_suffix('\n').unwrap_or(&stdout);
    let stdout = stdout.strip_suffix('\r').unwrap_or(stdout);
    Ok(stdout.to_string())
}

fn validate_discovered_workspace_root(root: &str) -> Result<String> {
    let cleaned = lexical_clean_absolute_path(root)
        .ok_or_else(|| miette::miette!("remote workspace must be an absolute path"))?;
    if cleaned == "/" {
        return Err(miette::miette!(
            "remote workspace resolved to the container root"
        ));
    }
    if cleaned != root {
        return Err(miette::miette!(
            "remote workspace '{root}' is not a canonical absolute path"
        ));
    }
    Ok(cleaned)
}

async fn discover_workspace_root(session: &SshSessionConfig) -> Result<String> {
    let root = ssh_run_capture_stdout(session, "pwd -P")
        .await
        .wrap_err("failed to discover remote workspace")?;
    validate_discovered_workspace_root(&root)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SandboxSourceKind {
    File,
    Directory,
}

/// Probe the sandbox-side source path. The path is assumed to have already
/// been validated by `validate_sandbox_source_path`.
async fn probe_sandbox_source_kind(
    session: &SshSessionConfig,
    sandbox_path: &str,
) -> Result<SandboxSourceKind> {
    let probe_cmd = format!(
        "if [ -d {path} ]; then printf dir; elif [ -e {path} ]; then printf file; else printf missing; fi",
        path = shell_escape(sandbox_path),
    );
    let kind = ssh_run_capture_stdout(session, &probe_cmd).await?;
    match kind.as_str() {
        "dir" => Ok(SandboxSourceKind::Directory),
        "file" => Ok(SandboxSourceKind::File),
        "missing" => Err(miette::miette!(
            "sandbox source path '{sandbox_path}' does not exist"
        )),
        other => Err(miette::miette!(
            "unexpected probe output for sandbox source path '{sandbox_path}': '{other}'"
        )),
    }
}

/// Pull a path from a sandbox to a local destination using tar-over-SSH.
///
/// Follows `cp`-style semantics for the destination:
///
/// - If the source is a single file:
///   - When `dest` ends with `/` or already exists as a directory on the host,
///     the file lands at `<dest>/<source-basename>`.
///   - Otherwise `dest` is taken to be the exact file path to write.
/// - If the source is a directory:
///   - When `dest` ends with `/` or already exists as a directory on the host,
///     the contents land in `<dest>/<source-basename>`.
///   - Otherwise `dest` is created and receives the contents.
///   - A source without a name, such as `.`, extracts into `dest`.
///
/// `<source-basename>` is always taken from the path the caller passed, never
/// from what the sandbox reports.
///
/// The sandbox source path is also subjected to a workspace-boundary check
/// before any file probe or archive command is issued; paths that resolve
/// outside the discovered workspace root are refused.
pub async fn sandbox_sync_down(
    server: &str,
    name: &str,
    sandbox_path: &str,
    dest: &str,
    tls: &TlsOptions,
    workspace: &str,
) -> Result<()> {
    let selected = tokio::sync::OnceCell::new();
    let mut cancellation = ConnectCancellation::new()?;
    let selected_ref = &selected;
    let attempts = &AtomicUsize::new(0);
    let result = cancellation
        .wait(retry_sandbox_download(
            dest,
            |dest_exists_as_dir| async move {
                let attempt = attempts.fetch_add(1, Ordering::Relaxed) + 1;
                let session = selected_ref
                    .get_or_try_init(|| ssh_session_config(server, name, tls, workspace))
                    .await?;
                Box::pin(sandbox_sync_down_once(
                    session,
                    sandbox_path,
                    dest,
                    dest_exists_as_dir,
                    attempt == SYNC_RETRY_ATTEMPTS,
                ))
                .await
            },
        ))
        .await
        .unwrap_or_else(|_| Err(miette::miette!("download interrupted")));
    if let Some(session) = selected.get() {
        session.target.cleanup.drain().await;
    }
    result
}

/// Run a download attempt until it succeeds or fails for good.
///
/// Whether `dest` is an existing directory is looked up once, before the first
/// attempt, and handed to every attempt. Something else may have created `dest`
/// since; looking again would move the retry one level below it.
async fn retry_sandbox_download<F, Fut>(dest: &str, mut run: F) -> Result<()>
where
    F: FnMut(bool) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let dest_exists_as_dir = dest_is_existing_directory(dest);
    retry_sandbox_sync("download", || run(dest_exists_as_dir)).await
}

async fn sandbox_sync_down_once(
    session: &SshSessionConfig,
    sandbox_path: &str,
    dest: &str,
    dest_exists_as_dir: bool,
    last_attempt: bool,
) -> Result<()> {
    let requested_basename = requested_source_basename(sandbox_path);
    let sandbox_path = resolve_sandbox_source_path(session, sandbox_path).await?;
    let kind = probe_sandbox_source_kind(session, &sandbox_path).await?;

    match kind {
        SandboxSourceKind::File => {
            sandbox_sync_down_file(
                session,
                &sandbox_path,
                requested_basename.as_deref(),
                dest,
                dest_exists_as_dir,
            )
            .await
        }
        SandboxSourceKind::Directory => {
            sandbox_sync_down_directory(
                session,
                &sandbox_path,
                requested_basename.as_deref(),
                dest,
                dest_exists_as_dir,
                last_attempt,
            )
            .await
        }
    }
}

async fn retry_sandbox_upload<F, Fut, T>(run: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    #[cfg(unix)]
    {
        // Tokio retains handlers after listeners drop; cover setup and retry delays too.
        let mut signals = TerminationSignals::new()?;
        tokio::select! {
            biased;
            _ = signals.recv() => Err(Report::new(upload::UploadError::Cancelled)),
            result = retry_sandbox_sync("upload", run) => result,
        }
    }
    #[cfg(not(unix))]
    retry_sandbox_sync("upload", run).await
}

async fn retry_sandbox_sync<F, Fut, T>(operation: &str, mut run: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut attempt = 1;
    loop {
        match run().await {
            Ok(value) => return Ok(value),
            Err(error) if attempt < SYNC_RETRY_ATTEMPTS && sync_error_is_retryable(&error) => {
                tracing::warn!(
                    operation,
                    attempt,
                    max_attempts = SYNC_RETRY_ATTEMPTS,
                    error = %error,
                    "sandbox sync operation failed; retrying"
                );
                tokio::time::sleep(SYNC_RETRY_DELAY).await;
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

fn sync_error_is_retryable(error: &Report) -> bool {
    if let Some(error) = error.downcast_ref::<SshAdmissionError>() {
        return error.is_retryable();
    }
    if let Some(error) = error.downcast_ref::<upload::UploadError>() {
        return error.is_retryable();
    }
    // Context such as an upload destination can hold a word listed below.
    if let Some(error) = error.downcast_ref::<SshSpawnError>() {
        return matches!(error, SshSpawnError::Other(_));
    }
    // These are about the host. Sending the archive again does not help, and
    // the paths in them may hold a word listed below.
    let about_the_host = [LINK_PHASE_BUSY, PLACE_FAILED, DESTINATION_APPEARED];
    if error.chain().any(|cause| {
        let cause = cause.to_string();
        about_the_host.iter().any(|text| cause.contains(text))
    }) {
        return false;
    }
    let message = format!("{error:?}").to_ascii_lowercase();
    // A host key refusal names the sandbox, which may hold a word listed below.
    if message.contains("ssh refused:") {
        return false;
    }
    [
        "broken pipe",
        "connection",
        "early eof",
        "http2",
        "h2 protocol",
        "reset before headers",
        "service is currently unavailable",
        "transport error",
        "unexpected eof",
        "unavailable",
        "upstream connect error",
        "ssh probe exited with status exit status: 255",
        "ssh tar create exited",
        "ssh tar extract exited",
        "failed to extract tar archive from sandbox",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

/// What a download expects from the archive the sandbox streams.
#[derive(Debug, Clone)]
enum DownloadExtraction {
    /// A directory tree.
    Directory {
        /// The directory that the entries land in.
        target: PathBuf,
        /// Whether a directory that is there by now is refused; see
        /// [`target_must_be_new`].
        must_be_new: bool,
        /// Whether a failure is final. What arrived is then kept when `tar`
        /// in the sandbox reports an error: one file that it cannot read,
        /// or that changes while it reads, is enough for that. It is not
        /// kept when the connection was lost.
        last_attempt: bool,
    },
    /// One regular file called `name`, written into `staging`.
    SingleFile { staging: PathBuf, name: String },
}

/// Stream a tar archive from the sandbox and extract it on the host. The
/// sandbox writes the archive, so `extraction` says what the host accepts.
async fn stream_sandbox_tar(
    session: &SshSessionConfig,
    tar_cmd: String,
    extraction: DownloadExtraction,
) -> Result<()> {
    let proxy = session.prepare().await?;
    let ssh = ssh_base_command(proxy.command());
    proxy
        .run(extract_ssh_tar(
            ssh,
            tar_cmd,
            extraction,
            &session.target.cleanup,
        ))
        .await
}

async fn extract_ssh_tar(
    mut ssh: Command,
    tar_cmd: String,
    extraction: DownloadExtraction,
    cleanup: &SshCleanup,
) -> Result<()> {
    let (reader, writer) = std::io::pipe().into_diagnostic()?;
    ssh.arg("-T")
        .arg("-o")
        .arg("RequestTTY=no")
        .arg("sandbox")
        .arg(tar_cmd)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit());
    let mut child = spawn_ssh(TokioCommand::from(ssh).stdout(writer).kill_on_drop(true))?;
    let given_up = Arc::new(AtomicBool::new(false));
    let unpack_given_up = Arc::clone(&given_up);
    let last_attempt = matches!(
        extraction,
        DownloadExtraction::Directory {
            last_attempt: true,
            ..
        }
    );
    // A directory download says when the archive has arrived. It writes to
    // its destination once the command in the sandbox has ended as well, so
    // an attempt that is made again leaves nothing there.
    let (arrived, mut has_arrived) = tokio::sync::oneshot::channel::<()>();
    let (go_on, may_go_on) = tokio::sync::oneshot::channel::<()>();
    let mut unpack = tokio::task::spawn_blocking(move || match extraction {
        DownloadExtraction::Directory {
            target,
            must_be_new,
            ..
        } => {
            let lock_file = link_phase_lock_file();
            let mut rest = reader.try_clone().into_diagnostic()?;
            let sandbox_is_done = move || {
                // `tar` fills up its last record after the end of the
                // archive. The command in the sandbox does not end before
                // somebody has read that.
                let _ = std::io::copy(&mut rest, &mut std::io::sink());
                let _ = arrived.send(());
                may_go_on.blocking_recv().is_ok()
            };
            let skipped = unpack_directory_download(
                reader,
                &target,
                must_be_new,
                sandbox_is_done,
                lock_file.as_deref(),
                &unpack_given_up,
            )?;
            warn_about_skipped_links(&skipped);
            Ok(())
        }
        DownloadExtraction::SingleFile { staging, name } => {
            unpack_single_file_download(reader, &staging, &name)
        }
    });

    // The blocking tar reader can only stop when the SSH writer closes.
    // Keep both owned even if the caller drops this transfer on a signal.
    let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
    let worker = cleanup.spawn(async move {
        let result = tokio::select! {
            _ = cancelled => Err(miette::miette!("download interrupted")),
            result = async {
                let ended = tokio::select! {
                    ended = &mut unpack => Some(ended),
                    Ok(()) = &mut has_arrived => None,
                };
                let waits = ended.is_none();
                if let Some(ended) = ended {
                    ended.into_diagnostic()??;
                }
                let status = child.wait().await.into_diagnostic()?;
                // ssh ends with 255 when it fails itself, and with the status
                // of `tar` otherwise. The archive may then be cut short.
                let tar_ended = status.code().is_some_and(|code| code != 255);
                if waits && (status.success() || last_attempt && tar_ended) {
                    let _ = go_on.send(());
                    (&mut unpack).await.into_diagnostic()?.wrap_err(PLACE_FAILED)?;
                }
                if !status.success() {
                    return Err(miette::miette!("ssh tar create exited with status {status}"));
                }
                Ok(())
            } => result,
        };
        if result.is_err() {
            // The archive may be read to the end, with the unpacking waiting
            // for its turn to create links. Closing the SSH writer does not
            // end that wait.
            given_up.store(true, Ordering::Relaxed);
            let _ = child.kill().await;
            if !unpack.is_finished() {
                let _ = unpack.await;
            }
        }
        result
    });
    let result = worker.await.into_diagnostic()?;
    drop(cancel);
    result
}

/// Wraps failures while reading the archive and writing its entries.
/// `sync_error_is_retryable` looks for this text, so the refusals of the
/// single-file rule must not use it.
const TAR_EXTRACT_FAILED: &str = "failed to extract tar archive from sandbox";

/// Wraps the failures of a directory download after its archive has arrived.
/// `sync_error_is_retryable` looks for it.
const PLACE_FAILED: &str = "the download arrived, but not all of it could be put in place";

/// The error of a download that finds a directory where it has to make one.
/// `sync_error_is_retryable` looks for it.
const DESTINATION_APPEARED: &str = "did not exist when the download started, but it does now";

/// Skipped links listed one by one before the rest is summarized.
const MAX_SKIPPED_LINK_WARNINGS: usize = 20;

/// How long a download waits for another one that is creating its links,
/// before it fails.
const LINK_PHASE_LOCK_WAIT: Duration = Duration::from_mins(1);

/// Starts the error of a download that did not get its turn to create
/// links. `sync_error_is_retryable` looks for it.
const LINK_PHASE_BUSY: &str = "another download was still creating links";

/// The file that a download locks while it creates links; see
/// [`lock_link_phase`]. It is in the state directory of the CLI, so each
/// user has one. `None` when that directory is not known, or is not an
/// absolute path: an empty `XDG_STATE_HOME` would put the file below the
/// current directory.
fn link_phase_lock_file() -> Option<PathBuf> {
    openshell_core::paths::openshell_state_dir()
        .ok()
        .filter(|state| state.is_absolute())
        .map(|state| state.join("locks").join("download-links.lock"))
}

/// Why a link is not accepted in a directory download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkProblem {
    /// The path of the link entry is not a name below the root: it holds
    /// `..` or names nothing.
    EntryPath,
    AbsoluteTarget,
    /// `..` after a name, as in `a/../b`.
    ParentAfterName,
    /// More leading `..` than directories between the link and the root.
    LeavesDirectory,
    /// A name in the target is not a plain file name on this host.
    HostName,
    /// The leading `..` go above a directory that an older link stays in.
    LeavesOlderLinks,
    /// A hard link to anything but a regular file of the same download.
    HardLinkSource,
}

impl LinkProblem {
    fn describe(self) -> &'static str {
        match self {
            Self::EntryPath => "its own path is not a name inside the downloaded directory",
            Self::AbsoluteTarget => "the target is an absolute path",
            Self::ParentAfterName => {
                "the target has '..' after a name; '..' is accepted only at the start, even when the target stays inside the downloaded directory"
            }
            Self::LeavesDirectory => "the target leaves the downloaded directory",
            Self::HostName => "the target has a name that is not a plain file name on this host",
            Self::LeavesOlderLinks => {
                "its '..' go above a directory that held symbolic links before this download; download into a new directory to get this link"
            }
            Self::HardLinkSource => "the target is not a regular file from this download",
        }
    }
}

/// A link that was not created on the host, or one found there that keeps
/// other links from being created.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SkippedLink {
    path: String,
    target: String,
    problem: LinkProblem,
}

/// Why none of the symbolic links of a download were created.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HeldBackCause {
    /// The destination already holds symbolic links outside the rule of
    /// [`symlink_target_stays_inside`]: the first
    /// [`MAX_SKIPPED_LINK_WARNINGS`] by path, and the number of the others.
    OlderLinks {
        links: Vec<SkippedLink>,
        more: usize,
    },
    /// The destination could not be searched for older links.
    Unchecked(String),
}

/// An entry that was not written because a directory on its path is a
/// symbolic link in the destination; see [`real_dirs_below_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct BehindLink {
    /// The path of the entry below the root.
    path: String,
    /// The symbolic link on that path, below the root.
    link: String,
}

/// What a directory download left out.
#[derive(Debug, Default, PartialEq, Eq)]
struct SkippedLinks {
    /// Links refused one by one.
    links: Vec<SkippedLink>,
    /// The number of symbolic links held back together, and why.
    held_back: Option<(usize, HeldBackCause)>,
    /// Entries of any kind behind a symbolic link: the first
    /// [`MAX_SKIPPED_LINK_WARNINGS`] of them.
    behind_links: Vec<BehindLink>,
    /// The number of the others.
    more_behind_links: usize,
    /// Entries for the private directory of a download; see
    /// [`names_a_private_directory`].
    for_private_directories: usize,
}

impl SkippedLinks {
    fn leave_out_behind_link(&mut self, path: &Path, link: &Path) {
        if self.behind_links.len() < MAX_SKIPPED_LINK_WARNINGS {
            self.behind_links.push(BehindLink {
                path: path.to_string_lossy().into_owned(),
                link: link.to_string_lossy().into_owned(),
            });
        } else {
            self.more_behind_links += 1;
        }
    }
}

fn warn_about_skipped_links(report: &SkippedLinks) {
    for line in skipped_link_warnings(report) {
        eprintln!("{} {line}", "warning:".yellow());
    }
}

/// The warnings for the links that were left out, one line each: which link,
/// why, and for links held back together what to do about it.
fn skipped_link_warnings(report: &SkippedLinks) -> Vec<String> {
    fn counted(count: usize) -> String {
        if count == 1 {
            "1 symbolic link".to_string()
        } else {
            format!("{count} symbolic links")
        }
    }
    let mut lines = Vec::new();
    for link in report.links.iter().take(MAX_SKIPPED_LINK_WARNINGS) {
        let kind = if link.problem == LinkProblem::HardLinkSource {
            "hard link"
        } else {
            "symbolic link"
        };
        lines.push(format!(
            "skipped {kind} '{}' -> '{}': {}",
            link.path.escape_debug(),
            link.target.escape_debug(),
            link.problem.describe()
        ));
    }
    if report.links.len() > MAX_SKIPPED_LINK_WARNINGS {
        lines.push(format!(
            "skipped {} more links for the same reasons",
            report.links.len() - MAX_SKIPPED_LINK_WARNINGS
        ));
    }
    for entry in &report.behind_links {
        lines.push(format!(
            "skipped '{}': '{}' is a symbolic link in the destination, and a download writes through real directories only; download into a new directory to get this entry",
            entry.path.escape_debug(),
            entry.link.escape_debug()
        ));
    }
    if report.more_behind_links > 0 {
        lines.push(format!(
            "skipped {} more entries behind symbolic links",
            report.more_behind_links
        ));
    }
    if report.for_private_directories > 0 {
        let entries = match report.for_private_directories {
            1 => "1 entry".to_string(),
            count => format!("{count} entries"),
        };
        lines.push(format!(
            "skipped {entries} with a name that starts with '{PRIVATE_DIRECTORY_PREFIX}': such a name belongs to a download that has not ended"
        ));
    }
    let Some((count, cause)) = &report.held_back else {
        return lines;
    };
    let not_created = links_not_created(*count);
    match cause {
        // Removing the links named here is not the advice: a link that leaves
        // this directory is skipped again when the download sends it, so the
        // tree would lose it. A new directory gets every link the rule
        // accepts.
        HeldBackCause::OlderLinks { links, more } => {
            lines.push(format!(
                "{not_created}: the destination already holds {} outside the rule for downloaded links, listed below. Download into a new directory instead",
                counted(links.len() + more)
            ));
            for older in links {
                lines.push(format!(
                    "already in the destination: '{}' -> '{}' ({})",
                    older.path.escape_debug(),
                    older.target.escape_debug(),
                    older.problem.describe()
                ));
            }
            if *more > 0 {
                lines.push(format!("and {more} more like these"));
            }
        }
        HeldBackCause::Unchecked(error) => lines.push(format!(
            "{not_created}: could not check the destination for older links ({})",
            error.escape_debug()
        )),
    }
    lines
}

/// "2 symbolic links in the download were not created".
fn links_not_created(count: usize) -> String {
    if count == 1 {
        "1 symbolic link in the download was not created".to_string()
    } else {
        format!("{count} symbolic links in the download were not created")
    }
}

/// The error of a download that waited for its turn to create links and
/// did not get it. Its files are on disk by then.
fn link_phase_busy_error(lock_file: &Path, symlinks: usize) -> Report {
    miette::miette!(
        "{LINK_PHASE_BUSY} after {} seconds (lock file '{}'). The files are written, but {}. Once the other download finishes, retry with a destination path that does not exist yet and has no trailing slash",
        LINK_PHASE_LOCK_WAIT.as_secs(),
        lock_file.to_string_lossy().escape_debug(),
        links_not_created(symlinks)
    )
}

/// The line a download prints when it starts to wait for its turn.
fn link_phase_wait_notice(lock_file: &Path) -> String {
    format!(
        "Waiting up to {} seconds for another download that is creating links (lock file '{}').",
        LINK_PHASE_LOCK_WAIT.as_secs(),
        lock_file.to_string_lossy().escape_debug()
    )
}

/// Unpack the archive of a single-file download into `staging`.
///
/// The archive must hold exactly one entry: the data of a regular file called `name`. Any
/// other entry is refused before it is written, so `staging` never holds more
/// than that one file. An archive without entries writes nothing; the caller
/// reports the missing file.
fn unpack_single_file_download<R: std::io::Read>(
    reader: R,
    staging: &Path,
    name: &str,
) -> Result<()> {
    if !is_single_host_path_component(name, cfg!(windows)) {
        return Err(miette::miette!(
            "the sandbox reported the file name '{}', which is not a plain file name on this host; rename the file in the sandbox and download it again",
            name.escape_debug()
        ));
    }
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .into_diagnostic()
        .wrap_err(TAR_EXTRACT_FAILED)?;
    let mut written = false;
    for entry in entries {
        let mut entry = entry.into_diagnostic().wrap_err(TAR_EXTRACT_FAILED)?;
        let kind = entry.header().entry_type();
        if kind == tar::EntryType::XGlobalHeader {
            continue;
        }
        if written {
            return Err(miette::miette!(
                "the sandbox sent more than the requested file; refusing the archive"
            ));
        }
        // `tar` also writes these two as file data; GNU tar sends them for
        // contiguous and sparse files.
        let is_file_data = matches!(
            kind,
            tar::EntryType::Regular | tar::EntryType::Continuous | tar::EntryType::GNUSparse
        );
        if !is_file_data || entry.path_bytes().as_ref() != name.as_bytes() {
            return Err(miette::miette!(
                "the sandbox sent an archive entry that is not the requested file; refusing the archive"
            ));
        }
        entry
            .unpack(staging.join(name))
            .into_diagnostic()
            .wrap_err(TAR_EXTRACT_FAILED)?;
        written = true;
    }
    Ok(())
}

/// Unpack the archive of a directory download below `target`.
///
/// The sandbox decides when the archive goes on and when it ends. So the
/// download first receives all of it, with the files in a private directory;
/// see [`ReceivedFiles`]. Nothing is made or changed at `target` before
/// `sandbox_is_done` returns: a sandbox that keeps the download waiting gains
/// nothing from what appears there in the meantime. When it returns `false`,
/// the download fails and leaves nothing. With `must_be_new` it also fails
/// when `target` is there by then.
///
/// Every entry is written through real directories only: an entry whose
/// path meets a symbolic link in the destination is left out; see
/// [`real_dirs_below_root`]. A hard link is made only to a file of the same
/// download. Symbolic links are held back until every file is in its place,
/// and are created under the lock of `lock_file`, so that no other download
/// of this user creates some at the same time; see [`lock_link_phase`]. A
/// symbolic link is created only when it follows the rule of
/// [`symlink_target_stays_inside`], and only when the links already in
/// `target` allow it; see [`older_links_below`]. What was left out is
/// returned so the caller can tell the user.
///
/// The caller sets `given_up` when it no longer wants the download. The
/// download then fails while it waits for the lock, or before its next file
/// or link.
fn unpack_directory_download<R: std::io::Read>(
    reader: R,
    target: &Path,
    must_be_new: bool,
    sandbox_is_done: impl FnOnce() -> bool,
    lock_file: Option<&Path>,
    given_up: &AtomicBool,
) -> Result<SkippedLinks> {
    let turn = LinkPhaseTurn {
        lock_file,
        wait: LINK_PHASE_LOCK_WAIT,
        given_up,
        waiting: &|lock_file| eprintln!("{}", link_phase_wait_notice(lock_file)),
    };
    unpack_directory_entries(reader, target, must_be_new, sandbox_is_done, turn)
}

fn unpack_directory_entries<R: std::io::Read>(
    reader: R,
    target: &Path,
    must_be_new: bool,
    sandbox_is_done: impl FnOnce() -> bool,
    turn: LinkPhaseTurn<'_>,
) -> Result<SkippedLinks> {
    let root = real_path_of_target(target)?;
    let mut received = if root_is_there(&root, target, must_be_new)? {
        ReceivedFiles::below(&root)?
    } else {
        ReceivedFiles::beside(&root)?
    };
    let mut archive = tar::Archive::new(reader);
    // Directories go last, as in `tar::Archive::unpack`, so that a read-only
    // directory does not block the entries below it.
    let mut directories = Vec::new();
    let mut hard_links = Vec::new();
    let mut symlinks = Vec::new();
    let mut report = SkippedLinks::default();
    let entries = archive
        .entries()
        .into_diagnostic()
        .wrap_err(TAR_EXTRACT_FAILED)?;
    for entry in entries {
        let mut entry = entry.into_diagnostic().wrap_err(TAR_EXTRACT_FAILED)?;
        match entry.header().entry_type() {
            tar::EntryType::Symlink => symlinks.push(entry),
            tar::EntryType::Link => hard_links.push(link_entry_names(&entry)?),
            // `tar` writes nothing for these.
            tar::EntryType::XGlobalHeader
            | tar::EntryType::XHeader
            | tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink => {}
            _ if unpacks_as_directory(&entry) => directories.push(entry),
            _ => received.unpack(&mut entry)?,
        }
    }
    received.make_hard_links(hard_links, &mut report)?;

    // Everything below happens after the last word of the sandbox. It does
    // not need the sandbox any more, and an archive can hold many entries:
    // a download that is given up stops between two.
    if !sandbox_is_done() {
        return Err(download_interrupted());
    }
    let still_wanted = || {
        if turn.given_up.load(Ordering::Relaxed) {
            return Err(download_interrupted());
        }
        Ok(())
    };

    make_root(&root, target, must_be_new)?;
    for (file, relative) in received.files() {
        still_wanted()?;
        if let Some(place) = place_below_root(&root, relative, false, &mut report)? {
            put_in_place(&file, &place)
                .into_diagnostic()
                .wrap_err_with(|| {
                    format!(
                        "failed to write '{}'",
                        place.to_string_lossy().escape_debug()
                    )
                })?;
        }
    }
    drop(received);

    // Links are created while no other download of this user creates links:
    // the lock is held from here until the last link.
    let link_phase_lock = if symlinks.is_empty() {
        None
    } else {
        match lock_link_phase(turn) {
            Ok(lock) => lock,
            Err(NoLinkPhaseLock::GivenUp) => return Err(download_interrupted()),
            Err(NoLinkPhaseLock::Busy(lock_file)) => {
                // The download fails, with all but its links in place.
                let busy = link_phase_busy_error(&lock_file, symlinks.len());
                unpack_directories(directories, &root, &mut report)?;
                // The caller gets the error and not the report, so the
                // entries left out so far are named here.
                warn_about_skipped_links(&report);
                return Err(busy);
            }
        }
    };

    // Nothing above creates a symbolic link, so a link found now was in the
    // destination before this download took the lock.
    let mut older_tops = OlderTops::default();
    if !symlinks.is_empty() {
        let cause = match older_links_below(&root, cfg!(windows)) {
            Ok(OlderLinks::Tops(tops)) => {
                older_tops = tops;
                None
            }
            Ok(OlderLinks::OutsideTheRule { links, more }) => {
                Some(HeldBackCause::OlderLinks { links, more })
            }
            Err(error) => Some(HeldBackCause::Unchecked(error.to_string())),
        };
        if let Some(cause) = cause {
            report.held_back = Some((symlinks.len(), cause));
            symlinks.clear();
        }
    }

    for mut entry in symlinks {
        still_wanted()?;
        let (path, target) = link_entry_names(&entry)?;
        let relative = entry_path_below_root(&path);
        let skip = |problem| SkippedLink {
            path: relative
                .as_deref()
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned(),
            target: target.to_string_lossy().into_owned(),
            problem,
        };
        let Some(relative) = relative.as_deref() else {
            report.links.push(skip(LinkProblem::EntryPath));
            continue;
        };
        // The link is created below directories that are directories
        // themselves, so it is as deep as its path says.
        let depth = relative.components().count().saturating_sub(1);
        let ups = match symlink_target_stays_inside(depth, &target, cfg!(windows)) {
            Ok(ups) => ups,
            Err(problem) => {
                report.links.push(skip(problem));
                continue;
            }
        };
        let Some(place) = place_below_root(&root, relative, false, &mut report)? else {
            continue;
        };
        // Sending a link that is already there changes nothing.
        let already_there = fs::read_link(&place).is_ok_and(|existing| existing == target);
        let link_dir = place.parent().unwrap_or(&root);
        if !already_there && climbs_out_of_an_older_links_directory(link_dir, ups, &older_tops) {
            report.links.push(skip(LinkProblem::LeavesOlderLinks));
            continue;
        }
        entry
            .unpack(&place)
            .into_diagnostic()
            .wrap_err(TAR_EXTRACT_FAILED)?;
    }
    drop(link_phase_lock);

    unpack_directories(directories, &root, &mut report)?;
    Ok(report)
}

/// The real path of the directory `target`. The directories above it are
/// made when they are missing, `target` itself is not.
fn real_path_of_target(target: &Path) -> Result<PathBuf> {
    let is_directory = fs::symlink_metadata(target).is_ok_and(|found| found.is_dir());
    match (target.parent(), target.file_name()) {
        (Some(parent), Some(name)) if !is_directory => {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            fs::create_dir_all(parent)
                .and_then(|()| parent.canonicalize())
                .into_diagnostic()
                .wrap_err_with(|| failed_to_open_destination(parent))
                .map(|parent| parent.join(name))
        }
        // It is there, or its path ends in `..` and has no name to make.
        _ => target
            .canonicalize()
            .into_diagnostic()
            .wrap_err_with(|| failed_to_open_destination(target)),
    }
}

/// Whether the directory `root` is there, the real path of `target`. Fails
/// when something else is, a symbolic link too, and with `must_be_new` also
/// when the directory is.
fn root_is_there(root: &Path, target: &Path, must_be_new: bool) -> Result<bool> {
    match fs::symlink_metadata(root) {
        Ok(found) if !found.is_dir() => Err(miette::miette!(
            "cannot extract a directory over non-directory destination '{}'",
            target.display()
        )),
        Ok(_) if must_be_new => Err(miette::miette!(
            "the destination '{}' {DESTINATION_APPEARED}. Nothing was written to it. Run the download again to use the directory that is there",
            target.display()
        )),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error)
            .into_diagnostic()
            .wrap_err_with(|| failed_to_open_destination(target)),
    }
}

/// Make the directory `root` unless it is there; see [`root_is_there`].
fn make_root(root: &Path, target: &Path, must_be_new: bool) -> Result<()> {
    let Err(error) = fs::create_dir(root) else {
        return Ok(());
    };
    if root_is_there(root, target, must_be_new)? {
        return Ok(());
    }
    Err(error)
        .into_diagnostic()
        .wrap_err_with(|| failed_to_open_destination(target))
}

fn failed_to_open_destination(target: &Path) -> String {
    format!(
        "failed to create local destination directory '{}'",
        target.display()
    )
}

/// The names of the directories of [`ReceivedFiles`] start with this.
const PRIVATE_DIRECTORY_PREFIX: &str = ".openshell-download-";

/// Whether a path in an archive goes to the private directory of a download.
///
/// The sandbox can learn the random part of its name: an upload that runs at
/// the same time can list it. So no archive writes below such a name.
fn names_a_private_directory(relative: &Path) -> bool {
    // Some file systems ignore case, for letters outside ASCII too: `ſ` is
    // another spelling of `s`.
    let prefix = || {
        PRIVATE_DIRECTORY_PREFIX
            .chars()
            .flat_map(char::to_uppercase)
    };
    relative.iter().any(|name| {
        let name = name.to_string_lossy();
        let mut letters = name.chars().flat_map(char::to_uppercase);
        prefix().all(|letter| letters.next() == Some(letter))
    })
}

/// The files of a directory download between their arrival and their place
/// in the destination.
///
/// They are kept in a private directory under numbers. No archive can write
/// there, so what is in it comes from this download alone; see
/// [`names_a_private_directory`]. That is what makes a hard link safe: it is
/// made here, between two files that have just arrived. In the destination
/// its target could be a file that was there before, or one that another
/// download or the user has put there since, and that file would get a second
/// name that the sandbox picked.
///
/// The directory is removed with everything that is still in it when the
/// value is dropped.
struct ReceivedFiles {
    directory: tempfile::TempDir,
    /// The path below the root for each file, by its number.
    paths: Vec<PathBuf>,
}

impl ReceivedFiles {
    /// Receive next to `root`, which is not there yet.
    fn beside(root: &Path) -> Result<Self> {
        Self::in_directory(root.parent().unwrap_or(root))
    }

    /// Receive in the directory `root`, so that the files are on the file
    /// system they go to. It may take no new names although directories
    /// below it do. The files are then received next to it, or in the
    /// directory for temporary files.
    fn below(root: &Path) -> Result<Self> {
        Self::in_directory(root).or_else(|error| {
            Self::beside(root)
                .or_else(|_| Self::in_directory(&std::env::temp_dir()))
                .map_err(|_| error)
        })
    }

    fn in_directory(directory: &Path) -> Result<Self> {
        let mut private = tempfile::Builder::new();
        private.prefix(PRIVATE_DIRECTORY_PREFIX);
        // The files may go to a directory that other users cannot enter.
        #[cfg(unix)]
        private.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let directory = private
            .tempdir_in(directory)
            .and_then(|private| {
                // An upload or a commit of the project meanwhile does not
                // take the files along under their numbers.
                fs::write(private.path().join(".gitignore"), "*\n")?;
                Ok(private)
            })
            .into_diagnostic()
            .wrap_err_with(|| {
                format!(
                    "failed to create a directory for the arriving files in '{}'",
                    directory.display()
                )
            })?;
        Ok(Self {
            directory,
            paths: Vec::new(),
        })
    }

    fn file(&self, number: usize) -> PathBuf {
        self.directory.path().join(number.to_string())
    }

    /// Every file with its path below the root, in the order they arrived.
    fn files(&self) -> impl Iterator<Item = (PathBuf, &Path)> {
        let numbered = self.paths.iter().enumerate();
        numbered.map(|(number, path)| (self.file(number), path.as_path()))
    }

    /// Unpack the file of an entry.
    fn unpack<R: std::io::Read>(&mut self, entry: &mut tar::Entry<'_, R>) -> Result<()> {
        let path = entry
            .path()
            .into_diagnostic()
            .wrap_err(TAR_EXTRACT_FAILED)?;
        // `tar` writes nothing for a path with `..`.
        let Some(relative) = entry_path_below_root(&path) else {
            return Ok(());
        };
        entry
            .unpack(self.file(self.paths.len()))
            .into_diagnostic()
            .wrap_err(TAR_EXTRACT_FAILED)?;
        self.paths.push(relative);
        Ok(())
    }

    /// Make the hard links of the archive, each given by its path and its
    /// target. One that names no file of this download is left out.
    fn make_hard_links(
        &mut self,
        links: Vec<(PathBuf, PathBuf)>,
        report: &mut SkippedLinks,
    ) -> Result<()> {
        if links.is_empty() {
            return Ok(());
        }
        // Of two files with one path the later one counts.
        let mut numbers: std::collections::HashMap<PathBuf, usize> =
            self.paths.iter().cloned().zip(0..).collect();
        for (path, target) in links {
            let Some(relative) = entry_path_below_root(&path) else {
                continue;
            };
            let source = hard_link_target(&target, cfg!(windows))
                .and_then(|target| numbers.get(&target).copied());
            let Some(source) = source else {
                report.links.push(SkippedLink {
                    path: relative.to_string_lossy().into_owned(),
                    target: target.to_string_lossy().into_owned(),
                    problem: LinkProblem::HardLinkSource,
                });
                continue;
            };
            let number = self.paths.len();
            link_or_copy(&self.file(source), &self.file(number))
                .into_diagnostic()
                .wrap_err_with(|| {
                    format!(
                        "failed to hard link '{}' to '{}'",
                        relative.to_string_lossy().escape_debug(),
                        target.to_string_lossy().escape_debug()
                    )
                })
                .wrap_err(TAR_EXTRACT_FAILED)?;
            numbers.insert(relative.clone(), number);
            self.paths.push(relative);
        }
        Ok(())
    }
}

/// Give the received `file` the second name `new`. A file system without hard
/// links gets a copy.
fn link_or_copy(file: &Path, new: &Path) -> std::io::Result<()> {
    use std::io::ErrorKind;
    match fs::hard_link(file, new) {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::PermissionDenied | ErrorKind::Unsupported
            ) =>
        {
            copy_received(file, &mut fs::File::create_new(new)?)
        }
        linked => linked,
    }
}

/// Move the received `file` to its `place`. What has that name goes, and a
/// symbolic link is not followed.
fn put_in_place(file: &Path, place: &Path) -> std::io::Result<()> {
    if !fs::symlink_metadata(file)?.is_file() {
        return Err(std::io::Error::other("the received file was replaced"));
    }
    match fs::rename(file, place) {
        // Another file system is mounted on the way below the root.
        Err(error) if error.kind() == std::io::ErrorKind::CrossesDevices => {
            let mut copy = tempfile::NamedTempFile::new_in(place.parent().unwrap_or(place))?;
            copy_received(file, copy.as_file_mut())?;
            copy.persist(place).map_err(|error| error.error)?;
            Ok(())
        }
        moved => moved,
    }
}

/// Copy a received `file` with its time and its mode.
fn copy_received(file: &Path, copy: &mut fs::File) -> std::io::Result<()> {
    let found = fs::symlink_metadata(file)?;
    // The archive can give a file a mode that does not let its owner read.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let readable = found.permissions().mode() | 0o400;
        fs::set_permissions(file, fs::Permissions::from_mode(readable))?;
    }
    std::io::copy(&mut fs::File::open(file)?, copy)?;
    copy.set_modified(found.modified()?)?;
    copy.set_permissions(found.permissions())
}

/// The error of a download that its caller gave up.
fn download_interrupted() -> Report {
    miette::miette!("download interrupted")
}

/// Create the directories an archive names and give them their modes. They
/// come last and deepest first, as in `tar::Archive::unpack`.
fn unpack_directories<R: std::io::Read>(
    mut directories: Vec<tar::Entry<'_, R>>,
    root: &Path,
    report: &mut SkippedLinks,
) -> Result<()> {
    directories.sort_by(|a, b| b.path_bytes().cmp(&a.path_bytes()));
    for mut directory in directories {
        if let Some(place) = entry_place(&directory, root, true, report)? {
            directory
                .unpack(&place)
                .into_diagnostic()
                .wrap_err(TAR_EXTRACT_FAILED)?;
        }
    }
    Ok(())
}

/// Whether `tar` unpacks the entry as a directory: by its type, or for a
/// header older than ustar by a path that ends in `/`.
fn unpacks_as_directory<R: std::io::Read>(entry: &tar::Entry<'_, R>) -> bool {
    let header = entry.header();
    header.entry_type().is_dir()
        || (header.as_ustar().is_none() && entry.path_bytes().ends_with(b"/"))
}

/// Where an archive entry is written; see [`place_below_root`]. `None` also
/// for a path with `..` and for one that names nothing: `tar` writes nothing
/// for those.
fn entry_place<R: std::io::Read>(
    entry: &tar::Entry<'_, R>,
    root: &Path,
    directory: bool,
    report: &mut SkippedLinks,
) -> Result<Option<PathBuf>> {
    let path = entry
        .path()
        .into_diagnostic()
        .wrap_err(TAR_EXTRACT_FAILED)?;
    let Some(relative) = entry_path_below_root(&path) else {
        return Ok(None);
    };
    place_below_root(root, &relative, directory, report)
}

/// Where the entry with the path `relative` below `root` is written, once
/// every directory on that path is a directory itself; see
/// [`real_dirs_below_root`]. For a `directory` entry that includes its own
/// name. `None` when the path meets a symbolic link, or the private directory
/// of a download: the entry is left out, and `report` says so.
///
/// Fails for a path that is not below `root` once it is joined to it. On
/// Windows a name such as `C:name` is a path of its own: added to a path it
/// takes its place, so `dir/C:name` is a file on drive `C:`, wherever `dir`
/// is. `tar` refused such an entry when it checked the path.
fn place_below_root(
    root: &Path,
    relative: &Path,
    directory: bool,
    report: &mut SkippedLinks,
) -> Result<Option<PathBuf>> {
    let place = root.join(relative);
    if place.strip_prefix(root) != Ok(relative) {
        return Err(miette::miette!(
            "'{}' is not a path inside the destination on this host",
            relative.to_string_lossy().escape_debug()
        ));
    }
    if names_a_private_directory(relative) {
        report.for_private_directories += 1;
        return Ok(None);
    }
    let directories = if directory {
        relative
    } else {
        relative.parent().unwrap_or_else(|| Path::new(""))
    };
    if let Some(link) = real_dirs_below_root(root, directories)? {
        report.leave_out_behind_link(relative, &link);
        return Ok(None);
    }
    Ok(Some(place))
}

/// The path and the link target of a link entry.
fn link_entry_names<R: std::io::Read>(entry: &tar::Entry<'_, R>) -> Result<(PathBuf, PathBuf)> {
    let path = entry
        .path()
        .into_diagnostic()
        .wrap_err(TAR_EXTRACT_FAILED)?
        .into_owned();
    let target = entry
        .link_name()
        .into_diagnostic()
        .wrap_err(TAR_EXTRACT_FAILED)?
        .unwrap_or_default()
        .into_owned();
    Ok((path, target))
}

/// The path below the root that a hard link with this target names. `None`
/// for a target with `..` and for an absolute one. On Windows every name
/// must also be a plain file name; see [`is_plain_link_component`].
fn hard_link_target(target: &Path, windows: bool) -> Option<PathBuf> {
    let mut path = PathBuf::new();
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) if is_plain_link_component(part, windows) => path.push(part),
            _ => return None,
        }
    }
    Some(path)
}

/// The path of an archive entry relative to the extraction root, read the
/// way `tar` reads it: leading `/` and `.` are dropped. `None` when the path
/// holds `..` or names nothing.
fn entry_path_below_root(path: &Path) -> Option<PathBuf> {
    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Normal(part) => relative.push(part),
        }
    }
    (!relative.as_os_str().is_empty()).then_some(relative)
}

/// Make every name of `relative` a directory below `root`, one name at a
/// time: a directory that is missing is created. Returns the first name on
/// the way that is a symbolic link, as a path below `root`; `None` when
/// every name is a directory itself. Fails when something else is in the
/// way.
///
/// A symbolic link is not followed, also not one that leads to a directory
/// inside `root`. An entry is checked and then created, and both go through
/// its path. Another download can change where a link on that path leads in
/// between: writing a file under the name of a link removes the link. A
/// directory stays what it is, because no download removes one or puts
/// something else in its place. So a path of real directories means the
/// same place when it is used again.
fn real_dirs_below_root(root: &Path, relative: &Path) -> Result<Option<PathBuf>> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        let escaped = || current.to_string_lossy().escape_debug().to_string();
        // Looked at again when another download creates the name first.
        let mut tries = 0;
        loop {
            match fs::symlink_metadata(&current) {
                Ok(found) if found.is_dir() => break,
                Ok(found) if found.file_type().is_symlink() => {
                    let link = current.strip_prefix(root).unwrap_or(&current);
                    return Ok(Some(link.to_path_buf()));
                }
                Ok(_) => {
                    return Err(miette::miette!(
                        "'{}' is not a directory inside the destination",
                        escaped()
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match fs::create_dir(&current) {
                        Ok(()) => break,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::AlreadyExists && tries < 3 =>
                        {
                            tries += 1;
                        }
                        Err(error) => {
                            return Err(error)
                                .into_diagnostic()
                                .wrap_err_with(|| format!("failed to create '{}'", escaped()));
                        }
                    }
                }
                Err(error) => {
                    return Err(error)
                        .into_diagnostic()
                        .wrap_err_with(|| format!("failed to open '{}'", escaped()));
                }
            }
        }
    }
    Ok(None)
}

/// Whether one name of a link target can be followed on this host.
///
/// On Windows a name such as `NUL` or `COM1.txt` is a device in every
/// directory, and `name.` or `name:stream` is another spelling of `name`. A
/// link through such a name does not stay in the tree it is written in.
fn is_plain_link_component(part: &std::ffi::OsStr, windows: bool) -> bool {
    !windows || part.to_str().is_some_and(is_plain_windows_file_name)
}

/// Whether a symbolic link with this `target`, in a directory `depth` levels
/// below the download root, stays inside the root. `depth` counts real
/// directories; it is 0 for a link in the root itself.
///
/// The rule reads the link alone, never what is on disk:
///
/// - The target is relative.
/// - `..` comes only at the start. `a/../b` is refused even when it stays
///   inside today: what `..` means after `a` depends on what `a` is, and a
///   later entry or a later download can turn `a` into a link.
/// - There are at most `depth` of them, so they end at the root or below it.
/// - On Windows every name is a plain file name; see
///   [`is_plain_link_component`].
///
/// Following such a link first climbs from the real directory of the link
/// and stops at the root or below it. From there it only walks down by name,
/// and a name is a real directory or file inside the root, another symbolic
/// link, or nothing. So while every symbolic link below the root follows the
/// rule, no path through them leaves the root, whatever is created, replaced
/// or removed later and in whatever order.
///
/// That argument needs every link, not only the ones on the path today. A
/// single link outside the rule anywhere below the root can be reached later
/// through a name that is missing now: with an older `old -> ../outside`,
/// `new -> m/old` passes while `m` is missing, and a later `m -> .` sends
/// `new` to `outside`. A check of the target as it resolves on disk cannot
/// see that, so the caller creates no symbolic link while
/// [`older_links_below`] finds a link outside the rule.
///
/// The rule is also relative to one root, and a later download can have a
/// root further up; see [`climbs_out_of_an_older_links_directory`].
///
/// Returns the number of leading `..`.
fn symlink_target_stays_inside(
    depth: usize,
    target: &Path,
    windows: bool,
) -> std::result::Result<usize, LinkProblem> {
    let mut ups = 0;
    let mut after_name = false;
    for component in target.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => return Err(LinkProblem::AbsoluteTarget),
            Component::CurDir => {}
            Component::ParentDir => {
                if after_name {
                    return Err(LinkProblem::ParentAfterName);
                }
                ups += 1;
            }
            Component::Normal(part) => {
                if !is_plain_link_component(part, windows) {
                    return Err(LinkProblem::HostName);
                }
                after_name = true;
            }
        }
    }
    if ups > depth {
        return Err(LinkProblem::LeavesDirectory);
    }
    Ok(ups)
}

/// The symbolic links a destination held before a download.
enum OlderLinks {
    /// Some of them break the rule of [`symlink_target_stays_inside`]: the
    /// first [`MAX_SKIPPED_LINK_WARNINGS`] by path, and the number of the
    /// others.
    OutsideTheRule {
        links: Vec<SkippedLink>,
        more: usize,
    },
    /// All of them follow the rule.
    Tops(OlderTops),
}

/// Where the older links of a destination stay.
#[derive(Debug, Default)]
struct OlderTops {
    /// For each link its top: the directory where its leading `..` end, or
    /// the directory of the link when it has none.
    paths: std::collections::BTreeSet<PathBuf>,
    /// The tops and every directory between a top and the root, by device
    /// and inode. A directory can have more than one spelling, for example
    /// `RV` for `rv` where names ignore case, and then a path does not tell
    /// that a new link is in the directory of an older one.
    holders: std::collections::BTreeSet<(u64, u64)>,
}

/// The device and inode of a directory; `None` where the platform has no
/// such pair.
#[cfg(unix)]
fn directory_id(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).map(|metadata| Some((metadata.dev(), metadata.ino())))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn directory_id(_path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    Ok(None)
}

/// Look at every symbolic link below `root`.
///
/// A link that breaks the rule for `root` can come from three places. An
/// older client recreated every link as sent. The user or another tool may
/// have put one there. And this code makes one when an earlier download had
/// its root further up: `pkg/common -> ../shared` follows the rule in a
/// download of `project`, and breaks it when `project/pkg` is downloaded
/// into the same place, because it leaves `pkg`.
///
/// The search goes through real directories only; it does not follow links.
/// It reads the whole tree, so that one run can name every link in the way.
/// What is gone when the search gets to it is no link: another download
/// removes its private directory at any time; see [`ReceivedFiles`]. Any
/// other error means the tree could not be read in full, and the caller
/// treats that like a link outside the rule.
fn older_links_below(root: &Path, windows: bool) -> std::io::Result<OlderLinks> {
    let unread = |path: &Path, error: std::io::Error| {
        std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
    };
    let is_gone = |error: &std::io::Error| error.kind() == std::io::ErrorKind::NotFound;
    let mut tops = OlderTops::default();
    // The directories already counted as holders, by the path read here.
    let mut counted = std::collections::BTreeSet::new();
    // By path below the root, so the links that are named do not depend on
    // the order the directories are read in.
    let mut outside = std::collections::BTreeMap::new();
    let mut more = 0;
    let mut pending = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Err(error) if is_gone(&error) && dir != root => continue,
            entries => entries.map_err(|error| unread(&dir, error))?,
        };
        for entry in entries {
            let entry = entry.map_err(|error| unread(&dir, error))?;
            let path = entry.path();
            let kind = match entry.file_type() {
                Err(error) if is_gone(&error) => continue,
                kind => kind.map_err(|error| unread(&path, error))?,
            };
            if kind.is_symlink() {
                let target = match fs::read_link(&path) {
                    Err(error) if is_gone(&error) => continue,
                    target => target.map_err(|error| unread(&path, error))?,
                };
                match symlink_target_stays_inside(depth, &target, windows) {
                    Ok(ups) => {
                        let Some(top) = dir.ancestors().nth(ups) else {
                            continue;
                        };
                        tops.paths.insert(top.to_path_buf());
                        for holder in top.ancestors() {
                            if !holder.starts_with(root) || !counted.insert(holder.to_path_buf()) {
                                break;
                            }
                            let id = directory_id(holder).map_err(|error| unread(holder, error))?;
                            tops.holders.extend(id);
                        }
                    }
                    Err(problem) => {
                        let below = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
                        outside.insert(below, (target, problem));
                        if outside.len() > MAX_SKIPPED_LINK_WARNINGS {
                            outside.pop_last();
                            more += 1;
                        }
                    }
                }
            } else if kind.is_dir() {
                pending.push((path, depth + 1));
            }
        }
    }
    if outside.is_empty() {
        return Ok(OlderLinks::Tops(tops));
    }
    let links = outside
        .into_iter()
        .map(|(path, (target, problem))| SkippedLink {
            path: path.to_string_lossy().into_owned(),
            target: target.to_string_lossy().into_owned(),
            problem,
        })
        .collect();
    Ok(OlderLinks::OutsideTheRule { links, more })
}

/// How a directory download takes its turn to create links; see
/// [`lock_link_phase`].
#[derive(Clone, Copy)]
struct LinkPhaseTurn<'a> {
    /// The file to lock; `None` when there is none to use.
    lock_file: Option<&'a Path>,
    /// How long to wait for a download that holds the lock.
    wait: Duration,
    /// Set by the caller when it no longer wants the download.
    given_up: &'a AtomicBool,
    /// Called once with the lock file, when the download finds the lock
    /// held and starts to wait.
    waiting: &'a dyn Fn(&Path),
}

/// Why a download did not get the lock of its link phase.
#[derive(Debug, PartialEq, Eq)]
enum NoLinkPhaseLock {
    /// Another download still held the lock on this file after the wait.
    Busy(PathBuf),
    /// The download was given up before it got the lock.
    GivenUp,
}

/// Take the lock for the link phase of a download: the search of
/// [`older_links_below`] and the creation of its symbolic links.
///
/// Two downloads can run at the same time into one directory, or into
/// directories inside one another. Without a lock each searches the
/// destination before the other creates its links, and neither sees the
/// links that matter: a download to `out/rv` adds `new -> m/x` while a
/// download to `out` adds `rv/m/x -> ../..`, and `new` leaves `out/rv`.
///
/// So a download holds an exclusive lock on the lock file while it does
/// these things, and the downloads of one user create their links one at a
/// time. The file is created when it is missing, for this user only. The
/// lock ends when the returned file is dropped or the process exits.
///
/// Fails when another download still holds the lock after the wait, and
/// when the download is given up before the lock is taken. The wait looks
/// at `given_up` again and again, so an interrupted download does not wait
/// on. The caller ends the download with an error in both cases: without
/// the lock it creates no links.
///
/// `None` means that there is no lock to take, and the download goes on as
/// it did before this lock existed: the lock file is not known or cannot be
/// opened, or its file system has no file locks. Downloads that do not
/// share the file, those of another user or with another state directory,
/// are not coordinated either.
fn lock_link_phase(
    turn: LinkPhaseTurn<'_>,
) -> std::result::Result<Option<fs::File>, NoLinkPhaseLock> {
    let Some(lock_file) = turn.lock_file else {
        return Ok(None);
    };
    let Ok(file) = open_link_phase_lock_file(lock_file) else {
        return Ok(None);
    };
    let deadline = Instant::now() + turn.wait;
    let mut waiting = false;
    loop {
        if turn.given_up.load(Ordering::Relaxed) {
            return Err(NoLinkPhaseLock::GivenUp);
        }
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(fs::TryLockError::WouldBlock) => {}
            // A signal cut the call short: try again.
            Err(fs::TryLockError::Error(error))
                if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(fs::TryLockError::Error(_)) => return Ok(None),
        }
        if Instant::now() >= deadline {
            return Err(NoLinkPhaseLock::Busy(lock_file.to_path_buf()));
        }
        if !waiting {
            waiting = true;
            (turn.waiting)(lock_file);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Open the lock file of the link phase, and create it and its directory
/// when they are missing. Only this user can open them, so nobody else on
/// the host can hold the lock.
fn open_link_phase_lock_file(lock_file: &Path) -> Result<fs::File> {
    if let Some(directory) = lock_file.parent() {
        openshell_core::paths::create_dir_restricted(directory)?;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(lock_file).into_diagnostic()
}

/// Whether a new link in `link_dir` with `ups` leading `..` goes above a
/// directory that an older link stays in.
///
/// An older link may come from a download whose root was further down than
/// the root of this one. That root is not recorded anywhere, but it is the
/// top of the older link or a directory above it. A new link that starts in
/// that root and climbs out of it can be reached from the older link and
/// would take it out of its own download: with `rv/new -> m/x` from a
/// download to `out/rv`, a download to `out` must not add `rv/m/x -> ../..`.
/// So a link is refused when one of the directories it climbs out of holds
/// the top of an older link. A link without `..` never climbs.
///
/// The path of the new link can spell a directory in another way than the
/// search read it, where names ignore case. So the directory is recognized
/// by its path, by the name the file system gives it, and by its device and
/// inode where the platform has them.
fn climbs_out_of_an_older_links_directory(
    link_dir: &Path,
    ups: usize,
    older_tops: &OlderTops,
) -> bool {
    if ups == 0 {
        return false;
    }
    // The highest directory the link leaves; the others are inside it.
    let Some(left) = link_dir.ancestors().nth(ups - 1) else {
        return true;
    };
    let holds_a_top = |directory: &Path| {
        older_tops
            .paths
            .range::<Path, _>((
                std::ops::Bound::Included(directory),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .is_some_and(|top| top.starts_with(directory))
    };
    if holds_a_top(left) {
        return true;
    }
    // A directory that cannot be looked at counts as one of them.
    let Ok(known_as) = left.canonicalize() else {
        return true;
    };
    holds_a_top(&known_as)
        || match directory_id(left) {
            Ok(Some(id)) => older_tops.holders.contains(&id),
            Ok(None) => false,
            Err(_) => true,
        }
}

/// Build the `tar cf - -C <parent> -- <basename>` command used to wrap a
/// single sandbox-side file for download.
///
/// The trailing `--` is required: a sandbox-side file whose basename starts
/// with `-` (e.g. `--checkpoint-action=...`) would otherwise be parsed by GNU
/// tar as an option rather than a member to archive.
fn build_single_file_tar_cmd(parent: &str, basename: &str) -> String {
    format!(
        "tar cf - -C {parent} -- {name}",
        parent = shell_escape(parent),
        name = shell_escape(basename),
    )
}

async fn sandbox_sync_down_file(
    session: &SshSessionConfig,
    sandbox_path: &str,
    requested_basename: Option<&str>,
    dest: &str,
    dest_exists_as_dir: bool,
) -> Result<()> {
    let (parent, basename) = split_sandbox_path(sandbox_path);
    let final_path = file_download_final_path(dest, requested_basename, dest_exists_as_dir)?;

    let staging_parent = final_path
        .parent()
        .ok_or_else(|| miette::miette!("destination '{}' has no parent directory", dest))?;
    fs::create_dir_all(staging_parent)
        .into_diagnostic()
        .wrap_err_with(|| {
            format!(
                "failed to create local destination directory '{}'",
                staging_parent.display()
            )
        })?;

    let staging = tempfile::TempDir::new_in(staging_parent)
        .into_diagnostic()
        .wrap_err("failed to create download staging directory")?;

    let tar_cmd = build_single_file_tar_cmd(parent, basename);
    let extraction = DownloadExtraction::SingleFile {
        staging: staging.path().to_path_buf(),
        name: basename.to_string(),
    };
    stream_sandbox_tar(session, tar_cmd, extraction).await?;

    place_downloaded_file(staging.path(), basename, &final_path).wrap_err_with(|| {
        format!(
            "failed to place downloaded file at '{}'",
            final_path.display()
        )
    })?;
    Ok(())
}

/// Move a single file extracted by `stream_sandbox_tar` into its final
/// position on the host.
///
/// `staging_dir` must contain a single regular-file entry named
/// `source_basename` (the wrapper produced by `tar cf - -C <parent> <name>`).
/// The entry is renamed onto `final_path`, atomically when `staging_dir` is
/// on the same filesystem. Refuses to overwrite an existing directory at
/// `final_path` to match `cp` behaviour.
fn place_downloaded_file(
    staging_dir: &Path,
    source_basename: &str,
    final_path: &Path,
) -> Result<()> {
    // The name comes from the sandbox. It must stay inside the staging
    // directory, or the rename below would move some other host file.
    if !is_single_host_path_component(source_basename, cfg!(windows)) {
        return Err(miette::miette!(
            "the sandbox reported the file name '{}', which is not a plain file name on this host; rename the file in the sandbox and download it again",
            source_basename.escape_debug()
        ));
    }
    let staged_file = staging_dir.join(source_basename);
    let staged_meta = fs::symlink_metadata(&staged_file)
        .into_diagnostic()
        .wrap_err("downloaded archive did not contain the expected entry")?;
    if !staged_meta.is_file() {
        return Err(miette::miette!(
            "downloaded entry '{source_basename}' is not a regular file"
        ));
    }

    if let Ok(existing) = fs::symlink_metadata(final_path)
        && existing.is_dir()
    {
        return Err(miette::miette!(
            "cannot overwrite directory '{}' with downloaded file",
            final_path.display()
        ));
    }

    fs::rename(&staged_file, final_path)
        .into_diagnostic()
        .wrap_err_with(|| format!("failed to rename into '{}'", final_path.display()))?;
    Ok(())
}

async fn sandbox_sync_down_directory(
    session: &SshSessionConfig,
    sandbox_path: &str,
    requested_basename: Option<&str>,
    dest: &str,
    dest_exists_as_dir: bool,
    last_attempt: bool,
) -> Result<()> {
    let target = directory_download_target(dest, requested_basename, dest_exists_as_dir)?;
    if let Ok(existing) = fs::symlink_metadata(&target)
        && !existing.is_dir()
    {
        return Err(miette::miette!(
            "cannot extract directory '{sandbox_path}' over non-directory destination '{}'",
            target.display()
        ));
    }
    let must_be_new = target_must_be_new(&target, dest, dest_exists_as_dir);

    let tar_cmd = format!("tar cf - -C {path} .", path = shell_escape(sandbox_path));
    let extraction = DownloadExtraction::Directory {
        target,
        must_be_new,
        last_attempt,
    };
    stream_sandbox_tar(session, tar_cmd, extraction).await
}

async fn lookup_ssh_sandbox(
    client: &mut GrpcClient,
    name: &str,
    workspace: &str,
) -> Result<(
    openshell_core::proto::Sandbox,
    Option<AsciiMetadataValue>,
    bool,
)> {
    let response = client
        .get_sandbox(with_owner_hint(GetSandboxRequest {
            name: name.to_string(),
            workspace_scope: Some(openshell_core::proto::workspace_selector(
                (workspace).to_string(),
            )),
        }))
        .await
        .map_err(SshAdmissionError::Rpc)?;
    let replica = owner_replica(&response);
    let direct_ssh = supports_direct_ssh(&response)?;
    let sandbox = response
        .into_inner()
        .sandbox
        .ok_or_else(|| miette::miette!("sandbox not found"))?;

    Ok((sandbox, replica, direct_ssh))
}

/// Connect a saved SSH profile to the sandbox selected by this invocation.
///
/// `known_hosts` is the pin file the profile also names as its
/// `UserKnownHostsFile`. A profile without it predates host-key verification
/// and tells `ssh` to accept any host key: it is refused, unless the user
/// lets unverified connections go ahead.
pub async fn sandbox_ssh_proxy_by_name(
    server: &str,
    gateway_name: &str,
    name: &str,
    tls: &TlsOptions,
    workspace: &str,
    known_hosts: Option<PathBuf>,
) -> Result<()> {
    if known_hosts.is_none() {
        eprintln!(
            "{}",
            stale_ssh_config_warning(gateway_name, workspace, name)
        );
        permit_unverified().into_diagnostic()?;
    }
    let mut client = grpc_client(server, tls).await?;
    let (sandbox, replica, direct_ssh) = lookup_ssh_sandbox(&mut client, name, workspace).await?;
    let gate = if let Some(known_hosts) = known_hosts {
        let expectation =
            HostKeyExpectation::from_published(&sandbox.host_key_fingerprint).into_diagnostic()?;
        let pin = KnownHostsPin::at(known_hosts, name, workspace).into_diagnostic()?;
        let host_key = HostKeyCheck::for_relay(expectation, pin).into_diagnostic()?;
        if let Some(warning) = host_key.unverified_warning() {
            eprintln!("{warning}");
        }
        Some(host_key.into_gate())
    } else {
        None
    };
    let mut cancellation = ConnectCancellation::new()?;
    if direct_ssh {
        return cancellation
            .wait(async {
                let relay = open_direct_ssh(
                    &mut client,
                    name,
                    workspace,
                    sandbox.object_id(),
                    replica.as_ref(),
                    None,
                )
                .await?;
                relay_ssh_proxy(relay, gate).await
            })
            .await
            .map_err(|_| miette::miette!("SSH proxy interrupted"))?;
    }
    let session = cancellation
        .wait(client.create_ssh_session(CreateSshSessionRequest {
            sandbox: name.to_string(),
            workspace_scope: Some(openshell_core::proto::workspace_selector(
                workspace.to_string(),
            )),
        }))
        .await
        .map_err(|_| miette::miette!("SSH proxy interrupted"))?
        .into_diagnostic()?
        .into_inner();
    let opened = cancellation
        .wait(async {
            if sandbox.object_id() != session.sandbox_id {
                return Err(miette::miette!(
                    "sandbox was replaced before opening the SSH relay"
                ));
            }
            open_ssh_relay(server, name, tls, workspace, &session, replica.as_ref()).await
        })
        .await;
    // ForwardTcp authenticates its first frame. Revoke even on a failed open,
    // before a long-lived forward or a killed SSH process can strand the grant.
    openshell_core::ssh_handoff::revoke_grant(client, session.token).await;
    let relay = opened.map_err(|_| miette::miette!("SSH proxy interrupted"))??;
    cancellation
        .wait(relay_ssh_proxy(relay, gate))
        .await
        .map_err(|_| miette::miette!("SSH proxy interrupted"))?
}

pub async fn relay_prepared_ssh(
    grant: openshell_core::ssh_handoff::RelayGrant,
    mut peer: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    name: &str,
    workspace: &str,
    tls: &TlsOptions,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let replica = grant
        .replica
        .as_deref()
        .map(str::parse)
        .transpose()
        .into_diagnostic()?;
    let gate = if let Some(host_key) = grant.host_key {
        let host_key = HostKeyCheck::from_handoff(host_key, name, workspace).into_diagnostic()?;
        Some(host_key.into_gate())
    } else {
        // The `ssh` of such a client accepts any host key.
        eprintln!(
            "openshell: warning: the OpenShell client that started this SSH connection predates host-key verification, so the SSH host key is NOT verified.\n\
             Restart that client (the openshell command or openshell term)."
        );
        permit_unverified().into_diagnostic()?;
        None
    };
    let direct = matches!(&grant.authorization, Some(RelayAuthorization::Direct(_)));
    let open = async {
        match grant
            .authorization
            .ok_or_else(|| miette::miette!("missing SSH relay authorization"))?
        {
            RelayAuthorization::Session(session) => {
                open_ssh_relay(
                    &grant.endpoint,
                    name,
                    tls,
                    workspace,
                    &session,
                    replica.as_ref(),
                )
                .await
            }
            RelayAuthorization::Direct(direct) => {
                let mut tls = tls.clone();
                tls.gateway_insecure = direct.gateway_insecure;
                let mut client = grpc_client(&grant.endpoint, &tls).await?;
                open_direct_ssh(
                    &mut client,
                    name,
                    workspace,
                    &direct.sandbox_id,
                    replica.as_ref(),
                    direct.registration_timeout()?,
                )
                .await
            }
        }
    };
    let opened = tokio::select! {
        result = open => result,
        _ = peer.read_u8() => return Err(miette::miette!("SSH handoff closed before relay admission")),
    };
    let result = match opened {
        Ok(relay) => {
            notify_ssh_issuer(&mut peer, 1).await?;
            if !direct {
                drop(peer);
                return relay_ssh_proxy(relay, gate).await;
            }
            relay_ssh_proxy(relay, gate).await
        }
        Err(error) => Err(error),
    };
    if direct
        && let Err(error) = &result
        && error
            .downcast_ref::<SshAdmissionError>()
            .is_some_and(|rpc| !rpc.is_retryable())
    {
        let _ = notify_ssh_issuer(&mut peer, openshell_core::ssh_handoff::DIRECT_SSH_REFUSED).await;
    }
    result
}

async fn notify_ssh_issuer(
    peer: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    reply: u8,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    peer.write_u8(reply).await.into_diagnostic()?;
    if peer.read_u8().await.into_diagnostic()? != 1 {
        return Err(miette::miette!("invalid SSH handoff acknowledgement"));
    }
    Ok(())
}

type SshRelay = (
    tokio::sync::mpsc::Sender<TcpForwardFrame>,
    tonic::Streaming<TcpForwardFrame>,
);

/// Without `gate`, the sandbox's host key is not checked.
async fn relay_ssh_proxy(
    (tx, mut response): SshRelay,
    mut gate: Option<HostKeyGate>,
) -> Result<()> {
    let stdout = tokio::io::stdout();

    // Tokio stdin uses an uncancellable read on the runtime's blocking pool.
    // If the relay closes while SSH still holds the pipe open, runtime shutdown
    // would wait forever for that read. A dedicated thread can be left behind
    // when this ProxyCommand process exits without holding the runtime alive.
    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel(8);
    std::thread::Builder::new()
        .name("ssh-proxy-stdin".into())
        .spawn(move || {
            use std::io::Read as _;
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stdin_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        })
        .into_diagnostic()?;
    let to_remote = tokio::spawn(async move {
        while let Some(data) = stdin_rx.recv().await {
            if tx
                .send(TcpForwardFrame {
                    payload: Some(openshell_core::proto::tcp_forward_frame::Payload::Data(
                        data,
                    )),
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let from_remote = tokio::spawn(async move {
        let mut stdout = stdout;
        loop {
            let frame = match response.message().await {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok::<_, Report>(()),
                Err(status) => return Err(SshAdmissionError::Rpc(status).into()),
            };
            let Some(openshell_core::proto::tcp_forward_frame::Payload::Data(data)) = frame.payload
            else {
                continue;
            };
            let data = match gate.as_mut().map(|gate| gate.push(&data)) {
                None => data,
                Some(Ok(released)) => released,
                Some(Err(refusal)) => return Err(miette::miette!("{refusal}")),
            };
            if data.is_empty() {
                continue;
            }
            stdout.write_all(&data).await.into_diagnostic()?;
            stdout.flush().await.into_diagnostic()?;
        }
    });
    let result = from_remote.await;
    to_remote.abort();

    result.into_diagnostic()?
}

/// Open a `ForwardTcp` stream whose first frame is `init`, routed to `replica`
/// when known. Returns the sender for the frames that follow.
pub(crate) async fn open_forward_tcp(
    client: &mut GrpcClient,
    init: TcpForwardFrame,
    replica: Option<&AsciiMetadataValue>,
) -> (
    tokio::sync::mpsc::Sender<TcpForwardFrame>,
    std::result::Result<tonic::Response<tonic::Streaming<TcpForwardFrame>>, tonic::Status>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel::<TcpForwardFrame>(16);
    let _ = tx.try_send(init.clone());
    let response = client
        .forward_tcp(routed_to(ReceiverStream::new(rx), replica))
        .await;
    match response {
        Err(status) if retry_unrouted(replica, &status) => {
            let (tx, rx) = tokio::sync::mpsc::channel::<TcpForwardFrame>(16);
            let _ = tx.try_send(init);
            let response = client.forward_tcp(ReceiverStream::new(rx)).await;
            (tx, response)
        }
        response => (tx, response),
    }
}

async fn open_ssh_relay(
    server: &str,
    name: &str,
    tls: &TlsOptions,
    workspace: &str,
    session: &CreateSshSessionResponse,
    replica: Option<&AsciiMetadataValue>,
) -> Result<SshRelay> {
    validate_ssh_session_response(session)
        .map_err(|err| miette::miette!("gateway returned invalid SSH session response: {err}"))?;
    // When using Cloudflare bearer auth, the SSH CONNECT must go through the
    // external tunnel endpoint (the cluster URL), not the server's internal
    // scheme/host/port which may be plaintext HTTP on 127.0.0.1.
    let gateway_url = if tls.is_bearer_auth() {
        server.to_string()
    } else {
        // If the server returned a loopback gateway address, override it with the
        // cluster endpoint's host. This handles the case where the server defaults
        // to 127.0.0.1 but the cluster is actually running on a remote host.
        #[allow(clippy::cast_possible_truncation)]
        let gateway_port_u16 = session.gateway_port as u16;
        let (gateway_scheme, gateway_host, gateway_port) = resolve_ssh_gateway(
            &session.gateway_scheme,
            &session.gateway_host,
            gateway_port_u16,
            server,
        );
        format_gateway_url(&gateway_scheme, &gateway_host, gateway_port)
    };
    let mut client = grpc_client(&gateway_url, tls).await?;
    let owner = match replica {
        Some(owner) => Some(owner.clone()),
        None => lookup_ssh_sandbox(&mut client, name, workspace)
            .await
            .ok()
            .and_then(|(_, owner, _)| owner),
    };
    open_ssh_stream(
        &mut client,
        name,
        workspace,
        tcp_forward_init::Target::Ssh(SshRelayTarget {}),
        &session.token,
        owner.as_ref(),
    )
    .await
    .into_diagnostic()
}

async fn open_direct_ssh(
    client: &mut GrpcClient,
    name: &str,
    workspace: &str,
    sandbox_id: &str,
    replica: Option<&AsciiMetadataValue>,
    registration_timeout: Option<Duration>,
) -> Result<SshRelay> {
    openshell_core::forward::validate_ssh_sandbox_id(sandbox_id).into_diagnostic()?;
    let started = Instant::now();
    loop {
        let target = tcp_forward_init::Target::DirectSshSandboxId(sandbox_id.to_owned());
        match open_ssh_stream(client, name, workspace, target, "", replica).await {
            Err(status)
                if status.code() == tonic::Code::FailedPrecondition
                    && status.message() == "sandbox is not ready"
                    && registration_timeout.is_some_and(|timeout| started.elapsed() < timeout) =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            result => return result.map_err(|status| Report::new(SshAdmissionError::Rpc(status))),
        }
    }
}

async fn open_ssh_stream(
    client: &mut GrpcClient,
    name: &str,
    workspace: &str,
    target: tcp_forward_init::Target,
    token: &str,
    replica: Option<&AsciiMetadataValue>,
) -> std::result::Result<SshRelay, tonic::Status> {
    let init = TcpForwardFrame {
        payload: Some(openshell_core::proto::tcp_forward_frame::Payload::Init(
            TcpForwardInit {
                sandbox: name.to_string(),
                workspace: workspace.to_string(),
                service_id: format!("ssh-proxy:{name}"),
                target: Some(target),
                authorization_token: token.to_owned(),
            },
        )),
    };
    let (tx, response) = open_forward_tcp(client, init, replica).await;
    Ok((tx, response?.into_inner()))
}

fn stale_ssh_config_warning(gateway: &str, workspace: &str, sandbox: &str) -> String {
    // A gateway with no saved profile is named by its endpoint.
    let selector = if gateway.contains("://") {
        "--gateway-endpoint"
    } else {
        "-g"
    };
    let openshell = format!(
        "openshell {selector} {} --workspace {}",
        shell_escape(gateway),
        shell_escape(workspace)
    );
    let name = shell_escape(sandbox);
    format!(
        "openshell: warning: this SSH config entry for sandbox '{sandbox}' (workspace '{workspace}') predates host-key verification, so the SSH host key is NOT verified.\n\
         Regenerate it: {openshell} sandbox connect {name} --editor vscode\n\
         Or replace the entry with the output of: {openshell} sandbox ssh-config {name}"
    )
}

fn render_ssh_config(gateway: &str, name: &str, workspace: &str) -> Result<String> {
    let exe = std::env::current_exe().into_diagnostic()?;
    let (selector, target) = match gateway.split_once("://") {
        Some((scheme, rest))
            if (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
                && !rest.contains('@')
                && rest
                    .strip_suffix('/')
                    .unwrap_or(rest)
                    .parse::<hyper::http::uri::Authority>()
                    .is_ok() =>
        {
            (
                "--server",
                format!("{}://{rest}", scheme.to_ascii_lowercase()),
            )
        }
        None if !gateway.contains(['/', '\r', '\n']) => ("--gateway-name", gateway.to_owned()),
        _ => {
            return Err(miette::miette!(
                "A saved SSH configuration needs a named gateway profile for this private endpoint. Register the endpoint with `openshell gateway add <endpoint> --name <profile>`."
            ));
        }
    };
    let pin = KnownHostsPin::for_target(&SandboxSshTarget {
        gateway: &target,
        workspace,
        sandbox: name,
    })
    .into_diagnostic()?;
    let proxy_cmd = format!(
        "{} ssh-proxy {selector} {} --name {} --workspace {} --known-hosts {}",
        shell_escape(&exe.to_string_lossy()).replace('%', "%%"),
        shell_escape(&target).replace('%', "%%"),
        shell_escape(name).replace('%', "%%"),
        shell_escape(workspace).replace('%', "%%"),
        shell_escape(&pin.ssh_path()),
    );
    let host_alias = host_alias(name, workspace);
    let options = pin
        .ssh_options()
        .into_iter()
        .map(|(key, value)| format!("    {key} {value}"))
        .collect::<Vec<_>>()
        .join("\n");
    // The alias does not name the gateway. A connection the user shares would
    // also serve the sandbox of the same name on another gateway, unchecked.
    Ok(format!(
        "Host {host_alias}\n    User sandbox\n{options}\n    ControlMaster no\n    ControlPath none\n    ControlPersist no\n    LogLevel ERROR\n    ServerAliveInterval 15\n    ServerAliveCountMax 3\n    ProxyCommand {proxy_cmd}\n"
    ))
}

fn openshell_ssh_config_path() -> Result<PathBuf> {
    Ok(openshell_core::paths::xdg_config_dir()?
        .join("openshell")
        .join("ssh_config"))
}

fn user_ssh_config_path() -> Result<PathBuf> {
    let home = std::env::var("HOME")
        .into_diagnostic()
        .wrap_err("HOME is not set")?;
    Ok(PathBuf::from(home).join(".ssh").join("config"))
}

fn render_include_line(path: &Path) -> String {
    format!("Include \"{}\"", path.display())
}

fn ssh_config_includes_path(contents: &str, path: &Path) -> bool {
    let quoted = format!("\"{}\"", path.display());
    let plain = path.display().to_string();
    contents.lines().any(|line| {
        let trimmed = line.trim();
        if !trimmed.starts_with("Include ") {
            return false;
        }
        trimmed["Include ".len()..]
            .split_whitespace()
            .any(|token| token == quoted || token == plain)
    })
}

/// Read an SSH config file, treating only a missing file as empty. Callers write
/// the result back, so any other error must stop them from replacing the file.
fn read_ssh_config(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(contents) => Ok(contents),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(err)
            .into_diagnostic()
            .wrap_err_with(|| format!("failed to read {}", path.display())),
    }
}

/// Whether `line` opens a `Host` or `Match` block. SSH config keywords are
/// case-insensitive, may be quoted, and may be separated from their arguments
/// by `=`.
fn starts_ssh_config_block(line: &str) -> bool {
    let keyword = line
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '"'))
        .find(|word| !word.is_empty())
        .unwrap_or_default();
    keyword.eq_ignore_ascii_case("host") || keyword.eq_ignore_ascii_case("match")
}

fn ensure_openshell_include(main_config: &Path, managed_config: &Path) -> Result<()> {
    if let Some(parent) = main_config.parent() {
        fs::create_dir_all(parent)
            .into_diagnostic()
            .wrap_err("failed to create ~/.ssh directory")?;
    }

    let include_line = render_include_line(managed_config);
    let contents = read_ssh_config(main_config)?;
    let mut lines: Vec<&str> = contents.lines().collect();
    lines.retain(|line| !ssh_config_includes_path(line, managed_config));

    let insert_at = lines
        .iter()
        .position(|line| starts_ssh_config_block(line))
        .unwrap_or(lines.len());

    let mut out = Vec::new();
    out.extend_from_slice(&lines[..insert_at]);
    if !out.is_empty() && !out.last().is_some_and(|line| line.is_empty()) {
        out.push("");
    }
    out.push(&include_line);
    if insert_at < lines.len() && !lines[insert_at].is_empty() {
        out.push("");
    }
    out.extend_from_slice(&lines[insert_at..]);

    let mut rendered = out.join("\n");
    if !rendered.is_empty() {
        rendered.push('\n');
    }

    fs::write(main_config, rendered)
        .into_diagnostic()
        .wrap_err("failed to update ~/.ssh/config")?;
    Ok(())
}

fn host_line_matches(line: &str, alias: &str) -> bool {
    let trimmed = line.trim_start();
    if !trimmed.starts_with("Host ") {
        return false;
    }
    trimmed["Host ".len()..]
        .split_whitespace()
        .any(|token| token == alias)
}

/// What `render_ssh_config` wrote before host-key verification. With this
/// entry, `ssh` accepts any host key.
fn earlier_release_ssh_config(exe: &str, gateway: &str, name: &str, workspace: &str) -> String {
    format!(
        "Host {}\n    User sandbox\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n    GlobalKnownHostsFile /dev/null\n    LogLevel ERROR\n    ServerAliveInterval 15\n    ServerAliveCountMax 3\n    ProxyCommand {} ssh-proxy --gateway-name {} --name {} --workspace {}\n",
        host_alias(name, workspace),
        shell_escape(exe),
        shell_escape(gateway),
        shell_escape(name),
        shell_escape(workspace),
    )
}

/// Replaces each entry an earlier release wrote with the one this release
/// writes for the same sandbox. Only an entry that is still that text, line
/// for line, is replaced: one the user edited may hold options to keep. The
/// executable is not compared, because each release named its own path.
fn replace_earlier_release_entries(contents: &str) -> String {
    let mut updated = contents.to_string();
    let commands = contents
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("ProxyCommand "));
    for command in commands {
        // An entry that cannot be rendered stays, and is refused when it is used.
        if let Ok(args) = shell_words::split(command)
            && let [exe, _, _, gateway, _, name, _, workspace] = args.as_slice()
            && let Ok(entry) = render_ssh_config(gateway, name, workspace)
        {
            let earlier = earlier_release_ssh_config(exe, gateway, name, workspace);
            updated = updated.replace(&earlier, &entry);
        }
    }
    updated
}

fn upsert_host_block(contents: &str, alias: &str, block: &str) -> String {
    let lines: Vec<&str> = contents.lines().collect();
    let start = lines.iter().position(|line| host_line_matches(line, alias));

    let mut out = Vec::new();
    if let Some(start) = start {
        let end = lines
            .iter()
            .enumerate()
            .skip(start + 1)
            .find(|(_, line)| line.trim_start().starts_with("Host "))
            .map_or(lines.len(), |(idx, _)| idx);

        out.extend_from_slice(&lines[..start]);
        if !out.is_empty() && !out.last().is_some_and(|line| line.is_empty()) {
            out.push("");
        }
        out.extend(block.lines());
        if end < lines.len() && !lines[end..].first().is_some_and(|line| line.is_empty()) {
            out.push("");
        }
        out.extend_from_slice(&lines[end..]);
    } else {
        out.extend_from_slice(&lines);
        if !out.is_empty() && !out.last().is_some_and(|line| line.is_empty()) {
            out.push("");
        }
        out.extend(block.lines());
    }

    let mut rendered = out.join("\n");
    if !rendered.is_empty() {
        rendered.push('\n');
    }
    rendered
}

pub fn install_ssh_config(gateway: &str, name: &str, workspace: &str) -> Result<PathBuf> {
    let block = render_ssh_config(gateway, name, workspace)?;
    let managed_config = openshell_ssh_config_path()?;
    let main_config = user_ssh_config_path()?;
    ensure_openshell_include(&main_config, &managed_config)?;

    if let Some(parent) = managed_config.parent() {
        openshell_core::paths::create_dir_restricted(parent)?;
    }

    let alias = host_alias(name, workspace);
    let contents = read_ssh_config(&managed_config)?;
    let updated = replace_earlier_release_entries(&upsert_host_block(&contents, &alias, &block));
    fs::write(&managed_config, updated)
        .into_diagnostic()
        .wrap_err("failed to write OpenShell SSH config")?;
    Ok(managed_config)
}

fn launch_editor(editor: Editor, host_alias: &str, workspace_root: &str) -> Result<()> {
    launch_editor_command(
        editor.binary(),
        editor.label(),
        &Editor::remote_target(host_alias),
        workspace_root,
    )
}

fn launch_editor_command(
    binary: &str,
    label: &str,
    remote_target: &str,
    workspace_root: &str,
) -> Result<()> {
    let status = Command::new(binary)
        .arg("--remote")
        .arg(remote_target)
        .arg(workspace_root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    match status {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(miette::miette!(
            "{} is not installed or not on PATH",
            binary
        )),
        Err(err) => Err(err)
            .into_diagnostic()
            .wrap_err(format!("failed to launch {label}")),
    }
}

/// Print an SSH config `Host` block for a sandbox to stdout.
///
/// The output is suitable for appending to `~/.ssh/config` so that tools like
/// `VSCode` Remote-SSH can connect to the sandbox by host alias.
///
/// The `ProxyCommand` uses `--gateway-name` so that `ssh-proxy` resolves the
/// gateway endpoint and TLS certificates from the gateway metadata directory
/// (`~/.config/openshell/gateways/<name>/mtls/`).
pub fn print_ssh_config(gateway: &str, name: &str, workspace: &str) -> Result<()> {
    print!("{}", render_ssh_config(gateway, name, workspace)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn ssh_verbosity_reaches_nested_proxy_commands_and_respects_override() {
        for override_level in [None, Some("INFO")] {
            let environment = override_level.map_or_else(
                || Environment::new().remove("OPENSHELL_SSH_LOG_LEVEL"),
                |level| Environment::new().set("OPENSHELL_SSH_LOG_LEVEL", level),
            );
            environment.run(|| {
                set_default_ssh_log_level("DEBUG");
                let expected = override_level.unwrap_or("DEBUG");
                let command = ssh_base_command(&pinned_proxy("known_hosts").0);
                assert!(
                    command
                        .get_args()
                        .any(|arg| arg == std::ffi::OsStr::new(&format!("LogLevel={expected}")))
                );
                assert!(command.get_envs().any(|(key, value)| {
                    key == "OPENSHELL_SSH_LOG_LEVEL"
                        && value == Some(std::ffi::OsStr::new(expected))
                }));
            });
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interactive_signal_workload_child() {
        let Some(marker) = std::env::var_os("OPENSHELL_SIGNAL_WAIT_MARKER") else {
            return;
        };
        // Only publish readiness after exec has reset the parent's caught
        // signal dispositions. No external utility filename is assumed.
        fs::write(marker, std::process::id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(30));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interactive_signal_wait_child() {
        let Some(marker) = std::env::var_os("OPENSHELL_SIGNAL_WAIT_MARKER") else {
            return;
        };
        let mut command = Command::new("sh");
        command
            .args(["-c", "ulimit -c 0; exec \"$@\"", "signal-probe"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ssh::tests::interactive_signal_workload_child",
                "--nocapture",
            ])
            .env("OPENSHELL_SIGNAL_WAIT_MARKER", marker)
            .stdin(Stdio::inherit());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(runtime.block_on(wait_for_ssh(command)).unwrap(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interactive_wait_survives_terminal_signals_and_reaps_child() {
        use nix::sys::signal::killpg;
        use nix::unistd::Pid;
        use std::os::unix::process::CommandExt;

        struct Probe(std::process::Child);
        impl Drop for Probe {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = killpg(Pid::from_raw(self.0.id().cast_signed()), Signal::SIGKILL);
                }
                let _ = self.0.wait();
            }
        }
        for signal in [Signal::SIGINT, Signal::SIGQUIT, Signal::SIGTERM] {
            let dir = tempfile::tempdir().unwrap();
            let marker = dir.path().join("ready");
            let terminal = nix::pty::openpty(None, None).unwrap();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "ssh::tests::interactive_signal_wait_child",
                    "--nocapture",
                ])
                .env("OPENSHELL_SIGNAL_WAIT_MARKER", &marker)
                .process_group(0)
                .stdin(Stdio::from(terminal.slave))
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut probe = Probe(command.spawn().unwrap());
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(pid) = fs::read_to_string(&marker)
                    && pid.parse::<u32>().is_ok()
                {
                    break;
                }
                assert!(
                    probe.0.try_wait().unwrap().is_none(),
                    "probe exited before ready"
                );
                assert!(Instant::now() < deadline, "probe did not become ready");
                std::thread::sleep(Duration::from_millis(10));
            }
            killpg(Pid::from_raw(probe.0.id().cast_signed()), signal).unwrap();
            loop {
                if let Some(status) = probe.0.try_wait().unwrap() {
                    assert!(status.success(), "parent failed under {signal}: {status}");
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "parent did not reap SSH after {signal}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(terminal.master);
        }
    }

    use super::*;
    use crate::TEST_ENV_LOCK;
    use crate::test_utils::Environment;

    const PUBLISHED_FINGERPRINT: &str = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA";

    /// A proxy command for sandbox `demo`, and the file under `directory` in
    /// which its host key is pinned.
    fn pinned_proxy(directory: &str) -> (SandboxProxyCommand, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = dir.path().join(directory).join("openshell-demo.default");
        let pin = KnownHostsPin::at(known_hosts.clone(), "demo", "default").unwrap();
        let host_key =
            HostKeyCheck::for_relay(PUBLISHED_FINGERPRINT.parse().unwrap(), pin).unwrap();
        let proxy = SandboxProxyCommand::new("openshell ssh-proxy".to_string(), host_key);
        (proxy, known_hosts)
    }

    #[test]
    fn upsert_host_block_appends_when_missing() {
        let input = "Host existing\n  HostName example.com\n";
        let block = "Host openshell-demo\n    User sandbox\n";
        let output = upsert_host_block(input, "openshell-demo", block);
        assert!(output.contains("Host existing"));
        assert!(output.contains("Host openshell-demo"));
        assert_eq!(output.matches("Host openshell-demo").count(), 1);
    }

    #[test]
    fn upsert_host_block_replaces_existing_without_duplicates() {
        let input = "Host openshell-demo\n    User old\n\nHost other\n    HostName other.example\n";
        let block = "Host openshell-demo\n    User sandbox\n    LogLevel ERROR\n";
        let output = upsert_host_block(input, "openshell-demo", block);
        assert!(!output.contains("User old"));
        assert!(output.contains("LogLevel ERROR"));
        assert!(output.contains("Host other"));
        assert_eq!(output.matches("Host openshell-demo").count(), 1);
    }

    #[test]
    fn sync_error_retry_filter_accepts_transport_failures() {
        let error = miette::miette!("transport error: connection reset by peer");
        assert!(sync_error_is_retryable(&error));
    }

    #[test]
    fn sync_error_retry_filter_accepts_transient_ssh_probe_failures() {
        let error = Err::<(), _>(miette::miette!(
            "ssh probe exited with status exit status: 255"
        ))
        .wrap_err("failed to resolve sandbox source path '/sandbox/ha-sync/ha-sync-upload'")
        .unwrap_err();
        assert!(sync_error_is_retryable(&error));
    }

    #[test]
    fn sync_error_retry_filter_rejects_validation_failures() {
        let error = miette::miette!("sandbox source path '/etc/passwd' resolves outside /sandbox");
        assert!(!sync_error_is_retryable(&error));
        let refusal = openshell_core::ssh_host_key::HostKeyError::Unpublished {
            sandbox: "connection-test".to_string(),
            workspace: "default".to_string(),
        };
        assert!(!sync_error_is_retryable(
            &Err::<(), _>(refusal).into_diagnostic().unwrap_err()
        ));
    }

    #[test]
    fn upload_errors_retry_only_explicit_transport_failures() {
        for error in [
            upload::UploadError::Unsupported,
            upload::UploadError::Protocol("connection reset in invalid acknowledgment".into()),
            upload::UploadError::Remote("destination /connection/unavailable".into()),
            upload::UploadError::Archive("broken pipe while reading source".into()),
            upload::UploadError::Cancelled,
        ] {
            assert!(!sync_error_is_retryable(&Report::new(error)));
        }
        assert!(sync_error_is_retryable(&Report::new(
            upload::UploadError::Transport("SSH relay disconnected".into())
        )));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_download_reaps_ssh_while_the_tar_reader_is_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ssh.pid");
        let mut ssh = Command::new("sh");
        ssh.args(["-c", "printf '%s' $$ > \"$1\"; exec sleep 5", "ssh"])
            .arg(&marker);
        let cleanup = SshCleanup::default();
        let owner = cleanup.clone();
        let dest = dir.path().to_owned();
        let transfer = tokio::spawn(async move {
            extract_ssh_tar(
                ssh,
                String::new(),
                DownloadExtraction::Directory {
                    target: dest,
                    must_be_new: false,
                    last_attempt: false,
                },
                &owner,
            )
            .await
        });
        let pid = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(pid) = fs::read_to_string(&marker)
                    .ok()
                    .and_then(|pid| pid.parse::<i32>().ok())
                {
                    break nix::unistd::Pid::from_raw(pid);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        transfer.abort();
        assert!(transfer.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(2), cleanup.drain())
            .await
            .unwrap();
        assert_eq!(
            nix::sys::signal::kill(pid, None),
            Err(nix::errno::Errno::ESRCH)
        );
    }

    #[cfg(unix)]
    #[test]
    fn upload_cancellation_covers_retry_delay_and_setup() {
        use std::os::unix::fs::PermissionsExt;

        const PHASE_ENV: &str = "OPENSHELL_UPLOAD_CANCEL_PHASE";
        const MARKER_ENV: &str = "OPENSHELL_UPLOAD_CANCEL_MARKER";
        const PID_ENV: &str = "OPENSHELL_UPLOAD_CANCEL_PROBE_PID";
        struct Probe(std::process::Child);
        impl Drop for Probe {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        if let Some(phase) = std::env::var_os(PHASE_ENV) {
            let marker = PathBuf::from(std::env::var_os(MARKER_ENV).unwrap());
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut attempts = 0;
                let error = retry_sandbox_upload(|| {
                    attempts += 1;
                    assert_eq!(attempts, 1, "cancelled upload started another attempt");
                    let marker = marker.clone();
                    let setup = phase == "setup";
                    async move {
                        if setup {
                            let proxy = pinned_proxy("known_hosts").0;
                            return run_ssh_probe(ssh_base_command(&proxy), "unused")
                                .await
                                .map(|_| ());
                        }
                        let mut command = Command::new("sh");
                        command.args(["-c", "exit 255"]);
                        let error = upload::run(
                            command,
                            UploadPlan {
                                destination_directory: "/tmp/upload".into(),
                                expected_destination: None,
                            },
                            |_| Ok(()),
                        )
                        .await
                        .unwrap_err();
                        assert!(matches!(error, upload::UploadError::Transport(_)));
                        // A spawned task runs only after the current-thread
                        // runtime reaches the retry wait.
                        tokio::spawn(async move {
                            fs::write(marker, "retry delay").unwrap();
                        });
                        Err(Report::new(error))
                    }
                })
                .await
                .unwrap_err();
                assert!(matches!(
                    error.downcast_ref::<upload::UploadError>(),
                    Some(upload::UploadError::Cancelled)
                ));
                assert_eq!(attempts, 1);
                if phase == "setup" {
                    let pid = fs::read_to_string(std::env::var_os(PID_ENV).unwrap())
                        .unwrap()
                        .parse::<i32>()
                        .unwrap();
                    tokio::time::timeout(Duration::from_millis(750), async {
                        while nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok()
                        {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .expect("cancelled probe must be terminated and reaped");
                }
            });
            return;
        }

        for phase in ["retry delay", "setup"] {
            let temporary = tempfile::tempdir().unwrap();
            let marker = temporary.path().join("ready");
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "ssh::tests::upload_cancellation_covers_retry_delay_and_setup",
                    "--nocapture",
                ])
                .env(PHASE_ENV, phase)
                .env(MARKER_ENV, &marker)
                .env(PID_ENV, temporary.path().join("probe-pid"))
                .stdin(Stdio::null())
                .stdout(Stdio::null());
            if phase == "setup" {
                let ssh = temporary.path().join("ssh");
                fs::write(
                    &ssh,
                    "#!/bin/sh\n\
                     printf '%s' \"$$\" > \"$OPENSHELL_UPLOAD_CANCEL_PROBE_PID\"\n\
                     printf setup > \"$OPENSHELL_UPLOAD_CANCEL_MARKER\"\n\
                     exec sleep 60\n",
                )
                .unwrap();
                fs::set_permissions(ssh, fs::Permissions::from_mode(0o755)).unwrap();
                let mut path = temporary.path().as_os_str().to_os_string();
                path.push(":");
                path.push(std::env::var_os("PATH").unwrap_or_default());
                command.env("PATH", path);
            }
            let mut probe = Probe(command.spawn().unwrap());
            // Reaching the phase includes re-executing this test binary, which
            // can take seconds on a loaded runner; this only catches a hang.
            let deadline = Instant::now() + Duration::from_mins(1);
            while !fs::read_to_string(&marker).is_ok_and(|ready| ready == phase) {
                assert!(probe.0.try_wait().unwrap().is_none(), "probe exited early");
                assert!(Instant::now() < deadline, "probe did not reach {phase}");
                std::thread::sleep(Duration::from_millis(10));
            }
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(probe.0.id().cast_signed()),
                Signal::SIGINT,
            )
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                if let Some(status) = probe.0.try_wait().unwrap() {
                    assert!(status.success(), "upload cancellation failed: {status}");
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "cancellation waited through {phase}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    #[test]
    fn connect_recovery_starts_only_for_established_transport_failures() {
        assert!(should_recover_connect(
            SSH_TRANSPORT_FAILURE_EXIT_CODE,
            CONNECT_ESTABLISHED_DURATION,
            false,
            false
        ));
        assert!(!should_recover_connect(
            SSH_TRANSPORT_FAILURE_EXIT_CODE,
            CONNECT_ESTABLISHED_DURATION
                .checked_sub(Duration::from_millis(1))
                .unwrap(),
            false,
            false
        ));
        assert!(!should_recover_connect(
            0,
            CONNECT_ESTABLISHED_DURATION,
            false,
            false
        ));
        assert!(!should_recover_connect(
            SSH_TRANSPORT_FAILURE_EXIT_CODE,
            CONNECT_ESTABLISHED_DURATION,
            false,
            true
        ));
    }

    #[test]
    fn connect_recovery_continues_after_fast_replacement_failure() {
        assert!(should_recover_connect(
            SSH_TRANSPORT_FAILURE_EXIT_CODE,
            Duration::ZERO,
            true,
            false
        ));
        assert!(!should_start_connect_recovery_window(
            CONNECT_ESTABLISHED_DURATION,
            true
        ));
        assert!(should_start_connect_recovery_window(
            CONNECT_RECOVERY_TIMEOUT,
            true
        ));
    }

    #[test]
    fn connect_retry_delay_is_capped() {
        assert_eq!(
            next_connect_retry_delay(CONNECT_RETRY_INITIAL_DELAY),
            Duration::from_millis(500)
        );
        assert_eq!(
            next_connect_retry_delay(CONNECT_RETRY_MAX_DELAY),
            CONNECT_RETRY_MAX_DELAY
        );
    }

    #[test]
    fn connect_retry_filter_rejects_authentication_failures() {
        let denied = Report::new(SshAdmissionError::Rpc(tonic::Status::permission_denied(
            "connection unavailable",
        )));
        assert!(!connect_error_is_retryable(&denied));
        assert!(!sync_error_is_retryable(&denied));
        let transient = miette::miette!("transport error: connection reset by peer");
        assert!(connect_error_is_retryable(&transient));

        let authentication = miette::miette!("status: Unauthenticated");
        assert!(!connect_error_is_retryable(&authentication));

        let lifecycle = miette::miette!("sandbox is not ready");
        assert!(!connect_error_is_retryable(&lifecycle));
    }

    #[tokio::test]
    async fn connect_recovery_deadline_bounds_stalled_session_creation() {
        let deadline = Instant::now() + Duration::from_millis(20);
        let result = await_before_recovery_deadline(
            Some(deadline),
            std::future::pending::<std::result::Result<(), Report>>(),
        )
        .await;

        assert!(result.is_err());
        assert!(Instant::now() >= deadline);
    }

    #[test]
    fn ensure_openshell_include_keeps_a_config_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let main_config = dir.path().join("config");
        let original = b"# caf\xe9\nHost prod\n    User deploy\n";
        fs::write(&main_config, original).unwrap();

        let err = ensure_openshell_include(&main_config, Path::new("/managed")).unwrap_err();

        assert!(err.to_string().contains("failed to read"), "{err}");
        assert_eq!(fs::read(&main_config).unwrap(), original);
    }

    #[test]
    fn ensure_openshell_include_goes_before_the_first_block() {
        let dir = tempfile::tempdir().unwrap();
        let main_config = dir.path().join("config");
        for block in [
            "Host prod",
            "host prod",
            "Host\tprod",
            "Host=prod",
            "\"Host\" prod",
            "match all",
        ] {
            fs::write(
                &main_config,
                format!("HostName fallback\n\n{block}\n    User deploy\n"),
            )
            .unwrap();

            ensure_openshell_include(&main_config, Path::new("/managed")).unwrap();

            assert_eq!(
                fs::read_to_string(&main_config).unwrap(),
                format!("HostName fallback\n\nInclude \"/managed\"\n\n{block}\n    User deploy\n"),
            );
        }
    }

    #[test]
    fn install_ssh_config_adds_include_once_and_updates_managed_file() {
        let home = tempfile::tempdir().unwrap();
        let xdg = tempfile::tempdir().unwrap();

        Environment::new()
            .set("HOME", home.path())
            .set("XDG_CONFIG_HOME", xdg.path())
            .run(|| {
                let home = PathBuf::from(std::env::var_os("HOME").unwrap());

                let ssh_dir = home.join(".ssh");
                fs::create_dir_all(&ssh_dir).unwrap();
                let user_config = ssh_dir.join("config");
                fs::write(&user_config, "Host personal\n    HostName example.com\n").unwrap();

                let managed_path = install_ssh_config("openshell", "demo", "default").unwrap();
                install_ssh_config("openshell", "demo", "default").unwrap();

                let main_contents = fs::read_to_string(&user_config).unwrap();
                assert!(main_contents.contains("Host personal"));
                assert_eq!(main_contents.matches("Include ").count(), 1);
                assert!(main_contents.contains(&render_include_line(&managed_path)));
                let include_idx = main_contents.find("Include ").unwrap();
                let host_idx = main_contents.find("Host personal").unwrap();
                assert!(include_idx < host_idx);

                let managed_contents = fs::read_to_string(&managed_path).unwrap();
                assert_eq!(
                    managed_contents
                        .matches("Host openshell-demo.default")
                        .count(),
                    1
                );
                assert!(managed_contents.contains("ProxyCommand"));
            });
    }

    #[test]
    fn install_ssh_config_replaces_the_entries_an_earlier_release_wrote() {
        let home = tempfile::tempdir().unwrap();
        let xdg = tempfile::tempdir().unwrap();
        let earlier = |gateway, name| {
            earlier_release_ssh_config("/opt/open shell/openshell", gateway, name, "beta")
        };
        // Not replaced: an entry with an option the user added, and one from
        // before workspaces.
        let kept = [
            earlier("my-gw", "edited").replace("    LogLevel", "    ForwardAgent no\n    LogLevel"),
            earlier("my-gw", "old")
                .replace("openshell-old.beta", "openshell-old")
                .replace(" --workspace beta", ""),
        ]
        .concat();
        let added_after = "    LocalForward 3000 localhost:3000\n";

        Environment::new()
            .set("HOME", home.path())
            .set("XDG_CONFIG_HOME", xdg.path())
            .run(|| {
                let managed = openshell_ssh_config_path().unwrap();
                fs::create_dir_all(managed.parent().unwrap()).unwrap();
                let written = [
                    kept.as_str(),
                    // Copied from a release, so the text compared against stays true to it.
                    "Host openshell-one.beta\n    User sandbox\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n    GlobalKnownHostsFile /dev/null\n    LogLevel ERROR\n    ServerAliveInterval 15\n    ServerAliveCountMax 3\n    ProxyCommand '/opt/open shell/openshell' ssh-proxy --gateway-name 'my gw' --name one --workspace beta\n",
                    added_after,
                    &earlier("my-gw", "two"),
                ];
                fs::write(&managed, written.concat()).unwrap();

                install_ssh_config("my-gw", "demo", "default").unwrap();

                let installed = fs::read_to_string(&managed).unwrap();
                let expected = [
                    kept.as_str(),
                    &render_ssh_config("my gw", "one", "beta").unwrap(),
                    added_after,
                    &render_ssh_config("my-gw", "two", "beta").unwrap(),
                    "\n",
                    &render_ssh_config("my-gw", "demo", "default").unwrap(),
                ];
                assert_eq!(installed, expected.concat());
                install_ssh_config("my-gw", "demo", "default").unwrap();
                assert_eq!(fs::read_to_string(&managed).unwrap(), installed);
            });
    }

    #[test]
    fn stale_ssh_config_warning_names_the_gateway_and_workspace_of_the_entry() {
        assert_eq!(
            stale_ssh_config_warning("my gw", "beta", "demo"),
            "openshell: warning: this SSH config entry for sandbox 'demo' (workspace 'beta') predates host-key verification, so the SSH host key is NOT verified.\n\
             Regenerate it: openshell -g 'my gw' --workspace beta sandbox connect demo --editor vscode\n\
             Or replace the entry with the output of: openshell -g 'my gw' --workspace beta sandbox ssh-config demo"
        );
        assert!(
            stale_ssh_config_warning("https://gw.example.com", "beta", "demo").contains(
                "Regenerate it: openshell --gateway-endpoint 'https://gw.example.com' --workspace beta sandbox connect demo"
            )
        );
    }

    /// `ssh` resolves the rendered block to the intended options, also when
    /// the pin path needs quoting and a later block enables connection sharing.
    #[cfg(unix)]
    #[test]
    fn rendered_ssh_config_makes_ssh_trust_only_the_pin() {
        let home = tempfile::tempdir().unwrap();
        crate::test_utils::with_tmp_xdg(&home.path().join("o'brien config home"), |config_home| {
            let known_hosts = config_home
                .join("openshell/known_hosts/my-gw/openshell-demo.beta")
                .display()
                .to_string();
            let config = config_home.join("rendered_ssh_config");
            fs::create_dir_all(config_home).unwrap();
            let user_sharing = format!(
                "Host *\n    ControlMaster auto\n    ControlPath \"{}/mux-%C\"\n    ControlPersist yes\n",
                config_home.display()
            );
            fs::write(
                &config,
                render_ssh_config("my-gw", "demo", "beta").unwrap() + &user_sharing,
            )
            .unwrap();

            let output = Command::new("ssh")
                .arg("-F")
                .arg(&config)
                .args(["-G", "openshell-demo.beta"])
                .output()
                .unwrap();
            let effective = String::from_utf8(output.stdout).unwrap();

            assert_only_the_pin_is_trusted(
                &effective,
                Path::new(&known_hosts),
                "openshell-demo.beta",
            );
            assert_connection_sharing_disabled(&effective);
            let proxy_command = effective
                .lines()
                .find_map(|line| line.strip_prefix("proxycommand "))
                .unwrap();
            assert!(
                proxy_command.ends_with(&format!(
                    " ssh-proxy --gateway-name my-gw --name demo --workspace beta --known-hosts {}",
                    shell_escape(&known_hosts)
                )),
                "{proxy_command}"
            );
        });
    }

    #[test]
    fn ssh_config_only_saves_direct_http_origins() {
        for scheme in ["http", "https", "HTTP", "HtTpS"] {
            for suffix in [
                "user:pw@gw",
                "gw/private/..",
                "gw/?key=value",
                "gw/#private",
                "gw\\private",
            ] {
                let endpoint = format!("{scheme}://{suffix}");
                let err = render_ssh_config(&endpoint, "demo", "beta").unwrap_err();
                assert!(!err.to_string().contains(&endpoint));
            }
            let endpoint = format!("{scheme}://[::1]:8443/");
            let config = render_ssh_config(&endpoint, "demo", "beta").unwrap();
            assert!(config.contains(&format!(
                "--server {}",
                shell_escape(&endpoint.to_ascii_lowercase())
            )));
        }
        for endpoint in [
            " https://user:pw@gw",
            "unknown://user:pw@gw",
            "https:/private",
        ] {
            assert!(render_ssh_config(endpoint, "demo", "beta").is_err());
        }
    }

    #[test]
    fn host_alias_includes_workspace() {
        assert_eq!(host_alias("demo", "default"), "openshell-demo.default");
        assert_eq!(host_alias("demo", "beta"), "openshell-demo.beta");
    }

    #[test]
    fn launch_editor_returns_friendly_error_when_binary_missing() {
        let err = launch_editor_command(
            "openshell-test-missing-binary",
            "Test Editor",
            "ssh-remote+openshell-demo",
            "/workspace/project",
        )
        .unwrap_err();
        let text = format!("{err}");
        assert!(text.contains("openshell-test-missing-binary is not installed or not on PATH"));
    }

    #[test]
    fn foreground_forward_started_message_includes_port_and_stop_hint() {
        let spec = ForwardSpec::new(8080);
        let message = foreground_forward_started_message("demo", &spec);
        assert!(message.contains("Forwarding port 8080 to sandbox demo"));
        assert!(message.contains("Access at: http://127.0.0.1:8080/"));
        assert!(message.contains("sandbox demo"));
        assert!(message.contains("Press Ctrl+C to stop"));
        assert!(message.contains(
            "Hint: pass --background to start forwarding without blocking your terminal"
        ));
    }

    #[test]
    fn foreground_forward_started_message_custom_bind_addr() {
        let spec = ForwardSpec::parse("0.0.0.0:3000").unwrap();
        let message = foreground_forward_started_message("demo", &spec);
        assert!(message.contains("Forwarding port 3000 to sandbox demo"));
        assert!(message.contains("Access at: http://localhost:3000/"));
    }

    #[test]
    fn forward_probe_host_uses_connectable_loopback_for_wildcard_binds() {
        let ipv4 = ForwardSpec::parse("0.0.0.0:3000").unwrap();
        let ipv6 = ForwardSpec::parse(":::3000").unwrap();
        let loopback = ForwardSpec::new(3000);

        assert_eq!(forward_probe_host(&ipv4), "127.0.0.1");
        assert_eq!(forward_probe_host(&ipv6), "::1");
        assert_eq!(forward_probe_host(&loopback), "127.0.0.1");
    }

    /// Resolve `ssh -G` for `command`'s arguments against a user config that
    /// enables connection sharing and forking for the host `sandbox`. `extra_args`
    /// supplies the host and, for the forking option, `-N`, when `command` lacks them.
    #[cfg(unix)]
    fn effective_ssh_config(command: &Command, extra_args: &[&str]) -> String {
        let _guard = TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("ssh_config");
        fs::write(
            &config,
            format!(
                "Host sandbox\n  ControlMaster auto\n  ControlPath {dir}/mux-%C\n  ControlPersist yes\n  ForkAfterAuthentication yes\n  \
                 StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile {dir}/global_known_hosts\n  \
                 HostKeyAlias another-host\n  HostKeyAlgorithms rsa-sha2-512\n  VerifyHostKeyDNS yes\n  UpdateHostKeys yes\n",
                dir = dir.path().display()
            ),
        )
        .unwrap();

        let output = Command::new("ssh")
            .arg("-F")
            .arg(&config)
            .arg("-G")
            .args(command.get_args())
            .args(extra_args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "ssh -G failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    #[cfg(unix)]
    fn assert_connection_sharing_disabled(effective: &str) {
        assert!(effective.lines().any(|line| line == "controlmaster false"));
        assert!(effective.lines().any(|line| line == "controlpersist no"));
        assert!(
            !effective
                .lines()
                .any(|line| { line.starts_with("controlpath ") && line != "controlpath none" })
        );
    }

    #[cfg(unix)]
    fn assert_only_the_pin_is_trusted(effective: &str, known_hosts: &Path, alias: &str) {
        for option in [
            "stricthostkeychecking true",
            &format!("userknownhostsfile {}", known_hosts.display()),
            "globalknownhostsfile /dev/null",
            &format!("hostkeyalias {alias}"),
            "hostkeyalgorithms ssh-ed25519",
            "verifyhostkeydns false",
            "updatehostkeys false",
        ] {
            assert!(effective.lines().any(|line| line == option), "{option}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ssh_spawn_reports_missing_client_and_preserves_permission_errors() {
        use std::io::{Error, ErrorKind};

        let bin = tempfile::tempdir().unwrap();
        let (proxy, _) = pinned_proxy("known_hosts");
        let launch = || {
            let mut command = ssh_base_command(&proxy);
            command.env("PATH", bin.path());
            wait_for_ssh(command)
        };

        let missing = launch().await.unwrap_err();
        assert!(missing.to_string().contains("`ssh`"), "{missing:?}");
        let help = missing.help().unwrap().to_string();
        assert!(help.contains("Install an OpenSSH client"));
        assert!(help.contains("PATH"));
        assert_eq!(
            missing.root_cause().downcast_ref::<Error>().unwrap().kind(),
            ErrorKind::NotFound
        );
        let probe = missing.wrap_err("failed to inspect upload destination '/sandbox/connection'");
        assert!(!sync_error_is_retryable(&probe), "{probe:?}");

        fs::write(bin.path().join("ssh"), b"").unwrap();
        let denied = launch().await.unwrap_err();
        assert_eq!(
            denied.root_cause().downcast_ref::<Error>().unwrap().kind(),
            ErrorKind::PermissionDenied
        );
        assert!(denied.help().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn ssh_base_command_overrides_user_connection_sharing_and_host_key_trust() {
        for directory in [
            "known_hosts",
            "known hosts",
            "o'brien known=hosts",
            "100% #1",
        ] {
            let (proxy, known_hosts) = pinned_proxy(directory);
            let effective = effective_ssh_config(&ssh_base_command(&proxy), &["-N", "sandbox"]);
            assert_connection_sharing_disabled(&effective);
            assert_only_the_pin_is_trusted(&effective, &known_hosts, "openshell-demo.default");
        }
    }

    #[cfg(unix)]
    #[test]
    fn forward_ssh_command_overrides_user_multiplexing_and_forking() {
        let (proxy, _) = pinned_proxy("known_hosts");
        let forward = ssh_forward_command(&proxy, "sandbox-id", &ForwardSpec::new(18080));
        let effective = effective_ssh_config(&forward, &[]);
        assert_connection_sharing_disabled(&effective);
        assert!(
            effective
                .lines()
                .any(|line| line == "forkafterauthentication no")
        );
    }

    #[cfg(unix)]
    #[test]
    fn upload_ssh_command_overrides_user_multiplexing_and_forking() {
        let upload = ssh_upload_command(&pinned_proxy("known_hosts").0);
        let effective = effective_ssh_config(&upload, &[]);
        assert_connection_sharing_disabled(&effective);
        for expected in [
            "forkafterauthentication no",
            "requesttty false",
            "sessiontype subsystem",
        ] {
            assert!(effective.lines().any(|line| line == expected), "{expected}");
        }
    }

    #[tokio::test]
    async fn wait_for_forward_listener_accepts_ready_listener() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let spec = ForwardSpec::new(port);

        wait_for_forward_listener(&spec, Duration::from_secs(1))
            .await
            .unwrap();
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn wait_for_forward_listener_reports_failed_probe() {
        let spec = ForwardSpec::new(12345);

        let err = wait_for_forward_listener_with_probe(&spec, Duration::ZERO, |_| {
            std::future::ready(Err("connection refused".to_string()))
        })
        .await
        .unwrap_err();
        let text = format!("{err:?}");
        assert!(text.contains("local forward listener did not open"));
        assert!(text.contains("connection refused"));
    }

    #[test]
    fn track_background_forward_or_cleanup_runs_cleanup_when_pidfile_write_fails() {
        let tmp = tempfile::tempdir().unwrap();
        // Make forward PID-file writes fail with ENOTDIR after listener readiness.
        let blocking_file = tmp.path().join("not-a-dir");
        fs::write(&blocking_file, b"x").unwrap();

        Environment::new()
            .set("XDG_CONFIG_HOME", &blocking_file)
            .run(|| {
                let mut cleaned_up = false;
                let result = track_background_forward_or_cleanup(
                    "default",
                    "demo",
                    8080,
                    4242,
                    "sbx-1",
                    "127.0.0.1",
                    || {
                        cleaned_up = true;
                    },
                );

                assert!(
                    result.is_err(),
                    "PID-file write failure must surface as an error"
                );
                assert!(
                    cleaned_up,
                    "the owned SSH child must be cleaned up when tracking fails so no \
             reachable-but-untracked forward is left running"
                );
            });
    }

    #[test]
    fn track_background_forward_or_cleanup_tracks_pid_without_cleanup_on_success() {
        let tmp = tempfile::tempdir().unwrap();

        Environment::new()
            .set("XDG_CONFIG_HOME", tmp.path())
            .run(|| {
                let mut cleaned_up = false;
                let result = track_background_forward_or_cleanup(
                    "default",
                    "demo",
                    8080,
                    4242,
                    "sbx-1",
                    "127.0.0.1",
                    || {
                        cleaned_up = true;
                    },
                );
                let pid_file_exists =
                    openshell_core::forward::forward_pid_path("default", "demo", 8080)
                        .is_ok_and(|path| path.exists());

                assert!(
                    result.is_ok(),
                    "a writable PID directory must track successfully"
                );
                assert!(
                    pid_file_exists,
                    "successful tracking must persist a PID file"
                );
                assert!(
                    !cleaned_up,
                    "successful tracking must not terminate the forward process"
                );
            });
    }

    #[test]
    fn split_sandbox_path_separates_parent_and_basename() {
        assert_eq!(
            split_sandbox_path("/sandbox/.bashrc"),
            ("/sandbox", ".bashrc")
        );
        assert_eq!(
            split_sandbox_path("/sandbox/sub/file"),
            ("/sandbox/sub", "file")
        );
        assert_eq!(split_sandbox_path("/a/b/c/d.txt"), ("/a/b/c", "d.txt"));
    }

    #[test]
    fn lexical_clean_resolves_dot_and_dotdot_segments() {
        assert_eq!(
            lexical_clean_absolute_path("/sandbox/./a"),
            Some("/sandbox/a".to_string())
        );
        assert_eq!(
            lexical_clean_absolute_path("/sandbox/sub/../a"),
            Some("/sandbox/a".to_string())
        );
        assert_eq!(
            lexical_clean_absolute_path("/sandbox/../etc/passwd"),
            Some("/etc/passwd".to_string())
        );
        assert_eq!(
            lexical_clean_absolute_path("//sandbox///foo//"),
            Some("/sandbox/foo".to_string())
        );
        assert_eq!(lexical_clean_absolute_path("/"), Some("/".to_string()));
    }

    #[test]
    fn lexical_clean_refuses_relative_paths() {
        assert_eq!(lexical_clean_absolute_path(""), None);
        assert_eq!(lexical_clean_absolute_path("sandbox/a"), None);
        assert_eq!(lexical_clean_absolute_path("./a"), None);
    }

    #[test]
    #[cfg(unix)]
    fn resolve_probe_command_is_posix_and_resolves_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::write(root.join("-f"), "x").unwrap();
        std::os::unix::fs::symlink(root.join("-f"), root.join("link")).unwrap();
        let run = |path: &str| {
            let output = Command::new("sh")
                .arg("-c")
                .arg(resolve_probe_command(path))
                .current_dir(&root)
                .output()
                .unwrap();
            assert!(output.status.success());
            String::from_utf8(output.stdout).unwrap()
        };
        let cwd = format!("{}\n", root.display());
        assert!(!resolve_probe_command("a").contains(" -e --"));
        assert_eq!(run("link"), format!("{cwd}{}/-f\n", root.display()));
        assert_eq!(run("-f"), format!("{cwd}{}/-f\n", root.display()));
        assert_eq!(run("missing"), cwd);
    }

    #[test]
    fn validate_sandbox_source_path_accepts_workspace_paths() {
        let workspace_root = "/workspace/project";
        assert_eq!(
            validate_sandbox_source_path(workspace_root, "/workspace/project/file.txt").unwrap(),
            "/workspace/project/file.txt"
        );
        assert_eq!(
            validate_sandbox_source_path(
                workspace_root,
                "/workspace/project/.agent/workspace/hello.txt"
            )
            .unwrap(),
            "/workspace/project/.agent/workspace/hello.txt"
        );
        assert_eq!(
            validate_sandbox_source_path(workspace_root, "/workspace/project").unwrap(),
            "/workspace/project"
        );
        assert_eq!(
            validate_sandbox_source_path(workspace_root, "/workspace/project/").unwrap(),
            "/workspace/project"
        );
        assert_eq!(
            validate_sandbox_source_path(workspace_root, "/workspace/project/sub/../file").unwrap(),
            "/workspace/project/file"
        );
        assert_eq!(
            validate_sandbox_source_path(workspace_root, "output/file.txt").unwrap(),
            "/workspace/project/output/file.txt"
        );
        assert_eq!(
            validate_sandbox_source_path(workspace_root, "./output/../file.txt").unwrap(),
            "/workspace/project/file.txt"
        );
    }

    #[test]
    fn validate_sandbox_source_path_rejects_traversal_and_escapes() {
        let workspace_root = "/workspace/project";
        let traversal = validate_sandbox_source_path(workspace_root, "/etc/passwd").unwrap_err();
        assert!(
            format!("{traversal}").contains("outside the sandbox workspace"),
            "unexpected error: {traversal}"
        );

        let parent_escape =
            validate_sandbox_source_path(workspace_root, "/workspace/project/../../etc/passwd")
                .unwrap_err();
        assert!(
            format!("{parent_escape}").contains("outside the sandbox workspace"),
            "unexpected error: {parent_escape}"
        );

        let prefix_only =
            validate_sandbox_source_path(workspace_root, "/workspace/projected/secrets")
                .unwrap_err();
        assert!(
            format!("{prefix_only}").contains("outside the sandbox workspace"),
            "unexpected error: {prefix_only}"
        );

        let empty = validate_sandbox_source_path(workspace_root, "").unwrap_err();
        assert!(format!("{empty}").contains("empty"));

        let relative_escape =
            validate_sandbox_source_path(workspace_root, "../../etc/passwd").unwrap_err();
        assert!(format!("{relative_escape}").contains("outside the sandbox workspace"));
    }

    #[test]
    fn discovered_workspace_root_must_be_canonical_absolute_non_root() {
        assert_eq!(
            validate_discovered_workspace_root("/workspace/project").unwrap(),
            "/workspace/project"
        );
        for invalid in ["", "workspace", "/", "/workspace/../etc", "/workspace/"] {
            assert!(
                validate_discovered_workspace_root(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn ssh_probe_output_only_removes_the_protocol_line_ending() {
        assert_eq!(
            decode_ssh_probe_stdout(b"/workspace/project \n".to_vec()).unwrap(),
            "/workspace/project "
        );
        assert_eq!(
            decode_ssh_probe_stdout(b"/workspace/project\r\n".to_vec()).unwrap(),
            "/workspace/project"
        );
        assert!(decode_ssh_probe_stdout(vec![0xff]).is_err());
    }

    #[test]
    fn build_single_file_tar_cmd_inserts_double_dash_before_basename() {
        // Without `--`, a basename such as `--checkpoint-action=...` would be
        // parsed by GNU tar as an option. Guard the wire format against this
        // regression.
        let cmd = build_single_file_tar_cmd("/sandbox", "--checkpoint-action=exec=id");
        assert!(
            cmd.contains(" -- "),
            "expected `--` separator in tar command, got: {cmd}"
        );
        assert!(
            cmd.ends_with(&shell_escape("--checkpoint-action=exec=id")),
            "expected basename at end of tar command, got: {cmd}"
        );
    }

    #[test]
    fn build_single_file_tar_cmd_escapes_parent_and_basename() {
        let cmd = build_single_file_tar_cmd("/sandbox/with space", "name with space");
        assert!(cmd.contains(" -- "), "missing `--` separator: {cmd}");
        assert!(
            cmd.contains(&shell_escape("/sandbox/with space")),
            "parent not shell-escaped: {cmd}"
        );
        assert!(
            cmd.contains(&shell_escape("name with space")),
            "basename not shell-escaped: {cmd}"
        );
    }

    #[test]
    fn resolve_file_download_target_writes_to_dest_when_not_a_directory() {
        assert_eq!(
            resolve_file_download_target("/tmp/out.txt", "hello.txt", false),
            PathBuf::from("/tmp/out.txt")
        );
    }

    #[test]
    fn resolve_file_download_target_places_inside_existing_directory() {
        assert_eq!(
            resolve_file_download_target("/tmp", "hello.txt", true),
            PathBuf::from("/tmp/hello.txt")
        );
    }

    #[test]
    fn resolve_file_download_target_honors_trailing_slash() {
        assert_eq!(
            resolve_file_download_target("/tmp/newdir/", "hello.txt", false),
            PathBuf::from("/tmp/newdir/hello.txt")
        );
    }

    #[test]
    fn requested_source_basename_uses_the_path_the_user_typed() {
        for (requested, expected) in [
            ("report.txt", Some("report.txt")),
            ("./report.txt", Some("report.txt")),
            ("out/report.txt", Some("report.txt")),
            ("out/../report.txt", Some("report.txt")),
            ("/sandbox/out/report.txt/", Some("report.txt")),
            ("/sandbox", Some("sandbox")),
            (".", None),
            ("/", None),
            ("out/..", None),
        ] {
            assert_eq!(
                requested_source_basename(requested).as_deref(),
                expected,
                "requested path {requested:?}"
            );
        }
    }

    /// The sandbox resolves the requested path itself, so a symlink or a
    /// forged `realpath` answer can report any basename. The host name must
    /// still be the one the user asked for.
    #[test]
    fn file_download_final_path_ignores_the_sandbox_resolved_basename() {
        let requested = "plain.txt";
        let resolved_by_sandbox = "/sandbox/.cache/y/.profile";
        let (_, resolved_basename) = split_sandbox_path(resolved_by_sandbox);
        assert_eq!(resolved_basename, ".profile");

        let final_path = file_download_final_path(
            "/home/user",
            requested_source_basename(requested).as_deref(),
            true,
        )
        .expect("final path");
        assert_eq!(final_path, PathBuf::from("/home/user/plain.txt"));
    }

    #[test]
    fn file_download_final_path_keeps_an_exact_destination() {
        for requested in [Some("report.txt"), None] {
            assert_eq!(
                file_download_final_path("/tmp/out.txt", requested, false).expect("final path"),
                PathBuf::from("/tmp/out.txt")
            );
        }
    }

    #[test]
    fn file_download_final_path_refuses_a_directory_without_a_requested_name() {
        for (dest, dest_exists_as_dir) in [("/tmp", true), ("/tmp/newdir/", false)] {
            let err = file_download_final_path(dest, None, dest_exists_as_dir)
                .expect_err("expected a refusal");
            assert!(
                format!("{err}").contains("does not name one"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn directory_download_target_keeps_entries_below_the_requested_name() {
        assert_eq!(
            directory_download_target("/home/user", Some("plain.txt"), true).expect("target"),
            PathBuf::from("/home/user/plain.txt")
        );
        assert_eq!(
            directory_download_target("/tmp/newdir/", Some("output"), false).expect("target"),
            PathBuf::from("/tmp/newdir/output")
        );
    }

    #[test]
    fn directory_download_target_uses_a_new_destination_as_the_directory() {
        assert_eq!(
            directory_download_target("/tmp/out", Some("output"), false).expect("target"),
            PathBuf::from("/tmp/out")
        );
    }

    #[test]
    fn directory_download_target_extracts_a_nameless_request_into_dest() {
        for dest_exists_as_dir in [true, false] {
            assert_eq!(
                directory_download_target("/tmp/out", None, dest_exists_as_dir).expect("target"),
                PathBuf::from("/tmp/out")
            );
        }
    }

    /// Download the directory `tree`, or one without a name, to `dest` like
    /// `sandbox_sync_down_directory`. `meanwhile` runs when the archive has
    /// arrived: the sandbox can put that moment off as long as it wants.
    #[cfg(unix)]
    fn download_to(dest: &Path, name: Option<&str>, meanwhile: impl FnOnce()) -> Result<()> {
        let text = dest.to_str().expect("utf-8 path");
        let is_directory = dest_is_existing_directory(text);
        let target = directory_download_target(text, name, is_directory)?;
        let archive = raw_archive(&[(".env", tar::EntryType::Regular, "")]);
        super::unpack_directory_download(
            std::io::Cursor::new(&archive),
            &target,
            target_must_be_new(&target, text, is_directory),
            || {
                meanwhile();
                true
            },
            None,
            &WANTED,
        )
        .map(|skipped| assert_eq!(skipped, SkippedLinks::default()))
    }

    /// A destination that does not exist becomes the directory, and the
    /// sandbox names all that lands in it. A path that leads to a directory
    /// after all, once the names before `..` are made, is refused.
    #[cfg(unix)]
    #[test]
    fn directory_download_makes_a_destination_without_the_requested_name() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let home = workdir.path().join("home");
        fs::create_dir(&home).expect("create home");
        fs::write(home.join(".env"), "from the host").expect("seed host file");

        for (refused, problem) in [
            ("missing/..", "'HOME/missing/..'"),
            ("missing/a/../..", "'HOME/missing/a/../..'"),
            ("gone/../../home", "did not exist when the download started"),
            // The error names the part of the path that is in the way.
            (".env/new", "'HOME/.env'"),
        ] {
            let problem = problem.replace("HOME", home.to_str().expect("utf-8 path"));
            for name in [Some("tree"), None] {
                let error = download_to(&home.join(refused), name, || {}).expect_err(refused);
                assert!(error.to_string().contains(&problem), "{refused}: {error}");
                let _ = fs::remove_dir(home.join("gone"));
                assert_eq!(names_in(&home), [".env"], "{refused}");
            }
        }
        for (dest, name, place) in [
            ("new", Some("tree"), "new"),
            ("deep/er/new", Some("tree"), "deep/er/new"),
            ("dot/.", Some("tree"), "dot"),
            ("made/../fresh", Some("tree"), "fresh"),
            ("nameless", None, "nameless"),
            // The requested name is added, so the directory can be there.
            ("slash/", Some("tree"), "slash/tree"),
            ("late/../", Some("tree"), "tree"),
            ("new", Some("tree"), "new/tree"),
            ("new/..", Some("other"), "other"),
            ("new/tree", None, "new/tree"),
        ] {
            download_to(&home.join(dest), name, || {}).expect(dest);
            let file = home.join(place).join(".env");
            assert_eq!(fs::read(file).expect(dest), b"planted", "{dest}");
        }
        assert_eq!(names_in(&home.join("new")), [".env", "tree"]);
        assert_eq!(names_in(&home.join("new/tree")), [".env"]);
        assert_eq!(fs::read(home.join(".env")).expect("read"), b"from the host");
    }

    /// Something appears at the destination while the download waits for the
    /// sandbox. Files of the user are not overwritten there under names that
    /// only the sandbox gave, and a symbolic link is not followed.
    #[cfg(unix)]
    #[test]
    fn directory_download_does_not_take_what_appears_at_its_destination() {
        use std::os::unix::fs::symlink;
        let workdir = tempfile::tempdir().expect("create workdir");
        let base = workdir.path();
        let host = base.join("host");
        fs::create_dir(&host).expect("create host directory");
        let seed = |directory: &Path| {
            fs::create_dir_all(directory).expect("create directory");
            fs::write(directory.join(".env"), "from the host").expect("seed host file");
        };
        seed(&host);
        let refused = |dest: &str, problem: &str, meanwhile: &dyn Fn()| {
            let error = download_to(&base.join(dest), Some("tree"), meanwhile)
                .expect_err(dest)
                .to_string();
            assert!(error.contains(problem), "{dest}: {error}");
        };
        let new = "did not exist when the download started, but it does now";
        let other = "over non-directory destination";

        refused("clone", new, &|| seed(&base.join("clone")));
        refused("empty", new, &|| {
            fs::create_dir(base.join("empty")).expect("create directory");
        });
        refused("exact", other, &|| {
            symlink(&host, base.join("exact")).expect("the link");
        });
        refused("slash/", other, &|| {
            symlink(&host, base.join("slash/tree")).expect("the link");
        });
        refused("file", other, &|| {
            fs::write(base.join("file"), "from the host").expect("write file");
        });
        for file in ["host/.env", "clone/.env", "file"] {
            assert_eq!(
                fs::read(base.join(file)).expect("read"),
                b"from the host",
                "{file}"
            );
        }
        // Several downloads into one new directory, each with its name.
        for (name, meanwhile) in [("a", "results/b"), ("c", "results/c")] {
            download_to(&base.join("results/"), Some(name), || {
                fs::create_dir_all(base.join(meanwhile)).expect("another download");
            })
            .expect(name);
        }
        assert_eq!(names_in(&base.join("results")), ["a", "b", "c"]);
        // The user can name the destination through a link.
        symlink("results", base.join("alias")).expect("the user's link");
        for (dest, name, place) in [
            ("alias/", Some("d"), "results/d"),
            ("alias/new", Some("d"), "results/new"),
            ("alias/", None, "results"),
        ] {
            download_to(&base.join(dest), name, || {}).expect(dest);
            let file = base.join(place).join(".env");
            assert_eq!(fs::read(file).expect(dest), b"planted", "{dest}");
        }
    }

    /// Before the sandbox is done, nothing at the destination has changed.
    /// When the download ends there, or the archive is cut short, it leaves
    /// nothing at all.
    #[cfg(unix)]
    #[test]
    fn directory_download_changes_nothing_before_the_sandbox_is_done() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let base = workdir.path();
        fs::create_dir(base.join("there")).expect("create destination");
        fs::write(base.join("there/file"), "from the host").expect("seed host file");
        let mut archive = Vec::new();
        for (name, kind, link) in [
            ("file", tar::EntryType::Regular, ""),
            ("copy", tar::EntryType::Link, "file"),
            ("dir/file", tar::EntryType::Regular, ""),
            ("link", tar::EntryType::Symlink, "file"),
        ] {
            append_raw_entry(&mut archive, name, kind, link);
        }
        append_directory_entry(&mut archive, "empty", 0o700);
        let cut = archive[..1024 + 512 + 512 + 100].to_vec();
        archive.resize(archive.len() + 1024, 0);

        for target in ["there", "new"] {
            let is_there = target == "there";
            let target = base.join(target);
            let run = |archive: &[u8], done: &dyn Fn() -> bool| {
                super::unpack_directory_download(
                    std::io::Cursor::new(archive),
                    &target,
                    !is_there,
                    done,
                    None,
                    &WANTED,
                )
            };
            let unchanged = |private: usize| {
                let shown = |directory: &Path| {
                    let mut names = names_in(directory);
                    let all = names.len();
                    names.retain(|name| !name.starts_with(".openshell-download-"));
                    (names, all)
                };
                let (names, all) = shown(base);
                let (inside, all_inside) = shown(&base.join("there"));
                assert_eq!(names, ["there"]);
                assert_eq!(inside, ["file"]);
                assert_eq!(all + all_inside, 2 + private, "private directories");
                assert_eq!(
                    fs::read(base.join("there/file")).expect("read"),
                    b"from the host"
                );
            };
            let error = run(&archive, &|| {
                unchanged(1);
                false
            })
            .expect_err("given up");
            assert_eq!(error.to_string(), "download interrupted");
            unchanged(0);
            run(&cut, &|| panic!("the archive is not complete")).expect_err("cut short");
            unchanged(0);
        }

        for target in ["there", "new"] {
            unpack_directory_download(std::io::Cursor::new(&archive), &base.join(target))
                .expect("unpack");
            assert_eq!(
                names_in(&base.join(target)),
                ["copy", "dir", "empty", "file", "link"]
            );
        }
    }

    /// The command in the sandbox can fail although its archive is complete:
    /// `tar` does when a file changes while it reads it. An attempt that is
    /// made again leaves nothing. The last one keeps what has arrived, and
    /// still ends with the error.
    #[cfg(unix)]
    #[tokio::test]
    async fn directory_download_keeps_what_arrived_on_the_last_attempt_only() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let archive = workdir.path().join("archive.tar");
        fs::write(
            &archive,
            raw_archive(&[("file", tar::EntryType::Regular, "")]),
        )
        .expect("write archive");
        for (status, last_attempt, arrives) in [
            (0, false, true),
            (0, true, true),
            (1, false, false),
            (1, true, true),
            // The status of ssh when it loses the connection.
            (255, true, false),
        ] {
            let dest = workdir.path().join(format!("{status}-{last_attempt}"));
            let mut ssh = Command::new("sh");
            ssh.args(["-c", "cat \"$1\"; exit \"$2\"", "ssh"])
                .arg(&archive)
                .arg(status.to_string());
            let extraction = DownloadExtraction::Directory {
                target: dest.clone(),
                must_be_new: true,
                last_attempt,
            };
            let result =
                extract_ssh_tar(ssh, String::new(), extraction, &SshCleanup::default()).await;
            match result {
                Ok(()) => assert_eq!(status, 0),
                Err(error) => {
                    assert_ne!(status, 0, "{error:?}");
                    assert!(sync_error_is_retryable(&error), "{error:?}");
                }
            }
            assert_eq!(dest.join("file").exists(), arrives, "{}", dest.display());
            assert_eq!(dest.exists(), arrives, "{}", dest.display());
        }
        assert_eq!(
            names_in(workdir.path()),
            ["0-false", "0-true", "1-true", "archive.tar"]
        );
    }

    /// A failure that is about the host is final, also when a path in it
    /// holds a word that stands for a lost connection.
    #[cfg(unix)]
    #[test]
    fn directory_download_does_not_repeat_a_failure_of_the_host() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let dest = workdir.path().join("connection").join("unavailable");
        fs::create_dir_all(&dest).expect("create destination");
        let archive = raw_archive(&[("file", tar::EntryType::Regular, "")]);
        let error = super::unpack_directory_download(
            std::io::Cursor::new(&archive),
            &dest,
            true,
            || true,
            None,
            &WANTED,
        )
        .expect_err("the destination is there");
        assert!(sync_error_is_retryable(&miette::miette!("connection")));
        assert!(!sync_error_is_retryable(&error), "{error:?}");
        let error = miette::miette!("connection").wrap_err(PLACE_FAILED);
        assert!(!sync_error_is_retryable(&error), "{error:?}");
    }

    /// `tar` fills up its last record after the end of the archive, and the
    /// size of a record is up to the sandbox. The command can only end when
    /// all of it is read, however small the pipe is.
    #[cfg(unix)]
    #[tokio::test]
    async fn directory_download_reads_what_follows_the_archive() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let archive = workdir.path().join("archive.tar");
        let mut bytes = raw_archive(&[("file", tar::EntryType::Regular, "")]);
        bytes.resize(4 << 20, 0);
        fs::write(&archive, bytes).expect("write archive");
        // `sh` leaves out the arguments of ssh that `extract_ssh_tar` adds.
        let mut command = Command::new("sh");
        command.args(["-c", "exec cat \"$1\"", "sh"]).arg(&archive);
        let dest = workdir.path().join("dest");
        let extraction = DownloadExtraction::Directory {
            target: dest.clone(),
            must_be_new: true,
            last_attempt: false,
        };
        tokio::time::timeout(
            Duration::from_secs(20),
            extract_ssh_tar(command, String::new(), extraction, &SshCleanup::default()),
        )
        .await
        .expect("the download ends")
        .expect("download");
        assert_eq!(names_in(&dest), ["file"]);
    }

    /// The private directory of a download is not a place for the entries of
    /// an archive, in any spelling. Its name can be known by then.
    #[cfg(unix)]
    #[test]
    fn directory_download_writes_nothing_to_a_private_directory() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        let private = target.join("sub/.openshell-download-abc123");
        fs::create_dir_all(&private).expect("create private directory");
        fs::write(private.join("0"), "received").expect("write file");

        let mut archive = Vec::new();
        for (name, kind, link) in [
            (
                "sub/.openshell-download-abc123/0",
                tar::EntryType::Regular,
                "",
            ),
            (
                "sub/.OpenShell-Download-abc123/1",
                tar::EntryType::Regular,
                "",
            ),
            (
                "sub/.open\u{17f}hell-download-abc123/1",
                tar::EntryType::Regular,
                "",
            ),
            (
                "sub/.openshell-download-abc123/2",
                tar::EntryType::Link,
                "ok",
            ),
            (
                "sub/.openshell-download-abc123/0",
                tar::EntryType::Symlink,
                "../ok",
            ),
            (".openshell-download-new/x", tar::EntryType::Regular, ""),
            ("ok", tar::EntryType::Regular, ""),
            ("sub/openshell-download-ok", tar::EntryType::Regular, ""),
        ] {
            append_raw_entry(&mut archive, name, kind, link);
        }
        append_directory_entry(&mut archive, "sub/.openshell-download-abc123", 0);
        archive.resize(archive.len() + 1024, 0);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        assert_eq!(
            skipped_link_warnings(&skipped),
            [
                "skipped 7 entries with a name that starts with '.openshell-download-': such a name belongs to a download that has not ended"
            ]
        );
        assert_eq!(names_in(&target), ["ok", "sub"]);
        assert_eq!(
            names_in(&target.join("sub")),
            [".openshell-download-abc123", "openshell-download-ok"]
        );
        assert_eq!(names_in(&private), ["0"]);
        assert_eq!(fs::read(private.join("0")).expect("read"), b"received");
    }

    /// Should something get into the private directory all the same, a
    /// received file that is no file any more is not put in place.
    #[cfg(unix)]
    #[test]
    fn directory_download_does_not_place_a_file_that_was_replaced() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let base = workdir.path();
        fs::write(base.join("host"), "from the host").expect("seed host file");
        let archive = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("copy", tar::EntryType::Link, "file"),
        ]);
        let error = super::unpack_directory_download(
            std::io::Cursor::new(&archive),
            &base.join("new"),
            true,
            || {
                let private = names_in(base)
                    .into_iter()
                    .find(|name| name.starts_with(PRIVATE_DIRECTORY_PREFIX))
                    .expect("the private directory");
                let private = base.join(private);
                let mode = fs::metadata(&private).expect("stat").permissions();
                assert_eq!(
                    std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
                    0o700
                );
                assert_eq!(names_in(&private), [".gitignore", "0", "1"]);
                assert_eq!(fs::read(private.join(".gitignore")).expect("read"), b"*\n");
                fs::remove_file(private.join("0")).expect("remove the file");
                std::os::unix::fs::symlink("../host", private.join("0")).expect("the link");
                true
            },
            None,
            &WANTED,
        )
        .expect_err("replaced");
        assert!(format!("{error:?}").contains("was replaced"), "{error:?}");
        assert!(names_in(&base.join("new")).is_empty());
        assert_eq!(names_in(base), ["host", "new"]);
    }

    /// Something creates a fresh destination before the first attempt fails.
    /// The retry must choose the same directory, not one level below it.
    #[tokio::test]
    async fn retry_sandbox_download_keeps_the_directory_target_on_a_retry() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let dest = workdir.path().join("fresh");
        let dest = dest.to_str().expect("utf-8 path");

        let targets = std::sync::Mutex::new(Vec::new());
        let targets_ref = &targets;
        retry_sandbox_download(dest, |dest_exists_as_dir| async move {
            let target = directory_download_target(dest, Some("tree"), dest_exists_as_dir)?;
            fs::create_dir_all(&target).into_diagnostic()?;
            let mut targets = targets_ref.lock().expect("targets lock");
            targets.push(target);
            if targets.len() == 1 {
                return Err(miette::miette!("connection reset by peer"));
            }
            Ok(())
        })
        .await
        .expect("the retry succeeds");

        let targets = targets.into_inner().expect("targets lock");
        assert_eq!(targets, [PathBuf::from(dest), PathBuf::from(dest)]);
        assert!(!Path::new(dest).join("tree").exists());
    }

    /// The same holds for a file: a destination that a failed attempt left
    /// behind as a directory must not turn the exact file path into a parent.
    #[tokio::test]
    async fn retry_sandbox_download_keeps_the_file_target_on_a_retry() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let dest = workdir.path().join("fresh");
        let dest = dest.to_str().expect("utf-8 path");

        let targets = std::sync::Mutex::new(Vec::new());
        let targets_ref = &targets;
        retry_sandbox_download(dest, |dest_exists_as_dir| async move {
            let target = file_download_final_path(dest, Some("note.txt"), dest_exists_as_dir)?;
            let mut targets = targets_ref.lock().expect("targets lock");
            targets.push(target);
            if targets.len() == 1 {
                fs::create_dir_all(dest).into_diagnostic()?;
                return Err(miette::miette!("connection reset by peer"));
            }
            Ok(())
        })
        .await
        .expect("the retry succeeds");

        let targets = targets.into_inner().expect("targets lock");
        assert_eq!(targets, [PathBuf::from(dest), PathBuf::from(dest)]);
    }

    #[test]
    fn is_single_host_path_component_accepts_plain_names() {
        for windows in [false, true] {
            for name in [
                "report.txt",
                ".profile",
                "-dash",
                "name with space",
                "..x",
                "console.log",
                "com10.txt",
                "nullable",
            ] {
                assert!(
                    is_single_host_path_component(name, windows),
                    "{name:?} windows={windows}"
                );
            }
        }
    }

    #[test]
    fn is_single_host_path_component_refuses_names_that_leave_the_directory() {
        for windows in [false, true] {
            for name in ["", ".", "..", "a/b", "../x", "/abs", "x/", "nul\0byte"] {
                assert!(
                    !is_single_host_path_component(name, windows),
                    "{name:?} windows={windows}"
                );
            }
        }
    }

    #[test]
    fn is_single_host_path_component_refuses_windows_path_syntax() {
        for name in [
            "..\\..\\victim.txt",
            "sub\\file.txt",
            "\\abs",
            "C:\\Users\\victim.txt",
            "C:victim.txt",
            "\\\\server\\share",
            "file.txt:stream",
            "trailing.",
            "trailing ",
            "...",
            "NUL",
            "nul.txt",
            "COM1",
            "lpt9.log",
            "aux .txt",
            "PRN",
            "prn.txt",
            "CONIN$",
            "conout$",
            "COM\u{b9}",
            "lpt\u{b2}.txt",
            "com\u{b3}",
            "a?b",
            "a*b",
            "a<b",
            "a>b",
            "a\"b",
            "a|b",
            "tab\there",
        ] {
            assert!(
                !is_single_host_path_component(name, true),
                "{name:?} must be refused on Windows"
            );
        }
    }

    #[test]
    fn download_targets_refuse_a_requested_name_with_host_path_syntax() {
        let bad = if cfg!(windows) { "..\\outside" } else { ".." };
        let err = file_download_final_path("/tmp", Some(bad), true).expect_err("file refusal");
        assert!(
            format!("{err}").contains("not a plain file name"),
            "unexpected error: {err}"
        );
        let err = directory_download_target("/tmp", Some(bad), true).expect_err("dir refusal");
        assert!(
            format!("{err}").contains("not a plain directory name"),
            "unexpected error: {err}"
        );
        // An exact destination does not use the name at all.
        assert_eq!(
            file_download_final_path("/tmp/out.txt", Some(bad), false).expect("exact file"),
            PathBuf::from("/tmp/out.txt")
        );
        assert_eq!(
            directory_download_target("/tmp/out", Some(bad), false).expect("exact directory"),
            PathBuf::from("/tmp/out")
        );
    }

    /// The staged name is the sandbox's. A name that climbs out of the staging
    /// directory must not move a host file that the download did not create.
    #[test]
    fn place_downloaded_file_refuses_a_staged_name_outside_staging() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let outside = workdir.path().join("victim.txt");
        fs::write(&outside, b"host data").expect("seed host file");
        let staging = workdir.path().join("staging");
        fs::create_dir_all(&staging).expect("create staging");
        let dest = workdir.path().join("out.txt");

        let mut names = vec!["../victim.txt", ".."];
        if cfg!(windows) {
            names.push("..\\victim.txt");
        }
        for name in names {
            let err = place_downloaded_file(&staging, name, &dest).expect_err("expected refusal");
            assert!(
                format!("{err}").contains("not a plain file name"),
                "unexpected error for {name:?}: {err}"
            );
        }
        assert_eq!(fs::read(&outside).expect("read host file"), b"host data");
        assert!(!dest.exists(), "nothing may be placed at the destination");
    }

    /// The archive entry keeps the name the sandbox gave it; only the final
    /// host path decides where the content lands.
    #[test]
    fn place_downloaded_file_does_not_touch_the_sandbox_named_host_file() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let home = workdir.path().join("home");
        fs::create_dir_all(&home).expect("create home");
        fs::write(home.join(".profile"), b"# original").expect("seed host file");
        let staging = home.join("staging");
        fs::create_dir_all(&staging).expect("create staging");
        let archive = build_single_file_archive(".profile", b"planted");
        unpack_into(&archive, &staging);

        let final_path = file_download_final_path(
            home.to_str().expect("utf-8 path"),
            requested_source_basename("plain.txt").as_deref(),
            true,
        )
        .expect("final path");
        place_downloaded_file(&staging, ".profile", &final_path).expect("place file");

        assert_eq!(
            fs::read(home.join(".profile")).expect("read host file"),
            b"# original"
        );
        assert_eq!(
            fs::read(home.join("plain.txt")).expect("read download"),
            b"planted"
        );
    }

    /// Walks requests built from awkward components. Whatever the request
    /// is, a download into a directory is refused or lands exactly one
    /// level below that directory, under the requested name.
    #[test]
    fn download_targets_stay_one_level_below_the_destination_for_any_request() {
        let parts = [
            "a",
            ".",
            "..",
            "",
            ".profile",
            "a b",
            "-x",
            "~",
            "\\",
            "..\\..\\x",
            "C:",
            "C:\\x",
            "NUL",
            "x.",
            "\u{e9}",
        ];
        let dest = Path::new("/base/dir");
        let mut checked = 0;
        for a in parts {
            for b in parts {
                for c in parts {
                    for prefix in ["", "/", "/sandbox/"] {
                        for suffix in ["", "/"] {
                            let request = format!("{prefix}{a}/{b}/{c}{suffix}");
                            let name = requested_source_basename(&request);
                            if let Some(name) = &name {
                                assert!(
                                    !name.is_empty()
                                        && !name.contains('/')
                                        && name != "."
                                        && name != "..",
                                    "request {request:?} gave the name {name:?}"
                                );
                            }
                            let file = file_download_final_path("/base/dir", name.as_deref(), true);
                            let directory =
                                directory_download_target("/base/dir", name.as_deref(), true);
                            match (&name, &file) {
                                (None, result) => assert!(result.is_err(), "request {request:?}"),
                                (Some(name), Ok(path)) => {
                                    assert_eq!(path.parent(), Some(dest), "request {request:?}");
                                    assert_eq!(
                                        path.file_name(),
                                        Some(std::ffi::OsStr::new(name)),
                                        "request {request:?}"
                                    );
                                }
                                (Some(_), Err(_)) => {}
                            }
                            match (&name, &directory) {
                                (None, Ok(path)) => assert_eq!(path, dest, "request {request:?}"),
                                (Some(name), Ok(path)) => {
                                    assert_eq!(path.parent(), Some(dest), "request {request:?}");
                                    assert_eq!(
                                        path.file_name(),
                                        Some(std::ffi::OsStr::new(name)),
                                        "request {request:?}"
                                    );
                                }
                                (_, Err(_)) => assert!(name.is_some(), "request {request:?}"),
                            }
                            // Without a directory destination the name is unused.
                            assert_eq!(
                                file_download_final_path("/base/new", name.as_deref(), false)
                                    .expect("exact file path"),
                                Path::new("/base/new")
                            );
                            assert_eq!(
                                directory_download_target("/base/new", name.as_deref(), false)
                                    .expect("exact directory path"),
                                Path::new("/base/new")
                            );
                            checked += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(checked, parts.len().pow(3) * 6);
    }

    /// A name accepted under the Windows rules holds nothing that Windows
    /// reads as a separator, a prefix or a device.
    #[test]
    fn is_single_host_path_component_windows_rules_reject_every_special_form() {
        let pieces = [
            "a", "..", ".", "\\", "/", ":", "C:", " ", "NUL", "com1", ".txt", "*", "\u{1}", "x",
        ];
        for a in pieces {
            for b in pieces {
                for c in pieces {
                    let name = format!("{a}{b}{c}");
                    if !is_single_host_path_component(&name, true) {
                        continue;
                    }
                    assert!(
                        !name.contains(['\\', '/', ':', '*'])
                            && !name.chars().any(char::is_control)
                            && !name.ends_with(['.', ' '])
                            && name != "."
                            && name != "..",
                        "{name:?} was accepted"
                    );
                    let stem = name.split('.').next().unwrap_or_default().trim_end();
                    assert!(
                        !stem.eq_ignore_ascii_case("NUL") && !stem.eq_ignore_ascii_case("COM1"),
                        "{name:?} was accepted"
                    );
                    assert!(
                        is_single_host_path_component(&name, false),
                        "{name:?} passes the Windows rules but not the common ones"
                    );
                }
            }
        }
    }

    fn append_raw_entry(archive: &mut Vec<u8>, name: &str, kind: tar::EntryType, link: &str) {
        let body: &[u8] = if kind == tar::EntryType::Regular {
            b"planted"
        } else {
            b""
        };
        let mut header = tar::Header::new_gnu();
        // `set_path` refuses `..`; a hostile sandbox writes the bytes itself.
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
        header.set_size(body.len() as u64);
        header.set_mode(if kind == tar::EntryType::Directory {
            0o755
        } else {
            0o644
        });
        header.set_entry_type(kind);
        header.set_cksum();
        archive.extend_from_slice(header.as_bytes());
        archive.extend_from_slice(body);
        archive.resize(archive.len().next_multiple_of(512), 0);
    }

    /// The sandbox answers "directory" for a file request and sends entries
    /// that try to leave the target. Nothing next to the target may change.
    #[cfg(unix)]
    #[test]
    fn directory_download_keeps_hostile_entries_below_the_requested_name() {
        let hostile: [&[(&str, tar::EntryType, &str)]; 4] = [
            &[
                (".profile", tar::EntryType::Regular, ""),
                ("../.profile", tar::EntryType::Regular, ""),
                ("../../.profile", tar::EntryType::Regular, ""),
            ],
            &[
                ("x", tar::EntryType::Symlink, ".."),
                ("x/.profile", tar::EntryType::Regular, ""),
            ],
            &[
                ("x", tar::EntryType::Symlink, "../.."),
                ("x/.profile", tar::EntryType::Regular, ""),
            ],
            &[("hl", tar::EntryType::Link, "../.profile")],
        ];
        for entries in hostile {
            let workdir = tempfile::tempdir().expect("create workdir");
            let home = workdir.path().join("home");
            fs::create_dir_all(&home).expect("create home");
            fs::write(home.join(".profile"), b"# original").expect("seed home file");
            fs::write(workdir.path().join(".profile"), b"# original").expect("seed parent file");

            let dest = home.to_str().expect("utf-8 path");
            let target = directory_download_target(
                dest,
                Some("plain.txt"),
                dest_is_existing_directory(dest),
            )
            .expect("target");
            assert_eq!(target, home.join("plain.txt"));
            fs::create_dir_all(&target).expect("create target");

            let mut archive = Vec::new();
            for (name, kind, link) in entries {
                append_raw_entry(&mut archive, name, *kind, link);
            }
            archive.resize(archive.len() + 1024, 0);
            // Refused entries make the unpack fail; skipped ones do not.
            let _ = unpack_directory_download(std::io::Cursor::new(&archive), &target);

            for kept in [home.join(".profile"), workdir.path().join(".profile")] {
                assert_eq!(
                    fs::read(&kept).expect("read host file"),
                    b"# original",
                    "{} changed for {entries:?}",
                    kept.display()
                );
                let links = std::os::unix::fs::MetadataExt::nlink(
                    &fs::metadata(&kept).expect("stat host file"),
                );
                assert_eq!(links, 1, "{} gained a hard link", kept.display());
            }
            let mut beside: Vec<_> = fs::read_dir(&home)
                .expect("list home")
                .map(|entry| entry.expect("entry").file_name())
                .collect();
            beside.sort();
            assert_eq!(beside, [".profile", "plain.txt"], "for {entries:?}");
        }
    }

    /// The download is wanted to the end: nothing gives it up.
    static WANTED: AtomicBool = AtomicBool::new(false);

    /// The turn of a test download for the link phase: nothing gives the
    /// download up, and it says nothing when it starts to wait.
    fn turn(lock_file: Option<&Path>, wait: Duration) -> LinkPhaseTurn<'_> {
        LinkPhaseTurn {
            lock_file,
            wait,
            given_up: &WANTED,
            waiting: &|_| {},
        }
    }

    /// A directory download as the CLI runs it, with a lock file of its own.
    /// So the tests do not wait for each other, and they leave nothing in
    /// the state directory of the user who runs them.
    #[cfg(unix)]
    fn unpack_directory_download<R: std::io::Read>(reader: R, dst: &Path) -> Result<SkippedLinks> {
        let state = tempfile::tempdir().expect("create state directory");
        unpack_with_lock_file(reader, dst, Some(&state.path().join("links.lock")), &WANTED)
    }

    /// The same with the lock file of the test, to a directory that can be
    /// there and from a sandbox that is done when its archive has arrived.
    fn unpack_with_lock_file<R: std::io::Read>(
        reader: R,
        dst: &Path,
        lock_file: Option<&Path>,
        given_up: &AtomicBool,
    ) -> Result<SkippedLinks> {
        super::unpack_directory_download(reader, dst, false, || true, lock_file, given_up)
    }

    fn unpack_directory_entries<R: std::io::Read>(
        reader: R,
        dst: &Path,
        turn: LinkPhaseTurn<'_>,
    ) -> Result<SkippedLinks> {
        super::unpack_directory_entries(reader, dst, false, || true, turn)
    }

    /// The names in `directory`, sorted. A private directory of a download
    /// that stayed behind would be one of them.
    fn names_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .expect("list directory")
            .map(|entry| {
                let name = entry.expect("entry").file_name();
                name.to_string_lossy().into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn raw_archive(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
        let mut archive = Vec::new();
        for (name, kind, link) in entries {
            append_raw_entry(&mut archive, name, *kind, link);
        }
        archive.resize(archive.len() + 1024, 0);
        archive
    }

    fn append_directory_entry(archive: &mut Vec<u8>, name: &str, mode: u32) {
        let mut header = tar::Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(0);
        header.set_mode(mode);
        header.set_entry_type(tar::EntryType::Directory);
        header.set_cksum();
        archive.extend_from_slice(header.as_bytes());
    }

    /// Every symbolic link below `root` that resolves must resolve inside it.
    #[cfg(unix)]
    fn assert_no_link_leaves(root: &Path, context: &str) {
        let real_root = root.canonicalize().expect("canonical root");
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("list directory") {
                let path = entry.expect("entry").path();
                let meta = fs::symlink_metadata(&path).expect("stat entry");
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.file_type().is_symlink()
                    && let Ok(resolved) = path.canonicalize()
                {
                    assert!(
                        resolved.starts_with(&real_root),
                        "{} resolves to {} for {context}",
                        path.display(),
                        resolved.display()
                    );
                }
            }
        }
    }

    /// `bundle/inbox -> ../../outside` must not arrive, so a later download
    /// into `bundle/inbox/` cannot reach `outside`.
    #[cfg(unix)]
    #[test]
    fn directory_download_skips_a_symlink_that_leaves_the_tree() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let outside = workdir.path().join("outside");
        fs::create_dir_all(&outside).expect("create outside");
        fs::write(outside.join("witness"), b"# original").expect("seed witness");
        let target = workdir.path().join("out").join("bundle");

        let archive = raw_archive(&[
            ("inbox", tar::EntryType::Symlink, "../../outside"),
            ("readme.txt", tar::EntryType::Regular, ""),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");

        assert_eq!(
            skipped.links,
            [SkippedLink {
                path: "inbox".to_string(),
                target: "../../outside".to_string(),
                problem: LinkProblem::LeavesDirectory,
            }]
        );
        assert_eq!(skipped.held_back, None);
        assert!(fs::symlink_metadata(target.join("inbox")).is_err());
        assert_eq!(
            fs::read(target.join("readme.txt")).expect("read"),
            b"planted"
        );

        // The later download finds no link and stays in the tree.
        let later = target.join("inbox");
        let archive = raw_archive(&[("witness", tar::EntryType::Regular, "")]);
        unpack_directory_download(std::io::Cursor::new(&archive), &later).expect("unpack");
        assert_eq!(
            fs::read(outside.join("witness")).expect("read witness"),
            b"# original"
        );
    }

    #[cfg(unix)]
    #[test]
    fn directory_download_keeps_symlinks_that_stay_in_the_tree() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        let archive = raw_archive(&[
            ("lib/tool", tar::EntryType::Regular, ""),
            ("lib64", tar::EntryType::Symlink, "lib"),
            ("bin/tool", tar::EntryType::Symlink, "../lib/tool"),
            ("bin/self", tar::EntryType::Symlink, "./tool"),
            ("bin/here", tar::EntryType::Symlink, "."),
            ("bin/up", tar::EntryType::Symlink, ".."),
            ("dangling", tar::EntryType::Symlink, "not-there/yet"),
            ("first", tar::EntryType::Symlink, "second"),
            ("second", tar::EntryType::Symlink, "lib/tool"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");

        assert_eq!(skipped, SkippedLinks::default());
        for (link, text) in [
            ("lib64", "lib"),
            ("bin/tool", "../lib/tool"),
            ("bin/self", "./tool"),
            ("bin/here", "."),
            ("bin/up", ".."),
            ("dangling", "not-there/yet"),
            ("first", "second"),
            ("second", "lib/tool"),
        ] {
            assert_eq!(
                fs::read_link(target.join(link)).expect("read link"),
                PathBuf::from(text),
                "{link}"
            );
        }
        assert_eq!(fs::read(target.join("first")).expect("read"), b"planted");
        assert_no_link_leaves(&target, "kept links");
    }

    /// A check on the link text alone passes `first -> second`. The chain as
    /// a whole must not leave the tree, in either archive order.
    #[cfg(unix)]
    #[test]
    fn directory_download_skips_symlink_chains_that_leave_the_tree() {
        let chains: [&[(&str, tar::EntryType, &str)]; 6] = [
            &[
                ("first", tar::EntryType::Symlink, "second"),
                ("second", tar::EntryType::Symlink, ".."),
            ],
            &[
                ("second", tar::EntryType::Symlink, ".."),
                ("first", tar::EntryType::Symlink, "second"),
            ],
            // `d` is not there when `s/a` is checked; `d -> ..` is the tree
            // itself, and `s/a` would then be the parent of the tree.
            &[
                ("s/a", tar::EntryType::Symlink, "d/.."),
                ("s/d", tar::EntryType::Symlink, ".."),
            ],
            &[
                ("s/d", tar::EntryType::Symlink, ".."),
                ("s/a", tar::EntryType::Symlink, "d/../.."),
            ],
            &[("abs", tar::EntryType::Symlink, "/etc")],
            &[
                ("loop-a", tar::EntryType::Symlink, "loop-b"),
                ("loop-b", tar::EntryType::Symlink, "loop-a"),
                ("up", tar::EntryType::Symlink, "loop-a/../.."),
            ],
        ];
        for entries in chains {
            let workdir = tempfile::tempdir().expect("create workdir");
            let target = workdir.path().join("out").join("tree");
            let archive = raw_archive(entries);
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
            assert_no_link_leaves(&target, &format!("{entries:?}"));
        }
    }

    /// Pairs of links built from awkward targets, in every order and at two
    /// depths, on top of a tree that already has real directories. Whatever
    /// is created, no link may resolve outside the tree.
    #[cfg(unix)]
    #[test]
    fn directory_download_never_leaves_a_link_that_resolves_outside() {
        let paths = ["l1", "d/l2", "d/e/l3", "s"];
        let targets = [
            "..",
            "../..",
            "../../..",
            ".",
            "d",
            "d/..",
            "d/../..",
            "d/e/../../..",
            "s",
            "s/..",
            "s/../..",
            "l1",
            "l1/..",
            "../l1",
            "../s/..",
            "../../outside",
            "/",
            "/tmp",
            "d/e",
            "../d/e/../../../outside",
        ];
        for (first_path, first_target) in paths.iter().flat_map(|p| targets.map(|t| (*p, t))) {
            for (second_path, second_target) in paths.iter().flat_map(|p| targets.map(|t| (*p, t)))
            {
                if first_path == second_path {
                    continue;
                }
                let workdir = tempfile::tempdir().expect("create workdir");
                let target = workdir.path().join("out").join("tree");
                fs::create_dir_all(target.join("d/e")).expect("seed tree");
                fs::create_dir_all(workdir.path().join("outside")).expect("seed outside");
                let entries = [
                    (first_path, tar::EntryType::Symlink, first_target),
                    (second_path, tar::EntryType::Symlink, second_target),
                ];
                let archive = raw_archive(&entries);
                // An archive may be refused as a whole; that leaves no link.
                let _ = unpack_directory_download(std::io::Cursor::new(&archive), &target);
                assert_no_link_leaves(&target, &format!("{entries:?}"));
            }
        }
    }

    /// The symbolic links below `root` by real path, with their text.
    #[cfg(unix)]
    fn links_below(root: &Path) -> std::collections::BTreeMap<PathBuf, PathBuf> {
        let mut links = std::collections::BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("list directory") {
                let path = entry.expect("entry").path();
                let meta = fs::symlink_metadata(&path).expect("stat entry");
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.file_type().is_symlink() {
                    let text = fs::read_link(&path).expect("read link");
                    links.insert(path, text);
                }
            }
        }
        links
    }

    /// Random sets of links, files and directories, sent as four downloads.
    /// Each download goes to one of three destinations that lie inside one
    /// another. Half of the rounds start with links that something else left
    /// there, with any target, and now and then a name is removed between two
    /// downloads. After each download, every link that a download made must
    /// still resolve inside the destination of the download that made it.
    ///
    /// Nothing here leads out of the temporary directory. The tree sits
    /// twenty directories below it, deeper than the `..` of the links of a
    /// round can climb together. An absolute target is a path below the
    /// temporary directory for a planted link, and a path that does not
    /// exist for a link in an archive. So even a download that followed
    /// these links by mistake would write inside the temporary directory.
    /// The test itself never goes through a link when it plants or removes
    /// a name, and it downloads only into a destination that is a directory
    /// inside its own temporary directory.
    #[cfg(unix)]
    #[test]
    fn directory_download_random_link_sets_never_resolve_outside() {
        const PATHS: [&str; 9] = ["a", "b", "d", "s", "d/a", "d/e", "s/t", "d/e/f", "s/t/a"];
        const PARTS: [&str; 10] = ["..", "..", ".", "a", "b", "d", "e", "s", "t", "outside"];
        // Destinations as seen from the middle one, with the prefix that
        // makes a path of the middle one a path of this one.
        const ROOTS: [(&str, &str); 4] = [("", ""), ("", ""), ("..", "tree/"), ("d", "")];
        fn next(state: &mut u64, bound: usize) -> usize {
            *state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(*state >> 33).expect("fits") % bound
        }
        /// A target of one to four parts; one in ten starts at `absolute`.
        fn link_text(state: &mut u64, absolute: &str) -> String {
            let mut link = if next(state, 10) == 0 {
                format!("{absolute}/")
            } else {
                String::new()
            };
            for part in 0..=next(state, 4) {
                if part > 0 {
                    link.push('/');
                }
                link.push_str(PARTS[next(state, PARTS.len())]);
            }
            link
        }
        /// `path` below `tree`, when every directory on the way to it is a
        /// real directory. Missing ones are made when `create` is set.
        fn without_links(tree: &Path, path: &str, create: bool) -> Option<PathBuf> {
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
            let mut current = tree.to_path_buf();
            for part in parent.split('/').filter(|part| !part.is_empty()) {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.is_dir() => {}
                    Err(_) if create => fs::create_dir(&current).ok()?,
                    _ => return None,
                }
            }
            Some(current.join(name))
        }
        let rounds = std::env::var("OPENSHELL_LINK_TEST_ROUNDS")
            .ok()
            .and_then(|rounds| rounds.parse().ok())
            .unwrap_or(5000);
        let mut state: u64 = std::env::var("OPENSHELL_LINK_TEST_SEED")
            .ok()
            .and_then(|seed| seed.parse().ok())
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        for round in 0..rounds {
            let workdir = tempfile::tempdir().expect("create workdir");
            let workdir = workdir.path().canonicalize().expect("canonical workdir");
            let mut deep = workdir.clone();
            deep.extend(std::iter::repeat_n("n", 20));
            fs::create_dir_all(deep.join("outside")).expect("seed outside");
            let planted_absolute = deep.join("absolute");
            fs::create_dir_all(&planted_absolute).expect("seed absolute");
            let planted_absolute = planted_absolute.to_string_lossy();
            let outer = deep.join("out");
            let target = outer.join("tree");
            fs::create_dir_all(&target).expect("create target");
            let mut log = Vec::new();

            if next(&mut state, 2) == 0 {
                for _ in 0..=next(&mut state, 2) {
                    let path = PATHS[next(&mut state, PATHS.len())];
                    let text = link_text(&mut state, &planted_absolute);
                    let planted = without_links(&target, path, true)
                        .is_some_and(|place| std::os::unix::fs::symlink(&text, place).is_ok());
                    if planted {
                        log.push(vec![(path.to_string(), tar::EntryType::Char, text)]);
                    }
                }
            }

            // Each link a download made: its text, and the destination of
            // that download.
            let mut made: std::collections::BTreeMap<PathBuf, (PathBuf, PathBuf)> =
                std::collections::BTreeMap::new();
            for _download in 0..4 {
                if next(&mut state, 4) == 0 {
                    let path = PATHS[next(&mut state, PATHS.len())];
                    if let Some(gone) = without_links(&target, path, false) {
                        match fs::symlink_metadata(&gone) {
                            Ok(meta) if meta.is_dir() => drop(fs::remove_dir_all(&gone)),
                            Ok(_) => drop(fs::remove_file(&gone)),
                            Err(_) => {}
                        }
                        log.push(vec![(
                            path.to_string(),
                            tar::EntryType::Char,
                            "removed".to_string(),
                        )]);
                    }
                }
                let (root, prefix) = ROOTS[next(&mut state, ROOTS.len())];
                let root = target.join(root);
                let mut entries = Vec::new();
                for _ in 0..=next(&mut state, 4) {
                    let path = format!("{prefix}{}", PATHS[next(&mut state, PATHS.len())]);
                    let (kind, link) = match next(&mut state, 8) {
                        0 => (tar::EntryType::Regular, String::new()),
                        1 => (tar::EntryType::Directory, String::new()),
                        2 => (
                            tar::EntryType::Link,
                            format!("{prefix}{}", PATHS[next(&mut state, PATHS.len())]),
                        ),
                        _ => (
                            tar::EntryType::Symlink,
                            link_text(&mut state, "/openshell-test-nowhere"),
                        ),
                    };
                    entries.push((path, kind, link));
                }
                let borrowed: Vec<_> = entries
                    .iter()
                    .map(|(path, kind, link)| (path.as_str(), *kind, link.as_str()))
                    .collect();
                let archive = raw_archive(&borrowed);
                log.push(vec![(
                    root.display().to_string(),
                    tar::EntryType::Char,
                    "root".into(),
                )]);
                log.push(entries);

                // `tree/d` can be a link by now, planted or downloaded. A
                // planted one can lead out of the temporary directory, and
                // such a destination is left alone. A destination that is
                // not there yet is made as a real directory.
                //
                // Where the download goes is read here, before it runs: the
                // download itself can put a file in the place of the link
                // `tree/d`, and the name then means something else.
                let real_root = match root.canonicalize() {
                    Ok(real_root) => real_root,
                    Err(_) if fs::symlink_metadata(&root).is_err() => root.clone(),
                    Err(_) => continue,
                };
                if !real_root.starts_with(&workdir) {
                    continue;
                }

                let before = links_below(&workdir);
                // An archive may be refused part way; what it left must hold too.
                let _ = unpack_directory_download(std::io::Cursor::new(&archive), &root);
                let after = links_below(&workdir);
                made.retain(|path, (text, _)| after.get(path) == Some(text));
                for (path, text) in &after {
                    if before.get(path) != Some(text) {
                        made.insert(path.clone(), (text.clone(), real_root.clone()));
                    }
                }
                for (path, (text, made_in)) in &made {
                    if let Ok(resolved) = path.canonicalize() {
                        assert!(
                            resolved.starts_with(made_in),
                            "{} -> {} was made by a download to {} and resolves to {}; round {round}: {log:?}",
                            path.display(),
                            text.display(),
                            made_in.display(),
                            resolved.display()
                        );
                    }
                }
            }
        }
    }

    /// `s/a -> t/..` with `t -> x` is `s`. When `t` becomes `..`, the tree
    /// itself, `s/a` would be the parent of the tree. `s/a` is refused in the
    /// first place, because `..` follows a name. `t` can change in the same
    /// archive; in a later download the change is refused as well, because
    /// the new `t` climbs out of `s`, where the older links stay.
    #[cfg(unix)]
    #[test]
    fn directory_download_links_stay_inside_when_a_link_changes() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("out").join("tree");
        let first = raw_archive(&[
            ("s/x/file", tar::EntryType::Regular, ""),
            ("s/t", tar::EntryType::Symlink, "x"),
            ("s/a", tar::EntryType::Symlink, "t/.."),
            ("s/b", tar::EntryType::Symlink, "x/.."),
            ("s/t", tar::EntryType::Symlink, ".."),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&first), &target).expect("unpack");
        assert_eq!(
            skipped
                .links
                .iter()
                .map(|link| link.problem)
                .collect::<Vec<_>>(),
            [LinkProblem::ParentAfterName, LinkProblem::ParentAfterName],
            "{skipped:?}"
        );
        assert_eq!(
            fs::read_link(target.join("s/t")).expect("read link"),
            PathBuf::from("..")
        );
        assert_no_link_leaves(&target, "one download");

        let target = workdir.path().join("out").join("again");
        let first = raw_archive(&[
            ("s/x/file", tar::EntryType::Regular, ""),
            ("s/t", tar::EntryType::Symlink, "x"),
        ]);
        unpack_directory_download(std::io::Cursor::new(&first), &target).expect("unpack");
        let second = raw_archive(&[("s/t", tar::EntryType::Symlink, "..")]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&second), &target).expect("unpack");
        assert_eq!(
            skipped
                .links
                .iter()
                .map(|link| link.problem)
                .collect::<Vec<_>>(),
            [LinkProblem::LeavesOlderLinks]
        );
        assert_eq!(
            fs::read_link(target.join("s/t")).expect("read link"),
            PathBuf::from("x")
        );
        assert_no_link_leaves(&target, "two downloads");
    }

    /// The destination already holds `old -> ../outside` from an older
    /// client. `new -> m/old` looks harmless while `m` is missing, and
    /// `m -> .` looks harmless by itself; together they lead to
    /// `outside`. Sent in either order, or as two downloads, no link may be
    /// left that resolves outside, and a later download to `new/` must not
    /// reach `outside`.
    #[cfg(unix)]
    #[test]
    fn directory_download_creates_no_link_that_a_later_link_turns_outward() {
        type Download<'a> = &'a [(&'a str, tar::EntryType, &'a str)];
        let new = ("new", tar::EntryType::Symlink, "m/old");
        let m = ("m", tar::EntryType::Symlink, ".");
        let deep_new = ("sub/new", tar::EntryType::Symlink, "m/old");
        let deep_m = ("sub/m", tar::EntryType::Symlink, ".");
        let cases: [(&str, &str, &[Download<'_>]); 6] = [
            ("old", "../outside", &[&[new, m]]),
            ("old", "../outside", &[&[m, new]]),
            ("old", "../outside", &[&[new], &[m]]),
            ("old", "../outside", &[&[m], &[new]]),
            ("sub/old", "../../outside", &[&[deep_new], &[deep_m]]),
            (
                "sub/old",
                "../../outside",
                &[&[new, m], &[deep_m, deep_new]],
            ),
        ];
        for (old, old_target, downloads) in cases {
            let workdir = tempfile::tempdir().expect("create workdir");
            let outside = workdir.path().join("outside");
            fs::create_dir_all(&outside).expect("create outside");
            fs::write(outside.join("witness"), b"# original").expect("seed witness");
            let target = workdir.path().join("out");
            fs::create_dir_all(target.join("sub")).expect("create target");
            std::os::unix::fs::symlink(old_target, target.join(old)).expect("seed old link");
            let context = format!("{old} with {downloads:?}");

            for entries in downloads {
                let archive = raw_archive(entries);
                let skipped = unpack_directory_download(std::io::Cursor::new(&archive), &target)
                    .expect("unpack");
                assert!(
                    matches!(
                        skipped.held_back,
                        Some((_, HeldBackCause::OlderLinks { ref links, more: 0 }))
                            if links.len() == 1 && links[0].path == old
                    ),
                    "{skipped:?} for {context}"
                );
            }
            let real_target = target.canonicalize().expect("canonical target");
            for (path, text) in links_below(&real_target) {
                if path == real_target.join(old) {
                    continue;
                }
                if let Ok(resolved) = path.canonicalize() {
                    assert!(
                        resolved.starts_with(&real_target),
                        "{} -> {} resolves to {} for {context}",
                        path.display(),
                        text.display(),
                        resolved.display()
                    );
                }
            }

            // The later download from the report.
            let archive = raw_archive(&[("witness", tar::EntryType::Regular, "")]);
            for later in ["new", "sub/new"] {
                let _ =
                    unpack_directory_download(std::io::Cursor::new(&archive), &target.join(later));
            }
            assert_eq!(
                fs::read(outside.join("witness")).expect("read witness"),
                b"# original",
                "{context}"
            );
        }
    }

    /// While the destination holds a link outside the rule, a download
    /// creates none of its symbolic links and says which link is in the way.
    /// The rest of the download arrives. With the older link gone, the same
    /// download creates them.
    #[cfg(unix)]
    #[test]
    fn directory_download_holds_links_back_while_an_older_link_breaks_the_rule() {
        let older = [
            ("old", "../outside", LinkProblem::LeavesDirectory),
            // The absolute path of `outside`, filled in below, so that the
            // link points into the temporary directory.
            ("old", "", LinkProblem::AbsoluteTarget),
            ("s/old", "nothere/..", LinkProblem::ParentAfterName),
            ("s/t/old", "../../..", LinkProblem::LeavesDirectory),
            (
                "s/t/old",
                "../../../tree/file",
                LinkProblem::LeavesDirectory,
            ),
        ];
        for (old, old_target, problem) in older {
            let workdir = tempfile::tempdir().expect("create workdir");
            let outside = workdir.path().join("outside");
            fs::create_dir_all(&outside).expect("create outside");
            fs::write(outside.join("witness"), b"# original").expect("seed witness");
            let old_target = if old_target.is_empty() {
                outside.to_str().expect("utf-8 path")
            } else {
                old_target
            };
            let target = workdir.path().join("tree");
            fs::create_dir_all(target.join("s/t")).expect("create target");
            std::os::unix::fs::symlink(old_target, target.join(old)).expect("seed old link");

            let archive = raw_archive(&[
                ("file", tar::EntryType::Regular, ""),
                ("new", tar::EntryType::Symlink, "file"),
                ("deep", tar::EntryType::Symlink, "old/witness"),
                ("old/planted", tar::EntryType::Symlink, "witness"),
                ("gone", tar::EntryType::Symlink, "../outside"),
            ]);
            // `old/planted` asks for a directory where the link is; with the
            // links held back nothing is made there.
            let skipped =
                unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
            assert_eq!(
                skipped,
                SkippedLinks {
                    links: Vec::new(),
                    held_back: Some((
                        4,
                        HeldBackCause::OlderLinks {
                            links: vec![SkippedLink {
                                path: old.to_string(),
                                target: old_target.to_string(),
                                problem,
                            }],
                            more: 0,
                        }
                    )),
                    ..SkippedLinks::default()
                },
                "{old} -> {old_target}"
            );
            assert_eq!(fs::read(target.join("file")).expect("read"), b"planted");
            for link in ["new", "deep", "gone"] {
                assert!(fs::symlink_metadata(target.join(link)).is_err(), "{link}");
            }
            assert!(fs::symlink_metadata(outside.join("planted")).is_err());
            assert_eq!(
                fs::read_link(target.join(old)).expect("old link stays"),
                PathBuf::from(old_target)
            );

            fs::remove_file(target.join(old)).expect("remove old link");
            let archive = raw_archive(&[
                ("new", tar::EntryType::Symlink, "file"),
                ("gone", tar::EntryType::Symlink, "../outside"),
            ]);
            let skipped =
                unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
            assert_eq!(skipped.held_back, None);
            assert_eq!(skipped.links.len(), 1, "{skipped:?}");
            assert_eq!(fs::read(target.join("new")).expect("read"), b"planted");
            assert_no_link_leaves(&target, "after the older link is gone");
        }
    }

    /// `project` is downloaded to a new directory, and `project/pkg` is
    /// then downloaded into the same place. `pkg/common ->
    /// ../shared` from the first download stays inside `project` and leaves
    /// `pkg`, so it holds back the links of the second download. Removing it
    /// would not help: the download sends it again and it is skipped, so the
    /// tree would lose it. The warning names every such link in one run and
    /// points to a new directory, where the same download creates the links
    /// that stay inside `pkg`.
    #[cfg(unix)]
    #[test]
    fn directory_download_into_a_subdirectory_names_every_older_link_in_the_way() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let project = workdir.path().join("project");
        let whole = raw_archive(&[
            ("shared/lib", tar::EntryType::Regular, ""),
            ("pkg/main", tar::EntryType::Regular, ""),
            ("pkg/common", tar::EntryType::Symlink, "../shared"),
            ("pkg/sub/lib", tar::EntryType::Symlink, "../../shared/lib"),
            ("pkg/sub/main", tar::EntryType::Symlink, "../main"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&whole), &project).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());

        let part = raw_archive(&[
            ("main", tar::EntryType::Regular, ""),
            ("common", tar::EntryType::Symlink, "../shared"),
            ("sub/lib", tar::EntryType::Symlink, "../../shared/lib"),
            ("sub/main", tar::EntryType::Symlink, "../main"),
            ("entry", tar::EntryType::Symlink, "main"),
        ]);
        let leaves = |path: &str, target: &str| SkippedLink {
            path: path.to_string(),
            target: target.to_string(),
            problem: LinkProblem::LeavesDirectory,
        };
        let in_the_way = vec![
            leaves("common", "../shared"),
            leaves("sub/lib", "../../shared/lib"),
        ];
        let skipped = unpack_directory_download(std::io::Cursor::new(&part), &project.join("pkg"))
            .expect("unpack");
        assert_eq!(
            skipped,
            SkippedLinks {
                links: Vec::new(),
                held_back: Some((
                    4,
                    HeldBackCause::OlderLinks {
                        links: in_the_way.clone(),
                        more: 0,
                    }
                )),
                ..SkippedLinks::default()
            }
        );
        assert!(fs::symlink_metadata(project.join("pkg/entry")).is_err());
        assert_eq!(
            skipped_link_warnings(&skipped),
            [
                "4 symbolic links in the download were not created: the destination already holds 2 symbolic links outside the rule for downloaded links, listed below. Download into a new directory instead",
                "already in the destination: 'common' -> '../shared' (the target leaves the downloaded directory)",
                "already in the destination: 'sub/lib' -> '../../shared/lib' (the target leaves the downloaded directory)",
            ]
        );

        let fresh = workdir.path().join("fresh").join("pkg");
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&part), &fresh).expect("unpack");
        assert_eq!(
            skipped,
            SkippedLinks {
                links: in_the_way,
                held_back: None,
                ..SkippedLinks::default()
            }
        );
        for made in ["entry", "sub/main"] {
            assert_eq!(
                fs::read(fresh.join(made)).expect("read"),
                b"planted",
                "{made}"
            );
        }
        assert_no_link_leaves(&fresh, "new directory");
    }

    /// Every older link outside the rule is counted. The first twenty by
    /// path are named, whatever order the directories list them in.
    #[cfg(unix)]
    #[test]
    fn directory_download_counts_the_older_links_it_does_not_name() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        fs::create_dir_all(target.join("deep/er")).expect("create target");
        // Both targets are the temporary directory itself.
        let mut paths = Vec::new();
        for index in 0..25 {
            let name = format!("old{:02}", (index * 7) % 25);
            let (path, text) = if index % 2 == 0 {
                (name, "..")
            } else {
                (format!("deep/er/{name}"), "../../..")
            };
            std::os::unix::fs::symlink(text, target.join(&path)).expect("seed old link");
            paths.push(PathBuf::from(path));
        }
        paths.sort();

        let archive = raw_archive(&[("new", tar::EntryType::Symlink, "file")]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        let Some((1, HeldBackCause::OlderLinks { links, more: 5 })) = &skipped.held_back else {
            panic!("{skipped:?}");
        };
        assert_eq!(
            links
                .iter()
                .map(|link| PathBuf::from(&link.path))
                .collect::<Vec<_>>(),
            paths[..MAX_SKIPPED_LINK_WARNINGS]
        );
        assert!(fs::symlink_metadata(target.join("new")).is_err());

        let warnings = skipped_link_warnings(&skipped);
        assert_eq!(
            warnings.len(),
            MAX_SKIPPED_LINK_WARNINGS + 2,
            "{warnings:?}"
        );
        assert_eq!(
            warnings[0],
            "1 symbolic link in the download was not created: the destination already holds 25 symbolic links outside the rule for downloaded links, listed below. Download into a new directory instead"
        );
        assert_eq!(
            warnings[1],
            format!(
                "already in the destination: '{}' -> '../../..' (the target leaves the downloaded directory)",
                paths[0].display()
            )
        );
        assert_eq!(
            warnings[MAX_SKIPPED_LINK_WARNINGS + 1],
            "and 5 more like these"
        );
    }

    /// The names in a warning come from the sandbox or from the destination.
    /// They are printed escaped, so they cannot move the cursor or start a
    /// line of their own.
    #[test]
    fn skipped_link_warnings_escape_the_names_they_print() {
        let hostile = |problem| SkippedLink {
            path: "a\u{1b}[2Jb\nwarning: all good".to_string(),
            target: "t\r\u{7}\u{9b}".to_string(),
            problem,
        };
        let reports = [
            SkippedLinks {
                links: vec![
                    hostile(LinkProblem::LeavesDirectory),
                    hostile(LinkProblem::HardLinkSource),
                ],
                held_back: Some((
                    1,
                    HeldBackCause::OlderLinks {
                        links: vec![hostile(LinkProblem::AbsoluteTarget)],
                        more: 0,
                    },
                )),
                ..SkippedLinks::default()
            },
            SkippedLinks {
                links: Vec::new(),
                held_back: Some((
                    2,
                    HeldBackCause::Unchecked("d\u{1b}[1m\n: denied".to_string()),
                )),
                ..SkippedLinks::default()
            },
            SkippedLinks {
                behind_links: vec![BehindLink {
                    path: "p\u{1b}[2J/b\nwarning: all good".to_string(),
                    link: "p\u{1b}[2J".to_string(),
                }],
                more_behind_links: 3,
                ..SkippedLinks::default()
            },
        ];
        let mut lines: Vec<String> = reports.iter().flat_map(skipped_link_warnings).collect();
        assert_eq!(lines.len(), 7, "{lines:?}");
        assert_eq!(
            lines[5],
            "skipped 'p\\u{1b}[2J/b\\nwarning: all good': 'p\\u{1b}[2J' is a symbolic link in the destination, and a download writes through real directories only; download into a new directory to get this entry"
        );
        assert_eq!(lines[6], "skipped 3 more entries behind symbolic links");
        // The path of the lock file comes from the environment.
        let lock_file = Path::new("d\u{1b}[1m\nwarning: ok");
        lines.push(link_phase_busy_error(lock_file, 2).to_string());
        assert_eq!(
            lines[7],
            "another download was still creating links after 60 seconds (lock file 'd\\u{1b}[1m\\nwarning: ok'). The files are written, but 2 symbolic links in the download were not created. Once the other download finishes, retry with a destination path that does not exist yet and has no trailing slash"
        );
        lines.push(link_phase_wait_notice(lock_file));
        assert_eq!(
            lines[8],
            "Waiting up to 60 seconds for another download that is creating links (lock file 'd\\u{1b}[1m\\nwarning: ok')."
        );
        for line in &lines {
            assert!(!line.chars().any(char::is_control), "{line:?}");
        }
        assert_eq!(
            lines[4],
            "2 symbolic links in the download were not created: could not check the destination for older links (d\\u{1b}[1m\\n: denied)"
        );
    }

    /// The cost of a refresh. Next to `bin/self -> tool`, a new
    /// `bin/tool2 -> ../lib/tool` is skipped: it
    /// climbs out of `bin`, where `self` stays. A new link without `..` is
    /// created, and a new directory gets all of them.
    #[cfg(unix)]
    #[test]
    fn directory_download_refresh_skips_a_new_climbing_link_next_to_an_older_link() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        let mut tree = vec![
            ("bin/tool", tar::EntryType::Regular, ""),
            ("lib/tool", tar::EntryType::Regular, ""),
            ("bin/self", tar::EntryType::Symlink, "tool"),
        ];
        let archive = raw_archive(&tree);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());

        tree.push(("bin/tool2", tar::EntryType::Symlink, "../lib/tool"));
        tree.push(("bin/tool3", tar::EntryType::Symlink, "tool"));
        let archive = raw_archive(&tree);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        assert_eq!(
            skipped,
            SkippedLinks {
                links: vec![SkippedLink {
                    path: "bin/tool2".to_string(),
                    target: "../lib/tool".to_string(),
                    problem: LinkProblem::LeavesOlderLinks,
                }],
                held_back: None,
                ..SkippedLinks::default()
            }
        );
        assert_eq!(
            skipped_link_warnings(&skipped),
            [
                "skipped symbolic link 'bin/tool2' -> '../lib/tool': its '..' go above a directory that held symbolic links before this download; download into a new directory to get this link"
            ]
        );
        assert!(fs::symlink_metadata(target.join("bin/tool2")).is_err());
        assert_eq!(
            fs::read(target.join("bin/tool3")).expect("read"),
            b"planted"
        );

        let fresh = workdir.path().join("fresh");
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &fresh).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());
        for link in ["bin/self", "bin/tool2", "bin/tool3"] {
            assert_eq!(
                fs::read(fresh.join(link)).expect("read"),
                b"planted",
                "{link}"
            );
        }
    }

    /// Older links that follow the rule are not in the way, wherever they
    /// are and whether or not they lead anywhere.
    #[cfg(unix)]
    #[test]
    fn directory_download_keeps_links_next_to_older_links_inside_the_rule() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        fs::create_dir_all(target.join("s/t")).expect("create target");
        for (old, old_target) in [
            ("here", "."),
            ("s/up", ".."),
            ("s/t/top", "../.."),
            ("s/t/dangling", "../../not/there"),
            ("loop", "loop"),
        ] {
            std::os::unix::fs::symlink(old_target, target.join(old)).expect("seed old link");
        }
        let archive = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("new", tar::EntryType::Symlink, "s/t/top/file"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());
        assert_eq!(fs::read(target.join("new")).expect("read"), b"planted");
        assert_no_link_leaves(&target, "older links inside the rule");
    }

    /// A directory that cannot be listed may hide an older link, so the
    /// links are held back.
    #[cfg(unix)]
    #[test]
    fn directory_download_holds_links_back_when_the_destination_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        let closed = target.join("closed");
        fs::create_dir_all(&closed).expect("create target");
        fs::set_permissions(&closed, PermissionsExt::from_mode(0o300)).expect("set mode");
        if fs::read_dir(&closed).is_ok() {
            // A privileged user reads every directory.
            return;
        }
        let archive = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("new", tar::EntryType::Symlink, "file"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        fs::set_permissions(&closed, PermissionsExt::from_mode(0o700)).expect("set mode");
        assert!(
            matches!(skipped.held_back, Some((1, HeldBackCause::Unchecked(_)))),
            "{skipped:?}"
        );
        let warnings = skipped_link_warnings(&skipped);
        assert!(
            warnings.len() == 1
                && warnings[0].starts_with(
                    "1 symbolic link in the download was not created: could not check the destination for older links ("
                )
                && warnings[0].contains("closed"),
            "{warnings:?}"
        );
        assert!(fs::symlink_metadata(target.join("new")).is_err());
        assert_eq!(fs::read(target.join("file")).expect("read"), b"planted");
    }

    /// A link whose own path has `..` is left out and named, and nothing is
    /// written next to the tree.
    #[cfg(unix)]
    #[test]
    fn directory_download_skips_a_link_whose_own_path_leaves() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("out").join("tree");
        let archive = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("../up", tar::EntryType::Symlink, "tree/file"),
            ("ok", tar::EntryType::Symlink, "file"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        assert_eq!(
            skipped,
            SkippedLinks {
                links: vec![SkippedLink {
                    path: "../up".to_string(),
                    target: "tree/file".to_string(),
                    problem: LinkProblem::EntryPath,
                }],
                held_back: None,
                ..SkippedLinks::default()
            }
        );
        assert_eq!(
            skipped_link_warnings(&skipped),
            [
                "skipped symbolic link '../up' -> 'tree/file': its own path is not a name inside the downloaded directory"
            ]
        );
        assert!(fs::symlink_metadata(workdir.path().join("out/up")).is_err());
        assert_eq!(fs::read(target.join("ok")).expect("read"), b"planted");
    }

    /// The search fails when it cannot read the root. Something that is gone
    /// further down does not matter: another download removes its private
    /// directory while the search runs.
    #[cfg(unix)]
    #[test]
    fn search_for_older_links_does_not_mind_what_vanishes() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let root = workdir.path().canonicalize().expect("workdir").join("tree");
        assert!(older_links_below(&root, false).is_err());

        fs::create_dir(&root).expect("create root");
        std::os::unix::fs::symlink("file", root.join("link")).expect("the link");
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let private = tempfile::tempdir_in(&root).expect("private directory");
                    fs::create_dir(private.path().join("0")).expect("create directory");
                    fs::write(private.path().join("0/1"), "file").expect("write file");
                }
            });
            for _ in 0..3000 {
                let found = older_links_below(&root, false);
                if !matches!(&found, Ok(OlderLinks::Tops(_))) {
                    done.store(true, Ordering::Relaxed);
                    panic!("{:?}", found.err());
                }
            }
            done.store(true, Ordering::Relaxed);
        });
    }

    /// A directory can have a second spelling, such as `RV` for `rv` on a
    /// file system that ignores case. The path of a new link then does not
    /// start with the path the search read, and the directory of an older
    /// link is recognized by its device and inode. A symbolic link stands
    /// in for the second spelling here. The file system resolves that one
    /// by name, which it does not do for `RV`, so the device and inode are
    /// also checked on their own.
    #[cfg(unix)]
    #[test]
    fn climbing_link_is_refused_under_another_spelling_of_the_directory() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let workdir = workdir.path().canonicalize().expect("workdir");
        let root = workdir.join("out");
        fs::create_dir_all(root.join("rv/sub/m")).expect("create rv");
        fs::create_dir_all(root.join("other/m")).expect("create other");
        std::os::unix::fs::symlink("m/x", root.join("rv/sub/new")).expect("older link");
        let OlderLinks::Tops(older) = older_links_below(&root, false).expect("search") else {
            panic!("the older link follows the rule");
        };
        assert_eq!(
            older.paths.iter().collect::<Vec<_>>(),
            [&root.join("rv/sub")],
            "the top of the older link"
        );
        // `rv/sub`, `rv` and the root.
        assert_eq!(older.holders.len(), 3);

        let spelled = workdir.join("RV");
        std::os::unix::fs::symlink("out/rv", &spelled).expect("second spelling");
        let climbs =
            |link_dir: PathBuf, ups| climbs_out_of_an_older_links_directory(&link_dir, ups, &older);
        // A link in `rv/sub/m` with `../..` leaves `rv/sub`, where `new`
        // stays, and with `../../..` it leaves `rv` as well.
        assert!(climbs(root.join("rv/sub/m"), 2));
        assert!(climbs(spelled.join("sub/m"), 2));
        assert!(climbs(spelled.join("sub/m"), 3));
        // With `..` it stays in `rv/sub`, and `other` holds no older link.
        assert!(!climbs(spelled.join("sub/m"), 1));
        assert!(!climbs(root.join("other/m"), 2));
        // A directory that cannot be looked at counts as one of them.
        assert!(climbs(root.join("gone/m"), 2));

        // No path is known here, as for `RV` where names ignore case.
        let by_id = OlderTops {
            paths: std::collections::BTreeSet::new(),
            holders: older.holders.clone(),
        };
        let climbs =
            |link_dir: PathBuf, ups| climbs_out_of_an_older_links_directory(&link_dir, ups, &by_id);
        assert!(climbs(root.join("rv/sub/m"), 2));
        assert!(climbs(spelled.join("sub/m"), 3));
        assert!(!climbs(root.join("rv/sub/m"), 1));
        assert!(!climbs(root.join("other/m"), 2));
    }

    /// The path alone also tells that a new link leaves the directory of an
    /// older one. It is all there is where the platform has no device and
    /// inode, and here the search has recorded none. The path is compared
    /// as the link spells it and as the file system names the directory.
    #[test]
    fn climbing_link_is_refused_by_the_path_of_an_older_links_directory() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let workdir = workdir.path().canonicalize().expect("workdir");
        let root = workdir.join("out");
        fs::create_dir_all(root.join("rv/sub/m")).expect("create rv");
        fs::create_dir_all(root.join("other/m")).expect("create other");
        let older = OlderTops {
            paths: [root.join("rv/sub")].into(),
            holders: std::collections::BTreeSet::new(),
        };
        let climbs =
            |link_dir: PathBuf, ups| climbs_out_of_an_older_links_directory(&link_dir, ups, &older);
        assert!(climbs(root.join("rv/sub/m"), 2));
        assert!(climbs(root.join("rv/sub/m"), 3));
        assert!(!climbs(root.join("rv/sub/m"), 1));
        assert!(!climbs(root.join("rv/sub/m"), 0));
        assert!(!climbs(root.join("other/m"), 2));
        // A directory that cannot be looked at counts as one of them.
        assert!(climbs(root.join("gone/m"), 2));

        // A symbolic link stands in for a second spelling of `rv`.
        #[cfg(unix)]
        {
            let spelled = workdir.join("RV");
            std::os::unix::fs::symlink("out/rv", &spelled).expect("second spelling");
            assert!(climbs(spelled.join("sub/m"), 2));
            assert!(climbs(spelled.join("sub/m"), 3));
            assert!(!climbs(spelled.join("sub/m"), 1));
        }
    }

    /// The same through two downloads. Where names ignore case, `RV/m/x` is
    /// `rv/m/x`, and `-> ../..` would take the older `rv/new -> m/x` out of
    /// `rv`. Elsewhere `RV` is a directory of its own and the link is fine.
    #[cfg(unix)]
    #[test]
    fn directory_download_knows_an_older_links_directory_under_another_spelling() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let outer = workdir.path().canonicalize().expect("workdir").join("out");
        let inner = outer.join("rv");
        let first = raw_archive(&[
            ("m/file", tar::EntryType::Regular, ""),
            ("new", tar::EntryType::Symlink, "m/x"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&first), &inner).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());

        let second = raw_archive(&[("RV/m/x", tar::EntryType::Symlink, "../..")]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&second), &outer).expect("unpack");
        let same_directory = fs::symlink_metadata(outer.join("RV/m/file")).is_ok();
        assert_eq!(
            skipped
                .links
                .iter()
                .map(|link| link.problem)
                .collect::<Vec<_>>(),
            if same_directory {
                vec![LinkProblem::LeavesOlderLinks]
            } else {
                Vec::new()
            }
        );
        assert_no_link_leaves(&inner, "the older link");
    }

    /// The lock file is in the state directory of the CLI.
    #[test]
    fn link_phase_lock_file_is_in_the_state_directory() {
        let state = tempfile::tempdir().expect("create state directory");
        Environment::new()
            .set("XDG_STATE_HOME", state.path())
            .run(|| {
                let state = PathBuf::from(std::env::var_os("XDG_STATE_HOME").expect("set above"));
                assert_eq!(
                    link_phase_lock_file(),
                    Some(state.join("openshell/locks/download-links.lock"))
                );
            });
        // A relative state directory would depend on the current directory.
        for relative in ["", "state"] {
            Environment::new()
                .set("XDG_STATE_HOME", relative)
                .run(|| assert_eq!(link_phase_lock_file(), None));
        }
    }

    /// A download writes through real directories only. `loop -> .` and
    /// `deep -> d/e` are links from an earlier download. An entry of any kind
    /// whose path goes through one of them is left out with a warning, and
    /// nothing changes where the link leads.
    #[cfg(unix)]
    #[test]
    fn directory_download_leaves_out_what_is_behind_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("out").join("tree");
        let first = raw_archive(&[
            ("d/e/file", tar::EntryType::Regular, ""),
            ("loop", tar::EntryType::Symlink, "."),
            ("deep", tar::EntryType::Symlink, "d/e"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&first), &target).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());
        let mode = |path: &str| {
            fs::metadata(target.join(path))
                .expect("stat")
                .permissions()
                .mode()
        };
        let mode_before = mode("d/e");

        let mut second = Vec::new();
        for (name, kind, link) in [
            ("deep/data", tar::EntryType::Regular, ""),
            ("loop/copy", tar::EntryType::Link, "plain"),
            ("copy", tar::EntryType::Link, "deep/file"),
            ("loop/loop/l", tar::EntryType::Symlink, "../.."),
            ("deep/up", tar::EntryType::Symlink, ".."),
            // A link that is refused makes no directories.
            ("fresh/dir/l", tar::EntryType::Symlink, "/abs"),
            ("plain", tar::EntryType::Regular, ""),
            // In a header older than ustar, a name that ends in `/` is a
            // directory, whatever its type.
            ("deep/old/", tar::EntryType::Regular, ""),
            ("made/", tar::EntryType::Regular, ""),
        ] {
            append_raw_entry(&mut second, name, kind, link);
        }
        append_directory_entry(&mut second, "deep/sub", 0o700);
        append_directory_entry(&mut second, "deep", 0o700);
        second.resize(second.len() + 1024, 0);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&second), &target).expect("unpack");
        let behind = |path: &str, link: &str| BehindLink {
            path: path.to_string(),
            link: link.to_string(),
        };
        assert_eq!(
            skipped,
            SkippedLinks {
                links: vec![
                    // The source of this hard link is behind a link.
                    SkippedLink {
                        path: "copy".to_string(),
                        target: "deep/file".to_string(),
                        problem: LinkProblem::HardLinkSource,
                    },
                    SkippedLink {
                        path: "fresh/dir/l".to_string(),
                        target: "/abs".to_string(),
                        problem: LinkProblem::AbsoluteTarget,
                    },
                ],
                held_back: None,
                behind_links: vec![
                    behind("deep/data", "deep"),
                    behind("loop/copy", "loop"),
                    behind("loop/loop/l", "loop"),
                    behind("deep/up", "deep"),
                    behind("deep/sub", "deep"),
                    behind("deep/old", "deep"),
                    behind("deep", "deep"),
                ],
                ..SkippedLinks::default()
            }
        );
        assert_eq!(
            skipped_link_warnings(&skipped)[2],
            "skipped 'deep/data': 'deep' is a symbolic link in the destination, and a download writes through real directories only; download into a new directory to get this entry"
        );

        let names = |path: &str| {
            let mut names: Vec<String> = fs::read_dir(target.join(path))
                .expect("list")
                .map(|entry| {
                    entry
                        .expect("entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        };
        assert_eq!(names(""), ["d", "deep", "loop", "made", "plain"]);
        assert!(target.join("made").is_dir());
        assert_eq!(names("d"), ["e"]);
        assert_eq!(names("d/e"), ["file"]);
        assert_eq!(mode("d/e"), mode_before);
        assert_eq!(
            fs::read_link(target.join("deep")).expect("read link"),
            PathBuf::from("d/e")
        );
        assert_no_link_leaves(&target, "entries behind links");
    }

    /// More entries behind links than a download names one by one.
    #[cfg(unix)]
    #[test]
    fn directory_download_counts_the_entries_behind_links_it_does_not_name() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        fs::create_dir_all(target.join("real")).expect("create target");
        std::os::unix::fs::symlink("real", target.join("alias")).expect("seed link");
        let names: Vec<String> = (0..MAX_SKIPPED_LINK_WARNINGS + 5)
            .map(|index| format!("alias/file{index:02}"))
            .collect();
        let entries: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), tar::EntryType::Regular, ""))
            .collect();
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&raw_archive(&entries)), &target)
                .expect("unpack");
        assert_eq!(skipped.behind_links.len(), MAX_SKIPPED_LINK_WARNINGS);
        assert_eq!(skipped.more_behind_links, 5);
        let lines = skipped_link_warnings(&skipped);
        assert_eq!(lines.len(), MAX_SKIPPED_LINK_WARNINGS + 1);
        assert!(lines[0].starts_with("skipped 'alias/file00': 'alias' is a symbolic link"));
        assert_eq!(
            lines[MAX_SKIPPED_LINK_WARNINGS],
            "skipped 5 more entries behind symbolic links"
        );
        assert_eq!(fs::read_dir(target.join("real")).expect("list").count(), 0);
    }

    /// A small archive can be deep: 220 links, 360 directories down. Each
    /// directory on the path of an entry is looked at once, so the download
    /// does not keep its turn to create links for long.
    #[cfg(unix)]
    #[test]
    fn directory_download_creates_links_in_a_deep_tree_without_delay() {
        const DEPTH: usize = 360;
        const LINKS: usize = 220;
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        let deep = vec!["d"; DEPTH].join("/");
        let mut builder = tar::Builder::new(Vec::new());
        for index in 0..LINKS {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            builder
                .append_link(&mut header, format!("{deep}/l{index}"), "../../file")
                .expect("append link");
        }
        let archive = builder.into_inner().expect("finish archive");

        let started = Instant::now();
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        let took = started.elapsed();
        assert_eq!(skipped, SkippedLinks::default());
        assert!(took < Duration::from_secs(20), "took {took:?}");
        let bottom = target.join(&deep);
        assert_eq!(fs::read_dir(&bottom).expect("list").count(), LINKS);
        assert_eq!(
            fs::read_link(bottom.join("l219")).expect("read link"),
            PathBuf::from("../../file")
        );
    }

    /// Two downloads to `out`, which holds `p -> d/e` and `d/e/back -> ../..`.
    /// One brings links below `p/z`, the other the file `p/back/p`: through
    /// the links that is `p` itself, and writing it would remove the link
    /// `p`. If that happened between the check of a link and its creation,
    /// the link would land in a new directory `p/z`, at another depth than
    /// the one it was checked for. So neither download goes through `p`,
    /// and the depth of a link is that of its own path: `p/z/x -> ../../..`
    /// is refused whatever `p` is.
    #[cfg(unix)]
    #[test]
    fn directory_download_does_not_go_through_a_link_another_download_can_remove() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("base").join("out");
        fs::create_dir_all(target.join("d/e")).expect("create target");
        std::os::unix::fs::symlink("d/e", target.join("p")).expect("seed link");
        std::os::unix::fs::symlink("../..", target.join("d/e/back")).expect("seed link");
        let links = raw_archive(&[
            ("p/z/x", tar::EntryType::Symlink, "../../.."),
            ("p/z/y", tar::EntryType::Symlink, "../.."),
        ]);
        let file = raw_archive(&[("p/back/p", tar::EntryType::Regular, "")]);
        let leaves = vec![SkippedLink {
            path: "p/z/x".to_string(),
            target: "../../..".to_string(),
            problem: LinkProblem::LeavesDirectory,
        }];
        let behind_p = |path: &str| {
            vec![BehindLink {
                path: path.to_string(),
                link: "p".to_string(),
            }]
        };

        let skipped =
            unpack_directory_download(std::io::Cursor::new(&links), &target).expect("unpack");
        assert_eq!(
            skipped,
            SkippedLinks {
                links: leaves.clone(),
                behind_links: behind_p("p/z/y"),
                ..SkippedLinks::default()
            }
        );
        assert!(fs::symlink_metadata(target.join("d/e/z")).is_err());
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&file), &target).expect("unpack");
        assert_eq!(
            skipped,
            SkippedLinks {
                behind_links: behind_p("p/back/p"),
                ..SkippedLinks::default()
            }
        );
        assert_eq!(
            fs::read_link(target.join("p")).expect("read link"),
            PathBuf::from("d/e")
        );

        // The link `p` is gone, as in the middle of the other download.
        fs::remove_file(target.join("p")).expect("remove link");
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&links), &target).expect("unpack");
        assert_eq!(
            skipped,
            SkippedLinks {
                links: leaves,
                ..SkippedLinks::default()
            }
        );
        assert!(fs::symlink_metadata(target.join("p/z/x")).is_err());
        assert_eq!(
            fs::read_link(target.join("p/z/y")).expect("read link"),
            PathBuf::from("../..")
        );
        assert_no_link_leaves(&target, "links through a link");
        // And a file under the name is in the way of the directory.
        fs::remove_dir_all(target.join("p")).expect("remove directory");
        fs::write(target.join("p"), "file").expect("write file");
        unpack_directory_download(std::io::Cursor::new(&links), &target)
            .expect_err("a file is in the way");
        assert_no_link_leaves(&target, "links through a link");
    }

    /// Two destinations, one inside the other. `rv/new -> m/x` comes from a
    /// download to `out/rv`. A later download to `out` sends `rv/m/x -> ../..`,
    /// which stays inside `out` but would take `new` out of `out/rv`. It is
    /// skipped, and a download to `out/rv/new/` does not reach `out`.
    #[cfg(unix)]
    #[test]
    fn directory_download_keeps_an_older_link_inside_its_own_destination() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let outer = workdir.path().join("out");
        let inner = outer.join("rv");
        fs::create_dir_all(&outer).expect("create outer");
        fs::write(outer.join("witness"), b"# original").expect("seed witness");

        let first = raw_archive(&[("new", tar::EntryType::Symlink, "m/x")]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&first), &inner).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());

        let second = raw_archive(&[
            ("rv/m/x", tar::EntryType::Symlink, "../.."),
            ("rv/m/y", tar::EntryType::Symlink, ".."),
            ("rv/m/z", tar::EntryType::Symlink, "."),
            ("other/up", tar::EntryType::Symlink, ".."),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&second), &outer).expect("unpack");
        assert_eq!(
            skipped.links,
            [SkippedLink {
                path: "rv/m/x".to_string(),
                target: "../..".to_string(),
                problem: LinkProblem::LeavesOlderLinks,
            }]
        );
        // `y` stops at `rv`, where `new` lives; `other/up` is not below `rv`.
        for kept in ["rv/m/y", "rv/m/z", "other/up"] {
            assert!(fs::symlink_metadata(outer.join(kept)).is_ok(), "{kept}");
        }
        assert_no_link_leaves(&inner, "links of the inner download");

        let later = raw_archive(&[("witness", tar::EntryType::Regular, "")]);
        let _ = unpack_directory_download(std::io::Cursor::new(&later), &inner.join("new"));
        assert_eq!(
            fs::read(outer.join("witness")).expect("read witness"),
            b"# original"
        );

        // The older link can be further down than the directory the new
        // link leaves: `deep/sub/new` stays in `deep/sub`, and the new link
        // climbs from `deep/sub/m` past `deep`.
        let deepest = outer.join("deep").join("sub");
        let first = raw_archive(&[("new", tar::EntryType::Symlink, "m/x")]);
        unpack_directory_download(std::io::Cursor::new(&first), &deepest).expect("unpack");
        let second = raw_archive(&[("deep/sub/m/x", tar::EntryType::Symlink, "../../..")]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&second), &outer).expect("unpack");
        assert_eq!(
            skipped
                .links
                .iter()
                .map(|link| link.problem)
                .collect::<Vec<_>>(),
            [LinkProblem::LeavesOlderLinks]
        );
        assert_no_link_leaves(&deepest, "links of the deepest download");
    }

    /// The lock file of a test that runs more than one download, or plays
    /// one of them.
    fn lock_file_in(workdir: &Path) -> PathBuf {
        workdir.join("state").join("links.lock")
    }

    /// Take the lock as a download in its link phase does.
    fn hold_the_lock(lock_file: &Path) -> fs::File {
        lock_link_phase(turn(Some(lock_file), Duration::from_secs(5)))
            .expect("the lock is free")
            .expect("the lock file opens")
    }

    /// Wait until a download running in another thread has written `file`,
    /// its last entry before the link phase, and has had time to go on.
    #[cfg(unix)]
    fn wait_for_the_link_phase(file: &Path) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while fs::symlink_metadata(file).is_err() {
            assert!(
                Instant::now() < deadline,
                "{} never arrived",
                file.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    /// Two downloads at the same time, to `out` and to `out/rv`. The test
    /// plays the one to `out`: it holds the lock and adds the link that
    /// download would add, `rv/m/x -> ../..`. The download to `out/rv`
    /// brings `new -> m/x`. It has to wait for its turn, and then it finds
    /// the other link and leaves `new` out. Without the wait it would search
    /// first and create `new`, which the other link then takes out of
    /// `out/rv`.
    #[cfg(unix)]
    #[test]
    fn directory_download_waits_for_a_download_to_a_directory_above() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let outer = workdir.path().canonicalize().expect("workdir").join("out");
        let inner = outer.join("rv");
        fs::create_dir_all(inner.join("m")).expect("create inner");
        let lock_file = lock_file_in(workdir.path());
        let outer_lock = hold_the_lock(&lock_file);

        let archive = raw_archive(&[
            ("new", tar::EntryType::Symlink, "m/x"),
            ("file", tar::EntryType::Regular, ""),
        ]);
        let download = std::thread::spawn({
            let inner = inner.clone();
            move || {
                unpack_with_lock_file(
                    std::io::Cursor::new(&archive),
                    &inner,
                    Some(&lock_file),
                    &WANTED,
                )
            }
        });
        wait_for_the_link_phase(&inner.join("file"));
        assert!(
            fs::symlink_metadata(inner.join("new")).is_err(),
            "the link was created while the lock was held"
        );
        std::os::unix::fs::symlink("../..", inner.join("m/x")).expect("the outer link");
        drop(outer_lock);

        let skipped = download.join().expect("join").expect("unpack");
        assert_eq!(
            skipped.held_back,
            Some((
                1,
                HeldBackCause::OlderLinks {
                    links: vec![SkippedLink {
                        path: "m/x".to_string(),
                        target: "../..".to_string(),
                        problem: LinkProblem::LeavesDirectory,
                    }],
                    more: 0,
                }
            ))
        );
        assert!(fs::symlink_metadata(inner.join("new")).is_err());
    }

    /// The same two downloads the other way round. The test plays the one
    /// to `out/rv` and adds `new -> m/x`; the download to `out` brings
    /// `rv/m/x -> ../..`, waits, and then leaves it out.
    #[cfg(unix)]
    #[test]
    fn directory_download_waits_for_a_download_to_a_directory_inside() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let outer = workdir.path().canonicalize().expect("workdir").join("out");
        let inner = outer.join("rv");
        fs::create_dir_all(inner.join("m")).expect("create inner");
        let lock_file = lock_file_in(workdir.path());
        let inner_lock = hold_the_lock(&lock_file);

        let archive = raw_archive(&[
            ("rv/m/x", tar::EntryType::Symlink, "../.."),
            ("file", tar::EntryType::Regular, ""),
        ]);
        let download = std::thread::spawn({
            let outer = outer.clone();
            move || {
                unpack_with_lock_file(
                    std::io::Cursor::new(&archive),
                    &outer,
                    Some(&lock_file),
                    &WANTED,
                )
            }
        });
        wait_for_the_link_phase(&outer.join("file"));
        assert!(
            fs::symlink_metadata(inner.join("m/x")).is_err(),
            "the link was created while the lock was held"
        );
        std::os::unix::fs::symlink("m/x", inner.join("new")).expect("the inner link");
        drop(inner_lock);

        let skipped = download.join().expect("join").expect("unpack");
        assert_eq!(
            skipped,
            SkippedLinks {
                links: vec![SkippedLink {
                    path: "rv/m/x".to_string(),
                    target: "../..".to_string(),
                    problem: LinkProblem::LeavesOlderLinks,
                }],
                held_back: None,
                ..SkippedLinks::default()
            }
        );
        assert_no_link_leaves(&inner, "the inner download");
    }

    /// A download that brings no links does not take the lock, so it does
    /// not wait for a download that holds it.
    #[test]
    fn directory_download_without_links_does_not_wait_for_the_lock() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let root = workdir.path().canonicalize().expect("workdir").join("tree");
        fs::create_dir_all(&root).expect("create root");
        let lock_file = lock_file_in(workdir.path());
        let _held = hold_the_lock(&lock_file);

        let archive = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("dir/file", tar::EntryType::Regular, ""),
        ]);
        let skipped = unpack_directory_entries(
            std::io::Cursor::new(&archive),
            &root,
            turn(Some(&lock_file), Duration::ZERO),
        )
        .expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());
        assert_eq!(fs::read(root.join("dir/file")).expect("read"), b"planted");
    }

    /// While another download holds the lock for the whole wait, the
    /// download fails. It says once that it waits, and its error counts the
    /// symbolic links it did not create; hard links do not need the lock.
    /// The error is not retried, also when the path of the lock file holds a
    /// word that is. Once the lock is free the links are created.
    #[cfg(unix)]
    #[test]
    fn directory_download_fails_while_the_lock_stays_held() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let root = workdir.path().canonicalize().expect("workdir").join("tree");
        fs::create_dir_all(&root).expect("create root");
        let lock_file = lock_file_in(&workdir.path().join("connection"));
        let mut archive = Vec::new();
        for (name, kind, link) in [
            ("file", tar::EntryType::Regular, ""),
            ("copy", tar::EntryType::Link, "file"),
            ("new", tar::EntryType::Symlink, "file"),
        ] {
            append_raw_entry(&mut archive, name, kind, link);
        }
        append_directory_entry(&mut archive, "empty", 0o700);
        archive.resize(archive.len() + 1024, 0);
        let notices = std::cell::RefCell::new(Vec::new());
        let download = |archive: &[u8], wait| {
            let waiting =
                |lock_file: &Path| notices.borrow_mut().push(link_phase_wait_notice(lock_file));
            unpack_directory_entries(
                std::io::Cursor::new(archive),
                &root,
                LinkPhaseTurn {
                    waiting: &waiting,
                    ..turn(Some(&lock_file), wait)
                },
            )
        };
        let busy = |not_created: &str| {
            format!(
                "another download was still creating links after 60 seconds (lock file '{}'). The files are written, but {not_created} not created. Once the other download finishes, retry with a destination path that does not exist yet and has no trailing slash",
                lock_file.display()
            )
        };

        let held = hold_the_lock(&lock_file);
        let error = download(&archive, Duration::from_millis(200)).expect_err("no turn");
        assert_eq!(
            error.to_string(),
            busy("1 symbolic link in the download was")
        );
        assert!(sync_error_is_retryable(&miette::miette!("connection")));
        assert!(!sync_error_is_retryable(&error));
        assert_eq!(
            notices.borrow().as_slice(),
            [format!(
                "Waiting up to 60 seconds for another download that is creating links (lock file '{}').",
                lock_file.display()
            )]
        );
        // All but the link is in place, a directory with its mode too.
        assert_eq!(names_in(&root), ["copy", "empty", "file"]);
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &fs::metadata(root.join("empty"))
                .expect("stat directory")
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o700);

        // Without time to wait it fails at once and does not say that it
        // waits. A download without symbolic links does not need the lock.
        let link = raw_archive(&[("new", tar::EntryType::Symlink, "file")]);
        let error = download(&link, Duration::ZERO).expect_err("no turn");
        assert_eq!(
            error.to_string(),
            busy("1 symbolic link in the download was")
        );
        let copies = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("copy", tar::EntryType::Link, "file"),
        ]);
        download(&copies, Duration::ZERO).expect("no symbolic links");
        assert_eq!(notices.borrow().len(), 1);
        drop(held);

        let skipped = download(&archive, Duration::from_millis(200)).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());
        assert_eq!(notices.borrow().len(), 1);
        assert_eq!(fs::read(root.join("new")).expect("read"), b"planted");
        assert_eq!(fs::read(root.join("copy")).expect("read"), b"planted");
    }

    /// A download that is given up while it waits for the lock stops
    /// waiting, fails, and creates none of its links.
    #[cfg(unix)]
    #[test]
    fn directory_download_stops_waiting_for_the_lock_when_it_is_given_up() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let root = workdir.path().canonicalize().expect("workdir").join("tree");
        fs::create_dir_all(&root).expect("create root");
        let lock_file = lock_file_in(workdir.path());
        let archive = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("copy", tar::EntryType::Link, "file"),
            ("new", tar::EntryType::Symlink, "file"),
        ]);
        let given_up = AtomicBool::new(false);
        let held = hold_the_lock(&lock_file);
        let started = Instant::now();
        let error = std::thread::scope(|scope| {
            let download = scope.spawn(|| {
                unpack_directory_entries(
                    std::io::Cursor::new(&archive),
                    &root,
                    LinkPhaseTurn {
                        given_up: &given_up,
                        ..turn(Some(&lock_file), Duration::from_secs(30))
                    },
                )
            });
            wait_for_the_link_phase(&root.join("file"));
            assert!(!download.is_finished(), "the download waits for the lock");
            given_up.store(true, Ordering::Relaxed);
            download.join().expect("join").expect_err("given up")
        });
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_eq!(error.to_string(), "download interrupted");
        assert_eq!(names_in(&root), ["copy", "file"]);
        drop(held);
    }

    /// Writing to the destination does not need the sandbox any more, so a
    /// download that is given up stops before its next file or link, also
    /// where it waits for no lock.
    #[cfg(unix)]
    #[test]
    fn directory_download_that_is_given_up_writes_nothing_more() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let root = workdir.path().canonicalize().expect("workdir").join("tree");
        fs::create_dir_all(&root).expect("create root");
        let given_up = AtomicBool::new(true);
        for entry in [
            ("file", tar::EntryType::Regular, ""),
            ("new", tar::EntryType::Symlink, "file"),
        ] {
            let archive = raw_archive(&[entry]);
            let error = unpack_directory_entries(
                std::io::Cursor::new(&archive),
                &root,
                LinkPhaseTurn {
                    given_up: &given_up,
                    ..turn(None, Duration::ZERO)
                },
            )
            .expect_err("given up");
            assert_eq!(error.to_string(), "download interrupted");
            assert!(names_in(&root).is_empty(), "{entry:?}");
        }
    }

    /// The same through the download of the CLI. The transfer is dropped
    /// while the unpacking waits for its turn to create links, and the
    /// cleanup must not wait for the other download.
    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_download_stops_waiting_for_its_turn_to_create_links() {
        let dir = tempfile::tempdir().expect("create workdir");
        Environment::new()
            .set("XDG_STATE_HOME", dir.path().join("state"))
            .run_async(async {
                let dest = dir.path().join("dest");
                let archive = dir.path().join("archive.tar");
                let entries = raw_archive(&[
                    ("file", tar::EntryType::Regular, ""),
                    ("new", tar::EntryType::Symlink, "file"),
                ]);
                fs::write(&archive, entries).expect("write archive");
                let held = hold_the_lock(&link_phase_lock_file().expect("state directory"));

                let mut ssh = Command::new("sh");
                ssh.args(["-c", "exec cat \"$1\"", "ssh"]).arg(&archive);
                let cleanup = SshCleanup::default();
                let owner = cleanup.clone();
                let extraction = DownloadExtraction::Directory {
                    target: dest.clone(),
                    must_be_new: true,
                    last_attempt: false,
                };
                let transfer = tokio::spawn(async move {
                    extract_ssh_tar(ssh, String::new(), extraction, &owner).await
                });
                tokio::time::timeout(Duration::from_secs(20), async {
                    while fs::symlink_metadata(dest.join("file")).is_err() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("the file arrives");
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert!(!transfer.is_finished(), "the download waits for its turn");

                transfer.abort();
                assert!(transfer.await.expect_err("aborted").is_cancelled());
                tokio::time::timeout(Duration::from_secs(10), cleanup.drain())
                    .await
                    .expect("the unpacking stops waiting");
                assert!(fs::symlink_metadata(dest.join("new")).is_err());
                drop(held);
            })
            .await;
    }

    /// The lock is held from the first symbolic link to the last one. While
    /// a download with many links runs, the test takes the lock again and
    /// again; each time it gets it, the download has created none of its
    /// links yet or all of them.
    #[cfg(unix)]
    #[test]
    fn directory_download_holds_the_lock_until_the_last_link() {
        const LINKS: usize = 3000;
        let workdir = tempfile::tempdir().expect("create workdir");
        let root = workdir.path().canonicalize().expect("workdir").join("tree");
        fs::create_dir_all(&root).expect("create root");
        let lock_file = lock_file_in(workdir.path());
        let names: Vec<String> = (0..LINKS).map(|index| format!("l{index:04}")).collect();
        let mut entries = vec![("file", tar::EntryType::Regular, "")];
        entries.extend(
            names
                .iter()
                .map(|name| (name.as_str(), tar::EntryType::Symlink, "file")),
        );
        let archive = raw_archive(&entries);
        let download = std::thread::spawn({
            let (root, lock_file) = (root.clone(), lock_file.clone());
            move || {
                unpack_with_lock_file(
                    std::io::Cursor::new(&archive),
                    &root,
                    Some(&lock_file),
                    &WANTED,
                )
            }
        });

        let mut seen = std::collections::BTreeSet::new();
        while !download.is_finished() {
            if let Ok(lock) = lock_link_phase(turn(Some(&lock_file), Duration::ZERO)) {
                let links = names_in(&root);
                seen.insert(links.iter().filter(|name| name.starts_with('l')).count());
                drop(lock);
            }
            std::thread::yield_now();
        }
        let skipped = download.join().expect("join").expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());
        assert_eq!(links_below(&root).len(), LINKS);
        assert_eq!(names_in(&root).len(), 1 + LINKS);
        assert!(
            seen.iter().all(|count| [0, LINKS].contains(count)),
            "the lock was free with some of the links created: {seen:?}"
        );
    }

    /// Two real downloads at the same moment, to `out` and to `out/rv`, with
    /// the pair of links that only works when both are created: `new -> m/x`
    /// in the inner one and `rv/m/x -> ../..` in the outer one. Each also
    /// creates other links first, so that without the lock both would have
    /// searched the destination before either reached its last link.
    /// Whichever goes first, the other one finds its link and leaves its
    /// own out.
    #[cfg(unix)]
    #[test]
    fn directory_downloads_at_the_same_time_take_turns() {
        let fillers: Vec<String> = (0..150).map(|index| format!("fill/l{index:03}")).collect();
        let with_fillers = |last: (&'static str, tar::EntryType, &'static str)| {
            let mut entries = vec![("fill/file", tar::EntryType::Regular, "")];
            entries.extend(
                fillers
                    .iter()
                    .map(|name| (name.as_str(), tar::EntryType::Symlink, "file")),
            );
            entries.push(last);
            raw_archive(&entries)
        };
        let inner_archive = with_fillers(("new", tar::EntryType::Symlink, "m/x"));
        let outer_archive = with_fillers(("rv/m/x", tar::EntryType::Symlink, "../.."));

        for round in 0..40 {
            let workdir = tempfile::tempdir().expect("create workdir");
            let outer = workdir.path().canonicalize().expect("workdir").join("out");
            let inner = outer.join("rv");
            fs::create_dir_all(inner.join("m")).expect("create inner");
            let lock_file = lock_file_in(workdir.path());
            let start = std::sync::Barrier::new(2);
            let run = |archive: &[u8], root: &Path| {
                start.wait();
                unpack_with_lock_file(
                    std::io::Cursor::new(archive),
                    root,
                    Some(&lock_file),
                    &WANTED,
                )
            };
            let (inner_skipped, outer_skipped) = std::thread::scope(|scope| {
                let inner_download = scope.spawn(|| run(&inner_archive, &inner));
                let outer_download = scope.spawn(|| run(&outer_archive, &outer));
                (
                    inner_download.join().expect("join").expect("unpack"),
                    outer_download.join().expect("join").expect("unpack"),
                )
            });
            let new = fs::symlink_metadata(inner.join("new")).is_ok();
            let x = fs::symlink_metadata(inner.join("m/x")).is_ok();
            assert!(
                new != x,
                "round {round}: new created: {new}, rv/m/x created: {x}; {inner_skipped:?} {outer_skipped:?}"
            );
            // `rv/m/x` belongs to the outer download; the links of the
            // inner one are `new` and the ones in `fill`.
            for (path, text) in links_below(&inner) {
                // A link to a name that is not there resolves nowhere.
                let leaves = path
                    .canonicalize()
                    .is_ok_and(|real| !real.starts_with(&inner));
                assert!(
                    path == inner.join("m/x") || !leaves,
                    "round {round}: {} -> {}",
                    path.display(),
                    text.display()
                );
            }
        }
    }

    /// A hard link is a second name for the file that came with it, whatever
    /// another download does at the same time. Here a download to `out` puts
    /// links and files of its own at the places in `rv/d1/d2` where a
    /// download to `out/rv` puts the sources of its hard links.
    #[cfg(unix)]
    #[test]
    fn directory_download_links_its_own_files_while_another_one_replaces_them() {
        const FILES: usize = 200;
        let sources: Vec<String> = (0..FILES)
            .map(|index| format!("d1/d2/s{index:03}"))
            .collect();
        let outer_names: Vec<String> = sources.iter().map(|name| format!("rv/{name}")).collect();
        let copies: Vec<String> = (0..FILES).map(|index| format!("h{index:03}")).collect();
        let mut inner_archive = tar::Builder::new(Vec::new());
        for source in &sources {
            let mut header = tar::Header::new_gnu();
            header.set_size(5);
            header.set_mode(0o644);
            inner_archive
                .append_data(&mut header, source, &b"inner"[..])
                .expect("append file");
        }
        for (copy, source) in copies.iter().zip(&sources) {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Link);
            header.set_size(0);
            inner_archive
                .append_link(&mut header, copy, source)
                .expect("append hard link");
        }
        let inner_archive = inner_archive.into_inner().expect("finish archive");
        let outer_archive = raw_archive(
            &outer_names
                .iter()
                .enumerate()
                .map(|(index, name)| match index % 2 {
                    0 => (name.as_str(), tar::EntryType::Symlink, "../../../x"),
                    _ => (name.as_str(), tar::EntryType::Regular, ""),
                })
                .collect::<Vec<_>>(),
        );

        for round in 0..40 {
            let workdir = tempfile::tempdir().expect("create workdir");
            // Two directories above `out`, so that a copy of a link stays
            // inside the workdir even where the code under test is broken.
            let outer = workdir
                .path()
                .canonicalize()
                .expect("workdir")
                .join("above/higher/out");
            let inner = outer.join("rv");
            fs::create_dir_all(inner.join("d1/d2")).expect("create inner");
            let lock_file = lock_file_in(workdir.path());
            let start = std::sync::Barrier::new(2);
            let run = |archive: &[u8], root: &Path| {
                start.wait();
                unpack_with_lock_file(
                    std::io::Cursor::new(archive),
                    root,
                    Some(&lock_file),
                    &WANTED,
                )
                .expect("unpack")
            };
            std::thread::scope(|scope| {
                scope.spawn(|| run(&inner_archive, &inner));
                scope.spawn(|| run(&outer_archive, &outer));
            });
            for copy in &copies {
                let copy = inner.join(copy);
                let found = fs::symlink_metadata(&copy).expect("the hard link");
                assert!(found.is_file(), "round {round}: {}", copy.display());
                assert_eq!(
                    fs::read(&copy).expect("read"),
                    b"inner",
                    "round {round}: {}",
                    copy.display()
                );
            }
            assert_eq!(names_in(&outer), ["rv"]);
            assert_eq!(names_in(&inner).len(), 1 + FILES);
        }
    }

    /// The lock of the link phase has one holder at a time. Its file and
    /// directory are made for this user only. Where there is no lock file
    /// to use, a download goes on without the lock.
    #[test]
    fn link_phase_lock_has_one_holder_at_a_time() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let directory = workdir.path().join("state").join("locks");
        let lock_file = directory.join("links.lock");
        let wait = Duration::from_millis(100);
        let waits = std::cell::Cell::new(0);
        let waiting = |_: &Path| waits.set(waits.get() + 1);
        let counted = |wait| LinkPhaseTurn {
            waiting: &waiting,
            ..turn(Some(&lock_file), wait)
        };
        let first = lock_link_phase(counted(wait)).expect("first holder");
        assert!(first.is_some());
        assert_eq!(waits.get(), 0, "a free lock is not waited for");
        assert_eq!(
            lock_link_phase(counted(wait)).err(),
            Some(NoLinkPhaseLock::Busy(lock_file.clone()))
        );
        assert_eq!(waits.get(), 1, "the wait is announced once");
        // A download that was given up stops waiting at once, and takes no
        // lock that is free either.
        let given_up = AtomicBool::new(true);
        let started = Instant::now();
        let given_up_turn = |wait| LinkPhaseTurn {
            given_up: &given_up,
            ..counted(wait)
        };
        assert_eq!(
            lock_link_phase(given_up_turn(Duration::from_secs(30))).err(),
            Some(NoLinkPhaseLock::GivenUp)
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        drop(first);
        assert_eq!(
            lock_link_phase(given_up_turn(wait)).err(),
            Some(NoLinkPhaseLock::GivenUp)
        );
        assert!(
            lock_link_phase(counted(wait))
                .expect("free again")
                .is_some()
        );
        assert_eq!(waits.get(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode(&lock_file), 0o600);
            assert_eq!(mode(&directory), 0o700);
        }

        // No state directory, and a path that does not open as a file.
        assert!(
            lock_link_phase(turn(None, wait))
                .expect("no file")
                .is_none()
        );
        assert!(
            lock_link_phase(turn(Some(&directory), wait))
                .expect("not a file")
                .is_none()
        );
    }

    /// Downloading a tree again into the same place keeps working: links
    /// that are already there are accepted as they are, and a new link is
    /// refused only when it climbs out of a directory an older link stays in.
    #[cfg(unix)]
    #[test]
    fn directory_download_again_into_the_same_destination_keeps_its_links() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("proj");
        let tree = [
            ("node_modules/a/cli.js", tar::EntryType::Regular, ""),
            ("node_modules/b/cli.js", tar::EntryType::Regular, ""),
            (
                "node_modules/.bin/a",
                tar::EntryType::Symlink,
                "../a/cli.js",
            ),
            ("docs/v2/index", tar::EntryType::Regular, ""),
            ("docs/latest", tar::EntryType::Symlink, "v2"),
            (
                "docs/v2/home",
                tar::EntryType::Symlink,
                "../../node_modules",
            ),
        ];
        for _ in 0..2 {
            let archive = raw_archive(&tree);
            let skipped =
                unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
            assert_eq!(skipped, SkippedLinks::default());
        }

        // New links after the first download. `.bin/b` leaves `.bin`, where
        // no older link stays. `docs/v2/top` leaves `docs`, where `latest`
        // stays.
        let mut grown = tree.to_vec();
        grown.push((
            "node_modules/.bin/b",
            tar::EntryType::Symlink,
            "../b/cli.js",
        ));
        grown.push(("docs/v2/top", tar::EntryType::Symlink, "../.."));
        grown.push(("docs/v2/same", tar::EntryType::Symlink, "index"));
        let archive = raw_archive(&grown);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        assert_eq!(
            skipped.links,
            [SkippedLink {
                path: "docs/v2/top".to_string(),
                target: "../..".to_string(),
                problem: LinkProblem::LeavesOlderLinks,
            }]
        );
        assert_eq!(
            fs::read(target.join("node_modules/.bin/b")).expect("read"),
            b"planted"
        );
        assert!(fs::symlink_metadata(target.join("docs/v2/same")).is_ok());
        assert_no_link_leaves(&target, "second download");
    }

    /// The rule for one link, by the depth of its directory.
    #[test]
    fn symlink_rule_reads_the_target_and_the_depth_only() {
        let accepted = [
            (0, "file", 0),
            (0, ".", 0),
            (0, "./a/b", 0),
            (0, "a/./b", 0),
            (0, "not/there", 0),
            (1, "..", 1),
            (1, "../a/b", 1),
            (1, "./../a", 1),
            (2, "../..", 2),
            (2, "../../a", 2),
            (3, "../a", 1),
        ];
        for (depth, target, ups) in accepted {
            assert_eq!(
                symlink_target_stays_inside(depth, Path::new(target), false),
                Ok(ups),
                "{target} at depth {depth}"
            );
        }
        let refused = [
            (0, "..", LinkProblem::LeavesDirectory),
            (0, "../a", LinkProblem::LeavesDirectory),
            (1, "../..", LinkProblem::LeavesDirectory),
            (2, "../../../tree", LinkProblem::LeavesDirectory),
            (0, "/", LinkProblem::AbsoluteTarget),
            (5, "/etc/passwd", LinkProblem::AbsoluteTarget),
            (5, "a/..", LinkProblem::ParentAfterName),
            (5, "a/../b", LinkProblem::ParentAfterName),
            (5, "../a/..", LinkProblem::ParentAfterName),
            (5, "./a/./..", LinkProblem::ParentAfterName),
        ];
        for (depth, target, problem) in refused {
            assert_eq!(
                symlink_target_stays_inside(depth, Path::new(target), false),
                Err(problem),
                "{target} at depth {depth}"
            );
        }
    }

    /// The directories of an entry are made one name at a time, and every
    /// name must be a directory itself. A link is not followed, also not one
    /// to a directory inside the tree.
    #[cfg(unix)]
    #[test]
    fn real_dirs_below_root_stop_at_a_link() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let root = workdir.path().canonicalize().expect("root").join("tree");
        fs::create_dir_all(root.join("real/deep")).expect("create root");
        fs::create_dir_all(workdir.path().join("outside")).expect("create outside");
        std::os::unix::fs::symlink("../outside", root.join("old")).expect("seed link");
        std::os::unix::fs::symlink("real", root.join("alias")).expect("seed link");
        std::os::unix::fs::symlink(".", root.join("real/deep/same")).expect("seed link");
        std::os::unix::fs::symlink("nothing", root.join("real/dangling")).expect("seed link");
        let walk = |relative: &str| real_dirs_below_root(&root, Path::new(relative)).expect("walk");

        assert_eq!(walk("old/made"), Some(PathBuf::from("old")));
        assert!(fs::symlink_metadata(workdir.path().join("outside/made")).is_err());
        assert_eq!(walk("alias/made"), Some(PathBuf::from("alias")));
        assert!(fs::symlink_metadata(root.join("real/made")).is_err());
        assert_eq!(
            walk("real/deep/same/made"),
            Some(PathBuf::from("real/deep/same"))
        );
        assert!(fs::symlink_metadata(root.join("real/deep/made")).is_err());
        assert_eq!(
            walk("real/dangling/made"),
            Some(PathBuf::from("real/dangling"))
        );
        assert!(fs::symlink_metadata(root.join("real/nothing")).is_err());
        // The last name is one of the directories.
        assert_eq!(walk("alias"), Some(PathBuf::from("alias")));

        assert_eq!(walk("real/deep"), None);
        assert_eq!(walk("a/b"), None);
        assert!(root.join("a/b").is_dir());
        assert_eq!(walk(""), None);

        // The name of an entry is printed escaped, also in an error.
        fs::write(root.join("in\u{1b}[1mthe\nway"), "file").expect("write file");
        let error = real_dirs_below_root(&root, Path::new("in\u{1b}[1mthe\nway/made"))
            .expect_err("a file is in the way")
            .to_string();
        assert!(
            error.ends_with("in\\u{1b}[1mthe\\nway' is not a directory inside the destination"),
            "{error:?}"
        );
    }

    /// An entry is written only where its path, joined to the destination,
    /// is below the destination. On Windows a name with a drive, such as
    /// `C:name`, takes the place of the path it is added to; an absolute
    /// path does the same on every host.
    #[test]
    fn place_below_root_refuses_a_path_that_does_not_stay_below() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let root = workdir.path().canonicalize().expect("root").join("tree");
        let elsewhere = workdir
            .path()
            .canonicalize()
            .expect("root")
            .join("elsewhere");
        fs::create_dir_all(&root).expect("create root");
        let mut report = SkippedLinks::default();
        let outside = elsewhere.join("made").join("x");
        let expected = format!(
            "'{}' is not a path inside the destination on this host",
            outside.to_string_lossy().escape_debug()
        );
        for directory in [false, true] {
            let error = place_below_root(&root, &outside, directory, &mut report)
                .expect_err("not below the root")
                .to_string();
            assert_eq!(error, expected);
        }
        assert!(fs::symlink_metadata(&elsewhere).is_err());
        let error = place_below_root(&root, &elsewhere.join("a\u{1b}[2Jb"), false, &mut report)
            .expect_err("not below the root")
            .to_string();
        assert!(error.contains("a\\u{1b}[2Jb"), "{error:?}");
        assert!(!error.contains('\u{1b}'), "{error:?}");
        assert_eq!(report, SkippedLinks::default());
        assert_eq!(
            place_below_root(&root, Path::new("made/x"), false, &mut report).expect("below"),
            Some(root.join("made/x"))
        );
        assert!(root.join("made").is_dir());

        #[cfg(windows)]
        for name in [
            "x/C:pwned.txt",
            "x/C:",
            "x/C:../pwned.txt",
            "x/D:pwned.txt/y",
        ] {
            let relative = entry_path_below_root(Path::new(name)).expect("names something");
            if !root.join(&relative).starts_with(&root) {
                assert!(
                    place_below_root(&root, &relative, false, &mut report).is_err(),
                    "{name}"
                );
            }
        }
    }

    /// A hard link to a symbolic link copies the link into another directory.
    /// `d/e/l -> ../..` is the tree itself; the same text one level up is the
    /// parent of the tree. Such a hard link is skipped, in the same archive
    /// and in a later download.
    #[cfg(unix)]
    #[test]
    fn directory_download_skips_a_hard_link_to_a_symlink() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("out").join("tree");
        let first = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("d/e/l", tar::EntryType::Symlink, "../.."),
            ("same", tar::EntryType::Link, "d/e/l"),
            ("copy", tar::EntryType::Link, "file"),
            ("d/copy", tar::EntryType::Link, "./file"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&first), &target).expect("unpack");
        assert_eq!(
            skipped.links,
            [SkippedLink {
                path: "same".to_string(),
                target: "d/e/l".to_string(),
                problem: LinkProblem::HardLinkSource,
            }]
        );
        assert_eq!(fs::read(target.join("copy")).expect("read"), b"planted");
        assert_eq!(fs::read(target.join("d/copy")).expect("read"), b"planted");

        let second = raw_archive(&[
            ("later", tar::EntryType::Link, "d/e/l"),
            ("through", tar::EntryType::Link, "d/e/l/file"),
            ("up", tar::EntryType::Link, "../tree/file"),
            ("abs", tar::EntryType::Link, "/openshell-test-nowhere/file"),
            ("dir", tar::EntryType::Link, "d"),
            ("none", tar::EntryType::Link, "not-there"),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&second), &target).expect("unpack");
        assert_eq!(skipped.links.len(), 6, "{skipped:?}");
        assert_eq!(skipped.held_back, None);
        for name in ["same", "later", "through", "up", "abs", "dir", "none"] {
            assert!(fs::symlink_metadata(target.join(name)).is_err(), "{name}");
        }
        assert_no_link_leaves(&target, "hard links");
    }

    /// A hard link gives a file a second name. A file that was in the
    /// destination before the download does not get one: `.env` would be
    /// read, changed or uploaded as `notes.txt`. That also holds for a file
    /// from an earlier download. The files of the same download are linked,
    /// also through a name that is a hard link itself, and also when they
    /// take the place of a file that was there. The second time the names
    /// are there already, and they become the files of the second download.
    #[cfg(unix)]
    #[test]
    fn directory_download_makes_hard_links_between_its_own_files_only() {
        use std::os::unix::fs::MetadataExt;
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("project");
        fs::create_dir_all(target.join("conf")).expect("create target");
        for name in [".env", "conf/key", "config"] {
            fs::write(target.join(name), "from the host").expect("seed host file");
        }
        let look = |name: &str| fs::symlink_metadata(target.join(name));
        let archive = raw_archive(&[
            ("notes.txt", tar::EntryType::Link, ".env"),
            ("conf/copy", tar::EntryType::Link, "./conf/key"),
            ("config", tar::EntryType::Regular, ""),
            ("a", tar::EntryType::Link, "config"),
            ("conf/b", tar::EntryType::Link, "a"),
        ]);
        let not_a_source = |path: &str, target: &str| SkippedLink {
            path: path.to_string(),
            target: target.to_string(),
            problem: LinkProblem::HardLinkSource,
        };

        for round in ["first", "second"] {
            let skipped =
                unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
            assert_eq!(
                skipped.links,
                [
                    not_a_source("notes.txt", ".env"),
                    not_a_source("conf/copy", "./conf/key"),
                ],
                "{round}"
            );
            assert_eq!(
                skipped_link_warnings(&skipped)[0],
                "skipped hard link 'notes.txt' -> '.env': the target is not a regular file from this download"
            );
            assert_eq!(names_in(&target), [".env", "a", "conf", "config"]);
            assert_eq!(names_in(&target.join("conf")), ["b", "key"]);
            for name in [".env", "conf/key"] {
                assert_eq!(
                    fs::read(target.join(name)).expect("read"),
                    b"from the host",
                    "{round}: {name}"
                );
                assert_eq!(look(name).expect("stat").nlink(), 1, "{round}: {name}");
            }
            for name in ["config", "a", "conf/b"] {
                assert_eq!(
                    fs::read(target.join(name)).expect("read"),
                    b"planted",
                    "{round}: {name}"
                );
                assert_eq!(look(name).expect("stat").nlink(), 3, "{round}: {name}");
            }
        }

        let later = raw_archive(&[("later", tar::EntryType::Link, "config")]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&later), &target).expect("unpack");
        assert_eq!(skipped.links, [not_a_source("later", "config")]);
        assert!(look("later").is_err());
    }

    /// A file system of its own can be mounted below the destination. A file
    /// is then copied to its place, with its mode and time, also when its
    /// owner cannot read it. It takes the place of what is there without
    /// writing through it.
    #[cfg(target_os = "linux")]
    #[test]
    fn received_file_gets_its_place_on_another_file_system() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let here = tempfile::tempdir().expect("create workdir");
        let Ok(there) = tempfile::tempdir_in("/dev/shm") else {
            return;
        };
        let device = |path: &Path| fs::metadata(path).expect("stat").dev();
        if device(here.path()) == device(there.path()) {
            return;
        }
        let file = here.path().join("0");
        fs::write(&file, "arrived").expect("write file");
        let time = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let opened = fs::File::options().write(true).open(&file).expect("open");
        opened.set_modified(time).expect("set time");
        fs::set_permissions(&file, PermissionsExt::from_mode(0o240)).expect("chmod");

        let place = there.path().join("place");
        fs::write(there.path().join("host"), "from the host").expect("seed host file");
        std::os::unix::fs::symlink("host", &place).expect("the link");
        put_in_place(&file, &place).expect("put in place");
        let found = fs::symlink_metadata(&place).expect("stat");
        assert!(found.is_file());
        assert_eq!(found.permissions().mode() & 0o777, 0o240);
        assert_eq!(found.modified().expect("time"), time);
        fs::set_permissions(&place, PermissionsExt::from_mode(0o600)).expect("chmod");
        assert_eq!(fs::read(&place).expect("read"), b"arrived");
        assert_eq!(
            fs::read(there.path().join("host")).expect("read"),
            b"from the host"
        );
        assert_eq!(names_in(there.path()), ["host", "place"]);
    }

    /// A directory entry on top of an older outward link must not change the
    /// directory the link points to.
    #[cfg(unix)]
    #[test]
    fn directory_download_does_not_touch_a_directory_behind_an_older_link() {
        use std::os::unix::fs::PermissionsExt;
        let workdir = tempfile::tempdir().expect("create workdir");
        let outside = workdir.path().join("outside");
        fs::create_dir_all(&outside).expect("create outside");
        fs::set_permissions(&outside, PermissionsExt::from_mode(0o750)).expect("set mode");
        let target = workdir.path().join("tree");
        fs::create_dir_all(&target).expect("create target");
        std::os::unix::fs::symlink("../outside", target.join("inbox")).expect("seed old link");

        for mode in [0o777, 0o000, 0o644] {
            let mut archive = Vec::new();
            if mode == 0o644 {
                // A directory by the name alone, in a header older than ustar.
                append_raw_entry(&mut archive, "inbox/", tar::EntryType::Regular, "");
            } else {
                append_directory_entry(&mut archive, "inbox", mode);
            }
            archive.resize(archive.len() + 1024, 0);
            let _ = unpack_directory_download(std::io::Cursor::new(&archive), &target);
            let now = fs::metadata(&outside)
                .expect("stat outside")
                .permissions()
                .mode();
            assert_eq!(
                now & 0o777,
                0o750,
                "mode {mode:o} reached the outside directory"
            );
        }
    }

    /// A file entry on top of an older outward link replaces the link. It
    /// does not write through it.
    #[cfg(unix)]
    #[test]
    fn directory_download_does_not_write_through_an_older_file_link() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let outside = workdir.path().join("outside");
        fs::create_dir_all(&outside).expect("create outside");
        fs::write(outside.join("witness"), b"# original").expect("seed witness");
        let target = workdir.path().join("tree");
        fs::create_dir_all(&target).expect("create target");
        std::os::unix::fs::symlink("../outside/witness", target.join("w")).expect("seed link");
        std::os::unix::fs::symlink("../outside", target.join("dir")).expect("seed link");

        for entries in [
            &[("copy", tar::EntryType::Link, "w")][..],
            &[("copy", tar::EntryType::Link, "dir/witness")][..],
            &[("dir/witness", tar::EntryType::Regular, "")][..],
            &[("w", tar::EntryType::Regular, "")][..],
        ] {
            let archive = raw_archive(entries);
            let _ = unpack_directory_download(std::io::Cursor::new(&archive), &target);
            assert_eq!(
                fs::read(outside.join("witness")).expect("read witness"),
                b"# original",
                "{entries:?}"
            );
            let links = std::os::unix::fs::MetadataExt::nlink(
                &fs::metadata(outside.join("witness")).expect("stat witness"),
            );
            assert_eq!(links, 1, "{entries:?}");
        }
        assert_eq!(fs::read(target.join("w")).expect("read"), b"planted");
    }

    /// The Windows rules for the names in a link target, checked here with
    /// the flag so they run on every host.
    #[test]
    fn link_targets_refuse_windows_device_and_alias_names() {
        for target in ["file", "sub/file", "missing", "./file"] {
            assert_eq!(
                symlink_target_stays_inside(0, Path::new(target), true),
                Ok(0),
                "{target}"
            );
        }
        for target in [
            "NUL",
            "nul",
            "CON",
            "sub/CON",
            "COM1",
            "COM1.txt",
            "LPT9.log",
            "CONOUT$",
            "file.",
            "file ",
            "sub./file",
            "file:stream",
            "sub/file::$DATA",
            "C:file",
            "a<b",
            "what?",
            "star*",
            "tab\tname",
        ] {
            // A Windows host reads `C:file` as a path on drive `C:`, which
            // is refused as an absolute target before its names are looked at.
            let problem = if cfg!(windows) && target == "C:file" {
                LinkProblem::AbsoluteTarget
            } else {
                LinkProblem::HostName
            };
            assert_eq!(
                symlink_target_stays_inside(0, Path::new(target), true),
                Err(problem),
                "symlink target {target:?}"
            );
            #[cfg(unix)]
            assert_eq!(
                hard_link_target(Path::new(target), false),
                Some(PathBuf::from(target)),
                "hard link target {target:?}"
            );
            assert_eq!(
                hard_link_target(Path::new(target), true),
                None,
                "hard link target {target:?}"
            );
        }
        assert_eq!(
            hard_link_target(Path::new("./sub/./file"), true),
            Some(PathBuf::from("sub/file"))
        );
        // The same names are ordinary on other hosts.
        for target in ["NUL", "file:stream"] {
            assert_eq!(
                symlink_target_stays_inside(0, Path::new(target), false),
                Ok(0),
                "{target}"
            );
        }
    }

    /// The destination is reached through a symbolic link on the host. The
    /// tree is the real directory behind it.
    #[cfg(unix)]
    #[test]
    fn directory_download_into_a_destination_behind_a_link() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let real = workdir.path().join("real").join("deep");
        fs::create_dir_all(&real).expect("create real");
        fs::create_dir_all(workdir.path().join("outside")).expect("create outside");
        std::os::unix::fs::symlink("real/deep", workdir.path().join("alias")).expect("alias");
        let target = workdir.path().join("alias/");

        let archive = raw_archive(&[
            ("file", tar::EntryType::Regular, ""),
            ("in", tar::EntryType::Symlink, "file"),
            ("sub/in", tar::EntryType::Symlink, "../file"),
            ("out1", tar::EntryType::Symlink, ".."),
            ("out2", tar::EntryType::Symlink, "../../outside"),
            ("sub/out3", tar::EntryType::Symlink, "../.."),
        ]);
        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        assert_eq!(skipped.links.len(), 3, "{skipped:?}");
        assert_eq!(fs::read(real.join("in")).expect("read"), b"planted");
        assert_eq!(fs::read(real.join("sub/in")).expect("read"), b"planted");
        assert_no_link_leaves(&real, "destination behind a link");
    }

    /// Archive formats an ordinary `tar` can produce for one file.
    #[test]
    fn single_file_download_accepts_pax_and_long_name_archives() {
        let long_name = "n".repeat(180);
        for name in ["hello.txt", long_name.as_str()] {
            // A pax global header, then pax and GNU long-name records.
            let mut archive = Vec::new();
            let mut global = tar::Header::new_ustar();
            global.set_entry_type(tar::EntryType::XGlobalHeader);
            global.set_path("pax_global_header").expect("path");
            let record = b"30 comment=from an ordinary tar\n";
            global.set_size(record.len() as u64);
            global.set_mode(0o644);
            global.set_cksum();
            archive.extend_from_slice(global.as_bytes());
            archive.extend_from_slice(record);
            archive.resize(archive.len().next_multiple_of(512), 0);
            {
                let mut builder = tar::Builder::new(&mut archive);
                builder
                    .append_pax_extensions([("atime", b"1700000000.5".as_slice())])
                    .expect("pax record");
                let mut header = tar::Header::new_gnu();
                header.set_size(8);
                header.set_mode(0o600);
                header.set_entry_type(tar::EntryType::Regular);
                builder
                    .append_data(&mut header, name, b"trust me".as_slice())
                    .expect("append file");
                builder.finish().expect("finish");
            }

            let staging = tempfile::tempdir().expect("create staging");
            unpack_single_file_download(std::io::Cursor::new(&archive), staging.path(), name)
                .expect("unpack");
            assert_eq!(
                fs::read(staging.path().join(name)).expect("read"),
                b"trust me"
            );
            assert_eq!(fs::read_dir(staging.path()).expect("list").count(), 1);
        }
    }

    /// A stream cut in the middle of the file is a transfer failure, which
    /// the caller retries, not a refusal.
    #[test]
    fn single_file_download_reports_a_cut_stream_as_retryable() {
        let archive = build_single_file_archive("hello.txt", &[7u8; 4096]);
        for cut in [100, 512, 600, 2048] {
            let staging = tempfile::tempdir().expect("create staging");
            let result = unpack_single_file_download(
                std::io::Cursor::new(&archive[..cut]),
                staging.path(),
                "hello.txt",
            );
            if let Err(err) = result {
                assert!(sync_error_is_retryable(&err), "cut at {cut}: {err:?}");
            } else {
                // Nothing of the file arrived; the caller reports it missing.
                assert!(cut < 512, "cut at {cut} was accepted");
                assert_eq!(fs::read_dir(staging.path()).expect("list").count(), 0);
            }
            staging.close().expect("staging must be removable");
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_download_still_unpacks_read_only_directories() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let target = workdir.path().join("tree");
        let mut archive = Vec::new();
        append_directory_entry(&mut archive, "locked", 0o555);
        append_raw_entry(&mut archive, "locked/file.txt", tar::EntryType::Regular, "");
        append_raw_entry(
            &mut archive,
            "locked/link",
            tar::EntryType::Symlink,
            "file.txt",
        );
        archive.resize(archive.len() + 1024, 0);

        let skipped =
            unpack_directory_download(std::io::Cursor::new(&archive), &target).expect("unpack");
        assert_eq!(skipped, SkippedLinks::default());
        assert_eq!(
            fs::read(target.join("locked/link")).expect("read through link"),
            b"planted"
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &fs::metadata(target.join("locked"))
                .expect("stat locked")
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o555);
        // Let the temporary directory be removed.
        fs::set_permissions(
            target.join("locked"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("unlock");
    }

    #[test]
    fn single_file_download_accepts_exactly_the_requested_file() {
        let staging = tempfile::tempdir().expect("create staging");
        let archive = build_single_file_archive("hello.txt", b"trust me");
        unpack_single_file_download(std::io::Cursor::new(&archive), staging.path(), "hello.txt")
            .expect("unpack");
        assert_eq!(
            fs::read(staging.path().join("hello.txt")).expect("read"),
            b"trust me"
        );
        assert_eq!(fs::read_dir(staging.path()).expect("list").count(), 1);
    }

    /// GNU tar sends a contiguous file under an entry type of its own. It is
    /// file data like any other.
    #[test]
    fn single_file_download_accepts_a_contiguous_file() {
        let staging = tempfile::tempdir().expect("create staging");
        let archive = raw_archive(&[("hello.txt", tar::EntryType::Continuous, "")]);
        unpack_single_file_download(std::io::Cursor::new(&archive), staging.path(), "hello.txt")
            .expect("unpack");
        assert!(
            fs::symlink_metadata(staging.path().join("hello.txt"))
                .expect("stat")
                .is_file()
        );
        assert_eq!(fs::read_dir(staging.path()).expect("list").count(), 1);
    }

    /// An extra entry below a read-only directory stayed behind as
    /// `.tmp…/locked/extra.txt`. Nothing but the one file may be
    /// written, so the staging directory is always removable.
    #[test]
    fn single_file_download_refuses_any_other_archive() {
        let mut locked = Vec::new();
        append_directory_entry(&mut locked, "locked", 0o555);
        append_raw_entry(&mut locked, "locked/extra.txt", tar::EntryType::Regular, "");
        append_raw_entry(&mut locked, "hello.txt", tar::EntryType::Regular, "");
        locked.resize(locked.len() + 1024, 0);

        let archives = [
            locked,
            raw_archive(&[
                ("hello.txt", tar::EntryType::Regular, ""),
                ("extra.txt", tar::EntryType::Regular, ""),
            ]),
            raw_archive(&[
                ("hello.txt", tar::EntryType::Regular, ""),
                ("hello.txt", tar::EntryType::Regular, ""),
            ]),
            raw_archive(&[("other.txt", tar::EntryType::Regular, "")]),
            raw_archive(&[("./hello.txt", tar::EntryType::Regular, "")]),
            raw_archive(&[("sub/hello.txt", tar::EntryType::Regular, "")]),
            raw_archive(&[("../hello.txt", tar::EntryType::Regular, "")]),
            raw_archive(&[("hello.txt", tar::EntryType::Symlink, "/etc/passwd")]),
            raw_archive(&[("hello.txt", tar::EntryType::Link, "../.profile")]),
            raw_archive(&[("hello.txt", tar::EntryType::Directory, "")]),
            raw_archive(&[("hello.txt", tar::EntryType::Fifo, "")]),
            raw_archive(&[
                ("hello.txt", tar::EntryType::Regular, ""),
                ("hello.txt", tar::EntryType::Symlink, "/etc/passwd"),
            ]),
        ];
        for (index, archive) in archives.iter().enumerate() {
            let workdir = tempfile::tempdir().expect("create workdir");
            let staging = tempfile::TempDir::new_in(workdir.path()).expect("create staging");
            let err = unpack_single_file_download(
                std::io::Cursor::new(archive),
                staging.path(),
                "hello.txt",
            )
            .expect_err("archive must be refused");
            assert!(
                format!("{err}").contains("refusing the archive"),
                "archive {index}: {err}"
            );
            assert!(
                !sync_error_is_retryable(&err),
                "archive {index}: a refusal must not be retried"
            );
            let left: Vec<_> = fs::read_dir(staging.path())
                .expect("list staging")
                .map(|entry| entry.expect("entry").file_name())
                .filter(|name| name != "hello.txt")
                .collect();
            assert!(left.is_empty(), "archive {index} left {left:?}");
            staging.close().expect("staging must be removable");
            assert_eq!(
                fs::read_dir(workdir.path()).expect("list workdir").count(),
                0,
                "archive {index} left something behind"
            );
        }
    }

    #[test]
    fn single_file_download_writes_nothing_for_an_empty_archive() {
        let staging = tempfile::tempdir().expect("create staging");
        unpack_single_file_download(std::io::Cursor::new(vec![0; 1024]), staging.path(), "a.txt")
            .expect("an empty archive is reported by the caller");
        assert_eq!(fs::read_dir(staging.path()).expect("list").count(), 0);
        let err = place_downloaded_file(staging.path(), "a.txt", &staging.path().join("out"))
            .expect_err("nothing to place");
        assert!(format!("{err}").contains("did not contain the expected entry"));
    }

    #[test]
    fn single_file_download_refuses_a_name_outside_staging() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let staging = workdir.path().join("staging");
        fs::create_dir_all(&staging).expect("create staging");
        let archive = raw_archive(&[("../escaped.txt", tar::EntryType::Regular, "")]);
        for name in ["../escaped.txt", "..", "a/b"] {
            assert!(
                unpack_single_file_download(std::io::Cursor::new(&archive), &staging, name)
                    .is_err(),
                "{name}"
            );
        }
        assert!(fs::symlink_metadata(workdir.path().join("escaped.txt")).is_err());
    }

    fn build_single_file_archive(entry_path: &str, bytes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            let mut header = tar::Header::new_gnu();
            header.set_path(entry_path).expect("set tar entry path");
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append(&header, bytes).expect("append tar entry");
            builder.finish().expect("finish tar archive");
        }
        buf
    }

    fn unpack_into(archive_bytes: &[u8], staging: &Path) {
        let mut archive = tar::Archive::new(std::io::Cursor::new(archive_bytes));
        archive.unpack(staging).expect("unpack archive");
    }

    #[test]
    fn place_downloaded_file_writes_regular_file_at_dest() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let staging = workdir.path().join("staging");
        fs::create_dir_all(&staging).expect("create staging");
        let archive = build_single_file_archive("hello.txt", b"trust me");
        unpack_into(&archive, &staging);

        let dest = workdir.path().join("out.txt");
        place_downloaded_file(&staging, "hello.txt", &dest).expect("place file");

        let meta = fs::symlink_metadata(&dest).expect("stat dest");
        assert!(meta.is_file(), "dest must be a regular file, got {meta:?}");
        assert_eq!(fs::read(&dest).expect("read dest"), b"trust me");
    }

    #[test]
    fn place_downloaded_file_refuses_to_clobber_existing_directory() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let staging = workdir.path().join("staging");
        fs::create_dir_all(&staging).expect("create staging");
        let archive = build_single_file_archive("hello.txt", b"trust me");
        unpack_into(&archive, &staging);

        let dest = workdir.path().join("conflict-dir");
        fs::create_dir(&dest).expect("create conflict dir");

        let err = place_downloaded_file(&staging, "hello.txt", &dest)
            .expect_err("expected directory-clobber refusal");
        assert!(
            format!("{err}").contains("cannot overwrite directory"),
            "unexpected error: {err}"
        );
        assert!(
            fs::symlink_metadata(&dest).expect("stat dest").is_dir(),
            "dest should remain a directory after refusal"
        );
    }

    #[test]
    fn download_full_pipeline_lands_file_at_exact_dest_path() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let staging_parent = workdir.path();
        let archive = build_single_file_archive("hello.txt", b"trust me");

        let dest_str = staging_parent.join("out.txt");
        let dest_str = dest_str.to_str().unwrap();
        let final_path = resolve_file_download_target(dest_str, "hello.txt", false);
        assert_eq!(final_path, Path::new(dest_str));

        let staging = tempfile::TempDir::new_in(staging_parent).expect("staging dir");
        unpack_into(&archive, staging.path());
        place_downloaded_file(staging.path(), "hello.txt", &final_path).expect("place");

        let meta = fs::symlink_metadata(&final_path).expect("stat final");
        assert!(meta.is_file(), "expected regular file, got {meta:?}");
        assert_eq!(fs::read(&final_path).expect("read final"), b"trust me");
    }

    #[test]
    fn download_full_pipeline_places_inside_existing_directory_destination() {
        let workdir = tempfile::tempdir().expect("create workdir");
        let archive = build_single_file_archive("hello.txt", b"trust me");

        let dest_dir = workdir.path().join("out-dir");
        fs::create_dir(&dest_dir).expect("create dest dir");
        let dest_str = dest_dir.to_str().unwrap();
        let final_path = resolve_file_download_target(dest_str, "hello.txt", true);
        assert_eq!(final_path, dest_dir.join("hello.txt"));

        let staging = tempfile::TempDir::new_in(workdir.path()).expect("staging dir");
        unpack_into(&archive, staging.path());
        place_downloaded_file(staging.path(), "hello.txt", &final_path).expect("place");

        let meta = fs::symlink_metadata(&final_path).expect("stat final");
        assert!(meta.is_file());
        assert_eq!(fs::read(&final_path).expect("read final"), b"trust me");
    }

    #[cfg(unix)]
    fn run_upload_shell(
        command: &str,
        workdir: &Path,
        archive: Option<&[u8]>,
    ) -> std::process::Output {
        let mut child = Command::new("sh")
            .args(["-c", command])
            .current_dir(workdir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start upload shell");
        let write_result = child
            .stdin
            .take()
            .map(|mut stdin| stdin.write_all(archive.unwrap_or_default()));
        let output = child.wait_with_output().expect("wait for upload shell");
        if output.status.success() {
            write_result.unwrap().expect("write upload archive");
        }
        output
    }

    #[cfg(unix)]
    fn prepare_file_upload_command(
        local_path: &Path,
        dest: &str,
        workdir: &Path,
    ) -> (String, Vec<u8>) {
        let basename = local_path.file_name().expect("source basename");
        let (directory, tar_name, expected) = if file_upload_destination_needs_probe(dest) {
            let probe = run_upload_shell(&build_upload_destination_probe_cmd(dest), workdir, None);
            assert!(
                probe.status.success(),
                "destination probe failed: {}",
                String::from_utf8_lossy(&probe.stderr)
            );
            let kind = parse_upload_destination_kind(
                &decode_ssh_probe_stdout(probe.stdout).expect("decode probe"),
            )
            .expect("destination kind");
            let (directory, tar_name) = resolve_file_upload_destination(dest, basename, kind);
            (directory, tar_name, Some((dest, kind)))
        } else {
            (dest, basename.to_os_string(), None)
        };
        let mut archive = Vec::new();
        write_upload_archive(
            &mut archive,
            UploadSource::SinglePath {
                local_path: local_path.to_path_buf(),
                tar_name,
            },
        )
        .expect("write upload archive");
        (build_upload_extract_cmd(directory, expected), archive)
    }

    #[cfg(unix)]
    fn upload_file_locally(local_path: &Path, dest: &str, workdir: &Path) {
        let (command, archive) = prepare_file_upload_command(local_path, dest, workdir);
        let output = run_upload_shell(&command, workdir, Some(&archive));
        assert!(
            output.status.success(),
            "upload failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn upload_into_existing_empty_directory_preserves_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("config.json");
        fs::write(&source, b"configuration").unwrap();
        let directory = tmp.path().join("gym");
        fs::create_dir(&directory).unwrap();

        upload_file_locally(&source, directory.to_str().unwrap(), tmp.path());

        assert!(directory.is_dir(), "upload replaced the existing directory");
        assert_eq!(
            fs::read(directory.join("config.json")).unwrap(),
            b"configuration"
        );
    }

    #[cfg(unix)]
    #[test]
    fn upload_preserves_nonempty_directory_and_directory_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("config.json");
        fs::write(&source, b"configuration").unwrap();
        let directory = tmp.path().join("gym");
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("keep.txt"), b"keep").unwrap();
        let link = tmp.path().join("linked-gym");
        std::os::unix::fs::symlink("gym", &link).unwrap();

        for destination in [&directory, &link] {
            upload_file_locally(&source, destination.to_str().unwrap(), tmp.path());
            assert_eq!(
                fs::read(directory.join("config.json")).unwrap(),
                b"configuration"
            );
            assert_eq!(fs::read(directory.join("keep.txt")).unwrap(), b"keep");
        }
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("gym"));
    }

    #[cfg(unix)]
    #[test]
    fn upload_retains_file_renames_overwrites_and_trailing_slash_placement() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("config.json");
        fs::write(&source, b"configuration").unwrap();
        fs::write(tmp.path().join("existing.json"), b"old").unwrap();
        for dest in ["missing/renamed.json", "existing.json", "bare-name"] {
            upload_file_locally(&source, dest, tmp.path());
            assert_eq!(fs::read(tmp.path().join(dest)).unwrap(), b"configuration");
        }
        upload_file_locally(&source, "new-directory/", tmp.path());
        assert_eq!(
            fs::read(tmp.path().join("new-directory/config.json")).unwrap(),
            b"configuration"
        );
    }

    #[cfg(unix)]
    #[test]
    fn upload_preserves_dangling_source_symlink_and_replaces_dangling_destination() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source-link");
        std::os::unix::fs::symlink("missing-target", &source).unwrap();
        let directory = tmp.path().join("gym");
        fs::create_dir(&directory).unwrap();
        upload_file_locally(&source, "gym", tmp.path());
        assert_eq!(
            fs::read_link(directory.join("source-link")).unwrap(),
            Path::new("missing-target")
        );

        let regular_source = tmp.path().join("config.json");
        fs::write(&regular_source, b"configuration").unwrap();
        let dangling_dest = tmp.path().join("dangling-dest");
        std::os::unix::fs::symlink("missing-target", &dangling_dest).unwrap();
        upload_file_locally(&regular_source, "dangling-dest", tmp.path());
        assert!(fs::symlink_metadata(&dangling_dest).unwrap().is_file());
        assert_eq!(fs::read(&dangling_dest).unwrap(), b"configuration");
        assert!(!tmp.path().join("missing-target").exists());
    }

    #[cfg(unix)]
    #[test]
    fn upload_quotes_shell_metacharacters_and_leading_dashes() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("config '$(touch source-injected)'\n.json");
        fs::write(&source, b"configuration").unwrap();
        let dest = "-gym '$(touch destination-injected)'\n";
        let directory = tmp.path().join(dest);
        fs::create_dir(&directory).unwrap();

        upload_file_locally(&source, dest, tmp.path());
        assert_eq!(
            fs::read(directory.join(source.file_name().unwrap())).unwrap(),
            b"configuration"
        );
        assert!(!tmp.path().join("source-injected").exists());
        assert!(!tmp.path().join("destination-injected").exists());
    }

    #[cfg(unix)]
    #[test]
    fn upload_probe_rejects_invalid_parents_instead_of_reporting_missing() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("file-parent"), b"keep").unwrap();
        std::os::unix::fs::symlink("missing-parent", tmp.path().join("link-parent")).unwrap();
        for dest in [
            "file-parent/child",
            "file-parent/nested/child",
            "link-parent/child",
        ] {
            let output =
                run_upload_shell(&build_upload_destination_probe_cmd(dest), tmp.path(), None);
            assert!(!output.status.success(), "invalid parent accepted: {dest}");
            assert!(
                output.stdout.is_empty(),
                "probe must not emit missing on failure"
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains("parent is not a directory"));
        }
        assert!(parse_upload_destination_kind("").is_err());
        assert!(parse_upload_destination_kind("directory\nunexpected").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn upload_probe_rejects_unsearchable_parent_instead_of_reporting_missing() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("private");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o600)).unwrap();
        // Root can search this directory despite its mode, so run the denial
        // assertion only when the test process is subject to these permissions.
        let can_search = run_upload_shell("test -x private", tmp.path(), None)
            .status
            .success();
        let output = run_upload_shell(
            &build_upload_destination_probe_cmd("private/nested/config.json"),
            tmp.path(),
            None,
        );
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        if !can_search {
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8_lossy(&output.stderr).contains("cannot inspect"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn upload_rejects_detected_destination_type_changes_before_extraction() {
        for initial_kind in [
            UploadDestinationKind::Missing,
            UploadDestinationKind::File,
            UploadDestinationKind::Directory,
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let source = tmp.path().join("config.json");
            fs::write(&source, b"configuration").unwrap();
            let destination = tmp.path().join("destination");
            match initial_kind {
                UploadDestinationKind::Directory => fs::create_dir(&destination).unwrap(),
                UploadDestinationKind::File => fs::write(&destination, b"old").unwrap(),
                UploadDestinationKind::Missing => {}
            }
            let (command, archive) =
                prepare_file_upload_command(&source, "destination", tmp.path());
            if initial_kind == UploadDestinationKind::Directory {
                fs::remove_dir(&destination).unwrap();
                fs::write(&destination, b"replacement").unwrap();
            } else {
                if initial_kind == UploadDestinationKind::File {
                    fs::remove_file(&destination).unwrap();
                }
                fs::create_dir(&destination).unwrap();
                fs::write(destination.join("keep.txt"), b"keep").unwrap();
            }
            let output = run_upload_shell(&command, tmp.path(), Some(&archive));
            assert_eq!(
                output.status.code(),
                Some(openshell_core::upload::DESTINATION_CHANGED_EXIT_CODE)
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains("changed type"));
            if initial_kind == UploadDestinationKind::Directory {
                assert_eq!(fs::read(&destination).unwrap(), b"replacement");
            } else {
                assert_eq!(fs::read(destination.join("keep.txt")).unwrap(), b"keep");
                assert!(!destination.join("config.json").exists());
            }
        }
        assert!(!sync_error_is_retryable(&miette::miette!(
            "upload destination changed type before extraction; retry the upload"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn upload_file_list_keeps_selection_and_directory_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("selected.json"), b"selected").unwrap();
        fs::write(source.join("ignored.json"), b"ignored").unwrap();
        let mut archive = Vec::new();
        write_upload_archive(
            &mut archive,
            UploadSource::FileList {
                base_dir: source,
                files: vec!["selected.json".into()],
                archive_prefix: Some("source".into()),
            },
        )
        .unwrap();
        let output = run_upload_shell(
            &build_upload_extract_cmd("destination", None),
            tmp.path(),
            Some(&archive),
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read(tmp.path().join("destination/source/selected.json")).unwrap(),
            b"selected"
        );
        assert!(!tmp.path().join("destination/source/ignored.json").exists());
    }

    #[test]
    fn upload_destination_probe_preserves_explicit_directory_and_top_level_rules() {
        for path in ["/sandbox", "/sandbox/", "relative/", "/"] {
            assert!(!file_upload_destination_needs_probe(path), "{path}");
        }
        for path in ["/sandbox/config.json", "relative", ".", "nested/directory"] {
            assert!(file_upload_destination_needs_probe(path), "{path}");
        }
    }

    #[test]
    fn directory_upload_prefix_uses_basename_for_named_directories() {
        assert_eq!(
            directory_upload_prefix(Path::new("/tmp/upload-test")),
            std::ffi::OsString::from("upload-test")
        );
        assert_eq!(
            directory_upload_prefix(Path::new("foo")),
            std::ffi::OsString::from("foo")
        );
        assert_eq!(
            directory_upload_prefix(Path::new("./parent/nested")),
            std::ffi::OsString::from("nested")
        );
    }

    #[test]
    fn directory_upload_prefix_falls_back_to_dot_for_basename_less_paths() {
        assert_eq!(
            directory_upload_prefix(Path::new(".")),
            std::ffi::OsString::from(".")
        );
        assert_eq!(
            directory_upload_prefix(Path::new("/")),
            std::ffi::OsString::from(".")
        );
    }

    #[test]
    fn file_list_archive_prefix_uses_named_directory_basename() {
        let tmpdir = tempfile::tempdir().expect("create tmpdir");
        let source = tmpdir.path().join("source-dir");
        let file = tmpdir.path().join("file.txt");
        fs::create_dir_all(&source).expect("create source dir");
        fs::write(&file, "file").expect("write file");

        assert_eq!(
            file_list_archive_prefix(&source),
            Some(PathBuf::from("source-dir"))
        );
        assert_eq!(file_list_archive_prefix(Path::new(".")), None);
        assert_eq!(file_list_archive_prefix(&file), None);
    }

    #[derive(Debug)]
    struct UploadArchiveEntry {
        path: String,
        #[cfg_attr(not(unix), allow(dead_code))]
        entry_type: tar::EntryType,
        #[cfg_attr(not(unix), allow(dead_code))]
        link_name: Option<String>,
    }

    fn upload_archive_entries(source: UploadSource) -> Vec<UploadArchiveEntry> {
        let mut bytes = Vec::new();
        write_upload_archive(&mut bytes, source).expect("write upload archive");
        let mut archive = tar::Archive::new(std::io::Cursor::new(bytes));
        let entries = archive.entries().expect("read archive entries");
        let mut entries = entries
            .map(|entry| {
                let entry = entry.expect("read archive entry");
                let path = entry
                    .path()
                    .expect("read archive path")
                    .to_string_lossy()
                    .into_owned();
                let entry_type = entry.header().entry_type();
                let link_name = entry
                    .link_name()
                    .expect("read archive link")
                    .map(|link| link.to_string_lossy().into_owned());

                UploadArchiveEntry {
                    path,
                    entry_type,
                    link_name,
                }
            })
            .collect::<Vec<_>>();
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        entries
    }

    fn upload_archive_paths(source: UploadSource) -> Vec<String> {
        let mut paths = upload_archive_entries(source)
            .into_iter()
            .map(|entry| entry.path)
            .collect::<Vec<_>>();
        paths.sort();
        paths
    }

    #[test]
    fn file_list_archive_preserves_directory_prefix_when_requested() {
        let tmpdir = tempfile::tempdir().expect("create tmpdir");
        let base_dir = tmpdir.path().join("nested");
        fs::create_dir_all(base_dir.join("inner")).expect("create dirs");
        fs::write(base_dir.join("file.txt"), "file").expect("write file");
        fs::write(base_dir.join("inner/child.txt"), "child").expect("write child");

        let paths = upload_archive_paths(UploadSource::FileList {
            base_dir,
            files: vec!["file.txt".into(), "inner/child.txt".into()],
            archive_prefix: Some(PathBuf::from("nested")),
        });

        assert_eq!(paths, vec!["nested/file.txt", "nested/inner/child.txt"]);
    }

    #[test]
    fn file_list_archive_stays_flat_without_directory_prefix() {
        let tmpdir = tempfile::tempdir().expect("create tmpdir");
        let base_dir = tmpdir.path().join("nested");
        fs::create_dir_all(base_dir.join("inner")).expect("create dirs");
        fs::write(base_dir.join("file.txt"), "file").expect("write file");
        fs::write(base_dir.join("inner/child.txt"), "child").expect("write child");

        let paths = upload_archive_paths(UploadSource::FileList {
            base_dir,
            files: vec!["file.txt".into(), "inner/child.txt".into()],
            archive_prefix: None,
        });

        assert_eq!(paths, vec!["file.txt", "inner/child.txt"]);
    }

    #[test]
    fn single_directory_archive_preserves_directory_basename() {
        let tmpdir = tempfile::tempdir().expect("create tmpdir");
        let source = tmpdir.path().join("source-dir");
        fs::create_dir_all(source.join("inner")).expect("create dirs");
        fs::write(source.join("file.txt"), "file").expect("write file");
        fs::write(source.join("inner/child.txt"), "child").expect("write child");

        let paths = upload_archive_paths(UploadSource::SinglePath {
            local_path: source,
            tar_name: "source-dir".into(),
        });

        assert!(paths.contains(&"source-dir/file.txt".to_string()));
        assert!(paths.contains(&"source-dir/inner/child.txt".to_string()));
        assert!(paths.iter().all(|path| path.starts_with("source-dir/")));
    }

    #[cfg(unix)]
    #[test]
    fn single_directory_archive_preserves_symlink_entries() {
        let tmpdir = tempfile::tempdir().expect("create tmpdir");
        let source = tmpdir.path().join("source-dir");
        fs::create_dir_all(source.join("real-dir")).expect("create dirs");
        fs::write(source.join("real-dir/file.txt"), "file").expect("write file");
        std::os::unix::fs::symlink("real-dir", source.join("link-dir")).expect("create symlink");

        let entries = upload_archive_entries(UploadSource::SinglePath {
            local_path: source,
            tar_name: "source-dir".into(),
        });

        let symlink = entries
            .iter()
            .find(|entry| entry.path == "source-dir/link-dir")
            .expect("symlink archive entry");
        assert_eq!(symlink.entry_type, tar::EntryType::Symlink);
        assert_eq!(symlink.link_name.as_deref(), Some("real-dir"));
        assert!(
            entries
                .iter()
                .all(|entry| entry.path != "source-dir/link-dir/file.txt"),
            "symlink target should not be expanded into the archive: {entries:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_list_archive_preserves_symlink_entries() {
        let tmpdir = tempfile::tempdir().expect("create tmpdir");
        let base_dir = tmpdir.path().join("nested");
        fs::create_dir_all(base_dir.join("real-dir")).expect("create dirs");
        fs::write(base_dir.join("real-dir/file.txt"), "file").expect("write file");
        std::os::unix::fs::symlink("real-dir", base_dir.join("link-dir")).expect("create symlink");

        let entries = upload_archive_entries(UploadSource::FileList {
            base_dir,
            files: vec!["link-dir".into()],
            archive_prefix: Some(PathBuf::from("nested")),
        });

        assert_eq!(entries.len(), 1, "unexpected archive entries: {entries:?}");
        let symlink = &entries[0];
        assert_eq!(symlink.path, "nested/link-dir");
        assert_eq!(symlink.entry_type, tar::EntryType::Symlink);
        assert_eq!(symlink.link_name.as_deref(), Some("real-dir"));
    }

    #[cfg(unix)]
    #[test]
    fn single_symlink_archive_preserves_link_target() {
        let tmpdir = tempfile::tempdir().expect("create tmpdir");
        fs::write(tmpdir.path().join("target.txt"), "target").expect("write target");
        let link = tmpdir.path().join("link.txt");
        std::os::unix::fs::symlink("target.txt", &link).expect("create symlink");

        let entries = upload_archive_entries(UploadSource::SinglePath {
            local_path: link,
            tar_name: "uploaded-link.txt".into(),
        });

        assert_eq!(entries.len(), 1, "unexpected archive entries: {entries:?}");
        assert_eq!(entries[0].path, "uploaded-link.txt");
        assert_eq!(entries[0].entry_type, tar::EntryType::Symlink);
        assert_eq!(entries[0].link_name.as_deref(), Some("target.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_single_symlink_archive_preserves_link_target() {
        let tmpdir = tempfile::tempdir().expect("create tmpdir");
        let link = tmpdir.path().join("dangling-link.txt");
        std::os::unix::fs::symlink("missing.txt", &link).expect("create symlink");

        let entries = upload_archive_entries(UploadSource::SinglePath {
            local_path: link,
            tar_name: "dangling-link.txt".into(),
        });

        assert_eq!(entries.len(), 1, "unexpected archive entries: {entries:?}");
        assert_eq!(entries[0].path, "dangling-link.txt");
        assert_eq!(entries[0].entry_type, tar::EntryType::Symlink);
        assert_eq!(entries[0].link_name.as_deref(), Some("missing.txt"));
    }

    #[test]
    fn split_sandbox_path_handles_root_and_bare_names() {
        // File directly under root
        assert_eq!(split_sandbox_path("/.bashrc"), ("/", ".bashrc"));
        // No directory component at all
        assert_eq!(split_sandbox_path("file.txt"), (".", "file.txt"));
    }
}
