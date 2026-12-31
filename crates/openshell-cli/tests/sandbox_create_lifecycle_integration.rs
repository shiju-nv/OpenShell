// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(not(target_os = "windows"))]

mod helpers;

use helpers::TempDir;
use helpers::{Environment, build_ca, build_client_cert, build_server_cert};
use openshell_bootstrap::load_last_sandbox;
use openshell_cli::run;
use openshell_cli::tls::TlsOptions;
use openshell_core::driver_utils::{CONDITION_POD_EVICTION, CONDITION_POD_FAILED};
use openshell_core::proto::{
    AttachSandboxProviderRequest, AttachSandboxProviderResponse, CreateProviderRequest,
    CreateSandboxRequest, CreateSandboxTemplateRequest, CreateSshSessionRequest,
    CreateSshSessionResponse, DeleteProviderRequest, DeleteProviderResponse, DeleteSandboxRequest,
    DeleteSandboxResponse, DeleteSandboxTemplateRequest, DetachSandboxProviderRequest,
    DetachSandboxProviderResponse, ExecSandboxEvent, ExecSandboxExit, ExecSandboxRequest,
    GetGatewayConfigRequest, GetGatewayConfigResponse, GetProviderRequest, GetSandboxConfigRequest,
    GetSandboxConfigResponse, GetSandboxProviderEnvironmentRequest,
    GetSandboxProviderEnvironmentResponse, GetSandboxRequest, GetSandboxTemplateRequest,
    GpuResourceRequirements, HealthRequest, HealthResponse, ListProvidersRequest,
    ListProvidersResponse, ListSandboxProvidersRequest, ListSandboxProvidersResponse,
    ListSandboxTemplatesRequest, ListSandboxTemplatesResponse, ListSandboxesRequest,
    ListSandboxesResponse, PlatformEvent, Provider, ProviderResponse, RevokeSshSessionRequest,
    RevokeSshSessionResponse, Sandbox, SandboxCondition, SandboxLogLine, SandboxPhase,
    SandboxResponse, SandboxStatus, SandboxStreamEvent, SandboxTemplateResponse,
    SandboxWorkloadTemplate, ServiceAuthorizationMode, ServiceBackendHttpVersion, ServiceEndpoint,
    ServiceStatus, SettingValue, TcpForwardFrame, TcpForwardInit, TcpRelayTarget,
    UpdateProviderRequest, WatchSandboxRequest, exec_sandbox_event, sandbox_stream_event,
    tcp_forward_frame, tcp_forward_init,
};
use openshell_core::rpc_error::StatusExt as _;
use openshell_server::test_support::grpc::open_shell_server::{OpenShell, OpenShellServer};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, mpsc};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Certificate as TlsCertificate, Identity, Server, ServerTlsConfig};
use tonic::{Response, Status};

fn selected_workspace(
    scope: &Option<openshell_core::proto::datamodel::v1::WorkspaceSelector>,
) -> Option<&str> {
    match scope.as_ref()?.selection.as_ref()? {
        openshell_core::proto::datamodel::v1::workspace_selector::Selection::Workspace(
            workspace,
        ) => Some(workspace),
        openshell_core::proto::datamodel::v1::workspace_selector::Selection::AllWorkspaces(_) => {
            None
        }
    }
}

const PUBLISHED_HOST_KEY: &str = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA";

#[derive(Clone, Default)]
struct SandboxState {
    /// Make `ListProviderProfiles` fail while every other RPC keeps working,
    /// so a catalog lookup failure can be told apart from an empty catalog.
    fail_list_provider_profiles: Arc<AtomicBool>,
    reject_cedar_policy: Arc<AtomicBool>,
    health_requests: Arc<AtomicUsize>,
    deleted_names: Arc<Mutex<Vec<Vec<String>>>>,
    create_requests: Arc<Mutex<Vec<CreateSandboxRequest>>>,
    policy_update_requests: Arc<AtomicUsize>,
    /// The policy `GetSandboxConfig` returns.
    sandbox_config_policy: Arc<Mutex<Option<openshell_core::proto::SandboxPolicy>>>,
    /// Scripted `create_sandbox` failures, oldest first. Empty means success.
    create_failures: Arc<Mutex<VecDeque<Status>>>,
    /// Delay applied by `create_sandbox` before it answers, to spend a retry
    /// budget the way a slow gateway would.
    create_delay: Arc<Mutex<Option<Duration>>>,
    /// Directory the mock gateway hands out as a rootfs tar upload target.
    rootfs_staging_dir: Arc<Mutex<Option<std::path::PathBuf>>>,
    /// Every `BeginRootfsTarStaging` request, in call order.
    staging_requests: Arc<Mutex<Vec<openshell_core::proto::BeginRootfsTarStagingRequest>>>,
    /// Scripted `get_sandbox` failures, oldest first.
    get_sandbox_failures: Arc<Mutex<VecDeque<Status>>>,
    /// Delay applied by `get_sandbox` before it answers, so a test can hold a
    /// holder poll past the client's retry budget.
    get_sandbox_delay: Arc<Mutex<Option<Duration>>>,
    /// Scripted `get_sandbox` phases, oldest first; `Ready` when empty.
    get_sandbox_phases: Arc<Mutex<VecDeque<SandboxPhase>>>,
    /// Ordered `get_sandbox` outcomes that interleave phases with missing
    /// sandboxes. Checked before `get_sandbox_failures` and
    /// `get_sandbox_phases`.
    get_sandbox_script: Arc<Mutex<VecDeque<GetSandboxOutcome>>>,
    /// Scripted `x-openshell-owner` response headers for `get_sandbox`, oldest
    /// first. `None` leaves that response unrouted.
    get_sandbox_owner: Arc<Mutex<VecDeque<Option<&'static str>>>>,
    /// Scripted `exec_sandbox` outcomes, oldest first. Empty opens an empty
    /// relay, the response every non-exec test already got.
    exec_outcomes: Arc<Mutex<VecDeque<ExecOutcome>>>,
    /// The `x-openshell-replica` header of every `exec_sandbox` call, in call
    /// order, so a test can assert where each resend was routed.
    exec_requests: Arc<Mutex<Vec<Option<String>>>>,
    expose_service_requests: Arc<Mutex<Vec<openshell_core::proto::ExposeServiceRequest>>>,
    expose_service_supports_http2: Arc<AtomicBool>,
    fail_delete_sandbox_message: Arc<Mutex<Option<String>>>,
    stop_response: Arc<Mutex<Option<Sandbox>>>,
    vm_error_after_started: Arc<AtomicBool>,
    clean_eof_after_provisioning: Arc<AtomicBool>,
    vm_error_with_observed_exit: Arc<AtomicBool>,
    vm_slow_progress_before_ready: Arc<AtomicBool>,
    vm_log_churn_before_ready: Arc<AtomicBool>,
    ready_before_create_returns: Arc<AtomicBool>,
    terminal_before_relay: Arc<AtomicBool>,
    terminal_after_provisional_container_exit: Arc<AtomicBool>,
    provisional_container_exit_without_result: Arc<AtomicBool>,
    provisional_container_exit_sent: Arc<Notify>,
    /// Notified when the fixture sends the evicted sandbox event.
    evicted_sent: Arc<Notify>,
    /// Report a terminal `Error` sandbox whose `PodFailed` Ready message names
    /// the kubelet eviction reason, with no exit code and no canonical result
    /// following.
    terminal_evicted: Arc<AtomicBool>,
    ssh_session_failures_remaining: Arc<AtomicUsize>,
    ssh_session_requests: Arc<AtomicUsize>,
    ssh_requests_with_cached_bearer: Arc<AtomicUsize>,
    replace_after_first_ssh_revoke: Arc<AtomicBool>,
    ssh_session_revocations: Arc<AtomicUsize>,
    revoked_ssh_tokens: Arc<Mutex<Vec<String>>>,
    /// Reject token-less `ForwardTcp` inits the way a gateway that predates
    /// principal-authorized TCP forwards does.
    forward_requires_session_token: Arc<AtomicBool>,
    /// Every `TcpForwardInit` received, including rejected ones.
    forward_inits: Arc<Mutex<Vec<TcpForwardInit>>>,
    forward_token_rejections: Arc<AtomicUsize>,
    global_settings: Arc<Mutex<HashMap<String, SettingValue>>>,
    gateway_config_requests: Arc<AtomicUsize>,
    providers: Arc<Mutex<Vec<Provider>>>,
    provider_create_requests: Arc<AtomicUsize>,
    list_requests: Arc<Mutex<Vec<ListSandboxesRequest>>>,
    list_response: Arc<Mutex<Vec<Sandbox>>>,
    /// Answer a list as a gateway older than child sandboxes does: ignore
    /// the `parent` filter, return every sandbox, and name no parent.
    ignore_parent_filter: Arc<AtomicBool>,
    /// Answer a list by parent as a gateway does when no sandbox has that
    /// name.
    parent_is_missing: Arc<AtomicBool>,
    template_create_requests: Arc<Mutex<Vec<CreateSandboxTemplateRequest>>>,
    template_get_requests: Arc<Mutex<Vec<GetSandboxTemplateRequest>>>,
    template_list_requests: Arc<Mutex<Vec<ListSandboxTemplatesRequest>>>,
    template_delete_requests: Arc<Mutex<Vec<DeleteSandboxTemplateRequest>>>,
}

impl SandboxState {
    fn ssh_sandbox_id(&self, name: &str) -> String {
        if self.replace_after_first_ssh_revoke.load(Ordering::SeqCst)
            && self.ssh_session_revocations.load(Ordering::SeqCst) > 0
        {
            return format!("replacement-{name}");
        }
        format!("id-{name}")
    }
}

#[derive(Clone, Default)]
struct TestOpenShell {
    state: SandboxState,
}

/// One scripted `get_sandbox` observation.
#[derive(Clone, Copy)]
enum GetSandboxOutcome {
    Phase(SandboxPhase),
    Missing,
    /// A holder with a specific id, to script a name that changes hands.
    Holder {
        id: &'static str,
        phase: SandboxPhase,
    },
    /// A holder response without object metadata, as an unusual gateway would
    /// omit it.
    NoMetadata(SandboxPhase),
}

/// One scripted `exec_sandbox` outcome.
enum ExecOutcome {
    /// Reject the exec before a relay opens, as the gateway readiness gate
    /// does.
    Reject(Status),
    /// Open a relay that reports a clean exit with this code.
    Exit(i32),
}

#[tonic::async_trait]
impl OpenShell for TestOpenShell {
    // The rejected-suspend test checks that this error preserves active forwards.
    async fn suspend_sandbox(
        &self,
        _request: tonic::Request<openshell_core::proto::SuspendSandboxRequest>,
    ) -> Result<Response<SandboxResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn begin_rootfs_tar_staging(
        &self,
        request: tonic::Request<openshell_core::proto::BeginRootfsTarStagingRequest>,
    ) -> Result<Response<openshell_core::proto::BeginRootfsTarStagingResponse>, Status> {
        let request = request.into_inner();
        let Some(dir) = self.state.rootfs_staging_dir.lock().await.clone() else {
            return Err(Status::unimplemented("not used by this test server"));
        };
        let mut requests = self.state.staging_requests.lock().await;
        let token = format!("staging-token-{}", requests.len());
        requests.push(request);
        Ok(Response::new(
            openshell_core::proto::BeginRootfsTarStagingResponse {
                staging_token: token.clone(),
                upload_path: dir.join(format!("{token}.tar")).display().to_string(),
                max_bytes: 1 << 20,
                expiration_time: None,
            },
        ))
    }

    async fn health(
        &self,
        _request: tonic::Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        self.state.health_requests.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(HealthResponse {
            status: ServiceStatus::Healthy.into(),
            version: "test".to_string(),
        }))
    }

    async fn get_gateway_info(
        &self,
        _request: tonic::Request<openshell_core::proto::GetGatewayInfoRequest>,
    ) -> Result<Response<openshell_core::proto::GetGatewayInfoResponse>, Status> {
        Err(Status::permission_denied("platform administrator required"))
    }
    async fn create_sandbox(
        &self,
        request: tonic::Request<CreateSandboxRequest>,
    ) -> Result<Response<SandboxResponse>, Status> {
        let request = request.into_inner();
        let name = request.name.clone();
        let service_urls = request
            .service_exposures
            .iter()
            .map(|exposure| {
                (
                    exposure.service.clone(),
                    "https://default--sandbox.openshell.localhost:17670/".to_string(),
                )
            })
            .collect();
        let cedar = request
            .spec
            .as_ref()
            .and_then(|spec| spec.policy.as_ref())
            .is_some_and(openshell_core::proto::SandboxPolicy::is_cedar);
        self.state.create_requests.lock().await.push(request);
        if cedar && self.state.reject_cedar_policy.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition(
                "this gateway was built without Cedar policy support",
            ));
        }
        let delay = *self.state.create_delay.lock().await;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let failure = self.state.create_failures.lock().await.pop_front();
        if let Some(status) = failure {
            return Err(status);
        }
        let sandbox_name = if name.is_empty() {
            "test-sandbox".to_string()
        } else {
            name
        };

        let mut sandbox = Sandbox {
            metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
                id: format!("id-{sandbox_name}"),
                name: sandbox_name,
                created_time: None,
                labels: HashMap::new(),
                resource_version: 0,
                annotations: HashMap::new(),
                workspace: String::new(),
                deletion_time: None,
            }),
            ..Sandbox::default()
        };
        sandbox.set_phase(
            if self
                .state
                .ready_before_create_returns
                .load(Ordering::SeqCst)
            {
                SandboxPhase::Ready as i32
            } else {
                SandboxPhase::Provisioning as i32
            },
        );
        Ok(Response::new(SandboxResponse {
            application_service_urls: HashMap::new(),
            gateway_service_urls: HashMap::new(),
            sandbox: Some(sandbox),
            service_urls,
        }))
    }

    async fn stop_sandbox(
        &self,
        _request: tonic::Request<openshell_core::proto::StopSandboxRequest>,
    ) -> Result<Response<SandboxResponse>, Status> {
        let sandbox = self
            .state
            .stop_response
            .lock()
            .await
            .clone()
            .ok_or_else(|| Status::unimplemented("unused"))?;
        Ok(Response::new(SandboxResponse {
            sandbox: Some(sandbox),
            ..Default::default()
        }))
    }

    async fn get_sandbox(
        &self,
        request: tonic::Request<GetSandboxRequest>,
    ) -> Result<Response<SandboxResponse>, Status> {
        let request = request.into_inner();
        let name = request.name;
        let delay = *self.state.get_sandbox_delay.lock().await;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let scripted_outcome = self.state.get_sandbox_script.lock().await.pop_front();
        let (phase, id): (SandboxPhase, Option<String>) = match scripted_outcome {
            Some(GetSandboxOutcome::Missing) => {
                return Err(Status::not_found("sandbox not found"));
            }
            Some(GetSandboxOutcome::Phase(phase)) => {
                (phase, Some(self.state.ssh_sandbox_id(&name)))
            }
            Some(GetSandboxOutcome::Holder { id, phase }) => (phase, Some(id.to_string())),
            Some(GetSandboxOutcome::NoMetadata(phase)) => (phase, None),
            None => {
                let failure = self.state.get_sandbox_failures.lock().await.pop_front();
                if let Some(status) = failure {
                    return Err(status);
                }
                let phase = self
                    .state
                    .get_sandbox_phases
                    .lock()
                    .await
                    .pop_front()
                    .unwrap_or(SandboxPhase::Ready);
                (phase, Some(self.state.ssh_sandbox_id(&name)))
            }
        };
        let mut sandbox = Sandbox {
            metadata: id.map(|id| openshell_core::proto::datamodel::v1::ObjectMeta {
                id,
                name,
                created_time: None,
                labels: HashMap::new(),
                resource_version: 0,
                annotations: HashMap::new(),
                workspace: String::new(),
                deletion_time: None,
            }),
            host_key_fingerprint: PUBLISHED_HOST_KEY.to_string(),
            ..Sandbox::default()
        };
        sandbox.set_phase(phase as i32);
        let owner = self
            .state
            .get_sandbox_owner
            .lock()
            .await
            .pop_front()
            .flatten();
        let mut response = Response::new(SandboxResponse {
            application_service_urls: HashMap::new(),
            gateway_service_urls: HashMap::new(),
            sandbox: Some(sandbox),
            service_urls: HashMap::new(),
        });
        if let Some(owner) = owner {
            response.metadata_mut().insert(
                openshell_core::replica_routing::OWNER_REPLICA_HEADER,
                owner.parse().expect("ascii owner replica"),
            );
        }
        Ok(response)
    }

    async fn list_sandboxes(
        &self,
        request: tonic::Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        let request = request.into_inner();
        let ignores_parent = self.state.ignore_parent_filter.load(Ordering::SeqCst);
        if !request.parent.is_empty()
            && !ignores_parent
            && self.state.parent_is_missing.load(Ordering::SeqCst)
        {
            return Err(Status::not_found(format!(
                "parent sandbox '{}' not found",
                request.parent
            )));
        }
        let sandboxes = self
            .state
            .list_response
            .lock()
            .await
            .iter()
            .filter(|sandbox| {
                request.parent.is_empty()
                    || ignores_parent
                    || sandbox
                        .parent
                        .as_ref()
                        .is_some_and(|parent| parent.name == request.parent)
            })
            .cloned()
            .collect();
        // A gateway that applies the filter names the parent it listed.
        let parent = (!request.parent.is_empty() && !ignores_parent).then(|| {
            openshell_core::proto::SandboxParent {
                name: request.parent.clone(),
                id: format!("id-{}", request.parent),
            }
        });
        self.state.list_requests.lock().await.push(request);
        Ok(Response::new(ListSandboxesResponse {
            sandboxes,
            next_page_token: String::new(),
            parent,
        }))
    }

    async fn create_sandbox_template(
        &self,
        request: tonic::Request<CreateSandboxTemplateRequest>,
    ) -> Result<Response<SandboxTemplateResponse>, Status> {
        let request = request.into_inner();
        let mut template = request.template.clone().unwrap_or_default();
        let name = template
            .metadata
            .as_ref()
            .map_or_else(|| "template".to_string(), |metadata| metadata.name.clone());
        template.metadata = Some(openshell_core::proto::datamodel::v1::ObjectMeta {
            id: format!("template-{name}"),
            name,
            created_time: openshell_core::time::timestamp_from_millis(0).ok(),
            labels: template
                .metadata
                .as_ref()
                .map(|metadata| metadata.labels.clone())
                .unwrap_or_default(),
            resource_version: 1,
            annotations: HashMap::new(),
            workspace: selected_workspace(&request.workspace_scope)
                .unwrap_or_default()
                .to_string(),
            deletion_time: None,
        });
        self.state
            .template_create_requests
            .lock()
            .await
            .push(request);
        Ok(Response::new(SandboxTemplateResponse {
            template: Some(template),
        }))
    }

    async fn get_sandbox_template(
        &self,
        request: tonic::Request<GetSandboxTemplateRequest>,
    ) -> Result<Response<SandboxTemplateResponse>, Status> {
        let request = request.into_inner();
        self.state
            .template_get_requests
            .lock()
            .await
            .push(request.clone());
        Ok(Response::new(SandboxTemplateResponse {
            template: Some(SandboxWorkloadTemplate {
                metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
                    id: format!("template-{}", request.name),
                    name: request.name,
                    created_time: openshell_core::time::timestamp_from_millis(0).ok(),
                    labels: HashMap::new(),
                    resource_version: 1,
                    annotations: HashMap::new(),
                    workspace: selected_workspace(&request.workspace_scope)
                        .unwrap_or_default()
                        .to_string(),
                    deletion_time: None,
                }),
                spec: None,
            }),
        }))
    }

    async fn list_sandbox_templates(
        &self,
        request: tonic::Request<ListSandboxTemplatesRequest>,
    ) -> Result<Response<ListSandboxTemplatesResponse>, Status> {
        self.state
            .template_list_requests
            .lock()
            .await
            .push(request.into_inner());
        Ok(Response::new(ListSandboxTemplatesResponse {
            templates: Vec::new(),
            next_page_token: String::new(),
        }))
    }

    async fn delete_sandbox_template(
        &self,
        request: tonic::Request<DeleteSandboxTemplateRequest>,
    ) -> Result<Response<openshell_core::proto::DeleteSandboxTemplateResponse>, Status> {
        self.state
            .template_delete_requests
            .lock()
            .await
            .push(request.into_inner());
        Ok(Response::new(
            openshell_core::proto::DeleteSandboxTemplateResponse {
                outcome: openshell_core::proto::DeletionOutcome::Completed.into(),
            },
        ))
    }

    async fn list_sandbox_providers(
        &self,
        _request: tonic::Request<ListSandboxProvidersRequest>,
    ) -> Result<Response<ListSandboxProvidersResponse>, Status> {
        Ok(Response::new(ListSandboxProvidersResponse::default()))
    }

    async fn attach_sandbox_provider(
        &self,
        _request: tonic::Request<AttachSandboxProviderRequest>,
    ) -> Result<Response<AttachSandboxProviderResponse>, Status> {
        Ok(Response::new(AttachSandboxProviderResponse::default()))
    }

    async fn detach_sandbox_provider(
        &self,
        _request: tonic::Request<DetachSandboxProviderRequest>,
    ) -> Result<Response<DetachSandboxProviderResponse>, Status> {
        Ok(Response::new(DetachSandboxProviderResponse::default()))
    }

    async fn delete_sandbox(
        &self,
        request: tonic::Request<DeleteSandboxRequest>,
    ) -> Result<Response<DeleteSandboxResponse>, Status> {
        let request = request.into_inner();
        self.state
            .deleted_names
            .lock()
            .await
            .push(vec![request.name.clone()]);
        let delete_failure = self.state.fail_delete_sandbox_message.lock().await.take();
        if let Some(message) = delete_failure {
            return Err(Status::internal(message));
        }
        Ok(Response::new(DeleteSandboxResponse {
            sandbox_id: String::new(),
            outcome: openshell_core::proto::DeletionOutcome::Completed.into(),
        }))
    }

    async fn get_sandbox_config(
        &self,
        _request: tonic::Request<GetSandboxConfigRequest>,
    ) -> Result<Response<GetSandboxConfigResponse>, Status> {
        Ok(Response::new(GetSandboxConfigResponse {
            policy: self.state.sandbox_config_policy.lock().await.clone(),
            ..Default::default()
        }))
    }

    async fn get_gateway_config(
        &self,
        _request: tonic::Request<GetGatewayConfigRequest>,
    ) -> Result<Response<GetGatewayConfigResponse>, Status> {
        self.state
            .gateway_config_requests
            .fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(GetGatewayConfigResponse {
            settings: self.state.global_settings.lock().await.clone(),
            settings_revision: 1,
        }))
    }

    async fn get_sandbox_provider_environment(
        &self,
        _request: tonic::Request<GetSandboxProviderEnvironmentRequest>,
    ) -> Result<Response<GetSandboxProviderEnvironmentResponse>, Status> {
        Ok(Response::new(
            GetSandboxProviderEnvironmentResponse::default(),
        ))
    }

    async fn create_ssh_session(
        &self,
        request: tonic::Request<CreateSshSessionRequest>,
    ) -> Result<Response<CreateSshSessionResponse>, Status> {
        if request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            == Some("Bearer cached-access-token")
        {
            self.state
                .ssh_requests_with_cached_bearer
                .fetch_add(1, Ordering::SeqCst);
        }
        self.state
            .ssh_session_requests
            .fetch_add(1, Ordering::SeqCst);
        if self
            .state
            .ssh_session_failures_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(Status::failed_precondition("sandbox is not ready"));
        }
        let request = request.into_inner();
        let sandbox_id = self.state.ssh_sandbox_id(&request.sandbox);
        Ok(Response::new(CreateSshSessionResponse {
            token: format!("token-{sandbox_id}"),
            sandbox_id,
            gateway_scheme: "https".to_string(),
            gateway_host: "localhost".to_string(),
            gateway_port: 443,
            ..CreateSshSessionResponse::default()
        }))
    }

    async fn expose_service(
        &self,
        request: tonic::Request<openshell_core::proto::ExposeServiceRequest>,
    ) -> Result<Response<openshell_core::proto::ServiceEndpointResponse>, Status> {
        let request = request.into_inner();
        let mut endpoint = ServiceEndpoint::default();
        if self
            .state
            .expose_service_supports_http2
            .load(Ordering::SeqCst)
        {
            endpoint.backend_http_version = request.backend_http_version;
        }
        self.state
            .expose_service_requests
            .lock()
            .await
            .push(request);
        Ok(Response::new(
            openshell_core::proto::ServiceEndpointResponse {
                application_url: String::new(),
                gateway_url: String::new(),
                url: "https://default--sandbox.openshell.localhost:17670/".to_string(),
                endpoint: Some(endpoint),
            },
        ))
    }

    async fn get_service(
        &self,
        _: tonic::Request<openshell_core::proto::GetServiceRequest>,
    ) -> Result<Response<openshell_core::proto::ServiceEndpointResponse>, Status> {
        Ok(Response::new(
            openshell_core::proto::ServiceEndpointResponse {
                application_url: String::new(),
                gateway_url: String::new(),
                url: "https://default--sandbox.openshell.localhost:17670/".to_string(),
                ..Default::default()
            },
        ))
    }

    async fn revoke_ssh_session(
        &self,
        request: tonic::Request<RevokeSshSessionRequest>,
    ) -> Result<Response<RevokeSshSessionResponse>, Status> {
        self.state
            .revoked_ssh_tokens
            .lock()
            .await
            .push(request.into_inner().token);
        self.state
            .ssh_session_revocations
            .fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(RevokeSshSessionResponse::default()))
    }

    async fn create_provider(
        &self,
        _request: tonic::Request<CreateProviderRequest>,
    ) -> Result<Response<ProviderResponse>, Status> {
        self.state
            .provider_create_requests
            .fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(ProviderResponse::default()))
    }

    async fn get_provider(
        &self,
        _request: tonic::Request<GetProviderRequest>,
    ) -> Result<Response<ProviderResponse>, Status> {
        Err(Status::not_found("provider not found"))
    }

    async fn list_providers(
        &self,
        _request: tonic::Request<ListProvidersRequest>,
    ) -> Result<Response<ListProvidersResponse>, Status> {
        Ok(Response::new(ListProvidersResponse {
            providers: self.state.providers.lock().await.clone(),
            next_page_token: String::new(),
        }))
    }

    async fn list_provider_profiles(
        &self,
        _request: tonic::Request<openshell_core::proto::ListProviderProfilesRequest>,
    ) -> Result<Response<openshell_core::proto::ListProviderProfilesResponse>, Status> {
        if self
            .state
            .fail_list_provider_profiles
            .load(Ordering::SeqCst)
        {
            return Err(Status::unavailable("profile catalog is unavailable"));
        }
        let profiles = helpers::example_profiles()
            .iter()
            .map(openshell_providers::ProviderTypeProfile::to_proto)
            .collect();
        Ok(Response::new(
            openshell_core::proto::ListProviderProfilesResponse {
                profiles,
                next_page_token: String::new(),
            },
        ))
    }

    async fn get_provider_profile(
        &self,
        request: tonic::Request<openshell_core::proto::GetProviderProfileRequest>,
    ) -> Result<Response<openshell_core::proto::ProviderProfileResponse>, Status> {
        let id = request.into_inner().id;
        let profile = helpers::example_profiles()
            .iter()
            .find(|profile| profile.id == id)
            .ok_or_else(|| Status::not_found("provider profile not found"))?
            .to_proto();
        Ok(Response::new(
            openshell_core::proto::ProviderProfileResponse {
                profile: Some(profile),
            },
        ))
    }

    async fn update_provider(
        &self,
        _request: tonic::Request<UpdateProviderRequest>,
    ) -> Result<Response<ProviderResponse>, Status> {
        Ok(Response::new(ProviderResponse::default()))
    }

    async fn delete_provider(
        &self,
        _request: tonic::Request<DeleteProviderRequest>,
    ) -> Result<Response<DeleteProviderResponse>, Status> {
        Ok(Response::new(DeleteProviderResponse {
            outcome: openshell_core::proto::DeletionOutcome::Completed.into(),
        }))
    }

    async fn watch_sandbox(
        &self,
        request: tonic::Request<WatchSandboxRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<SandboxStreamEvent>>, Status> {
        let request = request.into_inner();
        let sandbox_id = format!("id-{}", request.sandbox);
        let (tx, rx) = mpsc::channel(4);
        let vm_error_after_started = self.state.vm_error_after_started.load(Ordering::SeqCst);
        let clean_eof_after_provisioning = self
            .state
            .clean_eof_after_provisioning
            .load(Ordering::SeqCst);
        let vm_error_with_observed_exit = self
            .state
            .vm_error_with_observed_exit
            .load(Ordering::SeqCst);
        let vm_slow_progress_before_ready = self
            .state
            .vm_slow_progress_before_ready
            .load(Ordering::SeqCst);
        let vm_log_churn_before_ready = self.state.vm_log_churn_before_ready.load(Ordering::SeqCst);
        let ready_before_create_returns = self
            .state
            .ready_before_create_returns
            .load(Ordering::SeqCst);
        let terminal_before_relay = self.state.terminal_before_relay.load(Ordering::SeqCst);
        let terminal_after_provisional_container_exit = self
            .state
            .terminal_after_provisional_container_exit
            .load(Ordering::SeqCst);
        let provisional_container_exit_without_result = self
            .state
            .provisional_container_exit_without_result
            .load(Ordering::SeqCst);
        let provisional_container_exit_sent =
            Arc::clone(&self.state.provisional_container_exit_sent);
        let evicted_sent = Arc::clone(&self.state.evicted_sent);
        let terminal_evicted = self.state.terminal_evicted.load(Ordering::SeqCst);

        tokio::spawn(async move {
            let mut provisioning = Sandbox {
                metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
                    id: sandbox_id.clone(),
                    name: sandbox_id.trim_start_matches("id-").to_string(),
                    created_time: None,
                    labels: HashMap::new(),
                    resource_version: 0,
                    annotations: HashMap::new(),
                    workspace: String::new(),
                    deletion_time: None,
                }),
                ..Sandbox::default()
            };
            provisioning.set_phase(SandboxPhase::Provisioning as i32);
            let mut error = Sandbox {
                status: Some(SandboxStatus {
                    conditions: vec![SandboxCondition {
                        r#type: "Ready".to_string(),
                        status: "False".to_string(),
                        reason: "ProcessExited".to_string(),
                        message: "VM process exited with status 0".to_string(),
                        transition_time: None,
                    }],
                    ..Default::default()
                }),
                ..provisioning.clone()
            };
            error.set_phase(SandboxPhase::Error as i32);
            if vm_error_with_observed_exit {
                error.status.as_mut().unwrap().exit_code = Some(137);
            }
            let mut ready = provisioning.clone();
            ready.set_phase(SandboxPhase::Ready as i32);
            if clean_eof_after_provisioning {
                // Close cleanly after an inconclusive snapshot; GetSandbox
                // reports the sandbox as Ready.
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(provisioning)),
                        cursor: String::new(),
                    }))
                    .await;
                return;
            }
            if ready_before_create_returns {
                // A watch starts with the current snapshot. Keep it open so
                // stream closure cannot hide a client that ignores Ready.
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(ready)),
                        cursor: String::new(),
                    }))
                    .await;
                tx.closed().await;
                return;
            }
            let mut completed = provisioning.clone();
            completed.status = Some(SandboxStatus {
                exit_code: Some(0),
                ..SandboxStatus::default()
            });
            completed.set_phase(SandboxPhase::Completed as i32);

            let mut provisional_container_exit = error.clone();
            if let Some(ready) = provisional_container_exit
                .status
                .as_mut()
                .and_then(|status| status.conditions.first_mut())
            {
                ready.reason = "ContainerExited".to_string();
                ready.message = "Sandbox container exited".to_string();
            }

            let mut evicted = error.clone();
            if let Some(ready) = evicted
                .status
                .as_mut()
                .and_then(|status| status.conditions.first_mut())
            {
                ready.reason = CONDITION_POD_FAILED.to_string();
                ready.message = format!(
                    "{CONDITION_POD_EVICTION}: The node was low on resource: memory. Threshold quantity: 100Mi, available: 0Ki."
                );
            }

            let _ = tx
                .send(Ok(SandboxStreamEvent {
                    payload: Some(sandbox_stream_event::Payload::Sandbox(provisioning)),
                    cursor: String::new(),
                }))
                .await;
            if terminal_evicted {
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(evicted)),
                        cursor: String::new(),
                    }))
                    .await;
                evicted_sent.notify_waiters();
                // Keep the stream open: a client that waits out the provisional
                // container-exit reconciliation deadline would block here.
                std::future::pending::<()>().await;
                return;
            }
            if terminal_after_provisional_container_exit
                || provisional_container_exit_without_result
            {
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(
                            provisional_container_exit,
                        )),
                        cursor: String::new(),
                    }))
                    .await;
                provisional_container_exit_sent.notify_waiters();
                if provisional_container_exit_without_result {
                    std::future::pending::<()>().await;
                    return;
                }
                tokio::task::yield_now().await;
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(completed)),
                        cursor: String::new(),
                    }))
                    .await;
                return;
            }
            if vm_error_after_started {
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Event(PlatformEvent {
                            source: "vm".to_string(),
                            reason: "Started".to_string(),
                            message: "Started VM launcher".to_string(),
                            ..PlatformEvent::default()
                        })),
                        cursor: String::new(),
                    }))
                    .await;
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(error)),
                        cursor: String::new(),
                    }))
                    .await;
                tokio::time::sleep(Duration::from_secs(5)).await;
                return;
            }
            if vm_log_churn_before_ready {
                for message in ["still booting", "still booting again"] {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    let _ = tx
                        .send(Ok(SandboxStreamEvent {
                            payload: Some(sandbox_stream_event::Payload::Log(SandboxLogLine {
                                provenance: openshell_core::proto::SandboxLogProvenance::Live
                                    as i32,
                                sandbox_id: sandbox_id.clone(),
                                event_time: None,
                                level: "INFO".to_string(),
                                target: "test".to_string(),
                                message: message.to_string(),
                                source: "gateway".to_string(),
                                fields: HashMap::new(),
                            })),
                            cursor: String::new(),
                        }))
                        .await;
                }
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(ready)),
                        cursor: String::new(),
                    }))
                    .await;
                return;
            }
            if terminal_before_relay {
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(completed)),
                        cursor: String::new(),
                    }))
                    .await;
                return;
            }
            if vm_slow_progress_before_ready {
                tokio::time::sleep(Duration::from_millis(600)).await;
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Event(PlatformEvent {
                            source: "vm".to_string(),
                            reason: "PreparingRootfs".to_string(),
                            message: "Preparing rootfs".to_string(),
                            ..PlatformEvent::default()
                        })),
                        cursor: String::new(),
                    }))
                    .await;
                tokio::time::sleep(Duration::from_millis(600)).await;
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Event(PlatformEvent {
                            source: "vm".to_string(),
                            reason: "CreatingRootDisk".to_string(),
                            message: "Formatting root disk".to_string(),
                            ..PlatformEvent::default()
                        })),
                        cursor: String::new(),
                    }))
                    .await;
                tokio::time::sleep(Duration::from_millis(600)).await;
                let _ = tx
                    .send(Ok(SandboxStreamEvent {
                        payload: Some(sandbox_stream_event::Payload::Sandbox(ready)),
                        cursor: String::new(),
                    }))
                    .await;
                return;
            }
            let _ = tx
                .send(Ok(SandboxStreamEvent {
                    payload: Some(sandbox_stream_event::Payload::Event(PlatformEvent {
                        reason: "Scheduled".to_string(),
                        message: "Sandbox scheduled".to_string(),
                        ..PlatformEvent::default()
                    })),
                    cursor: String::new(),
                }))
                .await;
            let _ = tx
                .send(Ok(SandboxStreamEvent {
                    payload: Some(sandbox_stream_event::Payload::Sandbox(ready)),
                    cursor: String::new(),
                }))
                .await;
        });

        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn exec_sandbox(
        &self,
        request: tonic::Request<ExecSandboxRequest>,
    ) -> Result<Response<tonic::codegen::BoxStream<ExecSandboxEvent>>, Status> {
        let replica = request
            .metadata()
            .get(openshell_core::replica_routing::ROUTE_REPLICA_HEADER)
            .map(|value| value.to_str().expect("ascii replica header").to_string());
        self.state.exec_requests.lock().await.push(replica);

        let outcome = self.state.exec_outcomes.lock().await.pop_front();
        match outcome {
            Some(ExecOutcome::Reject(status)) => Err(status),
            Some(ExecOutcome::Exit(code)) => {
                let (tx, rx) = mpsc::channel(1);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecSandboxEvent {
                            payload: Some(exec_sandbox_event::Payload::Exit(ExecSandboxExit {
                                exit_code: code,
                                timed_out: false,
                            })),
                        }))
                        .await;
                });
                Ok(Response::new(Box::pin(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                )))
            }
            None => {
                let (_tx, rx) = mpsc::channel(1);
                Ok(Response::new(Box::pin(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                )))
            }
        }
    }

    async fn update_config(
        &self,
        request: tonic::Request<openshell_core::proto::UpdateConfigRequest>,
    ) -> Result<Response<openshell_core::proto::UpdateConfigResponse>, Status> {
        self.state
            .policy_update_requests
            .fetch_add(1, Ordering::SeqCst);
        if self.state.reject_cedar_policy.load(Ordering::SeqCst)
            && request
                .into_inner()
                .policy
                .as_ref()
                .is_some_and(openshell_core::proto::SandboxPolicy::is_cedar)
        {
            return Err(Status::failed_precondition(
                "this gateway was built without Cedar policy support",
            ));
        }
        Err(Status::unimplemented("not implemented in test"))
    }
    /// Echo relay: validates the init frame like the gateway does, then sends
    /// every `Data` frame straight back.
    async fn forward_tcp(
        &self,
        request: tonic::Request<tonic::Streaming<TcpForwardFrame>>,
    ) -> Result<Response<tonic::codegen::BoxStream<TcpForwardFrame>>, Status> {
        let mut inbound = request.into_inner();
        let Some(TcpForwardFrame {
            payload: Some(tcp_forward_frame::Payload::Init(init)),
        }) = inbound.message().await?
        else {
            return Err(Status::invalid_argument(
                "first TcpForwardFrame must be init",
            ));
        };
        self.state.forward_inits.lock().await.push(init.clone());
        if init.authorization_token.is_empty() {
            if self
                .state
                .forward_requires_session_token
                .load(Ordering::SeqCst)
            {
                self.state
                    .forward_token_rejections
                    .fetch_add(1, Ordering::SeqCst);
                // Verbatim status of a gateway that still requires a session
                // token for every ForwardTcp stream.
                return Err(Status::unauthenticated(
                    "authorization_token is required for ForwardTcp",
                ));
            }
        } else if init.authorization_token
            != format!("token-{}", self.state.ssh_sandbox_id(&init.sandbox))
        {
            return Err(Status::unauthenticated("SSH session token not found"));
        }

        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = inbound.message().await {
                let Some(tcp_forward_frame::Payload::Data(data)) = frame.payload else {
                    continue;
                };
                let echo = TcpForwardFrame {
                    payload: Some(tcp_forward_frame::Payload::Data(data)),
                };
                if tx.send(Ok(echo)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }
}

struct TestServer {
    endpoint: String,
    tls: TlsOptions,
    openshell: TestOpenShell,
    dir: TempDir,
}

async fn run_server() -> TestServer {
    let (ca, ca_key) = build_ca();
    let (server_cert, server_key) = build_server_cert(&ca, &ca_key);
    let (client_cert, client_key) = build_client_cert(&ca, &ca_key);
    let ca_cert = ca.pem();

    let identity = Identity::from_pem(server_cert, server_key);
    let client_ca = TlsCertificate::from_pem(ca_cert.clone());
    let tls_config = ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(client_ca);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);

    let openshell = TestOpenShell::default();
    let svc_openshell = openshell.clone();

    tokio::spawn(async move {
        Server::builder()
            .tls_config(tls_config)
            .unwrap()
            .add_service(OpenShellServer::new(svc_openshell))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let dir = helpers::tempdir().unwrap();
    let ca_path = dir.path().join("ca.crt");
    let cert_path = dir.path().join("tls.crt");
    let key_path = dir.path().join("tls.key");
    fs::write(&ca_path, ca_cert).unwrap();
    fs::write(&cert_path, client_cert).unwrap();
    fs::write(&key_path, client_key).unwrap();

    let tls = TlsOptions::new(Some(ca_path), Some(cert_path), Some(key_path));
    let endpoint = format!("https://localhost:{}", addr.port());

    TestServer {
        endpoint,
        tls,
        openshell,
        dir,
    }
}

fn install_executable_script(
    dir: &TempDir,
    name: &str,
    contents: impl AsRef<[u8]>,
) -> std::path::PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, contents).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn install_fake_ssh(dir: &TempDir) -> std::path::PathBuf {
    install_executable_script(dir, "ssh", "#!/bin/sh\nexit 0\n")
}

/// A fake `ssh` that answers the workspace probe and records its arguments,
/// one per line, in the returned file. Also installs a fake `code`.
fn install_recording_ssh(dir: &TempDir) -> std::path::PathBuf {
    let arguments = dir.path().join("ssh-arguments");
    install_executable_script(
        dir,
        "ssh",
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '/sandbox\\n'\n",
            arguments.display()
        ),
    );
    install_executable_script(dir, "code", "#!/bin/sh\nexit 0\n");
    arguments
}

fn install_fake_pgrep_no_match(dir: &TempDir) -> std::path::PathBuf {
    install_executable_script(dir, "pgrep", "#!/bin/sh\nexit 1\n")
}

fn install_fake_forward_process_helper(dir: &TempDir) -> std::path::PathBuf {
    // Linux validation reads exact `/proc` argv, so the fake child must look
    // like `ssh`, not Python or shell with appended tokens.
    if let Some(path) = std::env::var_os("OPENSHELL_TEST_FAKE_FORWARD_PATH") {
        return path.into();
    }

    let source_path = dir.path().join("fake-forward-process.rs");
    let binary_path = dir.path().join("fake-forward-process");
    fs::write(&source_path, include_bytes!("fixtures/fake_forward.rs")).unwrap();
    let status = std::process::Command::new("rustc")
        .arg("--edition=2021")
        .arg(&source_path)
        .arg("-o")
        .arg(&binary_path)
        .status()
        .unwrap();
    assert!(status.success(), "failed to compile fake forward process");
    binary_path
}

fn install_fake_ps_for_pid_revalidation(
    dir: &TempDir,
    pid_path: &std::path::Path,
    command_path: &std::path::Path,
) {
    install_executable_script(
        dir,
        "ps",
        format!(
            r#"#!/bin/sh
set -eu

command_mode=0
requested_pid=""
previous=""

for arg in "$@"; do
  if [ "$previous" = "-o" ]; then
    if [ "$arg" = "command=" ]; then
      command_mode=1
    fi
    previous=""
    continue
  fi

  if [ "$previous" = "-p" ]; then
    requested_pid="$arg"
    previous=""
    continue
  fi

  case "$arg" in
    -o|-p)
      previous="$arg"
      ;;
  esac
done

expected_pid=""
if [ -s '{pid_path}' ]; then
  expected_pid="$(cat '{pid_path}')"
fi

if [ "$command_mode" = "1" ] && [ -n "$expected_pid" ] && [ "$requested_pid" = "$expected_pid" ] && [ -s '{command_path}' ]; then
  cat '{command_path}'
  printf '\n'
  exit 0
fi

exec /bin/ps "$@"
"#,
            pid_path = pid_path.display(),
            command_path = command_path.display(),
        ),
    );
}

async fn wait_for_process_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let output = std::process::Command::new("ps")
            .arg("-o")
            .arg("stat=")
            .arg("-p")
            .arg(pid.to_string())
            .stderr(std::process::Stdio::null())
            .output();
        let alive = output.is_ok_and(|output| {
            if !output.status.success() {
                return false;
            }
            let stat = String::from_utf8_lossy(&output.stdout);
            // Linux can leave the orphaned fake forward as a short-lived zombie
            // until the container's init process reaps it. A zombie has already
            // exited, so it satisfies this cleanup assertion.
            !stat.trim_start().starts_with('Z')
        });
        if !alive {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn install_fake_forwarding_ssh(dir: &TempDir) -> std::path::PathBuf {
    let pid_path = dir.path().join("fake-forward.pid");
    let command_path = dir.path().join("fake-forward.command");
    let helper_path = install_fake_forward_process_helper(dir);
    let ssh_path = install_executable_script(
        dir,
        "ssh",
        r#"#!/bin/sh
set -eu

forward=""
sandbox_name=""
workspace=""
immutable_id=""
saw_no_command=0
last_arg=""
previous=""

for arg in "$@"; do
  if [ "$previous" = "-L" ]; then
    forward="$arg"
    previous=""
    last_arg="$arg"
    continue
  fi

  if [ "$previous" = "-o" ]; then
    case "$arg" in
      ProxyCommand=*)
        sandbox_name="$(printf '%s\n' "$arg" | sed -n 's/.*--sandbox \([^ ]*\).*/\1/p')"
        workspace="$(printf '%s\n' "$arg" | sed -n 's/.*--workspace \([^ ]*\).*/\1/p')"
        ;;
      SetEnv=OPENSHELL_FORWARD_SANDBOX_ID=*)
        immutable_id="${arg#SetEnv=OPENSHELL_FORWARD_SANDBOX_ID=}"
        ;;
    esac
    previous=""
    last_arg="$arg"
    continue
  fi

  case "$arg" in
    -N)
      saw_no_command=1
      ;;
    -L|-o)
      previous="$arg"
      ;;
  esac
  last_arg="$arg"
done

if [ -z "$forward" ]; then
  exit 0
fi

if [ "$saw_no_command" != "1" ] || [ "$last_arg" != "sandbox" ]; then
  exit 1
fi

first="${forward%%:*}"
rest="${forward#*:}"
case "$first" in
  ''|*[!0-9]*)
    port="${rest%%:*}"
    ;;
  *)
    port="$first"
    ;;
esac

if [ -z "$port" ] || [ -z "$sandbox_name" ] || [ -z "$workspace" ] || [ -z "$immutable_id" ]; then
  exit 1
fi

helper='@HELPER_PATH@'
echo "$$" > '@PID_PATH@'
printf '%s\n' "ssh -N -o ProxyCommand=/tmp/openshell ssh-proxy --sandbox $sandbox_name --workspace $workspace --handoff test-handle -o ExitOnForwardFailure=yes -o SetEnv=OPENSHELL_FORWARD_SANDBOX_ID=$immutable_id -L $forward sandbox" > '@COMMAND_PATH@'
exec env OPENSHELL_FAKE_FORWARD_MODE=listen "$helper" -N -o "ProxyCommand=/tmp/openshell ssh-proxy --sandbox $sandbox_name --workspace $workspace --handoff test-handle" -o ExitOnForwardFailure=yes -o "SetEnv=OPENSHELL_FORWARD_SANDBOX_ID=$immutable_id" -L "$forward" sandbox
"#
        .replace("@PID_PATH@", &pid_path.display().to_string())
        .replace("@COMMAND_PATH@", &command_path.display().to_string())
        .replace("@HELPER_PATH@", &helper_path.display().to_string()),
    );

    install_fake_ps_for_pid_revalidation(dir, &pid_path, &command_path);

    ssh_path
}

struct FakeUnreachableForward {
    log_path: std::path::PathBuf,
    pid_path: std::path::PathBuf,
}

fn install_fake_unreachable_forwarding_ssh(dir: &TempDir) -> FakeUnreachableForward {
    let log_path = dir.path().join("fake-forward.log");
    let pid_path = dir.path().join("fake-forward.pid");
    let helper_path = install_fake_forward_process_helper(dir);
    install_executable_script(
        dir,
        "ssh",
        r#"#!/bin/sh
set -eu

forward=""
sandbox_id=""
saw_no_command=0
last_arg=""
previous=""

for arg in "$@"; do
  if [ "$previous" = "-L" ]; then
    forward="$arg"
    previous=""
    last_arg="$arg"
    continue
  fi

  if [ "$previous" = "-o" ]; then
    case "$arg" in
      ProxyCommand=*)
        sandbox_id="$(printf '%s\n' "$arg" | sed -n 's/.*--sandbox \([^ ]*\).*/\1/p')"
        ;;
    esac
    previous=""
    last_arg="$arg"
    continue
  fi

  case "$arg" in
    -N)
      saw_no_command=1
      ;;
    -L|-o)
      previous="$arg"
      ;;
  esac
  last_arg="$arg"
done

if [ -z "$forward" ] || [ -z "$sandbox_id" ]; then
  exit 1
fi

if [ "$saw_no_command" != "1" ] || [ "$last_arg" != "sandbox" ]; then
  exit 1
fi

helper='@HELPER_PATH@'
echo "$$" > '@PID_PATH@'
exec env OPENSHELL_FAKE_FORWARD_MODE=sleep "$helper" -N -o "ProxyCommand=/tmp/openshell ssh-proxy --sandbox $sandbox_id --handoff test-handle" -o ExitOnForwardFailure=yes -L "$forward" sandbox >'@LOG_PATH@' 2>&1
"#
        .replace("@LOG_PATH@", &log_path.display().to_string())
        .replace("@PID_PATH@", &pid_path.display().to_string())
        .replace("@HELPER_PATH@", &helper_path.display().to_string()),
    );

    FakeUnreachableForward { log_path, pid_path }
}

fn test_env(fake_ssh_dir: &TempDir, xdg_dir: &TempDir) -> Environment {
    test_env_with(fake_ssh_dir, xdg_dir, &[])
}

fn test_env_with(
    fake_ssh_dir: &TempDir,
    xdg_dir: &TempDir,
    extra: &[(&'static str, String)],
) -> Environment {
    let path = format!(
        "{}:{}",
        fake_ssh_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let xdg = xdg_dir.path().to_str().unwrap().to_string();

    let mut owned_pairs = vec![
        ("PATH", path),
        ("XDG_CONFIG_HOME", xdg.clone()),
        ("HOME", xdg),
    ];
    owned_pairs.extend(extra.iter().cloned());
    let pairs = owned_pairs
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect::<Vec<_>>();

    Environment::from_pairs(&pairs)
}

async fn deleted_names(server: &TestServer) -> Vec<Vec<String>> {
    server.openshell.state.deleted_names.lock().await.clone()
}

async fn create_requests(server: &TestServer) -> Vec<CreateSandboxRequest> {
    server.openshell.state.create_requests.lock().await.clone()
}

async fn expose_service_requests(
    server: &TestServer,
) -> Vec<openshell_core::proto::ExposeServiceRequest> {
    server
        .openshell
        .state
        .expose_service_requests
        .lock()
        .await
        .clone()
}

async fn template_create_requests(server: &TestServer) -> Vec<CreateSandboxTemplateRequest> {
    server
        .openshell
        .state
        .template_create_requests
        .lock()
        .await
        .clone()
}

async fn template_list_requests(server: &TestServer) -> Vec<ListSandboxTemplatesRequest> {
    server
        .openshell
        .state
        .template_list_requests
        .lock()
        .await
        .clone()
}

async fn template_delete_requests(server: &TestServer) -> Vec<DeleteSandboxTemplateRequest> {
    server
        .openshell
        .state
        .template_delete_requests
        .lock()
        .await
        .clone()
}

async fn add_provider(server: &TestServer, name: &str, provider_type: &str) {
    server
        .openshell
        .state
        .providers
        .lock()
        .await
        .push(Provider {
            metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
                id: format!("provider-{name}"),
                name: name.to_string(),
                created_time: openshell_core::time::timestamp_from_millis(0).ok(),
                labels: HashMap::new(),
                resource_version: 0,
                annotations: HashMap::new(),
                workspace: "default".to_string(),
                deletion_time: None,
            }),
            r#type: provider_type.to_string(),
            credentials: HashMap::new(),
            config: HashMap::new(),
            credential_expiration_times: HashMap::new(),
            profile_workspace: "default".to_string(),
            credential_handles: HashMap::new(),
        });
}

fn test_tls(server: &TestServer) -> TlsOptions {
    server.tls.with_gateway_name("openshell")
}

fn gpu_requirements(count: Option<u32>) -> GpuResourceRequirements {
    GpuResourceRequirements { count }
}

/// Shared defaults for integration tests. Note: `keep` is `true` here (most
/// tests expect persistent sandboxes) while `SandboxCreateConfig::default()`
/// sets `keep: false` (the safe production default). Tests that exercise
/// ephemeral behavior must explicitly override with `keep: false`.
fn test_config() -> run::SandboxCreateConfig<'static> {
    run::SandboxCreateConfig {
        keep: true,
        tty_override: Some(false),
        auto_providers_override: Some(false),
        ..Default::default()
    }
}

#[tokio::test]
async fn sandbox_stop_accepts_terminal_results_without_waiting_for_stopped() {
    let server = run_server().await;
    let tls = test_tls(&server);
    let config_dir = helpers::tempdir().unwrap();
    for (phase, exit_code, reason, succeeds) in [
        (
            SandboxPhase::Completed,
            Some(0),
            "MainProcessCompleted",
            true,
        ),
        (SandboxPhase::Error, Some(17), "MainProcessFailed", true),
        (SandboxPhase::Stopped, None, "Stopped", true),
        (
            SandboxPhase::Error,
            Some(17),
            "ComputeResourceMissing",
            false,
        ),
    ] {
        let sandbox = Sandbox {
            status: Some(SandboxStatus {
                phase: phase as i32,
                exit_code,
                conditions: vec![SandboxCondition {
                    r#type: "Ready".into(),
                    status: "False".into(),
                    reason: reason.into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        *server.openshell.state.stop_response.lock().await = Some(sandbox);
        Environment::new()
            .set("XDG_CONFIG_HOME", config_dir.path())
            .run_async(async {
                let result = tokio::time::timeout(
                    Duration::from_secs(5),
                    run::sandbox_stop(&server.endpoint, "terminal-stop-test", "default", &tls),
                )
                .await
                .expect("stop must finish without watching for another phase");
                assert_eq!(result.is_ok(), succeeds, "{reason}: {result:?}");
            })
            .await;
    }
}

#[tokio::test]
async fn sandbox_delete_continues_after_entry_failure() {
    let server = run_server().await;
    let tls = test_tls(&server);
    *server
        .openshell
        .state
        .fail_delete_sandbox_message
        .lock()
        .await = Some("simulated sandbox delete failure".to_string());

    let err = run::sandbox_delete(
        &server.endpoint,
        &["failing-sandbox".to_string(), "later-sandbox".to_string()],
        false,
        "default",
        &tls,
        "openshell",
    )
    .await
    .expect_err("sandbox delete should report aggregate failure");

    let msg = err.to_string();
    assert!(
        msg.contains("failed to delete 1 sandbox: failing-sandbox"),
        "unexpected error: {msg}"
    );
    assert_eq!(
        deleted_names(&server).await,
        vec![
            vec!["failing-sandbox".to_string()],
            vec!["later-sandbox".to_string()]
        ]
    );
}

fn child_of_lead(name: &str, deleting: bool) -> Sandbox {
    let mut child = Sandbox {
        metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
            id: format!("id-{name}"),
            name: name.to_string(),
            workspace: "default".to_string(),
            ..Default::default()
        }),
        parent: Some(openshell_core::proto::SandboxParent {
            name: "lead".to_string(),
            id: "id-lead".to_string(),
        }),
        ..Sandbox::default()
    };
    let phase = if deleting {
        SandboxPhase::Deleting
    } else {
        SandboxPhase::Ready
    };
    child.set_phase(phase as i32);
    child
}

fn root(name: &str) -> Sandbox {
    Sandbox {
        metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
            id: format!("id-{name}"),
            name: name.to_string(),
            workspace: "default".to_string(),
            ..Default::default()
        }),
        ..Sandbox::default()
    }
}

async fn delete_all(server: &TestServer) -> miette::Result<()> {
    let tls = test_tls(server);
    tokio::time::timeout(
        Duration::from_secs(10),
        run::sandbox_delete(&server.endpoint, &[], true, "default", &tls, "openshell"),
    )
    .await
    .expect("sandbox delete --all finishes")
}

#[tokio::test]
async fn sandbox_delete_all_waits_for_the_children_it_deleted() {
    let server = run_server().await;
    let state = server.openshell.state.clone();
    *state.list_response.lock().await = vec![root("lead"), child_of_lead("worker1", true)];
    // The child's delete finishes once the CLI has asked for the root's children.
    let finisher = {
        let state = state.clone();
        tokio::spawn(async move {
            while !state
                .list_requests
                .lock()
                .await
                .iter()
                .any(|request| request.parent == "lead")
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            *state.list_response.lock().await = vec![root("lead")];
        })
    };

    delete_all(&server).await.expect("everything is deleted");
    finisher.await.unwrap();

    let lists = state.list_requests.lock().await;
    assert!(lists[0].parent.is_empty(), "the listing of every sandbox");
    assert!(lists.len() >= 3, "listed again after the child was seen");
    assert!(lists[1..].iter().all(|request| request.parent == "lead"));
    assert_eq!(
        deleted_names(&server).await,
        vec![vec!["worker1".to_string()], vec!["lead".to_string()]]
    );
}

#[tokio::test]
async fn sandbox_delete_all_lists_once_when_no_root_has_children() {
    let server = run_server().await;
    let state = server.openshell.state.clone();
    *state.list_response.lock().await = vec![root("one"), root("two")];

    delete_all(&server).await.expect("everything is deleted");

    assert_eq!(state.list_requests.lock().await.len(), 1);
    assert_eq!(
        deleted_names(&server).await,
        vec![vec!["one".to_string()], vec!["two".to_string()]]
    );
}

#[tokio::test]
async fn sandbox_delete_by_name_lists_nothing() {
    let server = run_server().await;
    let tls = test_tls(&server);
    let state = server.openshell.state.clone();
    *state.list_response.lock().await = vec![root("lead"), child_of_lead("worker1", true)];

    run::sandbox_delete(
        &server.endpoint,
        &["lead".to_string()],
        false,
        "default",
        &tls,
        "openshell",
    )
    .await
    .expect("the gateway, not the CLI, decides whether the root can go");

    assert!(state.list_requests.lock().await.is_empty());
    assert_eq!(deleted_names(&server).await, vec![vec!["lead".to_string()]]);
}

#[tokio::test]
async fn sandbox_create_tolerates_an_unreachable_profile_catalog() {
    // The catalog's only consumer is the advisory credential warning, so a
    // failed lookup degrades that warning instead of blocking creation.
    // Nothing derives provider authority from it: a provider is attached only
    // when the user names one.
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            server
                .openshell
                .state
                .fail_list_provider_profiles
                .store(true, Ordering::SeqCst);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("catalog-unavailable"),
                    command: &["claude".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("an unreachable catalog must not block sandbox creation");

            let requests = server.openshell.state.create_requests.lock().await;
            assert_eq!(requests.len(), 1, "the sandbox should still be created");
            assert!(
                requests[0]
                    .spec
                    .as_ref()
                    .is_none_or(|spec| spec.providers.is_empty()),
                "no provider should be attached without an explicit --provider"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_keeps_command_sessions_by_default() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("default-command"),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            assert!(deleted_names(&server).await.is_empty());
            assert_eq!(
                load_last_sandbox("openshell", "default").as_deref(),
                Some("default-command"),
                "default sandboxes should be persisted as last-used"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_without_inferred_provider_skips_gateway_config() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("no-provider-config"),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed without reading gateway config");

            assert_eq!(
                server
                    .openshell
                    .state
                    .gateway_config_requests
                    .load(Ordering::SeqCst),
                0,
                "commands without an inferred provider must not require global gateway settings"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_sends_cpu_and_memory_limits_only() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("resources"),
                    cpu: Some("500m"),
                    memory: Some("2Gi"),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let requests = create_requests(&server).await;
            let resources = requests[0]
                .spec
                .as_ref()
                .and_then(|spec| spec.template.as_ref())
                .and_then(|template| template.resources.as_ref())
                .expect("resource limits should be sent");
            let limits = resources
                .fields
                .get("limits")
                .and_then(|value| value.kind.as_ref())
                .and_then(|kind| match kind {
                    prost_types::value::Kind::StructValue(inner) => Some(inner),
                    _ => None,
                })
                .expect("limits should be a struct");

            assert_eq!(
                limits
                    .fields
                    .get("cpu")
                    .and_then(|value| value.kind.as_ref())
                    .and_then(|kind| match kind {
                        prost_types::value::Kind::StringValue(value) => Some(value.as_str()),
                        _ => None,
                    }),
                Some("500m")
            );
            assert_eq!(
                limits
                    .fields
                    .get("memory")
                    .and_then(|value| value.kind.as_ref())
                    .and_then(|kind| match kind {
                        prost_types::value::Kind::StringValue(value) => Some(value.as_str()),
                        _ => None,
                    }),
                Some("2Gi")
            );
            assert!(!resources.fields.contains_key("requests"));
        })
        .await;
}

#[tokio::test]
async fn child_create_sends_provider_names_without_creating_providers() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    // Local credentials a root create would turn into a new provider.
    test_env_with(
        &fake_ssh_dir,
        &xdg_dir,
        &[("ANTHROPIC_API_KEY", "sk-test".to_string())],
    )
    .run_async(async {
        let tls = test_tls(&server);
        install_fake_ssh(&fake_ssh_dir);

        run::sandbox_create(
            &server.endpoint,
            "openshell",
            run::SandboxCreateConfig {
                name: Some("worker"),
                parent: Some("lead"),
                providers: &["anthropic".into()],
                auto_providers_override: Some(true),
                command: &["echo".into(), "OK".into()],
                ..test_config()
            },
            "default",
            &tls,
        )
        .await
        .expect("sandbox create should succeed");

        assert_eq!(
            server
                .openshell
                .state
                .provider_create_requests
                .load(Ordering::SeqCst),
            0
        );
        let requests = create_requests(&server).await;
        assert_eq!(requests[0].parent, "lead");
        let spec = requests[0].spec.as_ref().unwrap();
        assert_eq!(spec.providers, vec!["anthropic".to_string()]);
        assert!(spec.policy.is_none());
    })
    .await;
}

#[tokio::test]
async fn child_create_sends_nothing_to_a_gateway_that_ignores_the_parent() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    // A gateway older than child sandboxes: it would create an independent
    // sandbox and ignores the `parent` list filter.
    let state = server.openshell.state.clone();
    state.ignore_parent_filter.store(true, Ordering::SeqCst);
    *state.list_response.lock().await = vec![root("lead")];

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            let error = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("worker"),
                    parent: Some("lead"),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a child create must not reach a gateway without child sandboxes");

            assert!(
                error
                    .to_string()
                    .contains("this gateway does not support child sandboxes"),
                "{error}"
            );
            assert!(create_requests(&server).await.is_empty());
        })
        .await;
}

#[tokio::test]
async fn child_create_names_a_missing_parent_before_sending() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    // `lead` does not exist, and the gateway says so when asked for its
    // children.
    server
        .openshell
        .state
        .parent_is_missing
        .store(true, Ordering::SeqCst);

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            let error = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("worker"),
                    parent: Some("lead"),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a child of a missing parent must not be created");

            assert_eq!(error.to_string(), "parent sandbox 'lead' not found");
            assert!(create_requests(&server).await.is_empty());
        })
        .await;
}

#[tokio::test]
async fn child_create_refuses_a_policy_before_sending() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            let error = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("worker"),
                    parent: Some("lead"),
                    policy: Some("policy.yaml"),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a child create with a policy should be refused");

            assert_eq!(
                error.to_string(),
                "child sandboxes use their parent's policy; omit --policy"
            );
            assert!(create_requests(&server).await.is_empty());
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_persists_exact_trailing_argv_as_main_process() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let command = vec![
                "/opt/agent binary".to_string(),
                "--prompt=keep spaces".to_string(),
                "literal * $HOME".to_string(),
            ];

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("canonical-main"),
                    command: &command,
                    tty_override: Some(false),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let requests = create_requests(&server).await;
            let spec = requests[0]
                .spec
                .as_ref()
                .expect("sandbox spec should be persisted at create time");
            assert_eq!(spec.command, command);
            assert!(!spec.tty);
            assert!(requests[0].await_main_process_attachment);
        })
        .await;
}

#[tokio::test]
async fn detached_command_does_not_declare_main_process_attachment() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("detached-main"),
                    command: &["echo".into(), "OK".into()],
                    detach: true,
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("detached sandbox create should succeed");

            let requests = create_requests(&server).await;
            assert!(!requests[0].await_main_process_attachment);
        })
        .await;
}

#[tokio::test]
async fn detached_ephemeral_command_delegates_cleanup_to_gateway() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("detached-ephemeral-main"),
                    keep: false,
                    command: &["worker".into()],
                    detach: true,
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("detached ephemeral sandbox create should succeed");

            let requests = create_requests(&server).await;
            assert!(!requests[0].await_main_process_attachment);
            assert_eq!(
                requests[0]
                    .annotations
                    .get("openshell.nvidia.com/retention")
                    .map(String::as_str),
                Some("ephemeral")
            );
            assert!(
                deleted_names(&server).await.is_empty(),
                "the gateway owns cleanup after a detached canonical process exits"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_sends_annotations() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            let source = "/home/you/my policy.yaml=1".to_string();
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("annotated"),
                    keep: true,
                    command: &["echo".into(), "OK".into()],
                    annotations: HashMap::from([(
                        "policy-source-file".to_string(),
                        source.clone(),
                    )]),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let requests = create_requests(&server).await;
            assert_eq!(
                requests[0]
                    .annotations
                    .get("policy-source-file")
                    .map(String::as_str),
                Some(source.as_str())
            );
            assert!(
                !requests[0]
                    .annotations
                    .contains_key("openshell.nvidia.com/retention"),
                "a kept sandbox must not be marked ephemeral"
            );
        })
        .await;
}

#[tokio::test]
async fn ephemeral_sandbox_create_keeps_annotations_and_retention() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("annotated-ephemeral"),
                    keep: false,
                    command: &["echo".into(), "OK".into()],
                    annotations: HashMap::from([("owner".to_string(), "platform".to_string())]),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let annotations = &create_requests(&server).await[0].annotations;
            assert_eq!(
                annotations.get("owner").map(String::as_str),
                Some("platform")
            );
            assert_eq!(
                annotations
                    .get("openshell.nvidia.com/retention")
                    .map(String::as_str),
                Some("ephemeral")
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_sends_driver_config_json() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("driver-config"),
                    driver_config_json: Some(
                        r#"{"kubernetes":{"pod":{"priority_class_name":"batch-low"}}}"#,
                    ),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let requests = create_requests(&server).await;
            let driver_config = requests[0]
                .spec
                .as_ref()
                .and_then(|spec| spec.template.as_ref())
                .and_then(|template| template.driver_config.as_ref())
                .expect("driver config should be sent");
            let kubernetes = driver_config
                .fields
                .get("kubernetes")
                .and_then(|value| value.kind.as_ref())
                .and_then(|kind| match kind {
                    prost_types::value::Kind::StructValue(inner) => Some(inner),
                    _ => None,
                })
                .expect("kubernetes block should be a struct");
            let pod = kubernetes
                .fields
                .get("pod")
                .and_then(|value| value.kind.as_ref())
                .and_then(|kind| match kind {
                    prost_types::value::Kind::StructValue(inner) => Some(inner),
                    _ => None,
                })
                .expect("pod block should be a struct");

            assert_eq!(
                pod.fields
                    .get("priority_class_name")
                    .and_then(|value| value.kind.as_ref())
                    .and_then(|kind| match kind {
                        prost_types::value::Kind::StringValue(value) => Some(value.as_str()),
                        _ => None,
                    }),
                Some("batch-low")
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_with_template_sends_workload_template_name() {
    let server = run_server().await;
    add_provider(&server, "github", "github").await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("from-template"),
                    template: Some("gpu-kata"),
                    providers: &["github".to_string()],
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let requests = create_requests(&server).await;
            let request = requests.first().expect("create request should be recorded");
            assert_eq!(request.workload_template, "gpu-kata");
            let spec = request
                .spec
                .as_ref()
                .expect("governance spec should be sent");
            assert_eq!(spec.providers, vec!["github".to_string()]);
            assert!(spec.template.is_none());
            assert!(spec.environment.is_empty());
            assert!(spec.resource_requirements.is_none());
        })
        .await;
}

#[tokio::test]
async fn sandbox_template_create_sends_non_default_workspace_in_scope_and_metadata() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);

            run::sandbox_template_create(
                &server.endpoint,
                "gpu-kata",
                Some("registry.example.com/agent:latest"),
                Some("2"),
                Some("4Gi"),
                Some(GpuResourceRequirements { count: Some(1) }),
                Some(r#"{"kubernetes":{"pod":{"node_selector":{"pool":"gpu"}}}}"#),
                Some("5m"),
                Some(3),
                HashMap::from([("team".to_string(), "runtime".to_string())]),
                HashMap::from([("owner".to_string(), "platform".to_string())]),
                HashMap::from([("FEATURE_FLAG".to_string(), "on".to_string())]),
                "table",
                "team-a",
                &tls,
                true,
            )
            .await
            .expect("template create should succeed");

            let requests = template_create_requests(&server).await;
            let request = requests
                .first()
                .expect("template create request should be recorded");
            assert_eq!(selected_workspace(&request.workspace_scope), Some("team-a"));
            let template = request.template.as_ref().expect("template should be sent");
            let metadata = template.metadata.as_ref().expect("metadata should be sent");
            assert_eq!(metadata.name, "gpu-kata");
            assert_eq!(metadata.workspace, "team-a");
            assert_eq!(metadata.labels.get("team"), Some(&"runtime".to_string()));
            assert_eq!(
                metadata.annotations.get("owner"),
                Some(&"platform".to_string())
            );

            let spec = template.spec.as_ref().expect("spec should be sent");
            let workload = spec.workload.as_ref().expect("workload should be sent");
            assert_eq!(workload.image, "registry.example.com/agent:latest");
            assert_eq!(
                workload.environment.get("FEATURE_FLAG"),
                Some(&"on".to_string())
            );
            let resources = workload
                .resources
                .as_ref()
                .expect("resources should be sent");
            assert_eq!(resources.cpu, "2");
            assert_eq!(resources.memory, "4Gi");
            assert_eq!(resources.gpu.as_ref().and_then(|gpu| gpu.count), Some(1));
            assert!(spec.driver_config.is_some());
            let startup = spec
                .desired_service_level
                .as_ref()
                .and_then(|service_level| service_level.startup.as_ref())
                .expect("startup service level should be sent");
            assert_eq!(startup.max_burst, 3);
            assert_eq!(
                startup
                    .ready_within
                    .as_ref()
                    .map(|duration| duration.seconds),
                Some(300)
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_template_list_and_delete_send_workspace_requests() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);

            run::sandbox_template_list(
                &server.endpoint,
                25,
                "next-template-page",
                Some("team=runtime"),
                false,
                "table",
                "default",
                false,
                &tls,
            )
            .await
            .expect("template list should succeed");
            run::sandbox_template_delete(
                &server.endpoint,
                &["gpu-kata".to_string()],
                "default",
                &tls,
            )
            .await
            .expect("template delete should succeed");

            let list_requests = template_list_requests(&server).await;
            let list_request = list_requests
                .first()
                .expect("template list request should be recorded");
            assert_eq!(list_request.page_size, 25);
            assert_eq!(list_request.page_token, "next-template-page");
            assert_eq!(list_request.label_selector, "team=runtime");
            assert_eq!(
                selected_workspace(&list_request.workspace_scope),
                Some("default")
            );

            let delete_requests = template_delete_requests(&server).await;
            let delete_request = delete_requests
                .first()
                .expect("template delete request should be recorded");
            assert_eq!(delete_request.name, "gpu-kata");
            assert_eq!(
                selected_workspace(&delete_request.workspace_scope),
                Some("default")
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_template_create_allows_omitted_image() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);

            run::sandbox_template_create(
                &server.endpoint,
                "base",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                HashMap::new(),
                HashMap::new(),
                HashMap::new(),
                "table",
                "default",
                &tls,
                true,
            )
            .await
            .expect("template create without image should succeed");

            let requests = template_create_requests(&server).await;
            let request = requests
                .first()
                .expect("template create request should be recorded");
            let workload = request
                .template
                .as_ref()
                .and_then(|template| template.spec.as_ref())
                .and_then(|spec| spec.workload.as_ref())
                .expect("workload should be sent");
            assert_eq!(workload.image, "");
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_sends_gpu_default_request() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("gpu-default"),
                    gpu_requirements: Some(gpu_requirements(None)),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let requests = create_requests(&server).await;
            let gpu = requests[0]
                .spec
                .as_ref()
                .and_then(|spec| spec.resource_requirements.as_ref())
                .and_then(|requirements| requirements.gpu.as_ref())
                .expect("GPU requirement should be sent");

            assert_eq!(gpu.count, None);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_sends_gpu_count_request() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("gpu-two"),
                    gpu_requirements: Some(gpu_requirements(Some(2))),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let requests = create_requests(&server).await;
            let gpu = requests[0]
                .spec
                .as_ref()
                .and_then(|spec| spec.resource_requirements.as_ref())
                .and_then(|requirements| requirements.gpu.as_ref())
                .expect("GPU requirement should be sent");

            assert_eq!(gpu.count, Some(2));
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_skips_inferred_provider_without_local_credentials() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("no-inferred-provider"),
                    command: &["claude".into(), "--version".into()],
                    tty_override: Some(true),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed without inferred provider");

            let requests = create_requests(&server).await;
            let providers = requests[0]
                .spec
                .as_ref()
                .expect("sandbox spec should be sent")
                .providers
                .clone();
            assert!(
                providers.is_empty(),
                "missing local credentials should skip inferred providers, got {providers:?}"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_returns_vm_error_without_waiting_for_timeout() {
    let server = run_server().await;
    server
        .openshell
        .state
        .vm_error_after_started
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env_with(
        &fake_ssh_dir,
        &xdg_dir,
        &[("OPENSHELL_PROVISION_TIMEOUT", "1".to_string())],
    )
    .run_async(async {
        let tls = test_tls(&server);
        install_fake_ssh(&fake_ssh_dir);

        let started_at = Instant::now();
        let err = run::sandbox_create(
            &server.endpoint,
            "openshell",
            run::SandboxCreateConfig {
                name: Some("vm-error"),
                command: &["echo".into(), "OK".into()],
                ..test_config()
            },
            "default",
            &tls,
        )
        .await
        .expect_err("sandbox create should fail on terminal VM error");

        assert!(
            started_at.elapsed() < Duration::from_secs(2),
            "terminal VM errors should not wait for the provisioning timeout"
        );
        let rendered = err.to_string();
        assert!(rendered.contains("sandbox entered error phase while provisioning"));
        assert!(rendered.contains("ProcessExited: VM process exited with status 0"));
        assert!(!rendered.contains("timed out"));
    })
    .await;
}

#[tokio::test]
async fn sandbox_create_preserves_vm_error_when_exit_code_is_observed() {
    let server = run_server().await;
    server
        .openshell
        .state
        .vm_error_after_started
        .store(true, Ordering::SeqCst);
    server
        .openshell
        .state
        .vm_error_with_observed_exit
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("vm-error-with-exit"),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("an observed process exit must not hide the infrastructure error");

            let rendered = err.to_string();
            assert!(rendered.contains("sandbox entered error phase while provisioning"));
            assert!(rendered.contains("ProcessExited: VM process exited with status 0"));
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_reconciles_clean_watch_eof_with_get_sandbox() {
    let server = run_server().await;
    server
        .openshell
        .state
        .clean_eof_after_provisioning
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            let exit_code = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("clean-eof"),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("a same-ID Ready snapshot after clean EOF must continue creation");

            assert_eq!(exit_code, 0);
            assert_eq!(create_requests(&server).await.len(), 1);
            assert!(deleted_names(&server).await.is_empty());
            assert_eq!(
                server
                    .openshell
                    .state
                    .ssh_session_requests
                    .load(Ordering::SeqCst),
                1,
                "the reconciled Ready snapshot must allow the command to attach"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_accepts_ready_before_create_returns() {
    let server = run_server().await;
    server
        .openshell
        .state
        .ready_before_create_returns
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    test_env_with(
        &fake_ssh_dir,
        &xdg_dir,
        &[("OPENSHELL_PROVISION_TIMEOUT", "1".to_string())],
    )
    .run_async(async {
        let tls = test_tls(&server);
        install_fake_ssh(&fake_ssh_dir);

        let exit_code = tokio::time::timeout(
            Duration::from_secs(10),
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("already-ready"),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            ),
        )
        .await
        .expect("creation must finish while the watch remains open")
        .expect("an already-Ready sandbox must not wait for a new provisioning transition");

        assert_eq!(exit_code, 0);
        assert_eq!(create_requests(&server).await.len(), 1);
        assert_eq!(
            server
                .openshell
                .state
                .ssh_session_requests
                .load(Ordering::SeqCst),
            1,
            "the initial Ready snapshot must allow the command to attach"
        );
    })
    .await;
}

#[tokio::test]
async fn sandbox_create_keeps_waiting_while_vm_progress_arrives() {
    let server = run_server().await;
    server
        .openshell
        .state
        .vm_slow_progress_before_ready
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env_with(
        &fake_ssh_dir,
        &xdg_dir,
        &[("OPENSHELL_PROVISION_TIMEOUT", "1".to_string())],
    )
    .run_async(async {
        let tls = test_tls(&server);
        install_fake_ssh(&fake_ssh_dir);

        run::sandbox_create(
            &server.endpoint,
            "openshell",
            run::SandboxCreateConfig {
                name: Some("vm-slow-progress"),
                command: &["echo".into(), "OK".into()],
                ..test_config()
            },
            "default",
            &tls,
        )
        .await
        .expect("sandbox create should not time out while VM progress is active");
    })
    .await;
}

#[tokio::test]
async fn sandbox_create_times_out_when_only_logs_arrive() {
    let server = run_server().await;
    server
        .openshell
        .state
        .vm_log_churn_before_ready
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env_with(
        &fake_ssh_dir,
        &xdg_dir,
        &[("OPENSHELL_PROVISION_TIMEOUT", "1".to_string())],
    )
    .run_async(async {
        let tls = test_tls(&server);
        install_fake_ssh(&fake_ssh_dir);

        let started_at = Instant::now();
        let err = run::sandbox_create(
            &server.endpoint,
            "openshell",
            run::SandboxCreateConfig {
                name: Some("vm-log-churn"),
                command: &["echo".into(), "OK".into()],
                ..test_config()
            },
            "default",
            &tls,
        )
        .await
        .expect_err("sandbox create should time out when only logs arrive");

        assert!(
            started_at.elapsed() < Duration::from_secs(2),
            "logs should not extend the provisioning timeout"
        );
        assert!(err.to_string().contains("sandbox provisioning timed out"));
    })
    .await;
}

#[tokio::test]
async fn sandbox_create_retries_terminal_attachment_until_relay_registers() {
    let server = run_server().await;
    server
        .openshell
        .state
        .terminal_before_relay
        .store(true, Ordering::SeqCst);
    server
        .openshell
        .state
        .ssh_session_failures_remaining
        .store(1, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            let exit_code = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("fast-command"),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should wait for the declared terminal attachment relay");

            assert_eq!(exit_code, 0);
            assert_eq!(
                server
                    .openshell
                    .state
                    .ssh_session_requests
                    .load(Ordering::SeqCst),
                2
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_waits_for_main_result_after_provisional_container_exit() {
    let server = run_server().await;
    server
        .openshell
        .state
        .terminal_after_provisional_container_exit
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            let exit_code = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("fast-ephemeral-command"),
                    keep: false,
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("a provisional container exit must yield to the canonical main-process result");

            assert_eq!(exit_code, 0);
            assert_eq!(
                deleted_names(&server).await,
                vec![vec!["fast-ephemeral-command".to_string()]]
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_bounds_provisional_container_exit_reconciliation() {
    let server = run_server().await;
    server
        .openshell
        .state
        .provisional_container_exit_without_result
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir).run_async(async {
    let tls = test_tls(&server);
    install_fake_ssh(&fake_ssh_dir);

    let provisional_container_exit_sent = server
        .openshell
        .state
        .provisional_container_exit_sent
        .notified();
    tokio::pin!(provisional_container_exit_sent);
    let command = ["echo".into(), "OK".into()];
    let create = run::sandbox_create(
        &server.endpoint,
        "openshell",
        run::SandboxCreateConfig {
            name: Some("missing-main-result"),
            command: &command,
            ..test_config()
        },
        "default",
        &tls,
    );
    tokio::pin!(create);

    tokio::select! {
        () = &mut provisional_container_exit_sent => {}
        result = &mut create => panic!("sandbox create returned before the provisional exit was observed: {result:?}"),
    }
    let reconciliation_started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(10), &mut create)
        .await
        .expect("provisional container exit reconciliation must remain bounded");
    let reconciliation_elapsed = reconciliation_started.elapsed();

    let err = result
        .expect_err("a missing canonical main-process result must retain the container exit error");

    let rendered = err.to_string();
    assert!(
        rendered.contains("sandbox entered error phase while provisioning"),
        "unexpected error: {rendered}"
    );
    assert!(
        rendered.contains("ContainerExited: Sandbox container exited"),
        "unexpected error: {rendered}"
    );
    assert!(
        !rendered.contains("timed out"),
        "unexpected error: {rendered}"
    );
    assert!(
        reconciliation_elapsed >= Duration::from_secs(5),
        "provisional container exit returned before reconciliation: {reconciliation_elapsed:?}"
    );
    assert!(deleted_names(&server).await.is_empty());
    }).await;
}

#[tokio::test]
async fn sandbox_create_fails_fast_on_eviction_reason() {
    let server = run_server().await;
    server
        .openshell
        .state
        .terminal_evicted
        .store(true, Ordering::SeqCst);
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir).run_async(async {
    let tls = test_tls(&server);
    install_fake_ssh(&fake_ssh_dir);

    let evicted_sent = server.openshell.state.evicted_sent.notified();
    tokio::pin!(evicted_sent);
    let command = ["echo".into(), "OK".into()];
    let create = run::sandbox_create(
        &server.endpoint,
        "openshell",
        run::SandboxCreateConfig {
            name: Some("evicted-workload"),
            command: &command,
            ..test_config()
        },
        "default",
        &tls,
    );
    tokio::pin!(create);

    tokio::select! {
        () = &mut evicted_sent => {}
        result = &mut create => panic!("sandbox create returned before the evicted snapshot was observed: {result:?}"),
    }
    let create_started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(10), &mut create)
        .await
        .expect("an evicted sandbox must not wait for the provisional exit reconciliation deadline");
    let elapsed = create_started.elapsed();

    let err = result.expect_err("an eviction error must fail sandbox create");

    let rendered = err.to_string();
    let expected = format!(
        "{CONDITION_POD_FAILED}: {CONDITION_POD_EVICTION}: The node was low on resource: memory. Threshold quantity: 100Mi, available: 0Ki."
    );
    assert!(
        rendered.contains(&expected),
        "unexpected error: {rendered}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "sandbox create waited for the provisional container exit reconciliation: {elapsed:?}"
    );
    }).await;
}

#[tokio::test]
async fn sandbox_create_deletes_command_sessions_with_no_keep() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("ephemeral-command"),
                    keep: false,
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            assert_eq!(
                deleted_names(&server).await,
                vec![vec!["ephemeral-command".to_string()]]
            );
            let requests = create_requests(&server).await;
            assert_eq!(
                requests[0]
                    .annotations
                    .get("openshell.nvidia.com/retention")
                    .map(String::as_str),
                Some("ephemeral")
            );
            assert_eq!(
                load_last_sandbox("openshell", "default"),
                None,
                "no-keep sandboxes should not be persisted as last-used"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_returns_exact_main_status_after_no_keep_cleanup() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_executable_script(&fake_ssh_dir, "ssh", "#!/bin/sh\nexit 7\n");

            let exit_code = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("ephemeral-failure"),
                    keep: false,
                    command: &["sh".into(), "-c".into(), "exit 7".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("a main-process failure is a command result, not a cleanup error");

            assert_eq!(exit_code, 7);
            assert_eq!(
                deleted_names(&server).await,
                vec![vec!["ephemeral-failure".to_string()]]
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_deletes_shell_sessions_with_no_keep() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("ephemeral-shell"),
                    keep: false,
                    tty_override: Some(true),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create shell should succeed");

            assert_eq!(
                deleted_names(&server).await,
                vec![vec!["ephemeral-shell".to_string()]]
            );
            assert_eq!(
                load_last_sandbox("openshell", "default"),
                None,
                "no-keep shell sessions should not be persisted as last-used"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_keeps_sandbox_with_hidden_keep_flag() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("persistent-keep"),
                    command: &["echo".into(), "OK".into()],
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            assert!(deleted_names(&server).await.is_empty());
            assert_eq!(
                load_last_sandbox("openshell", "default").as_deref(),
                Some("persistent-keep"),
                "persistent sandboxes should remain selectable as last-used"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_keeps_sandbox_with_forwarding() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_forwarding_ssh(&fake_ssh_dir);
            let (endpoint, tls) = (server.endpoint.as_str(), &tls);
            let (forward_port, result) = Box::pin(with_free_forward_port(|spec| async move {
                Box::pin(run::sandbox_create(
                    endpoint,
                    "openshell",
                    run::SandboxCreateConfig {
                        name: Some("persistent-forward"),
                        keep: false,
                        forward: Some(spec),
                        command: &["echo".into(), "OK".into()],
                        ..test_config()
                    },
                    "default",
                    tls,
                ))
                .await
            }))
            .await;
            result.expect("sandbox create with forward should succeed");

            assert!(deleted_names(&server).await.is_empty());
            let record = openshell_core::forward::read_forward_pid(
                "default",
                "persistent-forward",
                forward_port,
            )
            .expect("fake forward should be tracked");
            let _ = std::process::Command::new("kill")
                .arg(record.pid.to_string())
                .status();
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_exposes_service_after_ready_and_keeps_sandbox() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("sandbox"),
                    keep: false,
                    expose: Some(4500),
                    expose_authorization_mode: ServiceAuthorizationMode::BearerPassthrough,
                    detach: true,
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create with service exposure should succeed");

            assert!(deleted_names(&server).await.is_empty());
            let create_requests = create_requests(&server).await;
            assert_eq!(create_requests.len(), 1);
            assert_eq!(create_requests[0].service_exposures.len(), 1);
            assert_eq!(create_requests[0].service_exposures[0].service, "");
            assert_eq!(create_requests[0].service_exposures[0].target_port, 4500);
            assert_eq!(
                create_requests[0].service_exposures[0].authorization_mode(),
                ServiceAuthorizationMode::BearerPassthrough
            );
            assert!(expose_service_requests(&server).await.is_empty());
        })
        .await;
}

#[tokio::test]
async fn service_expose_forwards_bearer_passthrough_mode() {
    let server = run_server().await;
    let tls = test_tls(&server);

    run::service_expose(
        &server.endpoint,
        "sandbox",
        "codex",
        4500,
        ServiceAuthorizationMode::BearerPassthrough,
        ServiceBackendHttpVersion::Http1,
        "default",
        &tls,
    )
    .await
    .expect("service expose should succeed");

    let requests = expose_service_requests(&server).await;
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].authorization_mode(),
        ServiceAuthorizationMode::BearerPassthrough
    );
}

#[tokio::test]
async fn service_expose_requires_gateway_confirmation_for_http2() {
    let server = run_server().await;
    let tls = test_tls(&server);
    let expose = || {
        run::service_expose(
            &server.endpoint,
            "sandbox",
            "agent",
            50051,
            ServiceAuthorizationMode::Strip,
            ServiceBackendHttpVersion::Http2,
            "default",
            &tls,
        )
    };

    let error = expose().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("did not confirm the HTTP/2 backend")
    );

    server
        .openshell
        .state
        .expose_service_supports_http2
        .store(true, Ordering::SeqCst);
    expose().await.expect("gateway confirmed HTTP/2");

    let requests = expose_service_requests(&server).await;
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].backend_http_version(),
        ServiceBackendHttpVersion::Http2
    );
}

#[tokio::test]
async fn create_upload_keeps_the_id_from_the_create_response() {
    let server = run_server().await;
    let state = &server.openshell.state;
    // The name already points at a replacement when the first upload starts.
    state.ssh_session_revocations.store(1, Ordering::SeqCst);
    state
        .replace_after_first_ssh_revoke
        .store(true, Ordering::SeqCst);
    let source = helpers::tempdir().unwrap();
    let file = source.path().join("payload");
    fs::write(&file, b"for the original sandbox").unwrap();
    let output = run_cli_sandbox_create(
        &server,
        "upload-target",
        &[
            "--detach",
            "--no-git-ignore",
            "--upload",
            file.to_str().unwrap(),
        ],
    )
    .await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("sandbox was replaced"));
    assert_eq!(state.ssh_session_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn copy_retry_refuses_and_revokes_a_same_name_replacement() {
    let bin = helpers::tempdir().unwrap();
    let xdg = helpers::tempdir().unwrap();
    test_env(&bin, &xdg)
        .run_async(async {
            install_executable_script(&bin, "ssh", "#!/bin/sh\nexit 255\n");
            let file = xdg.path().join("payload");
            fs::write(&file, b"original data").unwrap();
            for upload in [true, false] {
                let server = run_server().await;
                let state = &server.openshell.state;
                state
                    .replace_after_first_ssh_revoke
                    .store(true, Ordering::SeqCst);
                let tls = test_tls(&server);
                let result = if upload {
                    run::sandbox_sync_up(
                        &server.endpoint,
                        "copy",
                        &file,
                        Some("/target/"),
                        &tls,
                        "default",
                    )
                    .await
                    .map(|_| ())
                } else {
                    run::sandbox_sync_down(
                        &server.endpoint,
                        "copy",
                        "payload",
                        file.to_str().unwrap(),
                        &tls,
                        "default",
                    )
                    .await
                };
                let err = result.unwrap_err();
                assert!(
                    err.chain()
                        .any(|cause| cause.to_string().contains("sandbox was replaced")),
                    "{err:?}"
                );
                assert_eq!(state.ssh_session_requests.load(Ordering::SeqCst), 2);
                assert_eq!(
                    *state.revoked_ssh_tokens.lock().await,
                    ["token-id-copy", "token-replacement-copy"]
                );
                assert_eq!(fs::read(&file).unwrap(), b"original data");
            }
        })
        .await;
}

#[tokio::test]
async fn ssh_profile_credentials_follow_the_selected_endpoint() {
    let server = run_server().await;
    let xdg = helpers::tempdir().unwrap();
    prepare_cli_xdg(&server, &xdg, "openshell");
    write_oidc_test_credentials(&server, &xdg, "https://unused.invalid", 4_102_444_800);
    let cli = || {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_openshell"));
        command
            .env_remove("OPENSHELL_GATEWAY")
            .env_remove("OPENSHELL_GATEWAY_ENDPOINT")
            .env("XDG_CONFIG_HOME", xdg.path())
            // The saved profiles below name no known-hosts file.
            .env("OPENSHELL_SSH_REQUIRE_HOST_KEY", "0")
            .env("OPENSHELL_TELEMETRY_ENABLED", "false");
        command
    };
    let state = &server.openshell.state;
    state
        .ssh_session_failures_remaining
        .store(3, Ordering::SeqCst);
    for args in [
        vec!["ssh-proxy", "--gateway-name", "openshell", "--name", "demo"],
        vec!["ssh-proxy", "--gateway", "openshell", "--name", "demo"],
        vec![
            "--gateway",
            "openshell",
            "ssh-proxy",
            "--server",
            &server.endpoint,
            "--name",
            "demo",
        ],
    ] {
        let output = cli()
            .args(args)
            .env("OPENSHELL_GATEWAY_ENDPOINT", "http://127.0.0.1:1")
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("sandbox is not ready"));
    }
    assert_eq!(
        state.ssh_requests_with_cached_bearer.load(Ordering::SeqCst),
        3
    );

    // --server selects B's mTLS identity even if the shell exports profile A.
    let other = run_server().await;
    prepare_cli_xdg(&other, &xdg, "other");
    fs::write(
        xdg.path().join("openshell/gateways/other/metadata.json"),
        serde_json::to_vec(&openshell_bootstrap::GatewayMetadata {
            name: "other".into(),
            gateway_endpoint: other.endpoint.clone(),
            ..openshell_bootstrap::GatewayMetadata::default()
        })
        .unwrap(),
    )
    .unwrap();
    let other_state = &other.openshell.state;
    other_state
        .ssh_session_failures_remaining
        .store(3, Ordering::SeqCst);
    let status = cli()
        .args(["-g", "openshell", "status", "--output", "json"])
        .env("OPENSHELL_GATEWAY_ENDPOINT", &other.endpoint)
        .output()
        .await
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["server"], other.endpoint);
    assert_eq!(status["gateway"], "other");
    assert_eq!(status["status"], "connected");

    let connect = cli()
        .args(["-g", "openshell", "sandbox", "connect", "demo"])
        .env("OPENSHELL_GATEWAY_ENDPOINT", &other.endpoint)
        .output()
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&connect.stderr).contains("sandbox is not ready"));
    for flag in ["--server", "--gateway-endpoint"] {
        let output = cli()
            .args(["ssh-proxy", flag, &other.endpoint, "--name", "demo"])
            .env("OPENSHELL_GATEWAY", "openshell")
            .output()
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&output.stderr).contains("sandbox is not ready"));
    }
    assert_eq!(other_state.ssh_session_requests.load(Ordering::SeqCst), 3);
    assert_eq!(
        other_state
            .ssh_requests_with_cached_bearer
            .load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn selected_ssh_profile_wins_over_an_active_profile_on_the_same_host() {
    let server = run_server().await;
    let xdg = helpers::tempdir().unwrap();
    prepare_cli_xdg(&server, &xdg, "openshell");
    write_oidc_test_credentials(&server, &xdg, "https://unused.invalid", 4_102_444_800);
    let endpoint = server.endpoint.replace("localhost", "LOCALHOST");
    let profiles = xdg.path().join("openshell");
    prepare_cli_xdg(&server, &xdg, "other");
    fs::write(profiles.join("active_gateway"), "other").unwrap();
    fs::write(
        profiles.join("gateways/other/metadata.json"),
        serde_json::to_vec(&openshell_bootstrap::GatewayMetadata {
            name: "other".into(),
            gateway_endpoint: endpoint.clone(),
            ..Default::default()
        })
        .unwrap(),
    )
    .unwrap();
    let state = &server.openshell.state;
    state
        .ssh_session_failures_remaining
        .store(3, Ordering::SeqCst);
    for (request, args) in [
        &["-g", "openshell", "sandbox", "connect", "demo"][..],
        &["ssh-proxy", "--server", &endpoint, "--name", "demo"],
        &[
            "ssh-proxy",
            "--gateway-endpoint",
            &endpoint,
            "--name",
            "demo",
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_openshell"))
            .args(args)
            .env("OPENSHELL_GATEWAY", "openshell")
            .env("OPENSHELL_GATEWAY_ENDPOINT", &endpoint)
            .env("XDG_CONFIG_HOME", xdg.path())
            // The saved profiles above name no known-hosts file.
            .env("OPENSHELL_SSH_REQUIRE_HOST_KEY", "0")
            .env("OPENSHELL_TELEMETRY_ENABLED", "false")
            .output()
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&output.stderr).contains("sandbox is not ready"));
        assert_eq!(
            state.ssh_requests_with_cached_bearer.load(Ordering::SeqCst),
            request + 1,
            "{args:?}"
        );
    }
}

#[tokio::test]
async fn sandbox_forward_background_tracks_owned_child_when_pid_discovery_fails() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_forwarding_ssh(&fake_ssh_dir);
            install_fake_pgrep_no_match(&fake_ssh_dir);
            let (endpoint, tls) = (server.endpoint.as_str(), &tls);
            let (forward_port, result) = with_free_forward_port(|spec| async move {
                run::sandbox_forward(endpoint, "owned-forward", &spec, true, tls, "default").await
            })
            .await;
            result.expect(
                "background forward should track the owned SSH child without PID discovery",
            );
            // The fake openssh opened the listener without collecting its grant.
            // A successful background handoff must still revoke before the CLI exits.
            assert_eq!(
                server
                    .openshell
                    .state
                    .ssh_session_requests
                    .load(Ordering::SeqCst),
                1
            );
            assert_eq!(
                server
                    .openshell
                    .state
                    .ssh_session_revocations
                    .load(Ordering::SeqCst),
                1
            );
            let record =
                openshell_core::forward::read_forward_pid("default", "owned-forward", forward_port)
                    .expect("owned background forward should write a PID file");

            assert!(
                openshell_core::forward::stop_forward("default", "owned-forward", forward_port)
                    .expect("tracked fake forward should stop"),
                "tracked fake forward should be recognized as alive and stopped",
            );
            assert!(
                wait_for_process_exit(record.pid, Duration::from_secs(2)).await,
                "tracked fake forward process should exit after stop"
            );
        })
        .await;
}

#[tokio::test]
async fn editor_connect_makes_ssh_trust_only_the_pin_of_the_sandbox() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            let ssh_arguments = install_recording_ssh(&fake_ssh_dir);
            let pin = xdg_dir
                .path()
                .join("openshell/known_hosts/openshell/openshell-pinned.default");

            run::sandbox_connect_editor(
                &server.endpoint,
                "openshell",
                "pinned",
                run::Editor::Vscode,
                &tls,
                "default",
            )
            .await
            .unwrap();

            let ssh_arguments = fs::read_to_string(ssh_arguments).unwrap();
            let expected = format!("\nUserKnownHostsFile=\"{}\"\n", pin.display());
            assert!(ssh_arguments.contains(&expected), "{ssh_arguments}");
        })
        .await;
}

#[tokio::test]
#[ignore = "flaky under concurrent test execution"]
async fn sandbox_forward_foreground_fails_when_ssh_exits_before_listener_opens() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let (endpoint, tls) = (server.endpoint.as_str(), &tls);
            let (_, result) = with_free_forward_port(|spec| async move {
                run::sandbox_forward(endpoint, "foreground-forward", &spec, false, tls, "default")
                    .await
            })
            .await;
            let err = result.expect_err(
                "foreground forward should fail when ssh exits before listener readiness",
            );
            let msg = format!("{err}");
            assert!(
                msg.contains("ssh exited before local forward listener opened"),
                "error should explain that ssh exited before listener readiness, got: {msg}",
            );
        })
        .await;
}

#[tokio::test]
#[ignore = "flaky under concurrent test execution"]
async fn sandbox_forward_background_terminates_owned_child_when_listener_never_opens() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir).run_async(async {
    let tls = test_tls(&server);
    let fake_forward = install_fake_unreachable_forwarding_ssh(&fake_ssh_dir);
    let (endpoint, tls) = (server.endpoint.as_str(), &tls);
    let (forward_port, result) = with_free_forward_port(|spec| async move {
        run::sandbox_forward(endpoint, "unreachable-forward", &spec, true, tls, "default").await
    })
    .await;
    let err = result.expect_err("background forward should fail when the listener never opens");
    let msg = format!("{err}");
    assert!(
        msg.contains("ssh process started but local forward listener was not reachable"),
        "error should preserve listener startup context, got: {msg}",
    );
    assert!(
        openshell_core::forward::read_forward_pid("default", "unreachable-forward", forward_port)
            .is_none(),
        "unreachable background forwards must not write a PID file",
    );
    let pid = fs::read_to_string(&fake_forward.pid_path)
        .expect("fake forward should record a PID")
        .trim()
        .parse::<u32>()
        .expect("fake forward PID should be numeric");
    if !wait_for_process_exit(pid, Duration::from_secs(2)).await {
        let log = fs::read_to_string(&fake_forward.log_path).unwrap_or_default();
        let command = std::process::Command::new("ps")
            .arg("-ww")
            .arg("-o")
            .arg("command=")
            .arg("-p")
            .arg(pid.to_string())
            .output()
            .ok()
            .map(|output| String::from_utf8_lossy(&output.stdout).to_string())
            .unwrap_or_default();
        panic!(
            "owned background SSH child should exit after listener failure cleanup; pid={}, command={}, log={}",
            pid,
            command.trim(),
            log.trim(),
        );
    }
    }).await;
}

#[tokio::test]
async fn sandbox_create_sends_environment_variables() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);

            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("env-test"),
                    command: &["echo".into(), "OK".into()],
                    environment: HashMap::from([
                        ("FOO".into(), "bar".into()),
                        ("BAZ".into(), "qux=with=equals".into()),
                    ]),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("sandbox create should succeed");

            let requests = create_requests(&server).await;
            let environment = &requests[0]
                .spec
                .as_ref()
                .expect("spec should be present")
                .environment;
            assert_eq!(environment.get("FOO").map(String::as_str), Some("bar"));
            assert_eq!(
                environment.get("BAZ").map(String::as_str),
                Some("qux=with=equals")
            );
            assert_eq!(environment.len(), 2);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_env_rejects_invalid_format() {
    let err = run::parse_key_value_pairs(
        &["VALID=ok".to_string(), "NOEQUALSSIGN".to_string()],
        "--env",
    )
    .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("--env") && msg.contains("NOEQUALSSIGN"),
        "error should mention the flag and bad value, got: {msg}"
    );
}

#[tokio::test]
async fn sandbox_create_env_rejects_reserved_prefix() {
    let err = run::parse_env_pairs(&["VALID=ok".to_string(), "OPENSHELL_SECRET=bad".to_string()])
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("OPENSHELL_") && msg.contains("reserved"),
        "error should mention reserved prefix, got: {msg}"
    );
}

#[tokio::test]
async fn sandbox_create_env_rejects_invalid_key_name() {
    let err = run::parse_env_pairs(&["1BAD=value".to_string()]).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("1BAD"),
        "error should mention invalid key, got: {msg}"
    );

    let err = run::parse_env_pairs(&["BAD-NAME=value".to_string()]).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("BAD-NAME"),
        "error should mention invalid key, got: {msg}"
    );
}

fn prepare_cli_xdg(server: &TestServer, xdg_dir: &TempDir, profile: &str) {
    let tls_dir = xdg_dir
        .path()
        .join("openshell/gateways")
        .join(profile)
        .join("mtls");
    fs::create_dir_all(&tls_dir).unwrap();
    for filename in ["ca.crt", "tls.crt", "tls.key"] {
        fs::copy(server.dir.path().join(filename), tls_dir.join(filename)).unwrap();
    }
}

async fn run_cli_sandbox_create_with_xdg(
    server: &TestServer,
    xdg_dir: &TempDir,
    name: &str,
    extra_args: &[&str],
) -> std::process::Output {
    run_cli_sandbox_create_with_xdg_and_env(server, xdg_dir, name, extra_args, &[]).await
}

async fn run_cli_sandbox_create_with_xdg_and_env(
    server: &TestServer,
    xdg_dir: &TempDir,
    name: &str,
    extra_args: &[&str],
    environment: &[(&str, &str)],
) -> std::process::Output {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_openshell"));
    for (key, _) in std::env::vars().filter(|(k, _)| k.starts_with("OPENSHELL_")) {
        cmd.env_remove(&key);
    }
    cmd.args([
        "--gateway",
        "openshell",
        "--gateway-endpoint",
        &server.endpoint,
        "sandbox",
        "create",
        "--name",
        name,
        "--no-tty",
        "--no-auto-providers",
    ])
    .args(extra_args)
    .envs(environment.iter().copied())
    .env("XDG_CONFIG_HOME", xdg_dir.path())
    .env("HOME", xdg_dir.path())
    .env("OPENSHELL_PROVISION_TIMEOUT", "5")
    .output()
    .await
    .unwrap()
}

/// Run `sandbox exec` through the CLI binary.
///
/// `Command::output` gives the child a closed stdin, so the exec takes the
/// single-request path whose pre-relay rejection this suite exercises.
async fn run_cli_sandbox_exec(server: &TestServer, extra_args: &[&str]) -> std::process::Output {
    let xdg_dir = helpers::tempdir().unwrap();
    prepare_cli_xdg(server, &xdg_dir, "openshell");
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_openshell"));
    for (key, _) in std::env::vars().filter(|(k, _)| k.starts_with("OPENSHELL_")) {
        cmd.env_remove(&key);
    }
    cmd.args([
        "--gateway",
        "openshell",
        "--gateway-endpoint",
        &server.endpoint,
        "--color",
        "never",
        "sandbox",
        "exec",
        "--name",
        "test-sandbox",
        "--no-tty",
        "--no-login-shell",
    ])
    .args(extra_args)
    .arg("--")
    .arg("test-command")
    .env("XDG_CONFIG_HOME", xdg_dir.path())
    .env("HOME", xdg_dir.path())
    .output()
    .await
    .unwrap()
}

/// Collapse an error report to one line for substring matching.
///
/// miette wraps the report to the terminal width and prefixes each wrapped
/// line with a gutter, so a wrapped message would otherwise split the text a
/// test looks for.
fn flatten_report(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .split_whitespace()
        .filter(|token| !matches!(*token, "│" | "×"))
        .collect::<Vec<_>>()
        .join(" ")
}

async fn run_cli_sandbox_create(
    server: &TestServer,
    name: &str,
    extra_args: &[&str],
) -> std::process::Output {
    let xdg_dir = helpers::tempdir().unwrap();
    prepare_cli_xdg(server, &xdg_dir, "openshell");
    run_cli_sandbox_create_with_xdg(server, &xdg_dir, name, extra_args).await
}

#[tokio::test]
async fn sandbox_create_upload_is_rejected_before_provisioning_when_planning_fails() {
    let server = run_server().await;
    let source = tempfile::tempdir().unwrap();
    fs::create_dir(source.path().join("runs")).unwrap();
    fs::write(source.path().join("runs/marker.txt"), "dummy content").unwrap();
    fs::write(source.path().join(".gitignore"), "runs/\n").unwrap();
    let plain = tempfile::tempdir().unwrap();
    fs::write(plain.path().join("ok.txt"), "ok").unwrap();

    // A broken repository must not be mistaken for a non-repository source.
    fs::create_dir(source.path().join(".git")).unwrap();
    let path = source.path().join("runs");
    let args = ["--detach", "--upload", path.to_str().unwrap()];
    let result = run_cli_sandbox_create(&server, "upload-no-repository", &args).await;
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success(), "{stderr}");
    assert!(stderr.contains("Git filtering failed"), "{stderr}");
    assert!(stderr.contains("--no-git-ignore"), "{stderr}");
    assert!(!stderr.contains("was created"), "{stderr}");

    fs::remove_dir(source.path().join(".git")).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(source.path())
            .status()
            .unwrap()
            .success()
    );
    let result = run_cli_sandbox_create(&server, "upload-empty-selection", &args).await;
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success(), "{stderr}");
    assert!(stderr.contains("filtering selected no files"), "{stderr}");
    assert!(
        stderr.contains("Git returned 0 uploadable paths"),
        "{stderr}"
    );
    assert!(stderr.contains("--no-git-ignore"), "{stderr}");
    assert!(!stderr.contains("was created"), "{stderr}");

    // A valid earlier upload must not get through when a later one is rejected.
    let args = [
        "--detach",
        "--upload",
        plain.path().to_str().unwrap(),
        "--upload",
        path.to_str().unwrap(),
    ];
    let result = run_cli_sandbox_create(&server, "upload-later-rejected", &args).await;
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success(), "{stderr}");
    assert!(stderr.contains("filtering selected no files"), "{stderr}");

    let missing = plain.path().join("missing");
    let args = ["--detach", "--upload", missing.to_str().unwrap()];
    let result = run_cli_sandbox_create(&server, "upload-missing", &args).await;
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success(), "{stderr}");
    assert!(stderr.contains("local path does not exist"), "{stderr}");

    assert_eq!(
        create_requests(&server).await.len(),
        0,
        "a rejected upload plan must not provision a sandbox",
    );
    assert_eq!(
        server
            .openshell
            .state
            .ssh_session_requests
            .load(Ordering::SeqCst),
        0,
        "a rejected upload plan must not open an SSH session",
    );
}

#[tokio::test]
async fn sandbox_create_upload_warns_and_reaches_ssh_outside_git_repository() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            install_executable_script(
                &fake_ssh_dir,
                "ssh",
                "#!/bin/sh\n: > \"$0.called\"\nexit 7\n",
            );
            let source = tempfile::tempdir().unwrap();
            fs::write(source.path().join("marker.txt"), "dummy content").unwrap();
            let args = ["--detach", "--upload", source.path().to_str().unwrap()];
            let result = run_cli_sandbox_create(&server, "upload-non-repository", &args).await;
            let stderr = String::from_utf8_lossy(&result.stderr);
            // The fake SSH transport fails; preflight must still let it try.
            assert!(!result.status.success(), "{stderr}");
            assert!(stderr.contains("outside a Git work tree"), "{stderr}");
            assert!(
                stderr.contains(".gitignore rules are not applied"),
                "{stderr}"
            );
            assert!(!stderr.contains("Git filtering failed"), "{stderr}");
            // A transfer failure after provisioning keeps the sandbox and says so.
            assert!(
                stderr.contains("Sandbox 'upload-non-repository' was created and still exists"),
                "{stderr}"
            );
            assert!(stderr.contains("openshell sandbox upload"), "{stderr}");
            assert!(stderr.contains("openshell sandbox delete"), "{stderr}");
            assert_eq!(create_requests(&server).await.len(), 1);
            assert!(
                fake_ssh_dir.path().join("ssh.called").is_file(),
                "an upload outside a repository must reach the SSH transport",
            );
        })
        .await;
}

async fn run_cli_sandbox_create_with_env(
    server: &TestServer,
    name: &str,
    extra_args: &[&str],
    environment: &[(&str, &str)],
) -> std::process::Output {
    let xdg_dir = helpers::tempdir().unwrap();
    prepare_cli_xdg(server, &xdg_dir, "openshell");
    run_cli_sandbox_create_with_xdg_and_env(server, &xdg_dir, name, extra_args, environment).await
}

#[tokio::test]
async fn sandbox_create_env_from_reaches_request() {
    let server = run_server().await;
    let value = "qualification-value-not-in-argv";

    let output = run_cli_sandbox_create_with_env(
        &server,
        "env-from-test",
        &["--env-from", "SANDBOX_VALUE=HOST_VALUE", "--output=json"],
        &[("HOST_VALUE", value)],
    )
    .await;
    assert!(
        output.status.success(),
        "sandbox create failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let requests = create_requests(&server).await;
    let environment = &requests[0]
        .spec
        .as_ref()
        .expect("spec should be present")
        .environment;
    assert_eq!(
        environment.get("SANDBOX_VALUE").map(String::as_str),
        Some(value)
    );
}

async fn run_cli_sandbox_template_create(
    server: &TestServer,
    name: &str,
    extra_args: &[&str],
) -> std::process::Output {
    let xdg_dir = helpers::tempdir().unwrap();
    let tls_dir = xdg_dir.path().join("openshell/gateways/openshell/mtls");
    fs::create_dir_all(&tls_dir).unwrap();
    for filename in ["ca.crt", "tls.crt", "tls.key"] {
        fs::copy(server.dir.path().join(filename), tls_dir.join(filename)).unwrap();
    }

    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_openshell"));
    for (key, _) in std::env::vars().filter(|(k, _)| k.starts_with("OPENSHELL_")) {
        cmd.env_remove(&key);
    }
    cmd.args([
        "--gateway",
        "openshell",
        "--gateway-endpoint",
        &server.endpoint,
        "sandbox",
        "template",
        "create",
        name,
        "--image",
        "registry.example.com/agent:latest",
        "--output=json",
    ])
    .args(extra_args)
    .env("XDG_CONFIG_HOME", xdg_dir.path())
    .env("HOME", xdg_dir.path())
    .env("OPENSHELL_PROVISION_TIMEOUT", "5")
    .output()
    .await
    .unwrap()
}

async fn run_rejected_oidc_refresh_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let task_issuer = issuer.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let issuer = task_issuer.clone();
            tokio::spawn(async move {
                let mut request = vec![0; 8192];
                let Ok(read) = stream.read(&mut request).await else {
                    return;
                };
                let request = String::from_utf8_lossy(&request[..read]);
                let (status, body) =
                    if request.starts_with("GET /.well-known/openid-configuration ") {
                        (
                            "200 OK",
                            serde_json::json!({
                                "issuer": issuer,
                                "authorization_endpoint": format!("{issuer}/authorize"),
                                "token_endpoint": format!("{issuer}/token"),
                            })
                            .to_string(),
                        )
                    } else if request.starts_with("POST /token ") {
                        (
                            "400 Bad Request",
                            serde_json::json!({
                                "error": "invalid_grant",
                                "error_description": "Token is not active",
                            })
                            .to_string(),
                        )
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });

    issuer
}

fn write_oidc_test_credentials(
    server: &TestServer,
    xdg_dir: &TempDir,
    issuer: &str,
    expires_at: u64,
) {
    let gateway_dir = xdg_dir.path().join("openshell/gateways/openshell");
    fs::write(
        gateway_dir.join("metadata.json"),
        serde_json::to_vec_pretty(&openshell_bootstrap::GatewayMetadata {
            name: "openshell".to_string(),
            gateway_endpoint: server.endpoint.clone(),
            auth_mode: Some("oidc".to_string()),
            oidc_issuer: Some(issuer.to_string()),
            oidc_client_id: Some("openshell-cli".to_string()),
            ..Default::default()
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        gateway_dir.join("oidc_token.json"),
        serde_json::to_vec_pretty(&openshell_bootstrap::oidc_token::OidcTokenBundle {
            access_token: "cached-access-token".to_string(),
            refresh_token: Some("inactive-refresh-token".to_string()),
            expires_at: Some(expires_at),
            issuer: issuer.to_string(),
            client_id: "openshell-cli".to_string(),
            client_credentials: false,
        })
        .unwrap(),
    )
    .unwrap();
}

/// Models the gateway's JWT-expiration leeway by using a test gateway that
/// still accepts the stale bearer. Before the CLI failed closed, the rejected
/// refresh was only logged and `CreateSandbox` reached this gateway anyway.
#[tokio::test]
async fn sandbox_create_fails_before_mutation_when_expired_oidc_refresh_is_rejected() {
    let server = run_server().await;
    let issuer = run_rejected_oidc_refresh_server().await;
    let xdg_dir = helpers::tempdir().unwrap();
    prepare_cli_xdg(&server, &xdg_dir, "openshell");

    write_oidc_test_credentials(&server, &xdg_dir, &issuer, 0);

    let result = run_cli_sandbox_create_with_xdg(
        &server,
        &xdg_dir,
        "must-not-be-created",
        &["--output=json"],
    )
    .await;

    assert!(
        !result.status.success(),
        "refresh failure must abort create"
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("invalid_grant"),
        "unexpected error: {stderr}"
    );
    assert!(
        stderr.contains("openshell gateway login openshell"),
        "error should explain how to re-authenticate: {stderr}"
    );
    assert!(
        create_requests(&server).await.is_empty(),
        "CreateSandbox must not be called after OIDC refresh fails"
    );
}

#[tokio::test]
async fn sandbox_create_continues_with_unexpired_cached_token_when_refresh_fails() {
    let server = run_server().await;
    let issuer = run_rejected_oidc_refresh_server().await;
    let xdg_dir = helpers::tempdir().unwrap();
    prepare_cli_xdg(&server, &xdg_dir, "openshell");
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 20;
    write_oidc_test_credentials(&server, &xdg_dir, &issuer, expires_at);

    let result =
        run_cli_sandbox_create_with_xdg(&server, &xdg_dir, "uses-cached-token", &["--output=json"])
            .await;

    assert!(
        result.status.success(),
        "sandbox create should continue with an unexpired cached token:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("continuing with the cached token"),
        "refresh fallback warning should be visible: {stderr}"
    );
    assert_eq!(
        create_requests(&server).await.len(),
        1,
        "CreateSandbox should be reached with the cached token"
    );
}

#[tokio::test]
async fn sandbox_create_json_stdout_is_parseable() {
    let server = run_server().await;

    let result = run_cli_sandbox_create(
        &server,
        "json-clean",
        &["--output=json", "--expose=4500", "--detach"],
    )
    .await;
    assert!(
        result.status.success(),
        "sandbox create failed:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).expect("stdout should be UTF-8");
    let value = serde_json::from_str::<serde_json::Value>(&stdout)
        .unwrap_or_else(|err| panic!("stdout should contain only JSON: {err}\n{stdout}"));
    let gateway_port = url::Url::parse(&server.endpoint)
        .expect("test gateway endpoint should be a URL")
        .port()
        .expect("test gateway endpoint should include a port");
    assert_eq!(
        value["service_urls"],
        serde_json::json!({
            "": format!("https://default--sandbox.openshell.localhost:{gateway_port}/")
        })
    );
}

#[tokio::test]
async fn sandbox_create_yaml_stdout_is_parseable() {
    let server = run_server().await;

    let result = run_cli_sandbox_create(&server, "yaml-clean", &["--output=yaml"]).await;
    assert!(
        result.status.success(),
        "sandbox create failed:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).expect("stdout should be UTF-8");
    serde_yml::from_str::<serde_yml::Value>(&stdout)
        .unwrap_or_else(|err| panic!("stdout should contain only YAML: {err}\n{stdout}"));
}

#[tokio::test]
async fn sandbox_template_create_warns_for_credential_env_vars() {
    let server = run_server().await;

    let result = run_cli_sandbox_template_create(
        &server,
        "credential-env",
        &["--env", "OPENAI_API_KEY=plain-secret"],
    )
    .await;

    assert!(
        result.status.success(),
        "sandbox template create failed:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("OPENAI_API_KEY looks like a credential"),
        "template create should warn for credential-looking --env values: {stderr}"
    );
    assert!(
        stderr.contains(
            "openshell provider create --name my-openai --type openai --credential OPENAI_API_KEY"
        ),
        "warning should recommend existing-credential provider setup: {stderr}"
    );
    assert!(
        !stderr.contains("plain-secret"),
        "warning must not expose the credential value"
    );

    let requests = template_create_requests(&server).await;
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn sandbox_template_create_suppresses_credential_env_warnings() {
    let server = run_server().await;

    let result = run_cli_sandbox_template_create(
        &server,
        "credential-env-suppressed",
        &[
            "--env",
            "OPENAI_API_KEY=plain-secret",
            "--no-credential-warnings",
        ],
    )
    .await;

    assert!(
        result.status.success(),
        "sandbox template create failed:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        !stderr.contains("OPENAI_API_KEY looks like a credential"),
        "template create should suppress credential-looking --env warnings: {stderr}"
    );

    let requests = template_create_requests(&server).await;
    assert_eq!(requests.len(), 1);
}

// ---------------------------------------------------------------------------
// `openshell forward service` (`run::service_forward_tcp`)
// ---------------------------------------------------------------------------

/// Pick a free loopback port for the forward to bind.
fn reserve_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Run a CLI forward on a free loopback port, retrying on a new port if another
/// process takes it first. The CLI checks the port before it binds it, which can
/// be seconds later for `sandbox create`, so a concurrent test can claim it
/// either before the check or between the check and the fake `ssh`'s bind.
async fn with_free_forward_port<F, Fut, T>(mut forward: F) -> (u16, miette::Result<T>)
where
    F: FnMut(openshell_core::forward::ForwardSpec) -> Fut,
    Fut: Future<Output = miette::Result<T>>,
{
    for _ in 0..10 {
        let port = reserve_local_port();
        let result = forward(openshell_core::forward::ForwardSpec::new(port)).await;
        if !matches!(&result, Err(err) if lost_forward_port(err)) {
            return (port, result);
        }
    }
    panic!("another process took the forward port on every attempt");
}

/// Whether a forward failed because another process holds its port: the CLI's
/// check found it in use, or the fake `ssh` exited 255 when it could not bind.
fn lost_forward_port(err: &miette::Report) -> bool {
    err.chain().any(|cause| {
        let cause = cause.to_string();
        cause.contains("is already in use")
            || (cause.starts_with("ssh exited with status") && cause.contains("exit status: 255"))
    })
}

#[test]
fn fake_forward_exits_like_ssh_when_its_port_is_taken() {
    let dir = helpers::tempdir().unwrap();
    let fake_forward = install_fake_forward_process_helper(&dir);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();

    let status = std::process::Command::new(fake_forward)
        .env("OPENSHELL_FAKE_FORWARD_MODE", "listen")
        .args(["-N", "-L", &format!("{port}:127.0.0.1:22"), "sandbox"])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();

    assert_eq!(
        status.code(),
        Some(255),
        "ssh -o ExitOnForwardFailure=yes exits 255 when it cannot bind"
    );
}

#[tokio::test]
async fn forward_retries_when_ssh_loses_the_port_after_the_check() {
    use miette::WrapErr;
    use std::os::unix::process::ExitStatusExt;

    let mut attempts = 0;
    let (_, result) = with_free_forward_port(|spec| {
        attempts += 1;
        let first = attempts == 1;
        async move {
            if first {
                let status = std::process::ExitStatus::from_raw(255 << 8);
                return Err(miette::miette!(
                    "ssh exited with status {status} before local forward listener opened on \
                     127.0.0.1:{}",
                    spec.port
                ))
                .wrap_err("ssh process started but local forward listener was not reachable");
            }
            Ok(())
        }
    })
    .await;

    result.expect("the second port should succeed");
    assert_eq!(attempts, 2);
}

struct ServiceForward {
    process: tokio::process::Child,
    address: std::net::SocketAddr,
    stderr: std::path::PathBuf,
    _config: TempDir,
}

/// Let the forwarder bind port zero and publish its actual address before
/// connecting, so no other test can claim a selected port during startup.
async fn spawn_service_forward(server: &TestServer, sandbox: &str) -> ServiceForward {
    let config = helpers::tempdir().unwrap();
    prepare_cli_xdg(server, &config, "openshell");
    let stderr = config.path().join("service-forward.stderr");
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_openshell"));
    for (key, _) in std::env::vars().filter(|(key, _)| key.starts_with("OPENSHELL_")) {
        command.env_remove(key);
    }
    let mut process = command
        .args([
            "--gateway",
            "openshell",
            "--gateway-endpoint",
            &server.endpoint,
            "--workspace",
            "default",
            "--color",
            "never",
            "forward",
            "service",
            sandbox,
            "--local",
            "127.0.0.1:0",
            "--target-host",
            "127.0.0.1",
            "--target-port",
            "8080",
        ])
        .env("XDG_CONFIG_HOME", config.path())
        .env("HOME", config.path())
        .env("OPENSHELL_TELEMETRY_ENABLED", "false")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(fs::File::create(&stderr).unwrap())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let output = fs::read(&stderr).unwrap();
        let output = String::from_utf8_lossy(&output);
        assert!(
            process.try_wait().unwrap().is_none(),
            "service forward exited before the local listener opened:\n{output}"
        );
        if let Some(address) = output.lines().find_map(|line| {
            let (_, rest) = line.split_once("Forwarding ")?;
            let (address, _) = rest.split_once(" -> ")?;
            address.parse::<std::net::SocketAddr>().ok()
        }) {
            assert_ne!(address.port(), 0, "forwarder must report its bound port");
            return ServiceForward {
                process,
                address,
                stderr,
                _config: config,
            };
        }
        assert!(
            Instant::now() < deadline,
            "service forward never reported its local listener:\n{output}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Send `payload` through the local forward, expect the mock gateway to echo it
/// back, then close the local connection.
async fn echo_through_local_forward(forward: &mut ServiceForward, payload: &[u8]) {
    assert!(
        forward.process.try_wait().unwrap().is_none(),
        "service forward exited:\n{}",
        fs::read_to_string(&forward.stderr).unwrap()
    );
    let mut stream = openshell_core::net::connect_tcp_nodelay_best_effort(forward.address)
        .await
        .expect("connect to the published local listener");
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
        .await
        .expect("echo through the forward timed out")
        .expect("echo through the forward failed");
    assert_eq!(echoed, payload);
}

async fn wait_for_count(counter: &AtomicUsize, expected: usize, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while counter.load(Ordering::SeqCst) < expected {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected} {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(counter.load(Ordering::SeqCst), expected, "{what}");
}

fn forward_tokens(inits: &[TcpForwardInit]) -> Vec<&str> {
    inits
        .iter()
        .map(|init| init.authorization_token.as_str())
        .collect()
}

#[tokio::test]
async fn service_forward_omits_session_tokens_when_the_gateway_authorizes_the_principal() {
    let server = run_server().await;
    let state = &server.openshell.state;
    let mut forward = spawn_service_forward(&server, "svc-sandbox").await;

    echo_through_local_forward(&mut forward, b"first connection").await;
    echo_through_local_forward(&mut forward, b"second connection").await;

    let inits = state.forward_inits.lock().await.clone();
    assert_eq!(inits.len(), 2, "one ForwardTcp stream per local connection");
    for init in &inits {
        assert!(
            init.authorization_token.is_empty(),
            "TCP forwards carry no session token"
        );
        assert_eq!(init.sandbox, "svc-sandbox");
        assert_eq!(init.workspace, "default");
        assert_eq!(
            init.service_id,
            "service-forward:svc-sandbox:127.0.0.1:8080"
        );
        assert_eq!(
            init.target,
            Some(tcp_forward_init::Target::Tcp(TcpRelayTarget {
                host: "127.0.0.1".to_string(),
                port: 8080,
            }))
        );
    }
    assert_eq!(
        state.ssh_session_requests.load(Ordering::SeqCst),
        0,
        "no CreateSshSession per forwarded connection"
    );
    assert_eq!(
        state.ssh_session_revocations.load(Ordering::SeqCst),
        0,
        "nothing to revoke"
    );
    assert_eq!(state.forward_token_rejections.load(Ordering::SeqCst), 0);
    forward.process.kill().await.unwrap();
}

#[tokio::test]
async fn service_forward_falls_back_to_session_tokens_once_for_a_legacy_gateway() {
    let server = run_server().await;
    let state = &server.openshell.state;
    state
        .forward_requires_session_token
        .store(true, Ordering::SeqCst);
    let mut forward = spawn_service_forward(&server, "svc-sandbox").await;

    // First connection: the token-less open is rejected once, the CLI mints a
    // session, retries on the same local socket, and data still flows.
    echo_through_local_forward(&mut forward, b"first connection").await;
    wait_for_count(&state.ssh_session_revocations, 1, "revocation").await;
    let inits = state.forward_inits.lock().await.clone();
    assert_eq!(forward_tokens(&inits), vec!["", "token-id-svc-sandbox"]);
    assert_eq!(state.forward_token_rejections.load(Ordering::SeqCst), 1);
    assert_eq!(state.ssh_session_requests.load(Ordering::SeqCst), 1);

    // Second connection on the same forward: straight to token mode, no
    // second rejection, one more create/revoke pair.
    echo_through_local_forward(&mut forward, b"second connection").await;
    wait_for_count(&state.ssh_session_revocations, 2, "revocations").await;
    let inits = state.forward_inits.lock().await.clone();
    assert_eq!(
        forward_tokens(&inits),
        vec!["", "token-id-svc-sandbox", "token-id-svc-sandbox"]
    );
    assert_eq!(state.forward_token_rejections.load(Ordering::SeqCst), 1);
    assert_eq!(state.ssh_session_requests.load(Ordering::SeqCst), 2);
    assert!(
        inits
            .iter()
            .all(|init| matches!(init.target, Some(tcp_forward_init::Target::Tcp(_))))
    );
    forward.process.kill().await.unwrap();
}

#[tokio::test]
async fn cedar_policy_surfaces_gateway_rejection_without_health_preflight() {
    let server = run_server().await;
    server
        .openshell
        .state
        .reject_cedar_policy
        .store(true, Ordering::SeqCst);
    let dir = helpers::tempdir().unwrap();
    let path = dir.path().join("policy.cedar");
    fs::write(&path, r#"permit(principal, action == Sandbox::Action::"NetworkConnect", resource == Sandbox::NetworkEndpoint::"api.github.com:443");"#).unwrap();
    let path = path.to_str().unwrap();
    let tls = test_tls(&server);
    let error = run::sandbox_create(
        &server.endpoint,
        "openshell",
        run::SandboxCreateConfig {
            name: Some("cedar-unsupported"),
            policy: Some(path),
            ..test_config()
        },
        "default",
        &tls,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("this gateway was built without Cedar policy support"),
        "{error}"
    );
    let requests = create_requests(&server).await;
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .spec
            .as_ref()
            .unwrap()
            .policy
            .as_ref()
            .unwrap()
            .is_cedar()
    );
    for global in [false, true] {
        let result = if global {
            run::sandbox_policy_set_global(&server.endpoint, path, true, false, 1, "default", &tls)
                .await
        } else {
            run::sandbox_policy_set(
                &server.endpoint,
                "cedar-unsupported",
                path,
                false,
                1,
                "default",
                &tls,
            )
            .await
        };
        let error = result.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("this gateway was built without Cedar policy support"),
            "{error}"
        );
    }
    assert_eq!(
        server
            .openshell
            .state
            .policy_update_requests
            .load(Ordering::SeqCst),
        2
    );
    assert_eq!(
        server
            .openshell
            .state
            .health_requests
            .load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn policy_update_rejects_a_cedar_sandbox_before_merging() {
    let server = run_server().await;
    *server.openshell.state.sandbox_config_policy.lock().await =
        Some(openshell_core::proto::SandboxPolicy {
            version: 1,
            cedar_policy: Some(openshell_core::proto::CedarPolicy { source: r#"permit(principal, action == Sandbox::Action::"NetworkConnect", resource == Sandbox::NetworkEndpoint::"api.github.com:443");"#.to_string() }),
            ..Default::default()
        });
    let tls = test_tls(&server);
    for dry_run in [true, false] {
        let error = run::sandbox_policy_update(
            &server.endpoint,
            "cedar-sandbox",
            &["api.example.com:443".to_string()],
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            false,
            None,
            dry_run,
            false,
            1,
            "default",
            &tls,
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("openshell policy set"),
            "dry_run={dry_run}: {error}"
        );
    }
    assert_eq!(
        server
            .openshell
            .state
            .policy_update_requests
            .load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn cedar_discovery_sync_surfaces_gateway_rejection_without_preflight() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let gateway = TestOpenShell::default();
    gateway
        .state
        .reject_cedar_policy
        .store(true, Ordering::SeqCst);
    let service = gateway.clone();
    let server = tokio::spawn(async move {
        Server::builder()
            .add_service(OpenShellServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    Environment::from_pairs(&[("OPENSHELL_SANDBOX_TOKEN", "compatibility-test-token")])
        .run_async(async {
            let policy = openshell_core::proto::SandboxPolicy {
                cedar_policy: Some(openshell_core::proto::CedarPolicy {
                    source: "permit(principal, action, resource);".to_string(),
                }),
                ..Default::default()
            };
            let gateway_endpoint = openshell_core::grpc_client::GatewayEndpoint::new(
                endpoint.clone(),
                openshell_core::grpc_client::GatewayCredentials::from_gateway_token(
                    "compatibility-test-token",
                )
                .expect("test credentials"),
            );
            let error = openshell_core::grpc_client::sync_policy(
                &gateway_endpoint,
                "cedar-legacy",
                &policy,
                "default",
            )
            .await
            .unwrap_err();
            assert!(
                error.chain().any(|cause| cause
                    .to_string()
                    .contains("this gateway was built without Cedar policy support")),
                "{error}"
            );
            assert_eq!(
                gateway.state.policy_update_requests.load(Ordering::SeqCst),
                1
            );
            assert_eq!(gateway.state.health_requests.load(Ordering::SeqCst), 0);
        })
        .await;
    server.abort();
}

#[tokio::test]
async fn rejected_suspend_preserves_active_forwards() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let mut forward = tokio::process::Command::new("sleep")
                .arg("60")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let directory = xdg_dir.path().join("openshell/forwards/default");
            fs::create_dir_all(&directory).unwrap();
            let pid_file = directory.join("suspend-rejected-8080.pid");
            fs::write(
                &pid_file,
                format!("{}\tsb-forward\t127.0.0.1", forward.id().unwrap()),
            )
            .unwrap();
            let error = run::sandbox_suspend(
                &server.endpoint,
                "suspend-rejected",
                "default",
                &test_tls(&server),
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("unused"), "{error:?}");
            assert!(
                pid_file.exists(),
                "rejected suspension must preserve forward registration"
            );
            assert!(
                forward.try_wait().unwrap().is_none(),
                "rejected suspension must keep the forward process alive"
            );
            forward.kill().await.unwrap();
        })
        .await;
}

fn mutation_lock_timeout(delay: Duration) -> Status {
    openshell_core::rpc_error::unavailable(
        openshell_core::rpc_error::MUTATION_LOCK_TIMEOUT,
        "gateway busy",
        delay,
    )
}

fn name_taken(poll_delay: Option<Duration>) -> Status {
    let mut details = openshell_core::rpc_error::ErrorDetails::new();
    if let Some(delay) = poll_delay {
        details.set_retry_info(Some(delay));
    }
    Status::with_error_details(
        tonic::Code::AlreadyExists,
        "sandbox 'busy-name' already exists",
        details,
    )
}

/// The gateway's answer when a create sends a staging token it already consumed.
fn staging_token_spent() -> Status {
    Status::failed_precondition(
        "rootfs tar staging token is unknown or expired; re-stage the archive",
    )
}

fn assert_empty_request_ids(requests: &[CreateSandboxRequest]) {
    assert!(
        requests.iter().all(|request| request.request_id.is_empty()),
        "every attempt must keep request_id empty so mutation replay cannot surface the failure"
    );
}

/// Rootfs staging token carried by a create request's driver config.
fn rootfs_staging_token(request: &CreateSandboxRequest) -> String {
    use prost_types::value::Kind;

    let config = request
        .spec
        .as_ref()
        .and_then(|spec| spec.template.as_ref())
        .and_then(|template| template.driver_config.as_ref())
        .expect("create request must carry driver config");
    let Some(Kind::StructValue(vm)) = config
        .fields
        .get("vm")
        .expect("vm driver config")
        .kind
        .as_ref()
    else {
        panic!("vm driver config must be an object");
    };
    let Some(Kind::StringValue(token)) = vm
        .fields
        .get("rootfs_tar_staging_token")
        .expect("staging token")
        .kind
        .as_ref()
    else {
        panic!("staging token must be a string");
    };
    token.clone()
}

#[tokio::test]
async fn sandbox_create_retries_mutation_lock_timeout_to_success() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(mutation_lock_timeout(Duration::from_millis(1)));

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("retry-lock-timeout"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("a lock timeout inside the budget should retry");

            let requests = create_requests(&server).await;
            assert_eq!(
                requests.len(),
                2,
                "the create should be sent again after the lock timeout"
            );
            assert_empty_request_ids(&requests);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_does_not_retry_other_transient_failures() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(openshell_core::rpc_error::unavailable(
            "DATABASE_UNAVAILABLE",
            "database is unavailable",
            Duration::from_millis(1),
        ));

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("no-retry-database"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a database outage must not retry a create");

            let msg = err.to_string();
            assert!(msg.contains("database is unavailable"), "{msg}");
            assert!(
                !msg.contains("create retry stopped"),
                "only mutation lock timeouts are annotated: {msg}"
            );
            assert_eq!(
                create_requests(&server).await.len(),
                1,
                "a non-lock failure is terminal"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_retry_budget_exhaustion_surfaces_the_annotated_error() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    {
        // A 600ms floor against a 1s budget leaves no room for a third
        // attempt, whatever jitter the loop picks.
        let mut failures = server.openshell.state.create_failures.lock().await;
        for _ in 0..4 {
            failures.push_back(mutation_lock_timeout(Duration::from_millis(600)));
        }
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("retry-budget"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(1),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("the retry budget should run out");

            let msg = err.to_string();
            assert!(
                msg.contains("create retry stopped after 2 create attempts"),
                "{msg}"
            );
            assert!(msg.contains("gateway busy"), "{msg}");
            let requests = create_requests(&server).await;
            assert_eq!(requests.len(), 2);
            assert_empty_request_ids(&requests);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_bounds_a_stuck_holder_poll_by_the_retry_budget() {
    // A GetSandbox that never answers inside the budget must not keep the
    // retrying create pending: the poll itself is bounded by the remaining
    // budget, not only the sleeps between polls.
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));
    *server.openshell.state.get_sandbox_delay.lock().await = Some(Duration::from_secs(3));

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = tokio::time::timeout(
                Duration::from_secs(10),
                run::sandbox_create(
                    &server.endpoint,
                    "openshell",
                    run::SandboxCreateConfig {
                        name: Some("busy-name"),
                        command: &["echo".into(), "OK".into()],
                        create_retry_timeout_secs: Some(1),
                        ..test_config()
                    },
                    "default",
                    &tls,
                ),
            )
            .await
            .expect("a stuck holder poll must not outlive the retry budget")
            .expect_err("the conflict must surface when the poll exhausts the budget");

            let msg = err.to_string();
            assert!(msg.contains("sandbox 'busy-name' already exists"), "{msg}");
            assert!(
                msg.contains("create retry stopped after 1 create attempt"),
                "the surfaced conflict must carry the budget annotation: {msg}"
            );
            assert_eq!(create_requests(&server).await.len(), 1);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_waits_out_a_deleting_holder() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));
    server
        .openshell
        .state
        .get_sandbox_phases
        .lock()
        .await
        .push_back(SandboxPhase::Deleting);
    server
        .openshell
        .state
        .get_sandbox_failures
        .lock()
        .await
        .push_back(Status::not_found("sandbox not found"));

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("a deleting holder should be waited out");

            let requests = create_requests(&server).await;
            assert_eq!(
                requests.len(),
                2,
                "the create should be sent again once the name frees"
            );
            assert_empty_request_ids(&requests);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_waits_out_a_provisioning_holder() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    {
        let mut failures = server.openshell.state.create_failures.lock().await;
        // The lock timeout is what makes the provisioning holder plausibly
        // ours: an earlier attempt of this command may have left the record.
        failures.push_back(mutation_lock_timeout(Duration::from_millis(1)));
        failures.push_back(name_taken(Some(Duration::from_millis(1))));
    }
    {
        // A holder that is still creating is not a live sandbox: its record
        // can be compensated, so the loop waits and resends the create once
        // the record disappears.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Phase(SandboxPhase::Provisioning));
        script.push_back(GetSandboxOutcome::Missing);
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("a provisioning holder left by an earlier attempt should be waited out");

            let requests = create_requests(&server).await;
            assert_eq!(
                requests.len(),
                3,
                "the create should be sent again once the record disappears"
            );
            assert_empty_request_ids(&requests);
            assert_eq!(
                server.openshell.state.get_sandbox_script.lock().await.len(),
                0,
                "the loop must re-observe the holder after the wait"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_does_not_wait_for_a_foreign_provisioning_holder() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));
    {
        // A holder another caller is still provisioning keeps the name however
        // long the wait lasts, so the first-attempt conflict must stop instead
        // of burning the retry budget.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Phase(SandboxPhase::Provisioning));
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a foreign provisioning holder must surface the conflict");

            let msg = err.to_string();
            assert!(
                msg.contains("still being created by another caller"),
                "the conflict must name the provisioning holder: {msg}"
            );
            assert_eq!(
                create_requests(&server).await.len(),
                1,
                "a foreign provisioning holder must not be waited out"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_waits_out_an_own_provisioning_holder_after_a_holder_change() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    {
        let mut failures = server.openshell.state.create_failures.lock().await;
        failures.push_back(name_taken(Some(Duration::from_millis(1))));
        failures.push_back(mutation_lock_timeout(Duration::from_millis(1)));
        failures.push_back(name_taken(Some(Duration::from_millis(1))));
    }
    {
        // A NotFound observation drives a create retry, and the retry's lock
        // timeout persists a fresh record under the same name. The next
        // conflict's provisioning holder therefore carries a different id than
        // the one the earlier conflict recorded: the id-change guard must not
        // stop the wait, because the holder is plausibly this command's own
        // compensated record.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Holder {
            id: "holder-a",
            phase: SandboxPhase::Deleting,
        });
        script.push_back(GetSandboxOutcome::Missing);
        script.push_back(GetSandboxOutcome::Holder {
            id: "holder-b",
            phase: SandboxPhase::Provisioning,
        });
        script.push_back(GetSandboxOutcome::Missing);
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("an own provisioning holder must be waited out after a holder change");

            assert_eq!(
                create_requests(&server).await.len(),
                4,
                "conflict, retried create, post-timeout conflict, final create"
            );
            assert_eq!(
                server.openshell.state.get_sandbox_script.lock().await.len(),
                0,
                "every scripted observation must be consumed"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_names_the_attempt_cap_on_an_own_provisioning_holder() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    {
        let mut failures = server.openshell.state.create_failures.lock().await;
        for _ in 0..4 {
            failures.push_back(mutation_lock_timeout(Duration::from_millis(1)));
        }
        failures.push_back(name_taken(Some(Duration::from_millis(1))));
    }
    {
        // The fifth attempt's conflict observes this command's own provisioning
        // record, and the spent attempt cap stops the wait: the error must name
        // the attempt count, not attribute the holder to another caller.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Phase(SandboxPhase::Provisioning));
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("the spent attempt cap must stop the wait");

            let msg = err.to_string();
            assert!(
                msg.contains("5 create attempts"),
                "the stop must name the spent attempt cap: {msg}"
            );
            assert!(
                !msg.contains("another caller"),
                "an own holder must not be attributed to another caller: {msg}"
            );
            assert_eq!(
                create_requests(&server).await.len(),
                5,
                "four retries then the conflicting fifth attempt"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_surfaces_the_conflict_when_the_holder_poll_fails() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(None));
    server
        .openshell
        .state
        .get_sandbox_failures
        .lock()
        .await
        .push_back(Status::permission_denied("not allowed to read sandboxes"));

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("an unreadable holder must not hide the name conflict");

            let msg = err.to_string();
            assert!(
                msg.contains("sandbox 'busy-name' already exists"),
                "the conflict must survive the failed poll: {msg}"
            );
            assert!(
                msg.contains("holder status unavailable"),
                "the poll failure must be reported: {msg}"
            );
            assert!(
                msg.contains("not allowed to read sandboxes"),
                "the poll failure detail must be reported: {msg}"
            );
            assert_eq!(create_requests(&server).await.len(), 1);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_keeps_a_rootfs_tar_token_across_a_guard_timeout() {
    let server = run_server().await;
    let staging_dir = helpers::tempdir().unwrap();
    *server.openshell.state.rootfs_staging_dir.lock().await =
        Some(staging_dir.path().to_path_buf());
    let source = helpers::tempdir().unwrap();
    let archive = source.path().join("rootfs.tar");
    fs::write(&archive, b"rootfs archive").unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(mutation_lock_timeout(Duration::from_millis(1)));
    let from = archive.to_str().unwrap().to_string();

    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async move {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("from-rootfs"),
                    from: Some(&from),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("the retry should succeed");

            assert_eq!(
                server.openshell.state.staging_requests.lock().await.len(),
                1,
                "a pre-record guard timeout leaves the token outstanding, so the retry reuses it"
            );
            let requests = create_requests(&server).await;
            assert_eq!(requests.len(), 2);
            assert_eq!(
                rootfs_staging_token(&requests[0]),
                rootfs_staging_token(&requests[1]),
                "the retry must re-send the still-valid staging token"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_does_not_spend_staging_slots_on_guard_timeouts() {
    // The gateway caps a caller at four outstanding staging slots and the
    // create loop allows five attempts, so every guard-timeout retry must
    // reuse the still-valid token instead of staging the archive again; a
    // follow-up will reintroduce re-staging only for tokens the gateway
    // reports spent.
    let server = run_server().await;
    let staging_dir = helpers::tempdir().unwrap();
    *server.openshell.state.rootfs_staging_dir.lock().await =
        Some(staging_dir.path().to_path_buf());
    let source = helpers::tempdir().unwrap();
    let archive = source.path().join("rootfs.tar");
    fs::write(&archive, b"rootfs archive").unwrap();
    {
        let mut failures = server.openshell.state.create_failures.lock().await;
        for _ in 0..4 {
            failures.push_back(mutation_lock_timeout(Duration::from_millis(1)));
        }
    }
    let from = archive.to_str().unwrap().to_string();

    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async move {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("from-rootfs"),
                    from: Some(&from),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("guard-timeout retries must reuse the outstanding token");

            assert_eq!(
                server.openshell.state.staging_requests.lock().await.len(),
                1,
                "each guard-timeout retry must keep the same staging slot"
            );
            let requests = create_requests(&server).await;
            assert_eq!(requests.len(), 5, "four retries then the successful send");
            assert!(
                requests
                    .windows(2)
                    .all(|pair| rootfs_staging_token(&pair[0]) == rootfs_staging_token(&pair[1])),
                "every attempt must carry the same staging token"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_surfaces_a_spent_rootfs_tar_token() {
    // The SSH identity step reports a lock timeout only after consuming the
    // staged archive, so the retry that follows carries a spent token. The
    // gateway answers with its spent-token error, which is terminal here:
    // re-staging the archive inside the retry loop is tracked separately.
    let server = run_server().await;
    let staging_dir = helpers::tempdir().unwrap();
    *server.openshell.state.rootfs_staging_dir.lock().await =
        Some(staging_dir.path().to_path_buf());
    let source = helpers::tempdir().unwrap();
    let archive = source.path().join("rootfs.tar");
    fs::write(&archive, b"rootfs archive").unwrap();
    {
        let mut failures = server.openshell.state.create_failures.lock().await;
        failures.push_back(mutation_lock_timeout(Duration::from_millis(1)));
        failures.push_back(staging_token_spent());
    }
    let from = archive.to_str().unwrap().to_string();

    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async move {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("from-rootfs"),
                    from: Some(&from),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a spent staging token must stay terminal");

            assert!(
                err.to_string().contains("rootfs tar staging token"),
                "the spent-token failure must surface: {err}"
            );
            assert_eq!(
                server.openshell.state.staging_requests.lock().await.len(),
                1,
                "the loop must not burn another staging slot"
            );
            assert_eq!(
                create_requests(&server).await.len(),
                2,
                "the lock-timeout send and the re-send that finds the token spent"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_does_not_wait_for_a_live_holder() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a live holder keeps the name");

            let msg = err.to_string();
            assert!(
                msg.contains("hint: delete it first"),
                "a live holder should explain how to free the name: {msg}"
            );
            assert!(
                !msg.contains("create retry stopped"),
                "a first-attempt conflict stays plain: {msg}"
            );
            assert_eq!(create_requests(&server).await.len(), 1);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_stops_when_a_deleting_holder_recovers() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));
    // Deleting on the first poll, then Ready by default: the deletion was
    // abandoned, so the name stays taken.
    server
        .openshell
        .state
        .get_sandbox_phases
        .lock()
        .await
        .push_back(SandboxPhase::Deleting);

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a recovered holder keeps the name");

            let msg = err.to_string();
            assert!(msg.contains("hint: delete it first"), "{msg}");
            assert_eq!(create_requests(&server).await.len(), 1);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_stops_when_a_different_id_holder_takes_the_name() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));
    {
        // The name changes hands between polls: the first holder is replaced
        // by another sandbox, so waiting on it would watch the wrong record.
        // The third observation would free the name, so a loop that ignores
        // the id would retry the create instead of stopping.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Holder {
            id: "holder-a",
            phase: SandboxPhase::Deleting,
        });
        script.push_back(GetSandboxOutcome::Holder {
            id: "holder-b",
            phase: SandboxPhase::Deleting,
        });
        script.push_back(GetSandboxOutcome::Missing);
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a different id under the same name is a terminal conflict");

            let msg = err.to_string();
            assert!(msg.contains("sandbox 'busy-name' already exists"), "{msg}");
            assert_eq!(
                server.openshell.state.get_sandbox_script.lock().await.len(),
                1,
                "the poll must stop as soon as the holder id changes, \
                 leaving the name-free observation untouched"
            );
            assert_eq!(
                create_requests(&server).await.len(),
                1,
                "a changed holder id must not resend the create"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_ignores_a_holder_without_metadata() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));
    {
        // The first poll omits the holder id. Recording it as an empty string
        // would make the next poll's real id look like a new holder and stop
        // the create on a phantom name change.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::NoMetadata(SandboxPhase::Deleting));
        script.push_back(GetSandboxOutcome::Holder {
            id: "holder-a",
            phase: SandboxPhase::Deleting,
        });
        script.push_back(GetSandboxOutcome::Missing);
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("a holder without metadata must not look like a name change");

            let requests = create_requests(&server).await;
            assert_eq!(requests.len(), 2, "the name frees, so the create retries");
            assert_empty_request_ids(&requests);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_live_replacement_gets_the_delete_hint() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));
    {
        // The name changes hands to a live sandbox. Stopping is right, and the
        // observed phase must drive the delete-first hint: the replacement is
        // running, not being deleted.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Holder {
            id: "holder-a",
            phase: SandboxPhase::Deleting,
        });
        script.push_back(GetSandboxOutcome::Holder {
            id: "holder-b",
            phase: SandboxPhase::Ready,
        });
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a live replacement keeps the name");

            let msg = err.to_string();
            assert!(
                msg.contains("hint: delete it first"),
                "a live replacement should explain how to free the name: {msg}"
            );
            assert_eq!(create_requests(&server).await.len(), 1);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_survives_a_transient_holder_poll_failure() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(None));
    {
        // UNAVAILABLE says nothing about the holder: the loop must wait and
        // poll again instead of discarding the retry budget. The next read
        // reports the name free, so the create succeeds.
        let mut failures = server.openshell.state.get_sandbox_failures.lock().await;
        failures.push_back(Status::unavailable("database is unavailable"));
        failures.push_back(Status::not_found("sandbox not found"));
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect("a transient poll failure must not end the retry");

            let requests = create_requests(&server).await;
            assert_eq!(requests.len(), 2, "the create should be retried once");
            assert_empty_request_ids(&requests);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_cleanup_wait_keeps_the_lock_timeout_cause() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    {
        let mut failures = server.openshell.state.create_failures.lock().await;
        failures.push_back(mutation_lock_timeout(Duration::from_millis(1)));
        failures.push_back(name_taken(Some(Duration::from_millis(400))));
    }
    {
        // The holder never finishes deleting, so the cleanup wait exhausts the
        // budget instead of resolving the conflict.
        let mut phases = server.openshell.state.get_sandbox_phases.lock().await;
        for _ in 0..4 {
            phases.push_back(SandboxPhase::Deleting);
        }
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(1),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("the cleanup wait should run out of budget");

            let msg = err.to_string();
            assert!(
                msg.contains("create retry stopped after 2 create attempts"),
                "{msg}"
            );
            assert!(
                msg.contains("last mutation lock timeout: gateway busy"),
                "a cleanup-wait timeout must not be misread as a bare conflict: {msg}"
            );
            assert!(
                !msg.contains("hint: delete it first"),
                "the delete-first hint fires only for a live holder: {msg}"
            );
            assert_eq!(create_requests(&server).await.len(), 2);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_first_attempt_cleanup_wait_exhaustion_is_annotated() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(400))));
    {
        // The holder never finishes deleting, so the cleanup wait exhausts the
        // budget on the first create attempt.
        let mut phases = server.openshell.state.get_sandbox_phases.lock().await;
        for _ in 0..4 {
            phases.push_back(SandboxPhase::Deleting);
        }
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(1),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("the cleanup wait should run out of budget");

            let msg = err.to_string();
            assert!(
                msg.contains("create retry stopped after 1 create attempt"),
                "a first-attempt cleanup-wait timeout must name the attempt: {msg}"
            );
            assert!(
                !msg.contains("hint: delete it first"),
                "the delete-first hint fires only for a live holder: {msg}"
            );
            assert_eq!(create_requests(&server).await.len(), 1);
        })
        .await;
}

#[tokio::test]
async fn sandbox_exec_rewait_resends_once_when_a_ready_read_goes_stale_before_the_relay() {
    // The initial Ready read went stale: the gateway's own readiness gate
    // rejects the exec before any relay opens, proving the command never
    // started. With the wait on, the CLI must re-fetch the sandbox, wait for it
    // to come back Ready, and resend the exec exactly once.
    let server = run_server().await;
    {
        let mut outcomes = server.openshell.state.exec_outcomes.lock().await;
        outcomes.push_back(ExecOutcome::Reject(Status::failed_precondition(
            "sandbox is not ready",
        )));
        outcomes.push_back(ExecOutcome::Exit(0));
    }
    {
        // Both the initial read and the re-fetch see Ready; only the exec
        // between them is rejected.
        let mut phases = server.openshell.state.get_sandbox_phases.lock().await;
        phases.push_back(SandboxPhase::Ready);
        phases.push_back(SandboxPhase::Ready);
    }
    {
        // The re-fetch reports the new owner replica, which the resent exec
        // must route to.
        let mut owner = server.openshell.state.get_sandbox_owner.lock().await;
        owner.push_back(None);
        owner.push_back(Some("openshell-2"));
    }

    let output = run_cli_sandbox_exec(&server, &[]).await;
    assert!(
        output.status.success(),
        "the rejected exec should be resent after the wait: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        *server.openshell.state.exec_requests.lock().await,
        vec![None, Some("openshell-2".to_string())],
        "the exec must be resent exactly once, routed to the re-fetched owner"
    );
}

#[tokio::test]
async fn sandbox_exec_does_not_rewait_without_a_wait() {
    // Without a wait the gateway's readiness rejection stays fatal: deleting
    // the re-wait block must not change this case.
    let server = run_server().await;
    {
        let mut outcomes = server.openshell.state.exec_outcomes.lock().await;
        outcomes.push_back(ExecOutcome::Reject(Status::failed_precondition(
            "sandbox is not ready",
        )));
        outcomes.push_back(ExecOutcome::Exit(0));
    }

    let output = run_cli_sandbox_exec(&server, &["--exec-wait-timeout", "0"]).await;
    assert!(!output.status.success(), "the rejection must stay fatal");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("sandbox is not ready"), "{stderr}");
    assert_eq!(
        server.openshell.state.exec_requests.lock().await.len(),
        1,
        "a disabled wait must not resend the exec"
    );
}

#[tokio::test]
async fn sandbox_exec_wait_never_runs_on_a_same_name_replacement() {
    let server = run_server().await;
    {
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Phase(SandboxPhase::Provisioning));
        script.push_back(GetSandboxOutcome::Holder {
            id: "replacement-sandbox",
            phase: SandboxPhase::Ready,
        });
    }

    let output = run_cli_sandbox_exec(&server, &[]).await;
    assert!(!output.status.success(), "the replacement must not run it");
    let flat = flatten_report(&output.stderr);
    assert!(flat.contains("was replaced"), "{flat}");
    assert!(
        server.openshell.state.exec_requests.lock().await.is_empty(),
        "the exec must never be issued"
    );
}

#[tokio::test]
async fn sandbox_exec_rewait_never_resends_to_a_same_name_replacement() {
    let server = run_server().await;
    {
        let mut outcomes = server.openshell.state.exec_outcomes.lock().await;
        outcomes.push_back(ExecOutcome::Reject(Status::failed_precondition(
            "sandbox is not ready",
        )));
        outcomes.push_back(ExecOutcome::Exit(0));
    }
    {
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Phase(SandboxPhase::Ready));
        script.push_back(GetSandboxOutcome::Holder {
            id: "replacement-sandbox",
            phase: SandboxPhase::Ready,
        });
    }

    let output = run_cli_sandbox_exec(&server, &[]).await;
    assert!(!output.status.success(), "the replacement must not run it");
    let flat = flatten_report(&output.stderr);
    assert!(flat.contains("was replaced"), "{flat}");
    assert_eq!(
        server.openshell.state.exec_requests.lock().await.len(),
        1,
        "only the rejected exec may be issued"
    );
}

#[tokio::test]
async fn sandbox_exec_does_not_rewait_on_a_failure_that_is_not_the_gateways_readiness_gate() {
    // The same message under a different code does not prove the command never
    // started, so it must not trigger a resend.
    let server = run_server().await;
    {
        let mut outcomes = server.openshell.state.exec_outcomes.lock().await;
        outcomes.push_back(ExecOutcome::Reject(Status::internal(
            "sandbox is not ready",
        )));
        outcomes.push_back(ExecOutcome::Exit(0));
    }

    let output = run_cli_sandbox_exec(&server, &[]).await;
    assert!(
        !output.status.success(),
        "only the readiness gate is retryable"
    );
    assert_eq!(
        server.openshell.state.exec_requests.lock().await.len(),
        1,
        "a non-gateway failure must not be resent"
    );
}

#[tokio::test]
async fn sandbox_exec_wait_retries_a_transient_read_failure() {
    // The edge proxy answers `unavailable` while gateway replicas roll. A read
    // that fails that way says nothing about the sandbox, so the wait must poll
    // again within the same budget instead of failing the exec.
    let server = run_server().await;
    {
        // The name read sees Provisioning, so the wait polls at least once.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Phase(SandboxPhase::Provisioning));
    }
    {
        let mut failures = server.openshell.state.get_sandbox_failures.lock().await;
        failures.push_back(Status::unavailable("no healthy upstream"));
    }
    {
        let mut outcomes = server.openshell.state.exec_outcomes.lock().await;
        outcomes.push_back(ExecOutcome::Exit(0));
    }

    let output = run_cli_sandbox_exec(&server, &["--exec-wait-timeout", "10"]).await;
    assert!(
        output.status.success(),
        "a transient readiness read must not fail the exec: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        server.openshell.state.exec_requests.lock().await.len(),
        1,
        "the exec must still be issued exactly once"
    );
}

#[tokio::test]
async fn sandbox_exec_wait_timeout_names_the_budget_and_the_last_waitable_phase() {
    // A sandbox stuck in Provisioning past the budget must fail with the wait
    // annotation, never with a bare terminal-state message.
    let server = run_server().await;
    {
        let mut phases = server.openshell.state.get_sandbox_phases.lock().await;
        // One shortened final poll is allowed, then the wait must stop. A
        // halving cascade would exhaust this script and fall through to Ready.
        for _ in 0..8 {
            phases.push_back(SandboxPhase::Provisioning);
        }
    }

    let output = run_cli_sandbox_exec(&server, &["--exec-wait-timeout", "1"]).await;
    assert!(
        !output.status.success(),
        "a sandbox stuck provisioning must time out"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let flat = flatten_report(&output.stderr);
    assert!(flat.contains("(phase: Provisioning)"), "{stderr}");
    assert!(
        flat.contains("(exec wait stopped after ")
            && flat.contains("last observed phase: Provisioning)"),
        "an exhausted wait must name its budget and last phase: {stderr}"
    );
    assert_eq!(
        server.openshell.state.exec_requests.lock().await.len(),
        0,
        "the exec must never be issued before the sandbox is ready"
    );
}

#[tokio::test]
async fn sandbox_exec_wait_observes_ready_inside_the_deadline_reserve() {
    // The first poll sleeps until the read reserve remains. A sandbox that
    // turns Ready inside that reserve must still be observed, so the wait
    // cannot stop after the first shortened sleep.
    let server = run_server().await;
    {
        let mut phases = server.openshell.state.get_sandbox_phases.lock().await;
        phases.push_back(SandboxPhase::Provisioning);
        phases.push_back(SandboxPhase::Provisioning);
        phases.push_back(SandboxPhase::Ready);
    }
    {
        let mut outcomes = server.openshell.state.exec_outcomes.lock().await;
        outcomes.push_back(ExecOutcome::Exit(0));
    }

    let output = run_cli_sandbox_exec(&server, &["--exec-wait-timeout", "1"]).await;
    assert!(
        output.status.success(),
        "a sandbox that turns Ready inside the read reserve must be observed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        server.openshell.state.exec_requests.lock().await.len(),
        1,
        "the exec must be issued once the sandbox is Ready"
    );
}

#[tokio::test]
async fn sandbox_exec_wait_leaves_room_for_a_slow_readiness_read() {
    // The first poll sleeps half the budget, so a readiness read that takes
    // longer than the fixed reserve still completes before the deadline.
    let server = run_server().await;
    *server.openshell.state.get_sandbox_delay.lock().await = Some(Duration::from_millis(200));
    {
        let mut phases = server.openshell.state.get_sandbox_phases.lock().await;
        phases.push_back(SandboxPhase::Provisioning);
        phases.push_back(SandboxPhase::Ready);
    }
    {
        let mut outcomes = server.openshell.state.exec_outcomes.lock().await;
        outcomes.push_back(ExecOutcome::Exit(0));
    }

    let output = run_cli_sandbox_exec(&server, &["--exec-wait-timeout", "1"]).await;
    assert!(
        output.status.success(),
        "a slow readiness read must fit in the remaining budget: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        server.openshell.state.exec_requests.lock().await.len(),
        1,
        "the exec must be issued once the sandbox is Ready"
    );
}

#[tokio::test]
async fn sandbox_exec_not_ready_failure_omits_the_wait_suffix_for_a_terminal_phase() {
    // A Stopped sandbox cannot reach Ready without a start, so the wait never
    // begins and the failure must not claim one ran out.
    let server = run_server().await;
    {
        let mut phases = server.openshell.state.get_sandbox_phases.lock().await;
        phases.push_back(SandboxPhase::Stopped);
    }

    let output = run_cli_sandbox_exec(&server, &["--exec-wait-timeout", "5"]).await;
    assert!(!output.status.success(), "a stopped sandbox must fail fast");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let flat = flatten_report(&output.stderr);
    assert!(flat.contains("(phase: Stopped)"), "{stderr}");
    assert!(
        !flat.contains("exec wait stopped after"),
        "a terminal phase never had a wait to exhaust: {stderr}"
    );
    assert_eq!(
        server.openshell.state.exec_requests.lock().await.len(),
        0,
        "the exec must never be issued to a terminal sandbox"
    );
}

#[tokio::test]
async fn sandbox_create_retry_progress_goes_to_stderr() {
    let server = run_server().await;
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(mutation_lock_timeout(Duration::from_millis(1)));

    let output = run_cli_sandbox_create_with_env(
        &server,
        "retry-progress",
        &["--output=json"],
        &[("OPENSHELL_CREATE_RETRY_TIMEOUT", "5")],
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "sandbox create failed: {stderr}");
    assert!(
        stderr.contains("gateway busy (MUTATION_LOCK_TIMEOUT); retrying in"),
        "{stderr}"
    );
    assert!(
        !stdout.contains("gateway busy"),
        "retry progress must not leak into structured output: {stdout}"
    );
    let requests = create_requests(&server).await;
    assert_eq!(requests.len(), 2);
    assert_empty_request_ids(&requests);
}

#[tokio::test]
async fn sandbox_create_cleanup_wait_progress_goes_to_stderr() {
    let server = run_server().await;
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(Some(Duration::from_millis(1))));
    {
        // A deleting holder, then the name frees. The wait must report itself
        // on stderr instead of looking hung, and structured output must stay
        // clean.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Phase(SandboxPhase::Deleting));
        script.push_back(GetSandboxOutcome::Missing);
    }

    let output = run_cli_sandbox_create_with_env(
        &server,
        "cleanup-progress",
        &["--output=json"],
        &[("OPENSHELL_CREATE_RETRY_TIMEOUT", "5")],
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "sandbox create failed: {stderr}");
    assert!(
        stderr.contains("exists and is being deleted; waiting for cleanup"),
        "{stderr}"
    );
    assert!(
        !stdout.contains("waiting for cleanup"),
        "cleanup progress must not leak into structured output: {stdout}"
    );
}

#[tokio::test]
async fn sandbox_create_no_create_retry_flag_fails_immediately() {
    let server = run_server().await;
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(mutation_lock_timeout(Duration::from_millis(1)));

    let output = run_cli_sandbox_create(&server, "no-retry", &["--no-create-retry"]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("gateway busy"), "{stderr}");
    assert!(
        !stderr.contains("retrying in"),
        "--no-create-retry must not retry: {stderr}"
    );
    assert_eq!(create_requests(&server).await.len(), 1);
}

#[tokio::test]
async fn sandbox_create_no_create_retry_conflict_shows_the_delete_hint() {
    let server = run_server().await;
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(None));

    let output = run_cli_sandbox_create(&server, "no-retry-conflict", &["--no-create-retry"]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("hint: delete it first with: openshell sandbox delete"),
        "a conflict that skips the retry loop must explain how to free the name: {stderr}"
    );
    assert!(stderr.contains("or use a different name"), "{stderr}");
    assert_eq!(create_requests(&server).await.len(), 1);
}

#[tokio::test]
async fn sandbox_create_unnamed_conflict_shows_the_delete_hint_without_a_phase_poll() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(None));
    // Consumed only if the loop polls a phase it has no name for.
    server
        .openshell
        .state
        .get_sandbox_failures
        .lock()
        .await
        .push_back(Status::not_found("sandbox not found"));

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: None,
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a generated name has no holder to disambiguate");

            let msg = err.to_string();
            assert!(
                msg.contains("hint: delete it first with: openshell sandbox delete"),
                "{msg}"
            );
            assert!(msg.contains("or use a different name"), "{msg}");
            assert_eq!(create_requests(&server).await.len(), 1);
            assert_eq!(
                server
                    .openshell
                    .state
                    .get_sandbox_failures
                    .lock()
                    .await
                    .len(),
                1,
                "an unnamed conflict must not poll the phase"
            );
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_retries_a_missing_holder_up_to_the_cap() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    {
        let mut failures = server.openshell.state.create_failures.lock().await;
        for _ in 0..4 {
            failures.push_back(name_taken(None));
        }
    }
    {
        // The name stays missing: a fourth create is already queued to fail.
        let mut looks = server.openshell.state.get_sandbox_failures.lock().await;
        for _ in 0..8 {
            looks.push_back(Status::not_found("sandbox not found"));
        }
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("a missing holder may only drive three retries");

            let msg = err.to_string();
            assert!(
                msg.contains("create retry stopped after 4 create attempts"),
                "{msg}"
            );
            assert!(
                !msg.contains("hint: delete it first"),
                "no live holder kept the name: {msg}"
            );
            assert_eq!(create_requests(&server).await.len(), 4);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_resets_the_missing_holder_cap_after_a_deleting_poll() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    {
        let mut failures = server.openshell.state.create_failures.lock().await;
        for _ in 0..6 {
            failures.push_back(name_taken(Some(Duration::from_millis(1))));
        }
    }
    {
        // Missing twice, then a deleting holder, then missing again: the
        // non-missing observation resets the consecutive-missing counter.
        let mut script = server.openshell.state.get_sandbox_script.lock().await;
        script.push_back(GetSandboxOutcome::Missing);
        script.push_back(GetSandboxOutcome::Missing);
        script.push_back(GetSandboxOutcome::Phase(SandboxPhase::Deleting));
        for _ in 0..4 {
            script.push_back(GetSandboxOutcome::Missing);
        }
    }

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(5),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("the reset counter must allow three more retries");

            let msg = err.to_string();
            assert!(
                msg.contains("create retry stopped after 5 create attempts"),
                "a deleting poll must reset the missing-holder counter, and the fifth \
                 attempt is where the overall cap stops: {msg}"
            );
            assert_eq!(create_requests(&server).await.len(), 5);
        })
        .await;
}

#[tokio::test]
async fn sandbox_create_stops_a_missing_holder_retry_when_the_budget_is_spent() {
    let server = run_server().await;
    let fake_ssh_dir = helpers::tempdir().unwrap();
    let xdg_dir = helpers::tempdir().unwrap();
    server
        .openshell
        .state
        .create_failures
        .lock()
        .await
        .push_back(name_taken(None));
    // The create outlives the retry budget, so the missing-holder decision
    // finds nothing left to spend on another create.
    *server.openshell.state.create_delay.lock().await = Some(Duration::from_millis(1100));
    server
        .openshell
        .state
        .get_sandbox_script
        .lock()
        .await
        .push_back(GetSandboxOutcome::Missing);

    test_env(&fake_ssh_dir, &xdg_dir)
        .run_async(async {
            let tls = test_tls(&server);
            install_fake_ssh(&fake_ssh_dir);
            let err = run::sandbox_create(
                &server.endpoint,
                "openshell",
                run::SandboxCreateConfig {
                    name: Some("busy-name"),
                    command: &["echo".into(), "OK".into()],
                    create_retry_timeout_secs: Some(1),
                    ..test_config()
                },
                "default",
                &tls,
            )
            .await
            .expect_err("an exhausted budget must not resend the create");

            let msg = err.to_string();
            assert!(msg.contains("sandbox 'busy-name' already exists"), "{msg}");
            assert!(
                !msg.contains("hint: delete it first"),
                "no live holder kept the name: {msg}"
            );
            assert_eq!(
                create_requests(&server).await.len(),
                1,
                "an exhausted budget must not resend the create"
            );
        })
        .await;
}

fn listed_child(name: &str, parent: &str, parent_id: &str) -> Sandbox {
    Sandbox {
        metadata: Some(openshell_core::proto::datamodel::v1::ObjectMeta {
            id: format!("id-{name}"),
            name: name.to_string(),
            workspace: "default".to_string(),
            ..Default::default()
        }),
        parent: Some(openshell_core::proto::SandboxParent {
            name: parent.to_string(),
            id: parent_id.to_string(),
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn sandbox_list_sends_the_parent_filter_and_labels_children() {
    let server = run_server().await;
    // The mock answers GetSandbox("lead") with id "id-lead", so worker1's
    // parent is live and worker2's ("gone-id") was deleted.
    *server.openshell.state.list_response.lock().await = vec![
        listed_child("worker1", "lead", "id-lead"),
        listed_child("worker2", "lead", "gone-id"),
    ];
    let tls = test_tls(&server);

    run::sandbox_list(
        &server.endpoint,
        100,
        "",
        false,
        false,
        None,
        Some("lead"),
        "table",
        "default",
        false,
        &tls,
    )
    .await
    .expect("sandbox list should succeed");

    let requests = server.openshell.state.list_requests.lock().await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].parent, "lead");
}

#[tokio::test]
async fn sandbox_list_by_parent_does_not_show_an_empty_page_from_a_gateway_that_ignores_the_filter()
{
    let server = run_server().await;
    // A gateway older than child sandboxes, with no sandbox in the workspace:
    // its empty page is not "lead has no children".
    let state = server.openshell.state.clone();
    state.ignore_parent_filter.store(true, Ordering::SeqCst);
    let tls = test_tls(&server);

    let error = run::sandbox_list(
        &server.endpoint,
        100,
        "",
        false,
        false,
        None,
        Some("lead"),
        "table",
        "default",
        false,
        &tls,
    )
    .await
    .expect_err("an empty page from a gateway that ignores the filter is not shown");

    assert!(
        error
            .to_string()
            .contains("this gateway does not support child sandboxes"),
        "{error}"
    );
}

#[tokio::test]
async fn sandbox_list_by_parent_reports_a_gateway_that_ignores_the_filter() {
    let server = run_server().await;
    // A gateway older than child sandboxes returns the whole workspace.
    let state = server.openshell.state.clone();
    state.ignore_parent_filter.store(true, Ordering::SeqCst);
    *state.list_response.lock().await = vec![root("lead"), root("other")];
    let tls = test_tls(&server);

    let error = run::sandbox_list(
        &server.endpoint,
        100,
        "",
        false,
        false,
        None,
        Some("lead"),
        "table",
        "default",
        false,
        &tls,
    )
    .await
    .expect_err("an unfiltered list must not be shown as lead's children");

    assert!(
        error
            .to_string()
            .contains("this gateway does not support child sandboxes"),
        "{error}"
    );
}
