// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Durable, non-secret authorization captured with first configuration acceptance.

use super::{
    Digest, EffectiveProviderProfileCatalog, EffectiveSetting, GetSandboxConfigResponse, HashMap,
    ObjectId, ObjectName, ObjectWorkspace, PolicySource, ProtoSandboxPolicy, Provider, Sandbox,
    SandboxConfigInputs, ServerState, SettingScope, SettingValue, Sha256,
    StaticCredentialEndpointBinding, Status, Store, StoredProviderCredentialRefreshState,
    compute_provider_env_revision_from_records_and_policy_bindings, deterministic_policy_hash,
    setting_value, settings, validate_and_canonicalize_policy, validate_policy_safety,
};
use openshell_core::GetResourceVersion;
use openshell_core::proto::{
    FrozenProviderChange, FrozenSandboxPolicy, FrozenSandboxProvider,
    FrozenSandboxWithheldProvider, ProviderProfile,
};
use openshell_credential_issuer::refresh::CredentialRefresh;
use std::collections::BTreeSet;

pub(in crate::grpc) struct ProviderContext {
    pub catalog: EffectiveProviderProfileCatalog,
    pub records: Vec<super::super::provider::ProviderEnvironmentRecord>,
    pub withheld_providers: BTreeSet<String>,
}

impl ProviderContext {
    pub(super) fn revision(
        &self,
        bindings: &HashMap<String, Vec<StaticCredentialEndpointBinding>>,
        global_policy: Option<&ProtoSandboxPolicy>,
    ) -> Result<u64, Status> {
        provider_env_revision(
            &self.catalog,
            &self.records,
            &self.withheld_providers,
            bindings,
            global_policy,
        )
    }
}

pub(super) fn provider_env_revision(
    catalog: &EffectiveProviderProfileCatalog,
    records: &[super::super::provider::ProviderEnvironmentRecord],
    withheld_providers: &BTreeSet<String>,
    bindings: &HashMap<String, Vec<StaticCredentialEndpointBinding>>,
    global_policy: Option<&ProtoSandboxPolicy>,
) -> Result<u64, Status> {
    let revision = compute_provider_env_revision_from_records_and_policy_bindings(
        catalog,
        records,
        bindings,
        global_policy,
    )?;
    if withheld_providers.is_empty() {
        return Ok(revision);
    }
    // A replacement can have the same resource version and no static keys.
    // Polling must still revoke its previously installed dynamic grants.
    let mut hasher = Sha256::new();
    hasher.update(b"openshell-frozen-withheld-providers-v1");
    hasher.update(revision.to_le_bytes());
    for name in withheld_providers {
        hasher.update(name.len().to_le_bytes());
        hasher.update(name.as_bytes());
    }
    let digest = hasher.finalize();
    Ok(u64::from_le_bytes(digest[..8].try_into().map_err(
        |_| Status::internal("provider env revision digest too short"),
    )?))
}

pub(in crate::grpc) async fn snapshot(
    store: &Store,
    sandbox: &Sandbox,
) -> Result<Option<FrozenSandboxPolicy>, Status> {
    Ok(store
        .get_sandbox_frozen_policy(sandbox.object_id())
        .await
        .map_err(|error| Status::internal(format!("fetch frozen policy failed: {error}")))?
        .and_then(|state| state.policy))
}

pub(super) async fn requested(store: &Store, sandbox: &Sandbox) -> Result<bool, Status> {
    Ok(store
        .get_sandbox_frozen_policy(sandbox.object_id())
        .await
        .map_err(|error| Status::internal(format!("fetch frozen policy failed: {error}")))?
        .is_some())
}

/// The one refusal every changed-access request to a frozen sandbox gets.
pub(super) fn refusal(sandbox: &Sandbox) -> String {
    format!(
        "sandbox '{}' is frozen; delete and recreate it to change its policy or providers",
        sandbox.object_name()
    )
}

pub(in crate::grpc) async fn ensure_mutable(
    store: &Store,
    sandbox: &Sandbox,
) -> Result<(), Status> {
    if snapshot(store, sandbox).await?.is_some() {
        return Err(Status::failed_precondition(refusal(sandbox)));
    }
    Ok(())
}

/// What an operator can do when a frozen sandbox's configuration is rejected.
///
/// A captured policy and its providers cannot be repaired in place, and a
/// pending freeze under a global policy can only be repaired there. `None`
/// keeps the ordinary diagnostic: a pending sandbox policy is still editable.
pub(super) fn rejection_diagnostic(
    captured: bool,
    requested: bool,
    source: PolicySource,
) -> Option<&'static str> {
    if captured {
        Some(
            "Frozen configuration could not be activated and cannot be changed; check the sandbox logs for the cause, then delete and recreate the sandbox",
        )
    } else if requested && source == PolicySource::Global {
        Some(
            "Configuration could not be frozen under the global policy; check the sandbox logs for the cause, then ask a platform admin to repair the global policy",
        )
    } else {
        None
    }
}

pub(in crate::grpc) async fn ensure_mutable_by_id(store: &Store, id: &str) -> Result<(), Status> {
    let sandbox = store
        .get_message::<Sandbox>(id)
        .await
        .map_err(|error| Status::internal(format!("fetch sandbox failed: {error}")))?
        .ok_or_else(|| Status::not_found("sandbox not found"))?;
    ensure_mutable(store, &sandbox).await
}

/// Workspace-qualified names of the sandboxes that hold a captured policy.
///
/// The caller holds the fleet-wide mutation lock, so this reads the freeze
/// records and then only the sandboxes they name, never every sandbox.
pub(super) async fn names(state: &ServerState) -> Result<Vec<String>, Status> {
    let failed = |error| Status::internal(format!("list frozen sandboxes failed: {error}"));
    let ids = state
        .store
        .captured_frozen_sandbox_ids()
        .await
        .map_err(failed)?;
    let mut names = Vec::with_capacity(ids.len());
    for id in ids {
        // Deletion removes a record with its sandbox, so a miss is a sandbox
        // deleted since the records were listed.
        if let Some(sandbox) = state
            .store
            .get_message::<Sandbox>(&id)
            .await
            .map_err(failed)?
        {
            names.push(format!(
                "{}/{}",
                sandbox.object_workspace(),
                sandbox.object_name()
            ));
        }
    }
    names.sort();
    Ok(names)
}

pub(super) fn source(snapshot: &FrozenSandboxPolicy) -> Result<PolicySource, Status> {
    match PolicySource::try_from(snapshot.policy_source) {
        Ok(source @ (PolicySource::Sandbox | PolicySource::Global)) => Ok(source),
        _ => Err(Status::failed_precondition(
            "frozen policy has an invalid original source",
        )),
    }
}

pub(super) fn policy(snapshot: &FrozenSandboxPolicy) -> Result<ProtoSandboxPolicy, Status> {
    let policy = snapshot
        .policy
        .as_ref()
        .ok_or_else(|| Status::failed_precondition("frozen policy snapshot is missing"))?;
    let canonical = validate_and_canonicalize_policy(policy.clone())?;
    if deterministic_policy_hash(&canonical) != snapshot.policy_hash {
        return Err(Status::failed_precondition(
            "frozen policy is incompatible or its identity changed; recreate the sandbox",
        ));
    }
    validate_policy_safety(&canonical)?;
    Ok(canonical)
}

pub(in crate::grpc) async fn provider_context_from_snapshot(
    state: &ServerState,
    sandbox: &Sandbox,
    frozen: &FrozenSandboxPolicy,
) -> Result<ProviderContext, Status> {
    let workspace = sandbox.object_workspace();
    // The captured catalog, rather than today's live source, defines how both
    // fresh credential values and the frozen endpoint authority are interpreted.
    let profiles: Vec<ProviderProfile> = frozen
        .providers
        .iter()
        .filter_map(|provider| provider.profile.clone())
        .collect();
    let catalog = EffectiveProviderProfileCatalog::from_frozen_profiles(&profiles)?;
    let mut records = Vec::with_capacity(frozen.providers.len());
    let mut withheld_providers = BTreeSet::new();
    for captured in &frozen.providers {
        let CurrentProvider {
            mut provider,
            resource_version,
            mut refresh_states,
            change,
        } = current_provider(state, workspace, captured).await?;
        // Match the live loader: an output that a GitHub App grant superseded
        // is never delivered, frozen or not.
        super::super::provider::withhold_stale_github_app_outputs(
            &mut provider,
            resource_version,
            &refresh_states,
        );
        if let Some(change) = change {
            // This runs on every configuration poll, so it stays at debug.
            // `GetPolicy` reports the same provider and change to operators.
            tracing::debug!(
                sandbox_id = %sandbox.object_id(),
                sandbox = %sandbox.object_name(),
                workspace = %workspace,
                provider = %captured.provider,
                change = change.as_str_name(),
                "withholding provider credentials from frozen sandbox: provider changed after capture"
            );
            // Keep the captured interpretation, but deliver no credential under
            // a replaced provider or a different authorization. Clearing values
            // also revokes already-installed credentials on the next snapshot.
            provider.credentials.clear();
            provider.credential_handles.clear();
            provider.credential_expiration_times.clear();
            refresh_states.clear();
            withheld_providers.insert(captured.provider.clone());
            provider.r#type.clone_from(&captured.r#type);
            provider
                .profile_workspace
                .clone_from(&captured.profile_workspace);
            provider.config.clone_from(&captured.config);
        }
        let metadata = provider.metadata.get_or_insert_with(Default::default);
        metadata.name.clone_from(&captured.provider);
        metadata.id.clone_from(&captured.provider_id);
        metadata.workspace = workspace.to_string();
        records.push(super::super::provider::ProviderEnvironmentRecord {
            name: captured.provider.clone(),
            object_id: captured.provider_id.clone(),
            resource_version,
            provider,
            refresh_states,
        });
    }
    Ok(ProviderContext {
        catalog,
        records,
        withheld_providers,
    })
}

/// A captured provider as it is now, and how it differs from the capture.
struct CurrentProvider {
    provider: Provider,
    resource_version: u64,
    refresh_states: Vec<StoredProviderCredentialRefreshState>,
    /// `None` while the provider still matches the captured authorization.
    change: Option<FrozenProviderChange>,
}

async fn current_provider(
    state: &ServerState,
    workspace: &str,
    captured: &FrozenSandboxProvider,
) -> Result<CurrentProvider, Status> {
    let provider = state
        .store
        .get_message_by_name::<Provider>(workspace, &captured.provider)
        .await
        .map_err(|error| Status::internal(format!("fetch frozen provider failed: {error}")))?
        .unwrap_or_default();
    let same_identity = provider.object_id() == captured.provider_id;
    let resource_version = provider.get_resource_version();
    let refresh_states = if same_identity {
        state
            .refresh
            .list(Some(provider.object_id()))
            .await?
            .iter()
            .map(Into::into)
            .collect::<Vec<StoredProviderCredentialRefreshState>>()
    } else {
        Vec::new()
    };
    let change = if !same_identity {
        Some(FrozenProviderChange::Replaced)
    } else if provider.r#type != captured.r#type {
        Some(FrozenProviderChange::Type)
    } else if provider.profile_workspace != captured.profile_workspace {
        Some(FrozenProviderChange::ProfileScope)
    } else if provider.config != captured.config {
        Some(FrozenProviderChange::Config)
    } else if authorization_epochs(&refresh_states)? != captured.refresh_authorization_epochs {
        Some(FrozenProviderChange::Authorization)
    } else {
        None
    };
    Ok(CurrentProvider {
        provider,
        resource_version,
        refresh_states,
        change,
    })
}

/// The captured providers whose credentials are withheld now, for reads.
///
/// Uses the comparison that delivery uses, without building the captured
/// profile catalog, so a read still answers when that catalog no longer loads.
pub(in crate::grpc) async fn withheld_providers(
    state: &ServerState,
    sandbox: &Sandbox,
    frozen: &FrozenSandboxPolicy,
) -> Result<Vec<FrozenSandboxWithheldProvider>, Status> {
    let mut withheld = Vec::new();
    for captured in &frozen.providers {
        if let Some(change) = current_provider(state, sandbox.object_workspace(), captured)
            .await?
            .change
        {
            withheld.push(FrozenSandboxWithheldProvider {
                provider: captured.provider.clone(),
                change: change.into(),
            });
        }
    }
    Ok(withheld)
}

fn authorization_epochs(
    states: &[StoredProviderCredentialRefreshState],
) -> Result<HashMap<String, String>, Status> {
    let mut epochs = HashMap::new();
    for state in states {
        if state
            .metadata
            .as_ref()
            .is_some_and(|meta| meta.deletion_time.is_some())
        {
            continue;
        }
        epochs.insert(
            state.credential_key.clone(),
            crate::provider_refresh::effective_authorization_epoch(state)?.to_string(),
        );
    }
    Ok(epochs)
}

pub(super) fn capture(
    config: &GetSandboxConfigResponse,
    inputs: &SandboxConfigInputs,
    now_ms: i64,
) -> Result<FrozenSandboxPolicy, Status> {
    let mut providers = Vec::with_capacity(inputs.provider_records.len());
    for record in &inputs.provider_records {
        let provider = &record.provider;
        providers.push(FrozenSandboxProvider {
            provider: record.name.clone(),
            provider_id: record.object_id.clone(),
            r#type: provider.r#type.clone(),
            profile_workspace: provider.profile_workspace.clone(),
            config: provider.config.clone(),
            profile: inputs
                .catalog
                .get_profile_for_scope(&provider.r#type, &provider.profile_workspace),
            refresh_authorization_epochs: authorization_epochs(&record.refresh_states)?,
        });
    }
    Ok(FrozenSandboxPolicy {
        policy: config.policy.clone(),
        version: config.version,
        policy_hash: config.policy_hash.clone(),
        frozen_time: openshell_core::time::timestamp_from_millis(now_ms).ok(),
        policy_source: config.policy_source,
        global_policy_version: config.global_policy_version,
        providers,
    })
}

pub(super) fn uses_global_policy(
    snapshot: Option<&FrozenSandboxPolicy>,
    source: PolicySource,
) -> bool {
    snapshot.map_or(source == PolicySource::Global, |snapshot| {
        snapshot.policy_source == i32::from(PolicySource::Global)
    })
}

pub(super) fn disable_proposals(requested: bool, settings: &mut HashMap<String, EffectiveSetting>) {
    if requested {
        settings.insert(
            settings::AGENT_POLICY_PROPOSALS_ENABLED_KEY.to_string(),
            EffectiveSetting {
                value: Some(SettingValue {
                    value: Some(setting_value::Value::BoolValue(false)),
                }),
                scope: i32::from(SettingScope::Sandbox),
            },
        );
    }
}
