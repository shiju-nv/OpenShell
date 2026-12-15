// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::grpc::service_advertisement::{accept, test_support::installed_fixture};
use crate::supervisor_owner::{OWNER_TTL, SupervisorOwnerIndex};

#[tokio::test]
async fn regression_discovery_replacement_disconnect_does_not_revive_old_installation() {
    assert_replacement_disconnect_fences_old_installation(true).await;
}

#[tokio::test]
async fn regression_discovery_failed_replacement_setup_does_not_revive_old_installation() {
    assert_replacement_disconnect_fences_old_installation(false).await;
}

async fn assert_replacement_disconnect_fences_old_installation(runtime_ready: bool) {
    let (state, owner, report) = installed_fixture().await;
    state
        .compute
        .supervisor_session_connected("sandbox", "instance")
        .await
        .unwrap();
    accept(&state, &owner, &report).await.unwrap();
    let mut index = index::Index::default();
    let initial = index.refresh(&state, "default").await.unwrap();
    assert_eq!(initial.routes.len(), 1);

    let owners = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    assert!(
        matches!(
            owners
                .publish(
                    "sandbox",
                    "refused",
                    "replacement-process",
                    2,
                    "other",
                    "local://other"
                )
                .await,
            Err(crate::supervisor_owner::OwnerError::AlreadyOwned)
        ),
        "a refused claim cannot fence the active process"
    );
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        1
    );
    owners.release_if_current(&owner).await.unwrap();
    state
        .compute
        .supervisor_session_disconnected("sandbox", false)
        .await
        .unwrap();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        1,
        "losing the original control session alone must preserve its installation"
    );
    let replacement = owners
        .publish(
            "sandbox",
            "replacement-session",
            "replacement-process",
            2,
            "other-replica",
            "local://other",
        )
        .await
        .unwrap();
    if runtime_ready {
        state
            .compute
            .supervisor_session_connected("sandbox", "replacement-process")
            .await
            .unwrap();
    }
    assert!(
        index
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty(),
        "a different process fences the old installation before reporting its own"
    );

    // Follow normal session teardown, without a replacement installation report.
    owners.release_if_current(&replacement).await.unwrap();
    state
        .compute
        .supervisor_session_disconnected("sandbox", false)
        .await
        .unwrap();
    let sandbox = state
        .store
        .get_message::<Sandbox>("sandbox")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        sandbox.status.as_ref().unwrap().main_process_instance_id,
        if runtime_ready {
            "replacement-process"
        } else {
            "instance"
        }
    );
    assert!(owners.read("sandbox").await.unwrap().is_none());

    let after_disconnect = index.refresh(&state, "default").await.unwrap();
    let fresh_reader = index::Index::default()
        .refresh(&state, "default")
        .await
        .unwrap();
    assert!(
        after_disconnect.routes.is_empty() && fresh_reader.routes.is_empty(),
        "disconnecting the replacement must not revive the previous process's installation"
    );
}

#[tokio::test]
async fn reconnect_and_absent_control_owner_preserve_an_installed_attachment() {
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = index::Index::default();
    let first = index.refresh(&state, "default").await.unwrap();
    let owners = SupervisorOwnerIndex::new(state.store.clone(), OWNER_TTL);
    owners.release_if_current(&owner).await.unwrap();
    let disconnected = index.refresh(&state, "default").await.unwrap();
    assert_eq!(disconnected.routes.len(), 1);
    assert_eq!(
        disconnected.routes[0].installation_version,
        first.routes[0].installation_version
    );
    let reconnected_owner = owners
        .publish(
            "sandbox",
            "reconnected",
            "instance",
            2,
            "other",
            "local://other",
        )
        .await
        .unwrap();
    let reconnected = index.refresh(&state, "default").await.unwrap();
    assert_eq!(reconnected.routes.len(), 1);
    assert_eq!(
        reconnected.routes[0].installation_version,
        first.routes[0].installation_version
    );
    owners.release_if_current(&reconnected_owner).await.unwrap();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        1
    );
    owners
        .publish(
            "sandbox",
            "replacement",
            "new-process",
            3,
            "other",
            "local://other",
        )
        .await
        .unwrap();
    assert!(
        index
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}

#[tokio::test]
async fn unrelated_policy_and_settings_edits_do_not_revoke_installed_services() {
    use crate::policy_store::PolicyStoreExt as _;
    let (state, owner, report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = index::Index::default();
    let first = index.refresh(&state, "default").await.unwrap();
    let policy = openshell_policy::restrictive_default_policy();
    state
        .store
        .put_policy_revision(
            "other-policy",
            "sandbox",
            "default",
            2,
            &policy.encode_to_vec(),
            &openshell_core::policy_identity::deterministic_policy_hash(&policy),
        )
        .await
        .unwrap();
    let mut settings = super::super::policy::load_global_settings(&state.store)
        .await
        .unwrap();
    settings.revision += 1;
    settings.settings.insert(
        "ocsf_json_enabled".into(),
        super::super::StoredSettingValue::Bool(true),
    );
    super::super::policy::save_global_settings(&state.store, &settings)
        .await
        .unwrap();
    let after = index.refresh(&state, "default").await.unwrap();
    assert_eq!(after.routes.len(), 1);
    assert_eq!(
        after.routes[0].installation_version,
        first.routes[0].installation_version
    );
}

#[tokio::test]
async fn explicit_stop_and_generation_replacement_withdraw_installed_routes() {
    use crate::compute::COMPUTE_RUNTIME_IDENTITY_ANNOTATION;
    for stop in [false, true] {
        let (state, owner, report) = installed_fixture().await;
        accept(&state, &owner, &report).await.unwrap();
        let mut index = index::Index::default();
        assert_eq!(
            index.refresh(&state, "default").await.unwrap().routes.len(),
            1
        );
        let mut sandbox = state
            .store
            .get_message::<Sandbox>("sandbox")
            .await
            .unwrap()
            .unwrap();
        if stop {
            sandbox.status.get_or_insert_with(Default::default).phase =
                openshell_core::proto::SandboxPhase::Stopping.into();
        } else {
            sandbox.metadata.as_mut().unwrap().annotations.insert(
                COMPUTE_RUNTIME_IDENTITY_ANNOTATION.into(),
                "replacement-runtime".into(),
            );
        }
        state.store.put_message(&sandbox).await.unwrap();
        assert!(
            index
                .refresh(&state, "default")
                .await
                .unwrap()
                .routes
                .is_empty()
        );
    }
}

#[tokio::test]
async fn explicit_installation_withdrawal_removes_routes_without_waiting_for_expiry() {
    let (state, owner, mut report) = installed_fixture().await;
    accept(&state, &owner, &report).await.unwrap();
    let mut index = index::Index::default();
    assert_eq!(
        index.refresh(&state, "default").await.unwrap().routes.len(),
        1
    );
    report.routes.clear();
    report.lease_sequence += 1;
    accept(&state, &owner, &report).await.unwrap();
    assert!(
        index
            .refresh(&state, "default")
            .await
            .unwrap()
            .routes
            .is_empty()
    );
}
