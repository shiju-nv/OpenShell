// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[tokio::test]
async fn compatibility_uses_effective_workload_and_ignores_inventory_policy() {
    let mut driver = fixture(Arc::new(Mutex::new(State::default())));
    let mut pool = pool_config();
    let trust = request().trust;
    let original = driver.warm_pool_fingerprint(&pool, &trust).await.unwrap();
    // An explicit template image overrides this default. These other settings
    // control admission, maintenance or a supervisor this pool does not create.
    driver.config.default_image = "unused-default:v2".into();
    driver.config.supervisor_image = "unused-dedicated:v2".into();
    driver.config.supervisor_runtime_class_name = "unused-class".into();
    driver.config.runtime_bootstrap_grace_seconds += 10;
    driver
        .config
        .allowed_pod_annotations
        .push("example.com/*".into());
    driver.config.warm_pool.max_size += 1;
    pool.desired.as_mut().unwrap().target_size = 1;
    pool.max_size += 1;
    pool.max_age_secs += 1;
    pool.preparation_timeout_secs += 1;
    assert_eq!(
        driver.warm_pool_fingerprint(&pool, &trust).await.unwrap(),
        original
    );

    pool.desired
        .as_mut()
        .unwrap()
        .spec
        .template
        .as_mut()
        .unwrap()
        .image
        .clear();
    let fallback = driver.warm_pool_fingerprint(&pool, &trust).await.unwrap();
    driver.config.default_image = "used-default:v3".into();
    assert_ne!(
        driver.warm_pool_fingerprint(&pool, &trust).await.unwrap(),
        fallback
    );
}

#[tokio::test]
async fn workspace_volume_changes_invalidate_spares() {
    let mut driver = fixture(Arc::new(Mutex::new(State::default())));
    let pool = pool_config();
    let trust = request().trust;
    let pvc = driver.warm_pool_fingerprint(&pool, &trust).await.unwrap();
    driver.config.workspace_volume = WorkspaceVolume::EmptyDir;
    let empty_dir = driver.warm_pool_fingerprint(&pool, &trust).await.unwrap();
    assert_ne!(empty_dir, pvc);
    driver.config.workspace_request_ephemeral_storage = true;
    assert_ne!(
        driver.warm_pool_fingerprint(&pool, &trust).await.unwrap(),
        empty_dir
    );
}

#[tokio::test]
async fn namespace_scc_changes_invalidate_spares_before_claim() {
    let state = Arc::new(Mutex::new(State::default()));
    let mut driver = fixture(state.clone());
    driver.config.sandbox_uid = None;
    driver.config.sandbox_gid = None;
    let pool = pool_config();
    let request = request();
    let before = driver
        .warm_pool_fingerprint(&pool, &request.trust)
        .await
        .unwrap();
    let spare = driver.prepare_warm_runtime(&request).await.unwrap();
    state
        .lock()
        .unwrap()
        .objects
        .get_mut("/api/v1/namespaces/openshell")
        .unwrap()["metadata"]["annotations"] = json!({"openshift.io/sa.scc.uid-range": "1000000000/10000", "openshift.io/sa.scc.supplemental-groups": "1000010000/10000"});
    assert_ne!(
        before,
        driver
            .warm_pool_fingerprint(&pool, &request.trust)
            .await
            .unwrap()
    );
    let (api, object, record) = claim_object(&driver, &spare.resource).await;
    let sandbox = claiming_sandbox(&request, "logical-scc");
    assert!(
        !driver
            .claim_warm_object(&sandbox, &api, &object, &record, spare.registration)
            .await
            .unwrap()
    );
    assert!(state.lock().unwrap().activated.is_empty());
}

#[tokio::test]
async fn compatibility_changes_with_runtime_shape_and_trust() {
    let driver = fixture(Arc::new(Mutex::new(State::default())));
    let pool = pool_config();
    let trust = request().trust;
    let original = driver.warm_pool_fingerprint(&pool, &trust).await.unwrap();
    let cases: [fn(&mut KubernetesComputeConfig); 9] = [
        |c| c.sandbox_runtime_image = "runtime:v2".into(),
        |c| c.sandbox_node_selector = BTreeMap::from([("pool".into(), "sandboxes".into())]),
        |c| c.workload_priority_class_name = "batch".into(),
        |c| {
            c.workload_pod_annotations =
                BTreeMap::from([("example.com/tier".into(), "batch".into())])
        },
        |c| c.service_account_name = "another-account".into(),
        |c| c.sandbox_uid = Some(2000),
        |c| c.sandbox_runtime.boundary_port += 1,
        |c| c.workspace_default_storage_size = "3Gi".into(),
        |c| c.image_pull_secrets.push("another-registry".into()),
    ];
    for change in cases {
        let mut changed = driver.clone();
        change(&mut changed.config);
        assert_ne!(
            changed.warm_pool_fingerprint(&pool, &trust).await.unwrap(),
            original
        );
    }
    let mut changed_pool = pool.clone();
    changed_pool
        .desired
        .as_mut()
        .unwrap()
        .spec
        .template
        .as_mut()
        .unwrap()
        .image = "workload:v2".into();
    assert_ne!(
        driver
            .warm_pool_fingerprint(&changed_pool, &trust)
            .await
            .unwrap(),
        original
    );
    changed_pool = pool.clone();
    changed_pool
        .desired
        .as_mut()
        .unwrap()
        .spec
        .environment
        .insert("TASK_ENV".into(), "changed".into());
    assert_ne!(
        driver
            .warm_pool_fingerprint(&changed_pool, &trust)
            .await
            .unwrap(),
        original
    );
    let mut changed_trust = trust.clone();
    changed_trust.auth_epoch = CredentialEpoch::new(2).unwrap();
    assert_ne!(
        driver
            .warm_pool_fingerprint(&pool, &changed_trust)
            .await
            .unwrap(),
        original
    );
    changed_trust = request().trust;
    assert_ne!(
        driver
            .warm_pool_fingerprint(&pool, &changed_trust)
            .await
            .unwrap(),
        original
    );
}

#[tokio::test]
async fn compatibility_includes_dedicated_supervisor_rendering() {
    let mut driver = fixture(Arc::new(Mutex::new(State::default())));
    driver.shared_supervisor = None;
    let pool = pool_config();
    let trust = request().trust;
    let original = driver.warm_pool_fingerprint(&pool, &trust).await.unwrap();
    let cases: [fn(&mut KubernetesComputeConfig); 5] = [
        |c| c.supervisor_image = "supervisor:v2".into(),
        |c| c.supervisor_runtime_class_name = "another-class".into(),
        |c| c.grpc_endpoint = "https://another-gateway:8080".into(),
        |c| c.https_proxy = Some("https://proxy:8443".into()),
        |c| c.sandbox_attach_request_timeout_seconds = Some(15),
    ];
    for change in cases {
        let mut changed = driver.clone();
        change(&mut changed.config);
        assert_ne!(
            changed.warm_pool_fingerprint(&pool, &trust).await.unwrap(),
            original
        );
    }
}

#[tokio::test]
async fn compatibility_canonicalizes_environment_and_uses_overridden_values() {
    let driver = fixture(Arc::new(Mutex::new(State::default())));
    let mut pool = pool_config();
    let trust = request().trust;
    pool.desired
        .as_mut()
        .unwrap()
        .spec
        .environment
        .extend([("A".into(), "one".into()), ("B".into(), "two".into())]);
    pool.desired
        .as_mut()
        .unwrap()
        .spec
        .template
        .as_mut()
        .unwrap()
        .environment
        .insert("A".into(), "overridden".into());
    let original = driver.warm_pool_fingerprint(&pool, &trust).await.unwrap();
    pool.desired.as_mut().unwrap().spec.environment.clear();
    pool.desired
        .as_mut()
        .unwrap()
        .spec
        .environment
        .extend([("B".into(), "two".into()), ("A".into(), "one".into())]);
    pool.desired
        .as_mut()
        .unwrap()
        .spec
        .template
        .as_mut()
        .unwrap()
        .environment
        .insert("A".into(), "also-overridden".into());
    assert_eq!(
        driver.warm_pool_fingerprint(&pool, &trust).await.unwrap(),
        original
    );
}

fn sessions(state: &Arc<Mutex<State>>) -> Vec<SandboxSessionId> {
    state
        .lock()
        .unwrap()
        .journal
        .as_ref()
        .unwrap()
        .state
        .entries
        .iter()
        .map(|entry| entry.session_id)
        .collect()
}

#[tokio::test]
async fn limit_changes_keep_compatible_spares_and_runtime_changes_replace_them() {
    let state = Arc::new(Mutex::new(State::default()));
    let driver = fixture(state.clone());
    let mut pool = pool_config();
    driver.reconcile_warm_pool(&pool).await.unwrap();
    let original = sessions(&state);
    pool.max_size = 3;
    pool.max_age_secs += 60;
    let report = driver.reconcile_warm_pool(&pool).await.unwrap();
    assert!(!report.paused);
    assert_eq!(report.retiring, 0);
    assert_eq!(sessions(&state), original);

    let mut upgraded = driver.clone();
    upgraded.config.sandbox_runtime_image = "runtime:v2".into();
    permit_next_attempt(&state);
    let report = upgraded.reconcile_warm_pool(&pool).await.unwrap();
    assert!(!report.paused);
    assert_eq!(report.retiring, 2);
    for _ in 0..3 {
        permit_next_attempt(&state);
        upgraded.reconcile_warm_pool(&pool).await.unwrap();
    }
    let replaced = sessions(&state);
    assert_eq!(replaced.len(), 2);
    assert!(replaced.iter().all(|session| !original.contains(session)));
}

#[tokio::test]
async fn trust_rotation_retires_with_the_original_epoch_then_refills() {
    let state = Arc::new(Mutex::new(State::default()));
    let driver = fixture(state.clone());
    let pool = pool_config();
    driver.reconcile_warm_pool(&pool).await.unwrap();
    let original = sessions(&state);
    state.lock().unwrap().public_trust.as_mut().unwrap()["auth_epoch"] = json!(2);
    for _ in 0..4 {
        permit_next_attempt(&state);
        assert_eq!(driver.reconcile_warm_pool(&pool).await.unwrap().failed, 0);
    }
    let state = state.lock().unwrap();
    assert!(
        state
            .retired
            .values()
            .all(|r| r.auth_epoch == CredentialEpoch::new(1).unwrap())
    );
    let entries = &state.journal.as_ref().unwrap().state.entries;
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|entry| {
        !original.contains(&entry.session_id)
            && entry.auth_epoch == Some(CredentialEpoch::new(2).unwrap())
    }));
}
