// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod sandbox_deletion {
    use super::*;
    use http_body_util::BodyExt as _;

    async fn delete_after_concurrent_change(current_uid: &'static str) -> Result<bool, String> {
        use http::{Method, StatusCode};
        use serde_json::json;

        const CR: &str = "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes";
        const NAMED_CR: &str =
            "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/default--demo";
        const POD: &str = "/api/v1/namespaces/openshell/pods/default--demo";

        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_attempts = attempts.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let attempts = attempts.clone();
            async move {
                let (code, body) = match (request.method(), request.uri().path()) {
                    (&Method::GET, CR) => (
                        StatusCode::OK,
                        json!({
                            "apiVersion": "agents.x-k8s.io/v1beta1",
                            "kind": "SandboxList",
                            "items": [{
                                "apiVersion": "agents.x-k8s.io/v1beta1",
                                "kind": "Sandbox",
                                "metadata": {
                                    "name": "default--demo",
                                    "namespace": "openshell",
                                    "uid": "original",
                                    "resourceVersion": "41"
                                }
                            }]
                        }),
                    ),
                    (&Method::DELETE, NAMED_CR) => {
                        attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let bytes = request.into_body().collect().await.unwrap().to_bytes();
                        let params: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                        let conditions = &params["preconditions"];
                        assert_eq!(conditions["uid"], "original");
                        // The controller wrote version 42 after the list. A
                        // same-name replacement also has a different UID.
                        if conditions["uid"] != current_uid
                            || (!conditions["resourceVersion"].is_null()
                                && conditions["resourceVersion"] != "42")
                        {
                            (
                                StatusCode::CONFLICT,
                                json!({
                                    "status": "Failure", "reason": "Conflict", "code": 409,
                                    "message": "deletion precondition failed"
                                }),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                json!({
                                    "apiVersion": "v1", "kind": "Status", "status": "Success"
                                }),
                            )
                        }
                    }
                    (&Method::GET, POD | NAMED_CR) if current_uid == "original" => (
                        StatusCode::NOT_FOUND,
                        json!({"status": "Failure", "reason": "NotFound", "code": 404}),
                    ),
                    _ => panic!("unexpected Kubernetes request: {request:?}"),
                };
                Ok::<_, std::convert::Infallible>(kube_test_response(code, body))
            }
        });
        let (mut driver, _, _) = scripted_driver(KubernetesComputeConfig::default(), vec![]);
        driver.client = Client::new(service, "openshell");
        driver
            .sandbox_api_version
            .set(SANDBOX_VERSION_V1BETA1)
            .expect("set test Sandbox API version");
        let result = driver.delete_sandbox("sandbox-id").await;
        assert_eq!(
            observed_attempts.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        result
    }

    #[tokio::test]
    async fn delete_sandbox_survives_a_controller_status_update() {
        assert!(delete_after_concurrent_change("original").await.unwrap());
    }

    #[tokio::test]
    async fn delete_sandbox_conflict_does_not_delete_replacement_or_claim_absence() {
        let error = delete_after_concurrent_change("replacement")
            .await
            .unwrap_err();
        assert!(error.contains("deletion precondition failed"), "{error}");
    }
}

mod lifecycle_reconciliation {
    use super::*;

    // Availability reads run concurrently. Match pending responses by path
    // rather than assuming tokio::join! polls its branches in a fixed order.
    fn read_only_driver(steps: Vec<KubeTestStep>) -> ScriptedDriver {
        let steps = Arc::new(std::sync::Mutex::new(VecDeque::from(steps)));
        let pending = steps.clone();
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let pending = pending.clone();
            async move {
                assert_eq!(
                    request.method(),
                    http::Method::GET,
                    "reconciliation must preserve the replacement"
                );
                let mut pending = pending.lock().unwrap();
                let index = pending
                    .iter()
                    .position(|(method, path, _)| {
                        request.method() == method && request.uri().path() == *path
                    })
                    .unwrap_or_else(|| panic!("unexpected read {}", request.uri().path()));
                let (_, _, response) = pending.remove(index).unwrap();
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        (
            test_driver(Client::new(service, "openshell")),
            steps,
            Arc::default(),
        )
    }

    fn test_driver(client: Client) -> KubernetesComputeDriver {
        KubernetesComputeDriver {
            client: client.clone(),
            watch_client: client,
            sandbox_api_version: Arc::new(OnceCell::new()),
            lifecycle_gates: Arc::default(),

            config: KubernetesComputeConfig::default(),
            network_trust_bundle: None,
            operator_allowlist: None,
            shared_supervisor: None,
            warm_supervision: None,
        }
    }

    /// The namespace fence as installed and labeled by the driver.
    fn labeled_workload_fence() -> (serde_json::Value, serde_json::Value) {
        let mut fence = workload_fence("openshell", &SandboxRuntimeNames::new("sandbox-1"), 5500);
        for (policy, component) in [
            (&mut fence.workload_policy, "sandbox-workload-fence"),
            (&mut fence.supervisor_policy, "sandbox-supervisor-egress"),
        ] {
            policy.metadata.labels.get_or_insert_default().extend([
                (
                    LABEL_MANAGED_BY.to_string(),
                    LABEL_MANAGED_BY_VALUE.to_string(),
                ),
                ("openshell.ai/component".to_string(), component.to_string()),
            ]);
            policy.metadata.uid = Some(format!("{component}-uid"));
            policy.metadata.generation = Some(1);
        }
        (
            serde_json::to_value(&fence.workload_policy).unwrap(),
            serde_json::to_value(&fence.supervisor_policy).unwrap(),
        )
    }

    fn snapshot(version: &str, phase: Option<SandboxRuntimeBootstrapPhase>) -> serde_json::Value {
        let mut object = serde_json::json!({
            "apiVersion": format!("{SANDBOX_GROUP}/{version}"), "kind": "Sandbox",
            "metadata": {
                "name": "sandbox-cr", "namespace": "openshell", "uid": "cr-uid",
                "resourceVersion": "42",
                "labels": {LABEL_SANDBOX_ID: "sandbox-1", LABEL_SANDBOX_WORKSPACE: "team-a"},
                "annotations": {
                    crate::resource_admission::CONFIG_USED: "false",
                    crate::resource_admission::IDENTITIES: "{}",
                    ANNOTATION_SANDBOX_RUNTIME_READINESS: "unavailable"
                }
            },
            "spec": {"podTemplate": {"spec": {
                "automountServiceAccountToken": false,
                "volumes": [{"name": SANDBOX_BOOTSTRAP_VOLUME_NAME,
                    "secret": {"secretName": "os-sandbox-sandbox-1-gen2"}}]
            }}}
        });
        object["spec"][if version == SANDBOX_VERSION_V1ALPHA1 {
            "replicas"
        } else {
            "operatingMode"
        }] = if version == SANDBOX_VERSION_V1ALPHA1 {
            serde_json::json!(0)
        } else {
            serde_json::json!("Suspended")
        };
        if let Some(phase) = phase {
            object["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAPPING] =
                serde_json::json!("true");
            object["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION] =
                serde_json::json!("stop");
            object["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_PHASE] =
                serde_json::json!(phase.as_str());
            object["metadata"]["annotations"][ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID] =
                serde_json::json!("old-supervisor-uid");
        }
        object
    }

    fn restarted_snapshot(version: &str) -> serde_json::Value {
        let mut object = snapshot(version, Some(SandboxRuntimeBootstrapPhase::Released));
        object["metadata"]["resourceVersion"] = serde_json::json!("43");
        let annotations = &mut object["metadata"]["annotations"];
        annotations[ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION] = serde_json::json!("restart");
        annotations[ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT] =
            serde_json::json!(openshell_core::time::now_ms().to_string());
        annotations[ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID] =
            serde_json::json!("new-supervisor-uid");
        annotations[ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_UID] =
            serde_json::json!("sandbox-workload-fence-uid");
        annotations[ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_GENERATION] = serde_json::json!("1");
        object["spec"][if version == SANDBOX_VERSION_V1ALPHA1 {
            "replicas"
        } else {
            "operatingMode"
        }] = if version == SANDBOX_VERSION_V1ALPHA1 {
            serde_json::json!(1)
        } else {
            serde_json::json!("Running")
        };
        object
    }

    fn listed(version: &str, object: serde_json::Value) -> KubeTestStep {
        (
            http::Method::GET,
            if version == SANDBOX_VERSION_V1ALPHA1 {
                "/apis/agents.x-k8s.io/v1alpha1/namespaces/openshell/sandboxes"
            } else {
                "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes"
            },
            kube_test_response(
                http::StatusCode::OK,
                serde_json::json!({
                    "apiVersion": format!("{SANDBOX_GROUP}/{version}"),
                    "kind": "SandboxList", "items": [object]
                }),
            ),
        )
    }

    fn refreshed(version: &str, object: serde_json::Value) -> KubeTestStep {
        (
            http::Method::GET,
            if version == SANDBOX_VERSION_V1ALPHA1 {
                "/apis/agents.x-k8s.io/v1alpha1/namespaces/openshell/sandboxes/sandbox-cr"
            } else {
                "/apis/agents.x-k8s.io/v1beta1/namespaces/openshell/sandboxes/sandbox-cr"
            },
            kube_test_response(http::StatusCode::OK, object),
        )
    }

    /// Reads reconciliation makes for a restart whose bootstrap is released
    /// but not yet complete.
    fn released_restart_dependencies() -> Vec<KubeTestStep> {
        let (workload_policy, supervisor_policy) = labeled_workload_fence();
        let workload = || {
            (
                http::Method::GET,
                "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies/openshell-sandbox-workloads",
                kube_test_response(http::StatusCode::OK, workload_policy.clone()),
            )
        };
        let supervisor = || {
            (
                http::Method::GET,
                "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies/openshell-sandbox-supervisors",
                kube_test_response(http::StatusCode::OK, supervisor_policy.clone()),
            )
        };
        vec![
            workload(),
            supervisor(),
            workload(),
            // The recorded mode (none: supervisor-initiated) must still match
            // the role the boundary Service selects.
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/services/os-boundary-sandbox-1",
                kube_test_response(
                    http::StatusCode::OK,
                    serde_json::json!({
                        "apiVersion": "v1", "kind": "Service",
                        "metadata": {"name": "os-boundary-sandbox-1"},
                        "spec": {"selector": {
                            BOUNDARY_PAIR_LABEL: "sandbox-1",
                            BOUNDARY_ROLE_LABEL: "workload"
                        }}
                    }),
                ),
            ),
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1",
                kube_test_response(
                    http::StatusCode::OK,
                    serde_json::json!({
                        "apiVersion": "v1", "kind": "Pod",
                        "metadata": {"name": "os-supervisor-sandbox-1", "uid": "new-supervisor-uid"},
                        "spec": {"containers": []}, "status": {"phase": "Pending"}
                    }),
                ),
            ),
            (
                http::Method::GET,
                "/api/v1/namespaces/openshell/services/os-boundary-sandbox-1",
                kube_test_response(
                    http::StatusCode::OK,
                    serde_json::json!({
                        "apiVersion": "v1", "kind": "Service", "metadata": {"name": "os-boundary-sandbox-1"}
                    }),
                ),
            ),
            workload(),
            supervisor(),
        ]
    }

    type RecordedRequests = Arc<std::sync::Mutex<Vec<(http::Method, String)>>>;

    /// A cluster as seen by the lease holder's reconciliation while another
    /// gateway replica runs a lifecycle RPC. Each read of the Sandbox
    /// resource returns the next of `sandbox_reads`, repeating the last. The
    /// supervisor Pod exists until it is deleted. Every request is recorded,
    /// and requests the fixture does not model fail with 404.
    fn other_replica_driver(
        version: &'static str,
        sandbox_reads: Vec<serde_json::Value>,
    ) -> (KubernetesComputeDriver, RecordedRequests) {
        other_replica_driver_with_fence(version, sandbox_reads, labeled_workload_fence())
    }

    fn other_replica_driver_with_fence(
        version: &'static str,
        sandbox_reads: Vec<serde_json::Value>,
        (workload_policy, supervisor_policy): (serde_json::Value, serde_json::Value),
    ) -> (KubernetesComputeDriver, RecordedRequests) {
        let sandboxes = format!("/apis/agents.x-k8s.io/{version}/namespaces/openshell/sandboxes");
        let sandbox = format!("{sandboxes}/sandbox-cr");
        let requests = RecordedRequests::default();
        let recorded = requests.clone();
        let sandbox_reads = Arc::new(std::sync::Mutex::new(VecDeque::from(sandbox_reads)));
        let supervisor_deleted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let method = request.method().clone();
            let path = request.uri().path().to_string();
            recorded.lock().unwrap().push((method.clone(), path.clone()));
            let next_sandbox = || {
                let mut reads = sandbox_reads.lock().unwrap();
                if reads.len() > 1 {
                    reads.pop_front().unwrap()
                } else {
                    reads.front().unwrap().clone()
                }
            };
            let ok = |body: serde_json::Value| Some((http::StatusCode::OK, body));
            let response = match (&method, path.as_str()) {
                (&http::Method::GET, path) if path == sandboxes => ok(serde_json::json!({
                    "apiVersion": format!("{SANDBOX_GROUP}/{version}"),
                    "kind": "SandboxList",
                    "items": [sandbox_reads.lock().unwrap().front().unwrap().clone()]
                })),
                (&http::Method::GET, path) if path == sandbox => ok(next_sandbox()),
                (
                    &http::Method::GET,
                    "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies/openshell-sandbox-workloads",
                ) => ok(workload_policy.clone()),
                (
                    &http::Method::GET,
                    "/apis/networking.k8s.io/v1/namespaces/openshell/networkpolicies/openshell-sandbox-supervisors",
                ) => ok(supervisor_policy.clone()),
                (&http::Method::GET, "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1")
                    if !supervisor_deleted.load(std::sync::atomic::Ordering::SeqCst) =>
                {
                    ok(serde_json::json!({
                        "apiVersion": "v1", "kind": "Pod",
                        "metadata": {
                            "name": "os-supervisor-sandbox-1",
                            "uid": "restarting-supervisor-uid"
                        },
                        "spec": {"containers": []}, "status": {"phase": "Pending"}
                    }))
                }
                (
                    &http::Method::DELETE,
                    "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1",
                ) => {
                    supervisor_deleted.store(true, std::sync::atomic::Ordering::SeqCst);
                    ok(serde_json::json!({
                        "apiVersion": "v1", "kind": "Status", "status": "Success"
                    }))
                }
                _ => None,
            };
            let (status, body) = response.unwrap_or_else(|| {
                (
                    http::StatusCode::NOT_FOUND,
                    serde_json::json!({
                        "apiVersion": "v1", "kind": "Status", "status": "Failure",
                        "reason": "NotFound", "code": 404, "message": "not modeled"
                    }),
                )
            });
            async move { Ok::<_, std::convert::Infallible>(kube_test_response(status, body)) }
        });
        let driver = test_driver(Client::new(service, "openshell"));
        driver.sandbox_api_version.set(version).unwrap();
        (driver, requests)
    }

    /// A stopped Sandbox that a lifecycle RPC on another replica began to
    /// boot at `started_at_ms`: the workload is still suspended and no
    /// generation is bound.
    fn claimed_snapshot(version: &str, operation: &str, started_at_ms: i64) -> serde_json::Value {
        let mut object = snapshot(version, Some(SandboxRuntimeBootstrapPhase::Preparing));
        object["metadata"]["resourceVersion"] = serde_json::json!("43");
        let annotations = object["metadata"]["annotations"].as_object_mut().unwrap();
        annotations.remove(ANNOTATION_SANDBOX_RUNTIME_SUPERVISOR_UID);
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_OPERATION.to_string(),
            serde_json::json!(operation),
        );
        annotations.insert(
            ANNOTATION_SANDBOX_RUNTIME_BOOTSTRAP_STARTED_AT.to_string(),
            serde_json::json!(started_at_ms.to_string()),
        );
        object
    }

    fn fresh_claim(version: &str, operation: &str) -> serde_json::Value {
        claimed_snapshot(version, operation, openshell_core::time::now_ms())
    }

    /// A claim start time just past the default bootstrap grace period.
    fn stale_claim_started_at_ms() -> i64 {
        let grace_seconds = KubernetesComputeConfig::default().runtime_bootstrap_grace_seconds;
        openshell_core::time::now_ms() - i64::try_from(grace_seconds).unwrap() * 1000 - 1000
    }

    fn requests_to(requests: &RecordedRequests, method: &http::Method, path: &str) -> usize {
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, p)| m == method && p == path)
            .count()
    }

    fn mutations(requests: &RecordedRequests) -> Vec<(http::Method, String)> {
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, _)| *method != http::Method::GET)
            .cloned()
            .collect()
    }

    // Only the lease holder reconciles, but a restart may run on any
    // replica, outside the holder's lifecycle gate. The holder refreshed the
    // stopped Sandbox just before the restart claimed it, then read the
    // supervisor Pod the restart created under the same name.
    #[tokio::test]
    async fn reconciliation_preserves_a_supervisor_another_replica_is_restarting() {
        for version in [SANDBOX_VERSION_V1ALPHA1, SANDBOX_VERSION_V1BETA1] {
            let (driver, requests) = other_replica_driver(
                version,
                vec![snapshot(version, None), fresh_claim(version, "restart")],
            );
            driver.reconcile_sandbox_runtime_resources().await;
            // Cleanup found the Pod and reread the Sandbox, past its refresh,
            // before it gave up.
            let sandbox =
                format!("/apis/agents.x-k8s.io/{version}/namespaces/openshell/sandboxes/sandbox-cr");
            assert_eq!(requests_to(&requests, &http::Method::GET, &sandbox), 2, "{version}");
            assert_eq!(mutations(&requests), vec![], "{version}");
        }
    }

    #[tokio::test]
    async fn reconciliation_deletes_the_supervisor_of_an_unchanged_stopped_sandbox() {
        for version in [SANDBOX_VERSION_V1ALPHA1, SANDBOX_VERSION_V1BETA1] {
            let (driver, requests) = other_replica_driver(version, vec![snapshot(version, None)]);
            driver.reconcile_sandbox_runtime_resources().await;
            assert!(
                mutations(&requests).contains(&(
                    http::Method::DELETE,
                    "/api/v1/namespaces/openshell/pods/os-supervisor-sandbox-1".to_string()
                )),
                "{version}"
            );
        }
    }

    // A lifecycle RPC on another replica records the generation's bindings
    // only once its workload Pod exists. Until then, a Preparing bootstrap is
    // not drift and must not be suspended.
    #[tokio::test]
    async fn reconciliation_leaves_a_fresh_bootstrap_to_its_lifecycle_request() {
        for version in [SANDBOX_VERSION_V1ALPHA1, SANDBOX_VERSION_V1BETA1] {
            for operation in ["create", "restart"] {
                let (driver, requests) =
                    other_replica_driver(version, vec![fresh_claim(version, operation)]);
                driver.reconcile_sandbox_runtime_resources().await;
                assert_eq!(mutations(&requests), vec![], "{version} {operation}");

                // The same claim gone stale makes the same reads and then
                // writes, so the fresh claim reached the Preparing arm rather
                // than stopping on an unmodeled request.
                let (driver, stale_requests) = other_replica_driver(
                    version,
                    vec![claimed_snapshot(version, operation, stale_claim_started_at_ms())],
                );
                driver.reconcile_sandbox_runtime_resources().await;
                let mut stale_requests = stale_requests.lock().unwrap().clone();
                let stale_write = stale_requests.pop();
                assert!(
                    stale_write.is_some_and(|(method, _)| method != http::Method::GET),
                    "{version} {operation}"
                );
                assert_eq!(
                    *requests.lock().unwrap(),
                    stale_requests,
                    "{version} {operation}"
                );
            }
        }
    }

    // The namespace fence does not depend on the bootstrap claim, so an
    // altered fence suspends the workload even while the claim is fresh.
    #[tokio::test]
    async fn reconciliation_enforces_the_namespace_fence_during_a_fresh_bootstrap() {
        let (mut workload_policy, supervisor_policy) = labeled_workload_fence();
        workload_policy["spec"]["policyTypes"] = serde_json::json!(["Egress"]);
        for version in [SANDBOX_VERSION_V1ALPHA1, SANDBOX_VERSION_V1BETA1] {
            let sandbox =
                format!("/apis/agents.x-k8s.io/{version}/namespaces/openshell/sandboxes/sandbox-cr");
            let (driver, requests) = other_replica_driver_with_fence(
                version,
                vec![fresh_claim(version, "restart")],
                (workload_policy.clone(), supervisor_policy.clone()),
            );
            driver.reconcile_sandbox_runtime_resources().await;
            assert_eq!(
                mutations(&requests),
                vec![(http::Method::PATCH, sandbox)],
                "{version}"
            );
        }
    }

    // The same claim, abandoned past the grace period, is reaped: a stale
    // restart is suspended and a stale create is deleted.
    #[tokio::test]
    async fn reconciliation_reaps_a_stale_bootstrap() {
        let started_at_ms = stale_claim_started_at_ms();
        for version in [SANDBOX_VERSION_V1ALPHA1, SANDBOX_VERSION_V1BETA1] {
            let sandbox =
                format!("/apis/agents.x-k8s.io/{version}/namespaces/openshell/sandboxes/sandbox-cr");
            for (operation, method) in [
                ("create", http::Method::DELETE),
                ("restart", http::Method::PATCH),
            ] {
                let (driver, requests) = other_replica_driver(
                    version,
                    vec![claimed_snapshot(version, operation, started_at_ms)],
                );
                driver.reconcile_sandbox_runtime_resources().await;
                assert_eq!(
                    mutations(&requests),
                    vec![(method, sandbox.clone())],
                    "{version} {operation}"
                );
            }
        }
    }

    #[tokio::test]
    async fn supervisor_deletion_does_not_wait_for_a_replacement_pod() {
        let pod = |uid: &str| {
            serde_json::json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "os-supervisor-sandbox-1", "uid": uid},
                "spec": {"containers": []}, "status": {"phase": "Pending"}
            })
        };
        let replacement = pod("replacement-uid");
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let body = match *request.method() {
                http::Method::DELETE => {
                    serde_json::json!({"apiVersion": "v1", "kind": "Status", "status": "Success"})
                }
                _ => replacement.clone(),
            };
            async move {
                Ok::<_, std::convert::Infallible>(kube_test_response(http::StatusCode::OK, body))
            }
        });
        let pods = Api::<Pod>::namespaced(Client::new(service, "openshell"), "openshell");
        let original = serde_json::from_value(pod("original-uid")).unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            delete_supervisor_pod_and_wait(&pods, original),
        )
        .await
        .expect("a Pod with another UID ends the wait")
        .unwrap();
    }

    #[tokio::test]
    async fn stale_stop_snapshots_cannot_delete_a_restarted_supervisor() {
        for version in [SANDBOX_VERSION_V1ALPHA1, SANDBOX_VERSION_V1BETA1] {
            for phase in [
                None,
                Some(SandboxRuntimeBootstrapPhase::Releasing),
                Some(SandboxRuntimeBootstrapPhase::Suspending),
            ] {
                // Restart completed its critical section after LIST. The old
                // implementation either deleted the replacement or attempted
                // cleanup using the old stop transition. Every allowed request
                // here is a read; unexpected DELETE/PATCH/Secret access fails.
                let mut steps = vec![
                    listed(version, snapshot(version, phase)),
                    refreshed(version, restarted_snapshot(version)),
                ];
                steps.extend(released_restart_dependencies());
                let (driver, steps, _) = read_only_driver(steps);
                driver.sandbox_api_version.set(version).unwrap();
                driver.reconcile_sandbox_runtime_resources().await;
                assert!(steps.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn reconciliation_skips_a_busy_restart_and_retries_after_release() {
        let version = SANDBOX_VERSION_V1BETA1;
        let mut steps = vec![
            listed(version, snapshot(version, None)),
            listed(version, snapshot(version, None)),
            refreshed(version, restarted_snapshot(version)),
        ];
        steps.extend(released_restart_dependencies());
        let (driver, steps, _) = read_only_driver(steps);
        driver.sandbox_api_version.set(version).unwrap();
        let clone = driver.clone();
        let guard = clone
            .lifecycle_gates
            .gate_for("sandbox-1")
            .lock_owned()
            .await;
        // Reconciliation must skip even reading the companions of a sandbox
        // whose lifecycle request holds this replica's gate.
        driver.reconcile_sandbox_runtime_resources().await;
        drop(guard);
        driver.reconcile_sandbox_runtime_resources().await;
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn refresh_cannot_adopt_a_replaced_sandbox_cr() {
        let version = SANDBOX_VERSION_V1BETA1;
        let mut replacement = restarted_snapshot(version);
        replacement["metadata"]["uid"] = serde_json::json!("another-cr-uid");
        let (driver, steps, _) = read_only_driver(vec![
            listed(version, snapshot(version, None)),
            refreshed(version, replacement),
        ]);
        driver.sandbox_api_version.set(version).unwrap();
        driver.reconcile_sandbox_runtime_resources().await;
        assert!(steps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn lifecycle_requests_share_gates_across_clones_without_blocking_other_sandboxes() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
        let clone = driver.clone();
        let guard = clone
            .lifecycle_gates
            .gate_for("sandbox-1")
            .lock_owned()
            .await;
        let sandbox = Sandbox {
            id: "sandbox-1".to_string(),
            ..Default::default()
        };
        let mut create = Box::pin(driver.create_sandbox(&sandbox));
        let mut stop = Box::pin(driver.stop_sandbox("sandbox-1"));
        let mut delete = Box::pin(driver.delete_sandbox("sandbox-1"));
        let mut start = Box::pin(driver.start_sandbox("sandbox-1", "", &[], ""));
        assert!(futures::poll!(&mut create).is_pending());
        assert!(futures::poll!(&mut stop).is_pending());
        assert!(futures::poll!(&mut delete).is_pending());
        assert!(futures::poll!(&mut start).is_pending());
        driver
            .start_sandbox("sandbox-2", "", &[], "")
            .await
            .unwrap_err();
        // Cancel queued mutations, then let start obtain the gate. Its normal
        // generation validation proves release did not leave it deadlocked.
        drop(create);
        drop(stop);
        drop(delete);
        drop(guard);
        assert!(matches!(
            start.await,
            Err(KubernetesDriverError::InvalidArgument(_))
        ));
    }
}

mod workload_pod_admission_refusal {
    use super::*;
    use http::{Method, StatusCode};
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};

    const POD: &str = "/api/v1/namespaces/openshell/pods/demo";
    const EVENTS: &str = "/api/v1/namespaces/openshell/events";
    const LIMIT_RANGE: &str = "maximum memory usage per Container is 12Gi, but limit is 16Gi";

    #[derive(Clone, Copy)]
    enum Events {
        List(&'static str, &'static str, &'static str),
        Forbidden,
        Hang,
    }

    #[derive(Clone, Copy)]
    enum PodAppears {
        Never,
        After(Duration),
        /// Created while the Event read was pending, controlled by this UID.
        AfterEventRead(&'static str),
        SlowConfirmation,
    }

    /// Wait for the workload Pod of Sandbox `cr-uid`, as a new create when
    /// `new_sandbox`, otherwise as a restart.
    async fn wait(
        new_sandbox: bool,
        events: Events,
        pod: PodAppears,
    ) -> (Result<Pod, KubernetesDriverError>, Duration) {
        let start = tokio::time::Instant::now();
        let events_read = Arc::new(AtomicBool::new(false));
        let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
            let events_read = events_read.clone();
            async move {
                let owner = match pod {
                    PodAppears::After(after) if start.elapsed() >= after => Some("cr-uid"),
                    PodAppears::AfterEventRead(uid) if events_read.load(Ordering::SeqCst) => {
                        Some(uid)
                    }
                    PodAppears::SlowConfirmation if events_read.load(Ordering::SeqCst) => {
                        tokio::time::sleep(KUBE_API_TIMEOUT).await;
                        None
                    }
                    _ => None,
                };
                let response = match (request.method(), request.uri().path(), owner) {
                    (&Method::GET, POD, Some(owner)) => kube_test_response(
                        StatusCode::OK,
                        json!({
                            "apiVersion": "v1", "kind": "Pod",
                            "metadata": {
                                "name": "demo", "namespace": "openshell", "uid": "pod-uid",
                                "ownerReferences": [{
                                    "apiVersion": "agents.x-k8s.io/v1beta1",
                                    "kind": "Sandbox", "name": "demo", "uid": owner,
                                    "controller": true
                                }]
                            }
                        }),
                    ),
                    (&Method::GET, POD, None) => kube_test_not_found("pods", "demo"),
                    (&Method::GET, EVENTS, _) => {
                        assert!(new_sandbox, "a restart must not read Sandbox events");
                        let query = request.uri().query().unwrap_or_default();
                        assert!(
                            query.contains("involvedObject.uid%3Dcr-uid")
                                && query.contains("reason%3DSandboxPodCreateFailed"),
                            "{query}"
                        );
                        events_read.store(true, Ordering::SeqCst);
                        match events {
                            Events::List(uid, reason, detail) => kube_test_response(
                                StatusCode::OK,
                                json!({
                                    "apiVersion": "v1", "kind": "EventList", "metadata": {},
                                    "items": [{
                                        "metadata": {"name": "demo.1", "namespace": "openshell"},
                                        "involvedObject": {
                                            "apiVersion": "agents.x-k8s.io/v1beta1",
                                            "kind": "Sandbox", "name": "demo",
                                            "namespace": "openshell", "uid": uid
                                        },
                                        "type": "Warning",
                                        "reason": reason,
                                        "lastTimestamp": "2023-11-14T22:13:20Z",
                                        "message": format!(
                                            "Failed to create Pod \"demo\": pods \"demo\" is forbidden: {detail}"
                                        )
                                    }]
                                }),
                            ),
                            Events::Forbidden => kube_test_response(
                                StatusCode::FORBIDDEN,
                                json!({"status": "Failure", "reason": "Forbidden", "code": 403}),
                            ),
                            Events::Hang => std::future::pending().await,
                        }
                    }
                    _ => panic!("unexpected Kubernetes request: {request:?}"),
                };
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let (mut driver, _, _) = scripted_driver(KubernetesComputeConfig::default(), vec![]);
        driver.client = Client::new(service, "openshell");
        let pods = Api::<Pod>::namespaced(driver.client.clone(), "openshell");
        let result = driver
            .wait_for_bootstrap_workload_pod(
                &pods,
                "demo",
                "cr-uid",
                new_sandbox.then_some("openshell"),
            )
            .await;
        (result, start.elapsed())
    }

    fn limit_range() -> Events {
        Events::List("cr-uid", "SandboxPodCreateFailed", LIMIT_RANGE)
    }

    fn assert_full_timeout((result, elapsed): (Result<Pod, KubernetesDriverError>, Duration)) {
        assert!(
            matches!(&result, Err(KubernetesDriverError::Message(m)) if m.contains("timed out")),
            "{result:?}"
        );
        assert!(elapsed >= KUBE_API_TIMEOUT, "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn confirmed_limit_range_refusal_fails_create_early_as_precondition() {
        let (result, elapsed) = wait(true, limit_range(), PodAppears::Never).await;
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        let status = tonic::Status::from(openshell_core::ComputeDriverError::from(
            result.unwrap_err(),
        ));
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            status.message(),
            format!("Kubernetes admission refused workload Pod demo: {LIMIT_RANGE}")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn quota_refusal_fails_create_early() {
        let (result, _) = wait(
            true,
            Events::List(
                "cr-uid",
                "SandboxPodCreateFailed",
                "exceeded quota: compute, requested: limits.memory=16Gi, used: limits.memory=0, limited: limits.memory=12Gi",
            ),
            PodAppears::Never,
        )
        .await;
        assert!(
            matches!(&result, Err(KubernetesDriverError::Precondition(m)) if m.contains("exceeded quota: compute")),
            "{result:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn restart_ignores_prior_attempt_refusal_and_keeps_full_wait() {
        // A previous attempt under the same Sandbox UID left a matching
        // refusal in the restart's own second; restart never reads it.
        assert_full_timeout(wait(false, limit_range(), PodAppears::Never).await);
        let (result, _) = wait(
            false,
            limit_range(),
            PodAppears::After(Duration::from_secs(5)),
        )
        .await;
        assert_eq!(result.unwrap().metadata.uid.as_deref(), Some("pod-uid"));
    }

    #[tokio::test(start_paused = true)]
    async fn unrelated_unrecognized_or_unreadable_events_keep_full_wait() {
        for events in [
            Events::List("other-uid", "SandboxPodCreateFailed", LIMIT_RANGE),
            Events::List("cr-uid", "FailedCreate", LIMIT_RANGE),
            Events::List(
                "cr-uid",
                "SandboxPodCreateFailed",
                "admission webhook \"policy\" denied the request: secret token abc",
            ),
            Events::List(
                "cr-uid",
                "SandboxPodCreateFailed",
                "maximum memory\nusage per x",
            ),
            Events::Forbidden,
        ] {
            assert_full_timeout(wait(true, events, PodAppears::Never).await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_event_read_keeps_pod_wait_and_deadline() {
        assert_full_timeout(wait(true, Events::Hang, PodAppears::Never).await);
        let confirmation = wait(true, limit_range(), PodAppears::SlowConfirmation).await;
        // Allow a timer tick, but no fresh timeout for the confirmation read.
        assert!(confirmation.1 <= KUBE_API_TIMEOUT + Duration::from_millis(1));
        assert_full_timeout(confirmation);
        let (result, elapsed) = wait(
            true,
            Events::Hang,
            PodAppears::After(Duration::from_secs(5)),
        )
        .await;
        assert_eq!(result.unwrap().metadata.uid.as_deref(), Some("pod-uid"));
        assert!(elapsed < KUBE_API_TIMEOUT, "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn pod_created_during_event_read_wins_through_owner_check() {
        let (result, _) = wait(true, limit_range(), PodAppears::AfterEventRead("cr-uid")).await;
        assert_eq!(result.unwrap().metadata.uid.as_deref(), Some("pod-uid"));
        let (result, _) = wait(true, limit_range(), PodAppears::AfterEventRead("other-uid")).await;
        assert!(
            matches!(&result, Err(KubernetesDriverError::Precondition(m)) if m.contains("not controlled by the created Sandbox UID")),
            "{result:?}"
        );
    }
}
