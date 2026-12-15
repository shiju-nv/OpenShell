// SPDX-License-Identifier: Apache-2.0

//! The release's workloads: the gateway, a Deployment or StatefulSet named
//! after the release, its Pods and logs, and waiting for rollouts.

use std::collections::BTreeMap;
use std::time::Duration;

use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
use k8s_openapi::api::core::v1::Pod;
use kube::Api;
use kube::api::{DynamicObject, ListParams, LogParams, Patch, PatchParams};
use testkit::{Context, Error, Poll, Result, poll_until, with_deadline};

use crate::{Cluster, KubeResultExt as _, container_port, strip_ansi};

/// Bound on a workload's rollout, as `kubectl rollout status --timeout=300s`.
pub const ROLLOUT_TIMEOUT: Duration = Duration::from_mins(5);
/// Bound on reading one Pod's logs.
const LOGS_TIMEOUT: Duration = Duration::from_mins(1);
/// The gateway's container in its Pods.
pub const GATEWAY_CONTAINER: &str = "openshell-gateway";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadKind {
    Deployment,
    StatefulSet,
}

/// The gateway's workload, as last read.
#[derive(Debug)]
pub struct GatewayWorkload {
    pub kind: WorkloadKind,
    pub name: String,
    pub generation: i64,
    /// The replica count its spec asks for.
    pub replicas: i32,
    pub template_annotations: BTreeMap<String, String>,
}

impl Cluster {
    /// The chart's selector labels for the gateway's Pods.
    pub fn gateway_selector(&self) -> String {
        format!(
            "app.kubernetes.io/name=openshell,app.kubernetes.io/instance={}",
            self.release()
        )
    }

    /// The gateway's workload, a Deployment or StatefulSet named after the
    /// release.
    pub async fn gateway_workload(&self) -> Result<GatewayWorkload> {
        let name = self.release();
        if let Some(deployment) = self
            .api::<Deployment>()
            .get_opt(name)
            .await
            .kube_context(format!("get Deployment {name}"))?
        {
            let spec = deployment.spec.unwrap_or_default();
            return Ok(GatewayWorkload {
                kind: WorkloadKind::Deployment,
                name: name.to_string(),
                generation: deployment.metadata.generation.unwrap_or(0),
                replicas: spec.replicas.unwrap_or(1),
                template_annotations: spec
                    .template
                    .metadata
                    .and_then(|metadata| metadata.annotations)
                    .unwrap_or_default(),
            });
        }
        let set = self
            .api::<StatefulSet>()
            .get_opt(name)
            .await
            .kube_context(format!("get StatefulSet {name}"))?
            .ok_or_else(|| {
                Error::msg(format!(
                    "the gateway is neither a Deployment nor a StatefulSet named {name}"
                ))
            })?;
        let spec = set.spec.unwrap_or_default();
        Ok(GatewayWorkload {
            kind: WorkloadKind::StatefulSet,
            name: name.to_string(),
            generation: set.metadata.generation.unwrap_or(0),
            replicas: spec.replicas.unwrap_or(1),
            template_annotations: spec
                .template
                .metadata
                .and_then(|metadata| metadata.annotations)
                .unwrap_or_default(),
        })
    }

    /// The gateway's Pods that are not being deleted, by name.
    pub async fn gateway_pods(&self) -> Result<Vec<Pod>> {
        let mut pods = self
            .api::<Pod>()
            .list(&ListParams::default().labels(&self.gateway_selector()))
            .await
            .kube_context("list gateway Pods")?
            .items
            .into_iter()
            .filter(|pod| pod.metadata.deletion_timestamp.is_none())
            .collect::<Vec<_>>();
        pods.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        Ok(pods)
    }

    /// Every line the gateway's Pods logged, without the console format's
    /// styling.
    pub async fn gateway_logs(&self) -> Result<Vec<String>> {
        let pods = self.gateway_pods().await?;
        testkit::ensure!(
            !pods.is_empty(),
            "no gateway Pods match {}",
            self.gateway_selector()
        );
        let mut lines = Vec::new();
        for pod in pods.iter().filter_map(|pod| pod.metadata.name.as_deref()) {
            let logs = self
                .pod_logs(self.namespace(), pod, Some(GATEWAY_CONTAINER))
                .await?;
            lines.extend(logs.lines().map(strip_ansi));
        }
        Ok(lines)
    }

    /// The logs of `container`, or of the only container, in Pod `pod` of
    /// `namespace`.
    pub async fn pod_logs(
        &self,
        namespace: &str,
        pod: &str,
        container: Option<&str>,
    ) -> Result<String> {
        let what = format!("read the logs of {namespace}/{pod}");
        let params = LogParams {
            container: container.map(str::to_string),
            ..LogParams::default()
        };
        with_deadline(&what, LOGS_TIMEOUT, async {
            self.api_in::<Pod>(namespace)
                .logs(pod, &params)
                .await
                .kube_context(&what)
        })
        .await
    }

    /// Scale the gateway to `replicas` and wait for the rollout.
    pub async fn scale_gateway(&self, replicas: i32) -> Result {
        self.patch_gateway(serde_json::json!({ "spec": { "replicas": replicas } }))
            .await
    }

    /// The gateway's replica count, which must be two or more: the caller
    /// needs a high-availability gateway.
    pub async fn ha_gateway_replicas(&self) -> Result<i32> {
        let replicas = self.gateway_workload().await?.replicas;
        testkit::ensure!(
            replicas >= 2,
            "the gateway runs {replicas} replicas; a high-availability gateway runs at least two"
        );
        Ok(replicas)
    }

    /// Each live gateway Pod's Prometheus metrics, read through the API
    /// server's Pod proxy from its `metrics` container port.
    pub async fn gateway_metrics(&self) -> Result<BTreeMap<String, String>> {
        let mut metrics = BTreeMap::new();
        for pod in self.gateway_pods().await? {
            let name = pod.metadata.name.clone().unwrap_or_default();
            let port = container_port(&pod, GATEWAY_CONTAINER, "metrics")
                .ok_or_else(|| Error::msg(format!("gateway Pod {name} has no metrics port")))?;
            let path = format!(
                "/api/v1/namespaces/{}/pods/{name}:{port}/proxy/metrics",
                self.namespace()
            );
            let request = http::Request::get(&path)
                .body(Vec::new())
                .map_err(|error| Error::msg(format!("build GET {path}: {error}")))?;
            let text = with_deadline(&format!("GET {path}"), LOGS_TIMEOUT, async {
                self.client()
                    .request_text(request)
                    .await
                    .kube_context(format!("GET {path}"))
            })
            .await?;
            metrics.insert(name, text);
        }
        Ok(metrics)
    }

    /// Restart the gateway the way `kubectl rollout restart` does, by
    /// changing its Pod template, and wait for the rollout.
    pub async fn restart_gateway(&self) -> Result {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| Error::msg(error.to_string()))?
            .as_millis();
        self.patch_gateway(serde_json::json!({
            "spec": { "template": { "metadata": { "annotations": {
                "openshell.ai/test-restarted-at": now.to_string()
            } } } }
        }))
        .await
    }

    /// Merge `patch` into the gateway's workload and wait for the rollout.
    pub async fn patch_gateway(&self, patch: serde_json::Value) -> Result {
        let workload = self.gateway_workload().await?;
        let (name, params, patch) = (&workload.name, PatchParams::default(), Patch::Merge(patch));
        match workload.kind {
            WorkloadKind::Deployment => self
                .api::<Deployment>()
                .patch(name, &params, &patch)
                .await
                .map(drop),
            WorkloadKind::StatefulSet => self
                .api::<StatefulSet>()
                .patch(name, &params, &patch)
                .await
                .map(drop),
        }
        .kube_context(format!("patch {:?} {name}", workload.kind))?;
        self.wait_for_rollout(workload.kind, name).await
    }

    /// Wait until the gateway has rolled out its current template to every
    /// replica.
    pub async fn wait_for_gateway_rollout(&self) -> Result {
        let workload = self.gateway_workload().await?;
        self.wait_for_rollout(workload.kind, &workload.name).await
    }

    /// Wait until workload `name` has rolled out its current template to
    /// every replica its spec asks for, as `kubectl rollout status` does.
    pub async fn wait_for_rollout(&self, kind: WorkloadKind, name: &str) -> Result {
        // A plain loop, not poll_until: cleanup hooks run this, and their
        // futures must be Send.
        let started = tokio::time::Instant::now();
        loop {
            let Some(pending) = self.rollout_pending(kind, name).await? else {
                return Ok(());
            };
            testkit::ensure!(
                started.elapsed() < ROLLOUT_TIMEOUT,
                "{kind:?} {name} did not roll out within {ROLLOUT_TIMEOUT:?}: {pending}"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// What workload `name` still lacks to have rolled out, or `None`.
    async fn rollout_pending(&self, kind: WorkloadKind, name: &str) -> Result<Option<String>> {
        let what = format!("get {kind:?} {name}");
        let (want, observed, revised, counts) = match kind {
            WorkloadKind::Deployment => {
                let deployment = self
                    .api::<Deployment>()
                    .get(name)
                    .await
                    .kube_context(&what)?;
                let want = deployment.spec.and_then(|spec| spec.replicas).unwrap_or(1);
                let status = deployment.status.unwrap_or_default();
                let counts = [
                    status.replicas,
                    status.updated_replicas,
                    status.ready_replicas,
                    status.available_replicas,
                ];
                let observed = status.observed_generation >= deployment.metadata.generation;
                (want, observed, true, counts.map(|count| count.unwrap_or(0)))
            }
            WorkloadKind::StatefulSet => {
                let set = self
                    .api::<StatefulSet>()
                    .get(name)
                    .await
                    .kube_context(&what)?;
                let want = set.spec.and_then(|spec| spec.replicas).unwrap_or(1);
                let status = set.status.unwrap_or_default();
                let revised = status.update_revision.is_some()
                    && status.current_revision == status.update_revision;
                let counts = [
                    Some(status.replicas),
                    status.updated_replicas,
                    status.ready_replicas,
                    status.available_replicas,
                ];
                let observed = status.observed_generation >= set.metadata.generation;
                (
                    want,
                    observed,
                    revised,
                    counts.map(|count| count.unwrap_or(0)),
                )
            }
        };
        Ok(
            (!(observed && revised && counts.iter().all(|count| *count == want))).then(|| {
                format!(
                    "want {want}, observed={observed} revised={revised} replicas/updated/ready/available={counts:?}"
                )
            }),
        )
    }

    /// The API for Agent Sandbox `Sandbox` objects in every namespace.
    pub fn sandbox_api_all(&self) -> Api<DynamicObject> {
        Api::all_with(self.client().clone(), &self.sandbox_resource)
    }
}

/// Wait until the CLI reaches the gateway again, such as after a restart:
/// `sandbox list` succeeds.
pub async fn wait_until_serving(cx: &Context) -> Result {
    poll_until(
        "the CLI to reach the gateway",
        Duration::from_mins(2),
        Duration::from_secs(1),
        async || {
            Ok(match cx.cli(["sandbox", "list"]).await {
                Ok(output) if output.exit_code == 0 => Poll::Ready(()),
                Ok(output) => Poll::Pending(output.output()),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await
}
