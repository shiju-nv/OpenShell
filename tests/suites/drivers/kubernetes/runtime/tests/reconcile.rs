// SPDX-License-Identifier: Apache-2.0

//! Verify Kubernetes workload placement and reconciliation of stopped sandboxes.

use k8s_openapi::api::core::v1::{Node, Pod, Service};
use kube_support::kube::Api;
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi, kube};
use serde_json::Value;
use testkit::{Context, Error, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const BOOTSTRAP_CONTAINER: &str = "openshell-sandbox-bootstrap";
const STALE_IMAGE: &str = "registry.invalid/openshell/sandbox:stale";
const MARKER: &str = "openshell-runtime-reconcile";
const MARKER_PATH: &str = "/sandbox/.openshell-runtime-reconcile";
const BOUNDARY_ROLE: &str = "openshell.ai/boundary-role";

/// The stored bootstrap init container in a `Sandbox` object.
fn bootstrap_container(object: &mut kube::api::DynamicObject) -> testkit::Result<&mut Value> {
    object.data["spec"]["podTemplate"]["spec"]["initContainers"]
        .as_array_mut()
        .ok_or_else(|| Error::msg("Sandbox object has no stored init containers"))?
        .iter_mut()
        .find(|container| container["name"] == BOOTSTRAP_CONTAINER)
        .ok_or_else(|| Error::msg("Sandbox object has no stored bootstrap init container"))
}

/// The Service named `<prefix>-<sandbox ID>` the driver keeps for a sandbox.
async fn service(
    services: &Api<Service>,
    object: &kube::api::DynamicObject,
    prefix: &str,
) -> testkit::Result<Service> {
    let name = format!("{prefix}-{}", kube_support::sandbox_id(object)?);
    services
        .get(&name)
        .await
        .kube_context(format!("get Service {name}"))
}

fn role(service: &Service) -> Option<&str> {
    service
        .spec
        .as_ref()?
        .selector
        .as_ref()?
        .get(BOUNDARY_ROLE)
        .map(String::as_str)
}

fn cluster_ip(service: &Service) -> Option<&str> {
    service.spec.as_ref()?.cluster_ip.as_deref()
}

/// A gateway-wide selector constrains workload scheduling without a RuntimeClass.
#[testkit::test]
async fn gateway_node_selector_places_workload_without_runtime_class(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let sandbox = cx
        .sandbox("place")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let object = cluster.sandbox_object(sandbox.name()).await?;
    let name = object
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| Error::msg("Sandbox resource has no name"))?;
    let workload = cluster.get_in::<Pod>(cluster.namespace(), name).await?;
    let spec = workload
        .spec
        .ok_or_else(|| Error::msg("workload Pod has no spec"))?;
    testkit::ensure!(
        spec.runtime_class_name.is_none(),
        "workload uses a RuntimeClass"
    );
    testkit::ensure!(
        spec.node_selector
            .as_ref()
            .and_then(|selector| selector.get("kubernetes.io/os"))
            .map(String::as_str)
            == Some("linux"),
        "workload is missing the gateway node selector: {:?}",
        spec.node_selector
    );
    let node_name = spec
        .node_name
        .ok_or_else(|| Error::msg("workload Pod is not scheduled"))?;
    let node = cluster
        .cluster_api::<Node>()
        .get(&node_name)
        .await
        .kube_context(format!("get Node {node_name}"))?;
    testkit::ensure!(
        node.metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get("kubernetes.io/os"))
            .map(String::as_str)
            == Some("linux"),
        "workload was scheduled on a node that does not match the gateway selector: {node_name}"
    );
    Ok(())
}

/// Starting a stopped sandbox whose `Sandbox` object stores a stale bootstrap
/// image restores the gateway's image and recreates a missing supervisor
/// Service, keeping the object, the workload Service and the workspace.
#[testkit::test]
async fn start_refreshes_stale_bootstrap_image(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let services: Api<Service> = cluster.api();
    let sandbox = cx
        .sandbox("rc")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    sandbox
        .exec([
            "sh",
            "-c",
            &format!("printf '%s\\n' '{MARKER}' > '{MARKER_PATH}'"),
        ])
        .await?
        .success()
        .context("write the workspace marker")?;
    sandbox.stop().await?;

    // An older gateway stored its own runtime image in the resource.
    let mut before = cluster.sandbox_object(sandbox.name()).await?;
    let original_image = bootstrap_container(&mut before)?["image"].take();
    let boundary = service(&services, &before, "os-boundary").await?;
    let supervisor = service(&services, &before, "os-supervisor").await?;
    // A legacy sandbox has no supervisor Service. Adding it on start must
    // preserve the workload Service that old gateways use.
    let supervisor_name = supervisor.metadata.name.clone().unwrap_or_default();
    services
        .delete(&supervisor_name, &Default::default())
        .await
        .kube_context(format!("delete Service {supervisor_name}"))?;
    bootstrap_container(&mut before)?["image"] = Value::from(STALE_IMAGE);
    cluster.replace_sandbox_object(&before).await?;

    sandbox.start().await?;

    let marker = sandbox.exec(["cat", MARKER_PATH]).await?.success()?;
    testkit::ensure!(
        marker.stdout.lines().any(|line| line.trim() == MARKER),
        "the workspace marker should survive the restart:\n{}",
        marker.stdout
    );
    let mut after = cluster.sandbox_object(sandbox.name()).await?;
    testkit::ensure!(
        after.metadata.uid == before.metadata.uid,
        "the Sandbox object was replaced: {:?} became {:?}",
        before.metadata.uid,
        after.metadata.uid
    );
    let unchanged = service(&services, &after, "os-boundary").await?;
    testkit::ensure!(
        unchanged.metadata.uid == boundary.metadata.uid,
        "the workload Service was replaced"
    );
    testkit::ensure!(
        cluster_ip(&unchanged) == cluster_ip(&boundary),
        "the workload Service address changed from {:?} to {:?}",
        cluster_ip(&boundary),
        cluster_ip(&unchanged)
    );
    testkit::ensure!(
        role(&unchanged) == Some("workload"),
        "the workload Service selects {:?}",
        role(&unchanged)
    );
    let recreated = service(&services, &after, "os-supervisor").await?;
    testkit::ensure!(
        role(&recreated) == Some("supervisor"),
        "the supervisor Service selects {:?}",
        role(&recreated)
    );
    let restored = &bootstrap_container(&mut after)?["image"];
    testkit::ensure!(
        *restored == original_image,
        "start should restore the bootstrap image {original_image}, found {restored}"
    );
    Ok(())
}
