// SPDX-License-Identifier: Apache-2.0

//! `workspace_volume = "empty_dir"`: a sandbox's `/sandbox` is a size-capped
//! `emptyDir` with no PVC, the agent requests that much ephemeral storage, and
//! a stop and start resets the workspace. The installer sets a 1Gi workspace
//! and opts in to the ephemeral-storage request.

use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi};
use serde_json::Value;
use testkit::{Context, Error, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const WORKSPACE_VOLUME: &str = "workspace";
const WORKSPACE_SIZE: &str = "1Gi";
const MARKER_PATH: &str = "/sandbox/.openshell-empty-dir-marker";

/// The pod the `Sandbox` object `name` owns, as JSON.
async fn workload_pod(cluster: &Cluster, name: &str) -> testkit::Result<Value> {
    let pods = cluster
        .api::<Pod>()
        .list(&ListParams::default())
        .await
        .kube_context(format!("list pods in {}", cluster.namespace()))?;
    let pod = pods
        .items
        .into_iter()
        .find(|pod| {
            pod.metadata
                .owner_references
                .iter()
                .flatten()
                .any(|owner| owner.kind == "Sandbox" && owner.name == name)
        })
        .ok_or_else(|| Error::msg(format!("no pod owned by Sandbox {name}")))?;
    serde_json::to_value(pod).context("serialize the workload pod")
}

/// A sandbox gets a writable `emptyDir` workspace capped at the configured
/// size, an agent ephemeral-storage request of that size, and no PVC; a stop
/// and start leaves the workspace empty.
#[testkit::test]
async fn empty_dir_workspace_has_no_pvc_and_resets_on_restart(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let sandbox = cx
        .sandbox("ed")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    sandbox
        .exec(["sh", "-c", &format!("echo kept > '{MARKER_PATH}'")])
        .await?
        .success()
        .context("/sandbox must be writable")?;

    let object = cluster.sandbox_object(sandbox.name()).await?;
    let name = object.metadata.name.clone().unwrap_or_default();
    testkit::ensure!(
        object.data["spec"].get("volumeClaimTemplates").is_none(),
        "empty_dir must not declare volumeClaimTemplates: {}",
        object.data["spec"]
    );

    let pod = workload_pod(&cluster, &name).await?;
    let volume = pod["spec"]["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|volume| volume["name"] == WORKSPACE_VOLUME)
        .ok_or_else(|| Error::msg(format!("no {WORKSPACE_VOLUME} volume in pod {name}")))?;
    testkit::ensure!(
        volume["emptyDir"]["sizeLimit"] == WORKSPACE_SIZE,
        "workspace must be an emptyDir capped at {WORKSPACE_SIZE}: {volume}"
    );
    let agent = pod["spec"]["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|container| container["name"] == "agent")
        .ok_or_else(|| Error::msg(format!("no agent container in pod {name}")))?;
    testkit::ensure!(
        agent["resources"]["requests"]["ephemeral-storage"] == WORKSPACE_SIZE,
        "the agent must request {WORKSPACE_SIZE} of ephemeral storage: {}",
        agent["resources"]
    );

    let claims = cluster
        .api::<PersistentVolumeClaim>()
        .list(&ListParams::default())
        .await
        .kube_context(format!("list PVCs in {}", cluster.namespace()))?;
    let leaked: Vec<String> = claims
        .items
        .into_iter()
        .filter_map(|claim| claim.metadata.name)
        .filter(|claim| claim.contains(&name))
        .collect();
    testkit::ensure!(
        leaked.is_empty(),
        "empty_dir must not create PVCs: {leaked:?}"
    );

    sandbox.stop().await?;
    sandbox.start().await?;
    let after = sandbox
        .exec([
            "sh",
            "-c",
            &format!("test -e '{MARKER_PATH}' && echo present || echo absent"),
        ])
        .await?
        .success()?;
    testkit::ensure!(
        after.stdout.contains("absent"),
        "the empty_dir workspace must reset on restart:\n{}",
        after.stdout
    );
    Ok(())
}
