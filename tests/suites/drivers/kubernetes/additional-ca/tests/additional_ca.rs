// SPDX-License-Identifier: Apache-2.0

//! The gateway's additional destination CA
//! (`supervisor.network.additionalCaConfigMapName`) reaches a sandbox's
//! supervisor. Dedicated supervisors mount a managed ConfigMap; shared
//! supervisors receive the bundle in each generation's launch material.
//!
//! `features/additional-ca` checks that sandbox egress trusts the CA. Ported
//! from the Kubernetes branch of `e2e/rust/tests/additional_ca.rs`. The
//! destructive `kubernetes-additional-ca` suite checks CA retirement across
//! gateway restart and sandbox stop/start.

use k8s_openapi::api::core::v1::{ConfigMap, Container, Pod};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, SANDBOX_ID_LABEL, k8s_openapi};
use testkit::{Context, Error, Result};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const VOLUME: &str = "openshell-additional-ca";
const MOUNT_PATH: &str = "/etc/openshell/tls/additional/ca-bundle.pem";
const KEY: &str = "ca.crt";
const MANAGED_PREFIX: &str = "openshell-additional-ca-";
const GENERATION_ANNOTATION: &str = "openshell.ai/additional-ca-generation";
const BOUNDARY_ROLE: &str = "openshell.ai/boundary-role";
const GATEWAY_ID: &str = "openshell.ai/gateway-id";

/// The dedicated supervisor mounts the CA read-only, as one file, from an
/// immutable ConfigMap the gateway owns and labels, whose generation is the
/// digest of its data, and passes it to `--additional-ca-bundle`. The
/// workload Pod, including its bootstrap init container, never sees it.
/// Shared supervisors receive launch material without a CA ConfigMap or mount.
#[testkit::test]
async fn additional_ca_reaches_only_the_supervisor(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let sandbox = cx
        .sandbox("aca")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let object = cluster.sandbox_object(sandbox.name()).await?;
    let namespace = object
        .metadata
        .namespace
        .clone()
        .ok_or_else(|| Error::msg("the Sandbox object has no namespace"))?;
    let pods = cluster
        .api_in::<Pod>(&namespace)
        .list(&ListParams::default())
        .await
        .kube_context(format!("list the Pods in {namespace}"))?
        .items;
    let shared = cluster
        .api_in::<Pod>(cluster.namespace())
        .list(&ListParams::default().labels(&format!(
            "app.kubernetes.io/component=supervisor,app.kubernetes.io/instance={}",
            cluster.release()
        )))
        .await
        .kube_context("list shared supervisor Pods")?
        .items;
    if !shared.is_empty() {
        return expect_shared_delivery(&cluster, &namespace, &pods, &shared).await;
    }
    // The driver labels the supervisor Pod with the sandbox ID. The Agent
    // Sandbox controller creates the workload Pod, named after and owned by
    // the Sandbox object.
    let supervisor = with_role(
        pods.iter()
            .filter(|pod| label(&pod.metadata, SANDBOX_ID_LABEL) == Some(sandbox.id())),
        "supervisor",
    )?;
    let workload = with_role(
        pods.iter().filter(|pod| {
            pod.metadata.name == object.metadata.name
                || pod
                    .metadata
                    .owner_references
                    .iter()
                    .flatten()
                    .any(|owner| Some(owner.uid.as_str()) == object.metadata.uid.as_deref())
        }),
        "workload",
    )?;

    let config_map_name = expect_supervisor_mount(supervisor)?;
    expect_absent_from_workload(workload)?;
    let config_map = cluster
        .get_in::<ConfigMap>(&namespace, &config_map_name)
        .await?;
    let gateway = label(&supervisor.metadata, GATEWAY_ID)
        .ok_or_else(|| Error::msg("the supervisor Pod has no gateway label"))?;
    expect_managed(&config_map, gateway)
}

/// Shared supervision delivers trust per generation, without a managed CA
/// ConfigMap or a volume on either the workload or shared supervisor Pods.
async fn expect_shared_delivery(
    cluster: &Cluster,
    namespace: &str,
    workloads: &[Pod],
    supervisors: &[Pod],
) -> Result {
    let config_maps = cluster
        .api_in::<ConfigMap>(namespace)
        .list(&ListParams::default())
        .await
        .kube_context("list sandbox namespace ConfigMaps")?;
    testkit::ensure!(
        !config_maps.items.iter().any(|config_map| config_map
            .metadata
            .name
            .as_deref()
            .is_some_and(|name| name.starts_with(MANAGED_PREFIX))),
        "shared supervision must not create managed destination CA ConfigMaps"
    );
    for pod in workloads.iter().chain(supervisors) {
        expect_absent_from_workload(pod)?;
        let volumes = pod
            .spec
            .as_ref()
            .into_iter()
            .flat_map(|spec| spec.volumes.iter().flatten());
        testkit::ensure!(
            !volumes
                .filter_map(|volume| volume.config_map.as_ref())
                .any(|source| { source.name.starts_with(MANAGED_PREFIX) }),
            "shared supervision must not mount a managed destination CA ConfigMap"
        );
    }
    Ok(())
}

fn label<'a>(metadata: &'a ObjectMeta, key: &str) -> Option<&'a str> {
    metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(key))
        .map(String::as_str)
}

fn with_role<'a>(pods: impl Iterator<Item = &'a Pod>, role: &str) -> Result<&'a Pod> {
    let matching: Vec<&Pod> = pods
        .filter(|pod| label(&pod.metadata, BOUNDARY_ROLE) == Some(role))
        .collect();
    match matching.as_slice() {
        [pod] => Ok(pod),
        _ => Err(Error::msg(format!(
            "expected one {role} Pod for the sandbox, found {}",
            matching.len()
        ))),
    }
}

/// Check the supervisor's mount and argument, and return the name of the
/// ConfigMap it mounts.
fn expect_supervisor_mount(pod: &Pod) -> Result<String> {
    let spec = pod
        .spec
        .as_ref()
        .ok_or_else(|| Error::msg("the supervisor Pod has no spec"))?;
    let [container] = spec.containers.as_slice() else {
        return Err(Error::msg(format!(
            "the CA must be mounted only in a one-container supervisor Pod: {:?}",
            spec.containers.iter().map(|c| &c.name).collect::<Vec<_>>()
        )));
    };
    testkit::ensure!(
        container.name == "supervisor",
        "the CA is mounted in container {}, not the supervisor",
        container.name
    );
    let mounts: Vec<_> = container
        .volume_mounts
        .iter()
        .flatten()
        .filter(|mount| mount.name == VOLUME)
        .collect();
    let [mount] = mounts.as_slice() else {
        return Err(Error::msg(format!(
            "expected one {VOLUME} mount in the supervisor: {mounts:?}"
        )));
    };
    testkit::ensure!(
        mount.mount_path == MOUNT_PATH
            && mount.sub_path.as_deref() == Some(KEY)
            && mount.read_only == Some(true),
        "the CA mount must be the read-only file {KEY} at {MOUNT_PATH}: {mount:?}"
    );
    let command = container.command.clone().unwrap_or_default();
    let bundles: Vec<_> = command
        .windows(2)
        .filter(|pair| pair[0] == "--additional-ca-bundle")
        .map(|pair| pair[1].as_str())
        .collect();
    testkit::ensure!(
        bundles == [MOUNT_PATH],
        "the supervisor should get --additional-ca-bundle {MOUNT_PATH} once: {command:?}"
    );

    let volume = spec
        .volumes
        .iter()
        .flatten()
        .find(|volume| volume.name == VOLUME)
        .and_then(|volume| volume.config_map.as_ref())
        .ok_or_else(|| Error::msg(format!("the supervisor has no ConfigMap volume {VOLUME}")))?;
    let items: Vec<_> = volume
        .items
        .iter()
        .flatten()
        .map(|item| (item.key.as_str(), item.path.as_str()))
        .collect();
    testkit::ensure!(
        volume.name.starts_with(MANAGED_PREFIX) && items == [(KEY, KEY)],
        "the supervisor's CA volume should project {KEY} from a managed ConfigMap: {volume:?}"
    );
    Ok(volume.name.clone())
}

fn expect_absent_from_workload(pod: &Pod) -> Result {
    let spec = pod
        .spec
        .as_ref()
        .ok_or_else(|| Error::msg("the workload Pod has no spec"))?;
    testkit::ensure!(
        !spec
            .volumes
            .iter()
            .flatten()
            .any(|volume| volume.name == VOLUME),
        "the CA ConfigMap leaked into the workload Pod's volumes"
    );
    let containers = spec
        .containers
        .iter()
        .chain(spec.init_containers.iter().flatten());
    for container in containers {
        testkit::ensure!(
            !mounts_ca(container),
            "the CA leaked into workload container {}",
            container.name
        );
    }
    Ok(())
}

fn mounts_ca(container: &Container) -> bool {
    container
        .volume_mounts
        .iter()
        .flatten()
        .any(|mount| mount.name == VOLUME || mount.mount_path == MOUNT_PATH)
}

/// The gateway `gateway` manages `config_map`: it labels it, nothing owns it
/// (so deleting one sandbox can't remove it), it's immutable, it holds only
/// the CA, and its generation is the CA's digest.
fn expect_managed(config_map: &ConfigMap, gateway: &str) -> Result {
    let name = config_map.metadata.name.as_deref().unwrap_or_default();
    let metadata = &config_map.metadata;
    testkit::ensure!(
        label(metadata, "openshell.ai/managed-by") == Some("openshell")
            && label(metadata, GATEWAY_ID) == Some(gateway),
        "ConfigMap {name} should be labelled as managed by gateway {gateway}: {:?}",
        config_map.metadata.labels
    );
    testkit::ensure!(
        config_map.metadata.owner_references.is_none(),
        "ConfigMap {name} should have no owner: {:?}",
        config_map.metadata.owner_references
    );
    testkit::ensure!(
        config_map.immutable == Some(true),
        "ConfigMap {name} should be immutable"
    );
    testkit::ensure!(
        config_map.binary_data.is_none(),
        "ConfigMap {name} should hold no binary data"
    );
    let data = config_map.data.clone().unwrap_or_default();
    let keys: Vec<_> = data.keys().collect();
    let ca = match (keys.as_slice(), data.get(KEY)) {
        ([_], Some(ca)) => ca,
        _ => {
            return Err(Error::msg(format!(
                "ConfigMap {name} should hold only {KEY}: {keys:?}"
            )));
        }
    };
    let expected = generation_of(ca)?;
    let generation = config_map
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(GENERATION_ANNOTATION));
    testkit::ensure!(
        generation == Some(&expected),
        "ConfigMap {name} generation {generation:?} is not the digest of its CA, {expected}"
    );
    Ok(())
}

/// The generation the gateway records for a CA bundle, `sha256:<hex>`,
/// computed here independently of the driver.
fn generation_of(ca: &str) -> Result<String> {
    let digest = openshell_crypto::sha256(ca.as_bytes())
        .map_err(|error| Error::msg(format!("hash the CA: {error}")))?;
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("sha256:{hex}"))
}
