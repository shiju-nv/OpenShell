// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use kube_support::k8s_openapi::api::core::v1::{ConfigMap, Pod};
use kube_support::kube::Api;
use kube_support::kube::api::{ApiResource, DynamicObject, ListParams, PostParams};
use kube_support::{Cluster, KubeResultExt as _, delete_ignoring_missing};
use testkit::{Context, Error, Result, ResultExt as _, Sandbox};

use crate::{ENTRY_LABEL, Spire, spiffe_id};

/// The ID the gateway signs session JWTs with, from its `gateway.toml`.
pub async fn gateway_id(cluster: &Cluster) -> Result<String> {
    let maps = cluster
        .api::<ConfigMap>()
        .list(&ListParams::default())
        .await
        .kube_context("list the release's ConfigMaps")?
        .items;
    let mut ids = Vec::new();
    for map in &maps {
        let Some(text) = map.data.as_ref().and_then(|data| data.get("gateway.toml")) else {
            continue;
        };
        ids.extend(gateway_id_in(text).context(format!(
            "gateway.toml in ConfigMap {}",
            map.metadata.name.as_deref().unwrap_or_default()
        ))?);
    }
    match ids.as_slice() {
        [id] => Ok(id.clone()),
        _ => Err(Error::msg(format!(
            "expected one gateway_id in the release's gateway.toml, found {ids:?}"
        ))),
    }
}

/// The `[openshell.gateway.gateway_jwt] gateway_id` a `gateway.toml` sets.
fn gateway_id_in(text: &str) -> Result<Option<String>> {
    let config = toml::Value::Table(
        text.parse()
            .map_err(|error| Error::msg(format!("parse TOML: {error}")))?,
    );
    Ok(["openshell", "gateway", "gateway_jwt", "gateway_id"]
        .into_iter()
        .try_fold(&config, |value, key| value.get(key))
        .and_then(toml::Value::as_str)
        .map(str::to_string))
}

fn static_entries() -> ApiResource {
    ApiResource {
        group: "spire.spiffe.io".into(),
        version: "v1alpha1".into(),
        api_version: "spire.spiffe.io/v1alpha1".into(),
        kind: "ClusterStaticEntry".into(),
        plural: "clusterstaticentries".into(),
    }
}

/// Register the SPIFFE ID the gateway acts as for `sandbox`, `sandbox_id`,
/// for object-reference attestation by agents with parent `agent_id`, and
/// delete the entry when the test ends.
pub async fn register(
    cx: &Context,
    cluster: &Cluster,
    spire: &Spire,
    gateway_id: &str,
    sandbox: &Sandbox,
    agent_id: &str,
) -> Result {
    let uid = cluster
        .sandbox_object(sandbox.name())
        .await?
        .metadata
        .uid
        .ok_or_else(|| Error::msg(format!("Sandbox object for {} has no UID", sandbox.name())))?;
    let sandbox_id = sandbox.id();
    let name = format!("openshell-sandbox-{sandbox_id}");
    let resource = static_entries();
    let api = Api::<DynamicObject>::all_with(cluster.client().clone(), &resource);
    let (cleanup, owned) = (api.clone(), name.clone());
    cx.on_cleanup(format!("delete registration {name}"), async move || {
        delete_ignoring_missing(&cleanup, &owned).await
    });
    let mut entry = DynamicObject::new(&name, &resource).data(serde_json::json!({
        "spec": {
            "className": spire.class_name(),
            "spiffeID": spiffe_id(gateway_id, sandbox_id),
            "parentID": agent_id,
            "selectors": [
                "k8s:resource:sandboxes.agents.x-k8s.io",
                format!("k8s:uid:{uid}"),
            ],
        },
    }));
    entry.metadata.labels = Some(BTreeMap::from([(
        ENTRY_LABEL.to_string(),
        cx.run_id().to_string(),
    )]));
    api.create(&PostParams::default(), &entry)
        .await
        .kube_context(format!("register {name}"))?;
    Ok(())
}

/// Fail if `pod` has a SPIFFE socket, SPIRE mount, or SPIFFE environment.
/// Only access-bearing fields count: image tags and node names may
/// legitimately contain "spiffe".
pub fn assert_no_spiffe_access(pod: &Pod) -> Result {
    let pod = serde_json::to_value(pod).context("serialize a Pod")?;
    let spec = &pod["spec"];
    let containers = ["containers", "initContainers", "ephemeralContainers"]
        .into_iter()
        .filter_map(|field| spec[field].as_array())
        .flatten()
        .map(|container| {
            serde_json::json!({
                "env": container["env"],
                "mounts": container["volumeMounts"],
                "args": container["args"],
            })
        })
        .collect::<Vec<_>>();
    let access = serde_json::json!({ "volumes": spec["volumes"], "containers": containers })
        .to_string()
        .to_lowercase();
    testkit::ensure!(
        !access.contains("spiffe") && !access.contains("spire"),
        "Pod {} carries SPIFFE access",
        pod["metadata"]["name"]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::gateway_id_in;

    #[test]
    fn gateway_id_is_read_from_the_toml_not_its_text() {
        let config = r#"
[openshell.drivers.kubernetes]
gateway_id = "driver"

# gateway_id = "commented"
[openshell.gateway.gateway_jwt]
ttl_secs = 3600
gateway_id   =   "e2e-gateway"  # trailing comment
"#;
        assert_eq!(
            gateway_id_in(config).unwrap().as_deref(),
            Some("e2e-gateway")
        );
        assert_eq!(gateway_id_in("[openshell]\n").unwrap(), None);
    }
}
