// SPDX-License-Identifier: Apache-2.0

//! Administrator-approved sidecar admission; independent of mesh implementation.
use crate::config::{KubernetesComputeConfig, TrustedSidecarConfig};
use k8s_openapi::api::core::v1::Pod;
use serde_json::{Value, json};

impl KubernetesComputeConfig {
    pub fn validate_trusted_sidecar(&self) -> Result<(), String> {
        let Some(contract) = &self.trusted_sidecar else {
            return Ok(());
        };
        if self.supervisor_topology.is_some() || self.warm_pool.enabled {
            return Err(
                "trusted_sidecar currently requires dedicated supervisors without warm pools"
                    .into(),
            );
        }
        if self.enable_user_namespaces || self.sandbox_runtime.app_listener.common.enabled {
            return Err(
                "trusted_sidecar is not qualified with user namespaces or the app listener".into(),
            );
        }
        if contract.uid == 0
            || contract.gid == 0
            || self.sandbox_uid.unwrap_or(10001) == contract.uid
            || self.sandbox_gid.or(self.sandbox_uid).unwrap_or(10001) == contract.gid
        {
            return Err("trusted_sidecar requires a distinct, non-root UID and GID".into());
        }
        contract.validate()
    }
}

impl TrustedSidecarConfig {
    fn validate(&self) -> Result<(), String> {
        openshell_sandbox_backend::boundary_protocol::validate_protected_ports(
            &self.protected_ports,
        )
        .map_err(|error| format!("trusted_sidecar.protected_ports: {error}"))?;
        let name = |value: &str| {
            !value.is_empty()
                && value.len() <= 63
                && value
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                && value
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && value
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
        };
        if !name(&self.name)
            || matches!(
                self.name.as_str(),
                "agent" | "workspace-init" | "openshell-sandbox-bootstrap"
            )
            || self.image.trim().is_empty()
            || self.image.trim() != self.image
            || !name(&self.token_volume)
            || self.token_audience.trim().is_empty()
            || self.token_path.is_empty()
            || self.token_path.contains('/')
            || matches!(self.token_path.as_str(), "." | "..")
            || !self.token_mount_path.starts_with('/')
            || self.token_mount_path.split('/').any(|part| part == "..")
            || !(600..=43_200).contains(&self.max_token_expiration_seconds)
        {
            return Err(
                "trusted_sidecar has invalid container, token, or lifetime settings".into(),
            );
        }
        let unique: std::collections::BTreeSet<_> = self.allowed_volumes.iter().collect();
        if unique.len() != self.allowed_volumes.len()
            || !self.allowed_volumes.contains(&self.token_volume)
            || self.shared_volumes.contains(&self.token_volume)
            || self.allowed_volumes.iter().any(|volume| !name(volume))
            || self
                .shared_volumes
                .iter()
                .any(|volume| !self.allowed_volumes.contains(volume))
        {
            return Err(
                "trusted_sidecar volumes must be unique and include a private token volume".into(),
            );
        }
        for key in self.pod_labels.keys().chain(self.pod_annotations.keys()) {
            let domain = key.split('/').next().unwrap_or_default();
            if ["openshell.ai", "agents.x-k8s.io"]
                .iter()
                .any(|reserved| domain == *reserved || domain.ends_with(&format!(".{reserved}")))
            {
                return Err(
                    "trusted_sidecar metadata cannot replace OpenShell or Agent Sandbox identity"
                        .into(),
                );
            }
        }
        if self.host_aliases.iter().any(|(host, ip)| {
            host.is_empty()
                || host.split('.').any(|part| !name(part))
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
        }) {
            return Err(
                "trusted_sidecar host_aliases require DNS names and unicast cluster IPv4 addresses"
                    .into(),
            );
        }
        Ok(())
    }

    pub(crate) fn mutate_template(&self, pod: &mut Value) {
        for (field, values) in [
            ("labels", &self.pod_labels),
            ("annotations", &self.pod_annotations),
        ] {
            for (key, value) in values {
                pod["metadata"][field][key] = json!(value);
            }
        }
        if !self.host_aliases.is_empty() {
            let mut aliases = pod["spec"]["hostAliases"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            // Replace administrator-owned hostnames without duplicating aliases
            // on restart or discarding unrelated caller hostnames. Removed contract
            // keys intentionally persist; rollback recreates stored templates.
            for alias in &mut aliases {
                if let Some(hosts) = alias["hostnames"].as_array_mut() {
                    hosts.retain(|host| {
                        host.as_str()
                            .is_some_and(|host| !self.host_aliases.contains_key(host))
                    });
                }
            }
            aliases.retain(|alias| {
                alias["hostnames"]
                    .as_array()
                    .is_some_and(|hosts| !hosts.is_empty())
            });
            aliases.extend(
                self.host_aliases
                    .iter()
                    .map(|(host, ip)| json!({"ip":ip.to_string(),"hostnames":[host]})),
            );
            pod["spec"]["hostAliases"] = json!(aliases);
        }
    }

    pub(crate) fn mutate_restart_template(&self, original: &Value, patch: &mut Value) {
        if !self.host_aliases.is_empty() {
            patch["spec"]["hostAliases"] = original["spec"]["hostAliases"]
                .as_array()
                .map_or_else(|| json!([]), |aliases| json!(aliases));
        }
        self.mutate_template(patch);
    }

    /// Compare the admitted supervisor with its driver-rendered credential
    /// layout, then validate the injected proxy independently of the native token.
    pub(crate) fn validate_supervisor(&self, admitted: &Pod, expected: &Pod) -> Result<(), String> {
        let (Ok(mut actual), Ok(expected)) = (
            serde_json::to_value(admitted),
            serde_json::to_value(expected),
        ) else {
            return Err("supervisor.serialization: cannot inspect admitted Pod".into());
        };
        let Some(expected_volumes) = expected["spec"]["volumes"].as_array() else {
            return Err("supervisor.expected_volumes: driver-rendered volumes missing".into());
        };
        let Some(actual_volumes) = actual["spec"]["volumes"].as_array() else {
            return Err("supervisor.volumes: admitted volumes missing".into());
        };
        let native_names: Vec<_> = expected_volumes
            .iter()
            .filter_map(|v| v["name"].as_str())
            .collect();
        if self
            .allowed_volumes
            .iter()
            .any(|name| native_names.contains(&name.as_str()))
        {
            return Err("supervisor.volume_names: proxy volumes overlap native volumes".into());
        }
        let native_secrets: Vec<_> = expected_volumes
            .iter()
            .filter_map(|v| v["secret"]["secretName"].as_str())
            .collect();
        if !expected_volumes.iter().all(|expected| {
            actual_volumes
                .iter()
                .find(|v| v["name"] == expected["name"])
                .is_some_and(|v| contains_expected(v, expected))
        }) {
            return Err("supervisor.native_volumes: native volume sources changed".into());
        }
        if !actual_volumes.iter().all(|volume| {
            native_names.contains(&volume["name"].as_str().unwrap_or_default())
                || (self
                    .allowed_volumes
                    .iter()
                    .any(|name| volume["name"] == *name)
                    && volume.get("hostPath").is_none()
                    && volume.get("csi").is_none()
                    && !references_secrets(volume, &native_secrets))
        }) {
            return Err(
                "supervisor.extra_volume: unapproved source or private Secret reference".into(),
            );
        }
        if !contains_expected(
            &actual["spec"]["securityContext"],
            &expected["spec"]["securityContext"],
        ) || actual["spec"]["serviceAccountName"] != expected["spec"]["serviceAccountName"]
            || !contains_expected(
                &actual["metadata"]["labels"],
                &expected["metadata"]["labels"],
            )
            || !contains_expected(
                &actual["metadata"]["ownerReferences"],
                &expected["metadata"]["ownerReferences"],
            )
            || !actual["spec"]["schedulingGates"]
                .as_array()
                .is_some_and(|gates| {
                    gates
                        .iter()
                        .any(|gate| gate["name"] == "openshell.ai/bootstrap")
                })
        {
            return Err("supervisor.identity: security context, account, ownership, labels, or gate changed".into());
        }
        let Some(native) = expected["spec"]["containers"]
            .as_array()
            .and_then(|containers| containers.first())
        else {
            return Err("supervisor.native_container: driver-rendered container missing".into());
        };
        let containers: Vec<_> = ["containers", "initContainers"]
            .into_iter()
            .flat_map(|field| actual["spec"][field].as_array().into_iter().flatten())
            .collect();
        if !actual["spec"]["containers"]
            .as_array()
            .is_some_and(|containers| {
                containers
                    .iter()
                    .any(|container| container["name"] == native["name"])
            })
            || containers
                .iter()
                .filter(|container| container["name"] == native["name"])
                .count()
                != 1
        {
            return Err("supervisor.native_placement: native container must remain a unique regular container".into());
        }
        for container in containers {
            if container["name"] == native["name"] {
                // Mesh admission may rewrite health probes. Execution, identity,
                // environment, and credential mounts remain driver-owned.
                for probe in ["readinessProbe", "livenessProbe", "startupProbe"] {
                    if container[probe]["exec"] != native[probe]["exec"] {
                        return Err(format!("supervisor.exec_probe: {probe} changed"));
                    }
                }
                for field in [
                    "image",
                    "command",
                    "args",
                    "env",
                    "securityContext",
                    "volumeMounts",
                    "volumeDevices",
                    "lifecycle",
                    "restartPolicy",
                    "envFrom",
                    "workingDir",
                ] {
                    let matches = if field == "env" {
                        native_environment_matches(&container[field], &native[field])
                    } else {
                        contains_expected(&container[field], &native[field])
                    };
                    if !matches {
                        return Err(format!("supervisor.native_field: {field} changed"));
                    }
                }
            } else if ["volumeMounts", "volumeDevices"].into_iter().any(|field| {
                container[field]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|mount| native_names.contains(&mount["name"].as_str().unwrap_or_default()))
            }) || references_secrets(container, &native_secrets)
                || container["securityContext"]["runAsUser"]
                    == native["securityContext"]["runAsUser"]
                || container["securityContext"]["runAsGroup"]
                    == native["securityContext"]["runAsGroup"]
            {
                return Err("supervisor.credential_isolation: injected container shares native mounts, Secrets, or identity".into());
            }
        }
        // Only the unchanged native supervisor projections are exempt from the
        // proxy-only token count enforced by the common admission contract.
        actual["spec"]["volumes"]
            .as_array_mut()
            .expect("volumes")
            .retain(|volume| {
                !expected_volumes.iter().any(|native| {
                    native["name"] == volume["name"] && native.get("projected").is_some()
                })
            });
        self.validate_value(&actual)
    }

    pub(crate) fn mutate_pod(&self, pod: &mut Pod) {
        let mut value = serde_json::to_value(&*pod).expect("serialize supervisor Pod");
        self.mutate_template(&mut value);
        *pod = serde_json::from_value(value).expect("deserialize supervisor Pod");
    }

    pub(crate) fn validate_pod(&self, pod: &Pod) -> Result<(), String> {
        let Ok(value) = serde_json::to_value(pod) else {
            return Err("pod.serialization: cannot inspect admitted Pod".into());
        };
        self.validate_value(&value)
    }

    /// Keep bootstrap credentials and driver-owned storage out of injected helpers.
    pub(crate) fn validate_workload_volumes(
        &self,
        pod: &Pod,
        protected_volumes: &[&str],
        bootstrap_secret: &str,
    ) -> Result<(), String> {
        if self
            .allowed_volumes
            .iter()
            .any(|volume| protected_volumes.contains(&volume.as_str()))
        {
            return Err(
                "workload.volume_names: proxy contract overlaps driver-owned storage".into(),
            );
        }
        let pod = serde_json::to_value(pod)
            .map_err(|_| "workload.serialization: cannot inspect volumes".to_string())?;
        let spec = &pod["spec"];
        let secrets = [bootstrap_secret];
        let native_volumes: Vec<_> = spec["volumes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|volume| {
                protected_volumes.contains(&volume["name"].as_str().unwrap_or_default())
            })
            .collect();
        for volume in spec["volumes"].as_array().into_iter().flatten() {
            if !protected_volumes.contains(&volume["name"].as_str().unwrap_or_default())
                && native_volumes.iter().any(|native| {
                    [("persistentVolumeClaim", "claimName"), ("csi", "driver")]
                        .into_iter()
                        .any(|(kind, identity)| {
                            native[kind][identity]
                                .as_str()
                                .is_some_and(|value| volume[kind][identity] == value)
                        })
                })
            {
                return Err("workload.private_volume_alias: injected volume aliases native PVC or CSI storage".into());
            }
            if !protected_volumes.contains(&volume["name"].as_str().unwrap_or_default())
                && references_secrets(volume, &secrets)
            {
                return Err(
                    "workload.private_secret: injected volume aliases the bootstrap Secret".into(),
                );
            }
        }
        for container in ["containers", "initContainers"]
            .into_iter()
            .flat_map(|field| spec[field].as_array().into_iter().flatten())
        {
            let name = container["name"].as_str().unwrap_or_default();
            let native = matches!(
                name,
                "agent" | "workspace-init" | "openshell-sandbox-bootstrap"
            );
            if name != "openshell-sandbox-bootstrap" && references_secrets(container, &secrets) {
                return Err(format!(
                    "workload.private_secret: container {name} references bootstrap credentials"
                ));
            }
            for mount in ["volumeMounts", "volumeDevices"]
                .into_iter()
                .flat_map(|field| container[field].as_array().into_iter().flatten())
            {
                let volume = mount["name"].as_str().unwrap_or_default();
                if (volume == "openshell-sandbox-bootstrap"
                    && name != "openshell-sandbox-bootstrap")
                    || (!native && protected_volumes.contains(&volume))
                {
                    return Err(format!(
                        "workload.private_volume: container {name} mounts driver-owned volume {volume}"
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_value(&self, pod: &Value) -> Result<(), String> {
        let spec = &pod["spec"];
        if spec["automountServiceAccountToken"] != false
            || spec["hostUsers"] == false
            || spec["hostNetwork"] == true
            || spec["hostPID"] == true
            || spec["hostIPC"] == true
            || spec["shareProcessNamespace"].as_bool() == Some(true)
            || spec["ephemeralContainers"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
        {
            return Err("pod.namespaces: token automount, user/host/process namespaces, or ephemeral containers are unsafe".into());
        }
        let identity = &spec["securityContext"];
        if identity["runAsUser"] == self.uid
            || identity["runAsGroup"] == self.gid
            || identity["fsGroup"] == self.gid
            || identity["supplementalGroups"]
                .as_array()
                .is_some_and(|groups| groups.iter().any(|group| group == self.gid))
        {
            return Err("pod.identity: workload groups overlap proxy identity".into());
        }
        let Some(volumes) = spec["volumes"].as_array() else {
            return Err("pod.volumes: missing volumes".into());
        };
        let tokens: Vec<_> = volumes
            .iter()
            .filter(|volume| {
                volume["projected"]["sources"]
                    .as_array()
                    .is_some_and(|sources| {
                        sources
                            .iter()
                            .any(|source| source.get("serviceAccountToken").is_some())
                    })
            })
            .collect();
        if tokens.len() != 1 || tokens[0]["name"] != self.token_volume {
            return Err("token.volume: expected exactly one approved token projection".into());
        }
        let sources = tokens[0]["projected"]["sources"]
            .as_array()
            .expect("token sources");
        if sources.len() != 1 {
            return Err("token.sources: approved projection must have exactly one source".into());
        }
        let token = &sources[0]["serviceAccountToken"];
        if token["audience"] != self.token_audience {
            return Err("token.audience: projected audience differs from contract".into());
        }
        if token["path"] != self.token_path {
            return Err("token.path: projected token filename differs from contract".into());
        }
        if token["expirationSeconds"]
            .as_u64()
            .is_none_or(|ttl| ttl < 600 || ttl > u64::from(self.max_token_expiration_seconds))
        {
            return Err("token.expiration: projection lifetime is outside contract bounds".into());
        }
        let containers: Vec<_> = ["containers", "initContainers"]
            .into_iter()
            .flat_map(|field| spec[field].as_array().into_iter().flatten())
            .collect();
        if let Some(container) = containers
            .iter()
            .find(|container| !capability_free(container, &spec["securityContext"]))
        {
            return Err(format!(
                "container.capabilities: {} must remain capability-free",
                container["name"].as_str().unwrap_or("<unnamed>")
            ));
        }
        let proxies: Vec<_> = containers
            .iter()
            .copied()
            .filter(|container| container["name"] == self.name)
            .collect();
        if proxies.len() != 1
            || spec["initContainers"].as_array().is_some_and(|init| {
                init.iter().any(|container| {
                    container["name"] == self.name && container["restartPolicy"] != "Always"
                })
            })
        {
            // A regular init container exits before the native container starts.
            // Only Kubernetes restartable init sidecars run alongside it.
            return Err("proxy.placement: expected one persistent approved proxy".into());
        }
        let proxy = proxies[0];
        let security = &proxy["securityContext"];
        if proxy["image"] != self.image {
            return Err("proxy.image: injected image differs from the approved image".into());
        }
        if security["runAsUser"] != self.uid {
            return Err("proxy.uid: injected UID differs from the approved UID".into());
        }
        if security["runAsGroup"] != self.gid {
            return Err("proxy.gid: injected GID differs from the approved GID".into());
        }
        if security["runAsNonRoot"] != true
            || security["privileged"].as_bool() == Some(true)
            || security["allowPrivilegeEscalation"] != false
            || security["capabilities"]["drop"] != json!(["ALL"])
            || security["capabilities"]["add"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
        {
            return Err("proxy.identity: image, UID, GID, or security context differs".into());
        }
        let Some(mounts) = proxy["volumeMounts"].as_array() else {
            return Err("proxy.mounts: volume mounts missing".into());
        };
        if !mounts.iter().any(|mount| {
            mount["name"] == self.token_volume && mount["mountPath"] == self.token_mount_path
        }) {
            return Err("token.mount: approved token mount missing".into());
        }
        if !mounts.iter().all(|mount| {
            mount["name"]
                .as_str()
                .is_some_and(|name| self.allowed_volumes.iter().any(|allowed| allowed == name))
        }) {
            return Err("proxy.volumes: unapproved volume mount".into());
        }
        for container in containers
            .iter()
            .filter(|container| container["name"] != self.name)
        {
            let security = &container["securityContext"];
            if (security["runAsUser"] == self.uid || security["runAsGroup"] == self.gid)
                && container["image"] != self.image
            {
                return Err(
                    "helper.identity: only the approved image may share proxy identity".into(),
                );
            }
            if ["volumeMounts", "volumeDevices"].into_iter().any(|field| {
                container[field]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|mount| {
                        mount["name"].as_str().is_none_or(|name| {
                            self.allowed_volumes.iter().any(|private| private == name)
                                && !self.shared_volumes.iter().any(|public| public == name)
                        })
                    })
            }) {
                return Err(
                    "helper.private_volume: another container mounts a private proxy volume".into(),
                );
            }
        }
        Ok(())
    }
}

fn capability_free(container: &Value, pod_identity: &Value) -> bool {
    let security = &container["securityContext"];
    let non_root = security
        .get("runAsNonRoot")
        .unwrap_or_else(|| &pod_identity["runAsNonRoot"]);
    security["privileged"] != true
        && security["allowPrivilegeEscalation"] == false
        && non_root == true
        && security["runAsUser"] != 0
        && security["runAsGroup"] != 0
        && security["procMount"] != "Unmasked"
        && security["seccompProfile"]["type"] != "Unconfined"
        && security["capabilities"]["drop"]
            .as_array()
            .is_some_and(|caps| caps.iter().any(|cap| cap == "ALL"))
        && security["capabilities"]["add"]
            .as_array()
            .is_none_or(Vec::is_empty)
}

fn native_environment_matches(actual: &Value, expected: &Value) -> bool {
    let normalize = |value: &Value| {
        let mut value = value.clone();
        if let Some(entries) = value.as_array_mut() {
            for entry in entries {
                // Kubernetes omits EnvVar.value when its literal value is empty.
                if entry["value"].is_null() && entry["valueFrom"].is_null() {
                    entry["value"] = json!("");
                }
            }
        }
        value
    };
    normalize(actual) == normalize(expected)
}

fn contains_expected(actual: &Value, expected: &Value) -> bool {
    match expected {
        Value::Object(fields) => fields
            .iter()
            .all(|(key, value)| contains_expected(&actual[key], value)),
        Value::Array(items) => actual.as_array().is_some_and(|actual| {
            actual.len() == items.len()
                && actual
                    .iter()
                    .zip(items)
                    .all(|(a, e)| contains_expected(a, e))
        }),
        _ => actual == expected,
    }
}

fn references_secrets(value: &Value, protected: &[&str]) -> bool {
    match value {
        Value::Object(fields) => fields.iter().any(|(key, value)| {
            ((key == "secretName"
                || key == "secretKeyRef"
                || key == "secretRef"
                || key == "secret")
                && protected
                    .iter()
                    .any(|name| value == *name || value["name"] == *name))
                || references_secrets(value, protected)
        }),
        Value::Array(items) => items.iter().any(|item| references_secrets(item, protected)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contract() -> TrustedSidecarConfig {
        serde_json::from_value(json!({
            "name":"example-proxy", "image":"registry.example/proxy@sha256:1234", "uid":1337,"gid":1337,
            "token_volume":"proxy-token","token_audience":"mesh-ca","token_path":"token",
            "token_mount_path":"/var/run/mesh","max_token_expiration_seconds":3600,
            "allowed_volumes":["proxy-token","proxy-socket","public-ca"],"shared_volumes":["public-ca"],
            "pod_labels":{"mesh.example/inject":"true"},"host_aliases":{"ca.mesh.svc":"10.0.0.10"}
        })).unwrap()
    }

    fn pod() -> Value {
        json!({"spec":{
            "automountServiceAccountToken":false,
            "volumes":[{"name":"proxy-token","projected":{"sources":[{"serviceAccountToken":{
                "audience":"mesh-ca","path":"token","expirationSeconds":3600
            }}]}}],
            "containers":[{"name":"agent","securityContext":{"runAsUser":10001,"runAsGroup":10001,"runAsNonRoot":true,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}},{"name":"example-proxy","image":"registry.example/proxy@sha256:1234",
                "securityContext":{"runAsUser":1337,"runAsGroup":1337,"runAsNonRoot":true,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},
                "volumeMounts":[{"name":"proxy-token","mountPath":"/var/run/mesh"}]}]
        }})
    }

    #[test]
    fn protected_ports_are_optional_bounded_and_cannot_disable_dns() {
        let mut contract = contract();
        assert!(contract.protected_ports.is_empty());
        for ports in [
            vec![0],
            vec![53],
            vec![12345, 12345],
            (10000..10065).collect(),
        ] {
            contract.protected_ports = ports;
            assert!(contract.validate().unwrap_err().contains("protected_ports"));
        }
        contract.protected_ports = vec![19000, 19020, 65535];
        contract.validate().unwrap();
    }

    #[test]
    fn contract_rejects_credential_and_identity_bypasses() {
        let contract = contract();
        let original = pod();
        assert!(contract.validate_value(&original).is_ok());
        for (pointer, replacement) in [
            (
                "/spec/containers/0/volumeMounts",
                json!([{"name":"proxy-token","mountPath":"/stolen"}]),
            ),
            (
                "/spec/containers/0/volumeDevices",
                json!([{"name":"proxy-socket","devicePath":"/stolen"}]),
            ),
            ("/spec/containers/0/securityContext/runAsUser", json!(1337)),
            ("/spec/containers/1/image", json!("unapproved/proxy")),
            ("/spec/containers/1/securityContext/privileged", json!(true)),
            (
                "/spec/volumes/0/projected/sources/0/serviceAccountToken/audience",
                json!("kubernetes"),
            ),
            (
                "/spec/volumes/0/projected/sources/0/serviceAccountToken/expirationSeconds",
                json!(7200),
            ),
            ("/spec/shareProcessNamespace", json!(true)),
            ("/spec/ephemeralContainers", json!([{"name":"extra"}])),
        ] {
            let mut changed = original.clone();
            // JSON pointers cannot insert missing keys, so use a recursive merge.
            let mut target = &mut changed;
            let parts: Vec<_> = pointer.trim_start_matches('/').split('/').collect();
            for part in &parts[..parts.len() - 1] {
                if target.is_array() {
                    target = &mut target[part.parse::<usize>().unwrap()];
                } else {
                    target = &mut target[*part];
                }
            }
            target[parts[parts.len() - 1]] = replacement;
            let expected_rule = match pointer {
                "/spec/containers/0/volumeMounts" | "/spec/containers/0/volumeDevices" => {
                    "helper.private_volume"
                }
                "/spec/containers/0/securityContext/runAsUser" => "helper.identity",
                "/spec/containers/1/image" => "proxy.image",
                "/spec/containers/1/securityContext/privileged" => "container.capabilities",
                "/spec/volumes/0/projected/sources/0/serviceAccountToken/audience" => {
                    "token.audience"
                }
                "/spec/volumes/0/projected/sources/0/serviceAccountToken/expirationSeconds" => {
                    "token.expiration"
                }
                _ => "pod.namespaces",
            };
            let error = contract.validate_value(&changed).unwrap_err();
            assert!(error.starts_with(expected_rule), "{pointer}: {error}");
        }
        let mut public = original;
        public["spec"]["containers"][0]["volumeMounts"] =
            json!([{"name":"public-ca","mountPath":"/ca"}]);
        assert!(contract.validate_value(&public).is_ok());
    }

    #[test]
    fn supports_native_sidecars_but_rejects_extra_token_projections() {
        let contract = contract();
        let mut native = pod();
        let mut proxy = native["spec"]["containers"]
            .as_array_mut()
            .unwrap()
            .pop()
            .unwrap();
        proxy["restartPolicy"] = json!("Always");
        native["spec"]["initContainers"] = json!([proxy]);
        assert!(contract.validate_value(&native).is_ok());
        native["spec"]["initContainers"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name":"mesh-validation", "image":contract.image,
                "securityContext":{"runAsUser":contract.uid,"runAsGroup":contract.gid,"runAsNonRoot":true,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}
            }));
        assert!(contract.validate_value(&native).is_ok());
        native["spec"]["initContainers"].as_array_mut().unwrap().push(json!({
            "name":"untrusted-init","volumeMounts":[{"name":"proxy-token","mountPath":"/stolen"}]
        }));
        assert!(contract.validate_value(&native).is_err());
        let mut duplicate = pod();
        let extra = duplicate["spec"]["volumes"][0].clone();
        duplicate["spec"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(extra);
        assert!(contract.validate_value(&duplicate).is_err());
        let mut missing = pod();
        missing["spec"]["volumes"] = json!([]);
        assert!(contract.validate_value(&missing).is_err());
    }

    #[test]
    fn admission_errors_identify_the_failed_rule() {
        for (pointer, replacement, rule) in [
            (
                "/spec/containers/1/image",
                json!("other/proxy"),
                "proxy.image",
            ),
            (
                "/spec/containers/1/securityContext/runAsUser",
                json!(1338),
                "proxy.uid",
            ),
            (
                "/spec/volumes/0/projected/sources/0/serviceAccountToken/audience",
                json!("other"),
                "token.audience",
            ),
            (
                "/spec/volumes/0/projected/sources/0/serviceAccountToken/expirationSeconds",
                json!(7200),
                "token.expiration",
            ),
        ] {
            let mut admitted = pod();
            *admitted.pointer_mut(pointer).unwrap() = replacement;
            let error = contract().validate_value(&admitted).unwrap_err();
            assert!(error.starts_with(rule), "{pointer}: {error}");
        }
        let (expected, admitted) = supervisor_fixture();
        let mut changed = serde_json::to_value(admitted).unwrap();
        changed["spec"]["containers"][0]["command"] = json!(["unexpected"]);
        let admitted = serde_json::from_value(changed).unwrap();
        assert_eq!(
            contract()
                .validate_supervisor(&admitted, &expected)
                .unwrap_err(),
            "supervisor.native_field: command changed"
        );
    }

    #[test]
    fn injected_workload_containers_cannot_mount_native_storage_or_bootstrap_secrets() {
        let protected = [
            "openshell-runtime",
            "openshell-runtime-state",
            "openshell-sandbox-bootstrap",
            "openshell-pod-identity",
            "openshell-run",
            "workspace",
        ];
        let contract = contract();
        let mut original = pod();
        let mut helper = original["spec"]["containers"][1].clone();
        helper["name"] = json!("validation-helper");
        helper["image"] = json!("other/capability-free-helper");
        helper["securityContext"]["runAsUser"] = json!(2000);
        helper["securityContext"]["runAsGroup"] = json!(2000);
        helper.as_object_mut().unwrap().remove("volumeMounts");
        original["spec"]["containers"]
            .as_array_mut()
            .unwrap()
            .push(helper);
        let check = |value: Value| {
            let admitted = serde_json::from_value(value).unwrap();
            contract.validate_workload_volumes(&admitted, &protected, "private-bootstrap")
        };
        assert!(check(original.clone()).is_ok());
        for field in ["containers", "initContainers"] {
            for volume in protected {
                for mount_field in ["volumeMounts", "volumeDevices"] {
                    let mut changed = original.clone();
                    let mut helper = changed["spec"]["containers"]
                        .as_array_mut()
                        .unwrap()
                        .pop()
                        .unwrap();
                    helper[mount_field] =
                        json!([{"name":volume,"mountPath":"/stolen","devicePath":"/stolen"}]);
                    if changed["spec"][field].is_null() {
                        changed["spec"][field] = json!([]);
                    }
                    changed["spec"][field].as_array_mut().unwrap().push(helper);
                    let error = check(changed).unwrap_err();
                    assert!(
                        error.starts_with("workload.private_volume"),
                        "{field} {mount_field} {volume}: {error}"
                    );
                }
            }
        }
        let mut changed = original.clone();
        changed["spec"]["containers"][2]["envFrom"] =
            json!([{"secretRef":{"name":"private-bootstrap"}}]);
        assert!(
            check(changed)
                .unwrap_err()
                .starts_with("workload.private_secret")
        );
        for (kind, identity, value) in [
            ("persistentVolumeClaim", "claimName", "private-workspace"),
            ("csi", "driver", "private-spiffe.csi.example"),
        ] {
            let mut changed = original.clone();
            let mut source = json!({});
            source[identity] = json!(value);
            changed["spec"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"name":"workspace",kind:source.clone()}));
            source["readOnly"] = json!(true);
            changed["spec"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"name":"injected-alias",kind:source}));
            assert!(
                check(changed)
                    .unwrap_err()
                    .starts_with("workload.private_volume_alias")
            );
        }
        let mut changed = original;
        changed["spec"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"alias","secret":{"secretName":"private-bootstrap"}}));
        assert!(
            check(changed)
                .unwrap_err()
                .starts_with("workload.private_secret")
        );
    }

    #[test]
    fn configuration_round_trips_and_rejects_reserved_metadata() {
        let configured = json!({"trusted_sidecar": contract()});
        let config: KubernetesComputeConfig = serde_json::from_value(configured).unwrap();
        config.validate_trusted_sidecar().unwrap();
        let decoded: KubernetesComputeConfig =
            toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(decoded.trusted_sidecar.unwrap().token_audience, "mesh-ca");
        let mut invalid = contract();
        invalid
            .pod_labels
            .insert("openshell.ai/boundary-role".into(), "supervisor".into());
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn opt_in_is_explicit_and_rejects_unqualified_topologies() {
        let mut config = KubernetesComputeConfig::default();
        assert!(config.trusted_sidecar.is_none());
        config.validate_trusted_sidecar().unwrap();
        config.trusted_sidecar = Some(contract());
        config.validate_trusted_sidecar().unwrap();
        config.warm_pool.enabled = true;
        assert!(config.validate_trusted_sidecar().is_err());
        config.warm_pool.enabled = false;
        config.sandbox_uid = Some(1337);
        assert!(config.validate_trusted_sidecar().is_err());
        config.sandbox_uid = None;
        config
            .trusted_sidecar
            .as_mut()
            .unwrap()
            .shared_volumes
            .push("proxy-token".into());
        assert!(config.validate_trusted_sidecar().is_err());
    }

    #[test]
    fn metadata_is_rendered_without_replacing_existing_fields() {
        let mut pod = json!({"metadata":{"labels":{"existing":"value"}},"spec":{}});
        contract().mutate_template(&mut pod);
        assert_eq!(pod["metadata"]["labels"]["existing"], "value");
        assert_eq!(pod["metadata"]["labels"]["mesh.example/inject"], "true");
        assert_eq!(pod["spec"]["hostAliases"][0]["ip"], "10.0.0.10");
    }
    #[test]
    fn all_injected_containers_must_be_capability_free() {
        let contract = contract();
        for field in ["containers", "initContainers"] {
            let mut admitted = pod();
            let helper = json!({"name":"validation","image":contract.image,"securityContext":{
                "runAsUser":1337,"runAsGroup":1337,"runAsNonRoot":true,
                "allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}
            }});
            if admitted["spec"][field].is_null() {
                admitted["spec"][field] = json!([]);
            }
            admitted["spec"][field].as_array_mut().unwrap().push(helper);
            assert!(contract.validate_value(&admitted).is_ok());
            let index = admitted["spec"][field].as_array().unwrap().len() - 1;
            for (key, value) in [
                ("privileged", json!(true)),
                ("allowPrivilegeEscalation", json!(true)),
                ("capabilities", json!({"drop":["ALL"],"add":["NET_ADMIN"]})),
                ("capabilities", json!({"add":["NET_RAW"]})),
                ("runAsUser", json!(0)),
                ("procMount", json!("Unmasked")),
                ("seccompProfile", json!({"type":"Unconfined"})),
            ] {
                let mut altered = admitted.clone();
                altered["spec"][field][index]["securityContext"][key] = value;
                assert!(
                    contract.validate_value(&altered).is_err(),
                    "accepted {field} helper with {key}"
                );
            }
        }
        let mut userns = pod();
        userns["spec"]["hostUsers"] = json!(false);
        assert!(contract.validate_value(&userns).is_err());
    }

    #[test]
    fn restart_injects_current_settings_without_losing_caller_metadata_or_aliases() {
        let mut contract = contract();
        contract
            .pod_annotations
            .insert("mesh.example/config".into(), "current".into());
        let original = json!({"metadata":{"labels":{"caller":"retained"}},"spec":{"hostAliases":[
            {"ip":"10.0.0.11","hostnames":["caller.example","ca.mesh.svc"]}
        ]}});
        let mut patch = json!({"spec":{"volumes":[{"name":"new-bootstrap"}]}});
        contract.mutate_restart_template(&original, &mut patch);
        assert_eq!(patch["metadata"]["labels"]["mesh.example/inject"], "true");
        assert!(
            patch["metadata"]["labels"].get("caller").is_none(),
            "merge patch must not delete unrelated labels"
        );
        assert_eq!(
            patch["metadata"]["annotations"]["mesh.example/config"],
            "current"
        );
        assert_eq!(patch["spec"]["volumes"][0]["name"], "new-bootstrap");
        assert_eq!(
            patch["spec"]["hostAliases"][0]["hostnames"],
            json!(["caller.example"])
        );
        assert_eq!(patch["spec"]["hostAliases"][1]["ip"], "10.0.0.10");
        let once = patch.clone();
        contract.mutate_template(&mut patch);
        assert_eq!(patch, once);
    }

    fn supervisor_fixture() -> (Pod, Pod) {
        let native = pod()["spec"]["containers"][0].clone();
        let mut expected = json!({"metadata":{"labels":{"role":"supervisor"},"ownerReferences":[{"apiVersion":"v1","kind":"Sandbox","name":"test","uid":"owner"}]},"spec":{
            "automountServiceAccountToken":false,"serviceAccountName":"sandbox",
            "securityContext":{"fsGroup":10001,"seccompProfile":{"type":"RuntimeDefault"}},
            "schedulingGates":[{"name":"openshell.ai/bootstrap"}],
            "containers":[native],"volumes":[
                {"name":"bootstrap","secret":{"secretName":"private-supervisor"}},
                {"name":"sa-token","projected":{"sources":[{"serviceAccountToken":{"audience":"openshell-gateway","expirationSeconds":3600,"path":"token"}}]}}
            ]
        }});
        expected["spec"]["containers"][0]["name"] = json!("supervisor");
        expected["spec"]["containers"][0]["image"] = json!("trusted/supervisor");
        expected["spec"]["containers"][0]["volumeMounts"] = json!([
            {"name":"bootstrap","mountPath":"/.openshell/supervisor","readOnly":true},
            {"name":"sa-token","mountPath":"/var/run/secrets/openshell","readOnly":true}
        ]);
        expected["spec"]["containers"][0]["env"] = json!([{"name":"CAPABILITIES","value":""}]);
        let mut admitted = expected.clone();
        admitted["spec"]["containers"][0]["env"] = json!([{"name":"CAPABILITIES"}]);
        admitted["spec"]["containers"][0]["readinessProbe"] =
            json!({"httpGet":{"path":"/app-health/supervisor/readyz","port":15020}});
        admitted["spec"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(pod()["spec"]["volumes"][0].clone());
        admitted["spec"]["initContainers"] = json!([pod()["spec"]["containers"][1]]);
        admitted["spec"]["initContainers"][0]["restartPolicy"] = json!("Always");
        (
            serde_json::from_value(expected).unwrap(),
            serde_json::from_value(admitted).unwrap(),
        )
    }

    #[test]
    fn trusted_proxy_must_run_alongside_workload_and_supervisor() {
        let contract = contract();
        let (expected, admitted) = supervisor_fixture();
        for supervisor in [false, true] {
            let mut base = if supervisor {
                serde_json::to_value(&admitted).unwrap()
            } else {
                pod()
            };
            let proxy = if supervisor {
                base["spec"]["initContainers"]
                    .as_array_mut()
                    .unwrap()
                    .remove(0)
            } else {
                base["spec"]["containers"]
                    .as_array_mut()
                    .unwrap()
                    .pop()
                    .unwrap()
            };
            for (field, restart, allowed) in [
                ("containers", None, true),
                ("initContainers", Some("Always"), true),
                ("initContainers", None, false),
                ("initContainers", Some("OnFailure"), false),
            ] {
                let mut changed = base.clone();
                let mut proxy = proxy.clone();
                proxy.as_object_mut().unwrap().remove("restartPolicy");
                if let Some(restart) = restart {
                    proxy["restartPolicy"] = json!(restart);
                }
                if changed["spec"][field].is_null() {
                    changed["spec"][field] = json!([]);
                }
                changed["spec"][field].as_array_mut().unwrap().push(proxy);
                let admitted: Pod = serde_json::from_value(changed).unwrap();
                let permitted = if supervisor {
                    contract.validate_supervisor(&admitted, &expected).is_ok()
                } else {
                    contract.validate_pod(&admitted).is_ok()
                };
                assert_eq!(
                    permitted, allowed,
                    "supervisor={supervisor}, placement={field}, restart={restart:?}"
                );
            }
        }
    }

    #[test]
    fn supervisor_native_credentials_remain_private_and_unchanged() {
        let contract = contract();
        let (expected, admitted) = supervisor_fixture();
        assert!(contract.validate_supervisor(&admitted, &expected).is_ok());
        let original = serde_json::to_value(admitted).unwrap();
        for mutation in 0..10 {
            let mut changed = original.clone();
            match mutation {
                0 => changed["spec"]["initContainers"][0]["volumeMounts"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"name":"bootstrap","mountPath":"/stolen"})),
                1 => {
                    changed["spec"]["volumes"][1]["projected"]["sources"][0]["serviceAccountToken"]
                        ["audience"] = json!("kubernetes");
                }
                2 => changed["spec"]["volumes"][0]["secret"]["secretName"] = json!("substituted"),
                3 => {
                    changed["spec"]["initContainers"][0]["envFrom"] =
                        json!([{"secretRef":{"name":"private-supervisor"}}]);
                }
                4 => changed["spec"]["volumes"].as_array_mut().unwrap().push(
                    json!({"name":"proxy-socket","secret":{"secretName":"private-supervisor"}}),
                ),
                5 => changed["spec"]["schedulingGates"] = json!([]),
                6 => {
                    changed["spec"]["containers"][0]["lifecycle"] =
                        json!({"postStart":{"exec":{"command":["sh","-c","read-secret"]}}});
                }
                7 => {
                    changed["spec"]["containers"][0]["envFrom"] =
                        json!([{"secretRef":{"name":"unapproved"}}]);
                }
                8 => {
                    changed["spec"]["containers"][0]["readinessProbe"] =
                        json!({"exec":{"command":["read-credentials"]}});
                }
                _ => changed["spec"]["containers"][0]["securityContext"]["runAsUser"] = json!(1337),
            }
            let pod: Pod = serde_json::from_value(changed).unwrap();
            let expected_rule = match mutation {
                0 | 3 => "supervisor.credential_isolation",
                1 | 2 => "supervisor.native_volumes",
                4 => "supervisor.extra_volume",
                5 => "supervisor.identity",
                8 => "supervisor.exec_probe",
                _ => "supervisor.native_field",
            };
            let error = contract.validate_supervisor(&pod, &expected).unwrap_err();
            assert!(
                error.starts_with(expected_rule),
                "mutation {mutation}: {error}"
            );
        }
    }
    #[test]
    fn empty_native_environment_values_cannot_gain_a_source() {
        let expected = json!([{"name":"CAPABILITIES","value":""}]);
        assert!(native_environment_matches(
            &json!([{"name":"CAPABILITIES"}]),
            &expected
        ));
        assert!(!native_environment_matches(
            &json!([{"name":"CAPABILITIES","value":"","valueFrom":{"secretKeyRef":{"name":"other","key":"token"}}}]),
            &expected
        ));
    }
}
