// SPDX-License-Identifier: Apache-2.0

//! Kubernetes access for driver suites.
//!
//! A Kubernetes environment publishes how tests reach its cluster:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_KUBECONFIG` | A kubeconfig file whose current context is the cluster the gateway runs in |
//! | `OPENSHELL_TEST_KUBE_NAMESPACE` | The namespace of the gateway's Helm release, where it creates sandboxes |
//! | `OPENSHELL_TEST_KUBE_RELEASE` | The gateway's Helm release name |
//! | `OPENSHELL_TEST_KUBE_CHART` | The Helm chart the release was installed from, for tests that upgrade it |
//!
//! Under `openshell-test-runner`, the tmachine `k3s` and `k3s-ha` installers
//! publish them (`tests/tmachine/ansible/playbooks/openshell-k3s.yaml`). The
//! client is built only from these variables; it never reads `KUBECONFIG` or
//! `~/.kube/config`, so a test can't reach a cluster the environment didn't
//! name. A missing variable fails the test; it never skips it.
//!
//! Only cluster access lives here. A variable that only some installers
//! publish, such as the OpenBao or image-pull Secret fixture, belongs to the
//! suite that needs it and is documented there.

use std::collections::BTreeMap;
use std::fmt;

use k8s_openapi::api::core::v1::{Namespace, Pod};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{ApiResource, DeleteParams, DynamicObject, ListParams, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::{Api, Client, Config};
use testkit::{Error, Result};

mod steps;
mod workload;

pub use steps::Steps;
pub use workload::{
    GATEWAY_CONTAINER, GatewayWorkload, ROLLOUT_TIMEOUT, WorkloadKind, wait_until_serving,
};

pub use k8s_openapi;
pub use kube;

pub const KUBECONFIG_ENV: &str = "OPENSHELL_TEST_KUBECONFIG";
pub const NAMESPACE_ENV: &str = "OPENSHELL_TEST_KUBE_NAMESPACE";
pub const RELEASE_ENV: &str = "OPENSHELL_TEST_KUBE_RELEASE";
pub const CHART_ENV: &str = "OPENSHELL_TEST_KUBE_CHART";

/// The Agent Sandbox API group the Kubernetes driver stores sandboxes in.
pub const SANDBOX_GROUP: &str = "agents.x-k8s.io";
/// The label the driver puts on each sandbox's objects with its name.
pub const SANDBOX_NAME_LABEL: &str = "openshell.ai/sandbox-name";
/// The label the driver puts on each sandbox's objects with its ID.
pub const SANDBOX_ID_LABEL: &str = "openshell.ai/sandbox-id";

/// Add context to a Kubernetes client result.
pub trait KubeResultExt<T> {
    fn kube_context(self, context: impl fmt::Display) -> Result<T>;
}

impl<T> KubeResultExt<T> for kube::Result<T> {
    fn kube_context(self, context: impl fmt::Display) -> Result<T> {
        self.map_err(|error| Error::from_error(&error).context(context))
    }
}

/// Delete `name` through `api`, succeeding if it is already gone.
pub async fn delete_ignoring_missing<K>(api: &Api<K>, name: &str) -> Result
where
    K: Clone + serde::de::DeserializeOwned + fmt::Debug,
{
    match api.delete(name, &DeleteParams::default()).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(status)) if status.code == 404 => Ok(()),
        Err(error) => Err(error).kube_context(format!("delete {name}")),
    }
}

/// The cluster the gateway runs in, and the release's namespace.
#[derive(Clone)]
pub struct Cluster {
    client: Client,
    namespace: String,
    release: String,
    /// The Agent Sandbox `Sandbox` resource at the version the cluster
    /// prefers, so tests follow the installed Agent Sandbox release.
    sandbox_resource: ApiResource,
}

impl Cluster {
    /// Connect to the cluster the environment publishes.
    pub async fn from_env() -> Result<Self> {
        let path = testkit::required_env(KUBECONFIG_ENV, "a kubeconfig for the gateway's cluster")?;
        let namespace =
            testkit::required_env(NAMESPACE_ENV, "the namespace of the gateway's Helm release")?;
        let release = testkit::required_env(RELEASE_ENV, "the gateway's Helm release name")?;
        let kubeconfig = Kubeconfig::read_from(&path).map_err(|error| {
            Error::from_error(&error).context(format!("read {KUBECONFIG_ENV} {path}"))
        })?;
        let config = Config::from_custom_kubeconfig(kubeconfig, &KubeConfigOptions::default())
            .await
            .map_err(|error| {
                Error::from_error(&error).context(format!("load {KUBECONFIG_ENV} {path}"))
            })?;
        openshell_crypto::tls::ensure_default_provider();
        let client = Client::try_from(config).kube_context("build the Kubernetes client")?;
        let group = kube::discovery::group(&client, SANDBOX_GROUP)
            .await
            .kube_context(format!("discover API group {SANDBOX_GROUP}"))?;
        let (sandbox_resource, _) = group.recommended_kind("Sandbox").ok_or_else(|| {
            Error::msg(format!("API group {SANDBOX_GROUP} serves no Sandbox kind"))
        })?;
        Ok(Self {
            client,
            namespace,
            release,
            sandbox_resource,
        })
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn release(&self) -> &str {
        &self.release
    }

    /// An API for namespaced objects in the release's namespace.
    pub fn api<K>(&self) -> Api<K>
    where
        K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope>,
        <K as kube::Resource>::DynamicType: Default,
    {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    /// An API for namespaced objects in another namespace.
    pub fn api_in<K>(&self, namespace: &str) -> Api<K>
    where
        K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope>,
        <K as kube::Resource>::DynamicType: Default,
    {
        Api::namespaced(self.client.clone(), namespace)
    }

    /// Object `name` in `namespace`, failing if it doesn't exist.
    pub async fn get_in<K>(&self, namespace: &str, name: &str) -> Result<K>
    where
        K: kube::Resource<Scope = k8s_openapi::NamespaceResourceScope>
            + Clone
            + serde::de::DeserializeOwned
            + fmt::Debug,
        <K as kube::Resource>::DynamicType: Default,
    {
        let kind = K::kind(&K::DynamicType::default()).into_owned();
        self.api_in::<K>(namespace)
            .get_opt(name)
            .await
            .kube_context(format!("get {kind} {name} in {namespace}"))?
            .ok_or_else(|| Error::msg(format!("{kind} {name} does not exist in {namespace}")))
    }

    /// An API for cluster-scoped objects.
    pub fn cluster_api<K>(&self) -> Api<K>
    where
        K: kube::Resource<Scope = k8s_openapi::ClusterResourceScope>,
        <K as kube::Resource>::DynamicType: Default,
    {
        Api::all(self.client.clone())
    }

    /// The gateway's ServiceAccount, as Kubernetes authorizes it. The chart
    /// names it after the release.
    pub fn gateway_service_account(&self) -> String {
        format!("system:serviceaccount:{}:{}", self.namespace, self.release)
    }

    /// Whether the gateway's ServiceAccount may `verb` `resource`, a plural
    /// resource name such as `secrets`, in `namespace`, as `kubectl auth
    /// can-i --as` answers it. With `name`, the question is about that one
    /// object.
    pub async fn gateway_can(
        &self,
        verb: &str,
        resource: &str,
        name: Option<&str>,
        namespace: &str,
    ) -> Result<bool> {
        use k8s_openapi::api::authorization::v1::{
            ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec,
        };
        let target = match name {
            Some(name) => format!("{resource}/{name}"),
            None => resource.to_string(),
        };
        let user = self.gateway_service_account();
        let review = SubjectAccessReview {
            spec: SubjectAccessReviewSpec {
                user: Some(user.clone()),
                groups: Some(vec![
                    "system:serviceaccounts".to_string(),
                    format!("system:serviceaccounts:{}", self.namespace),
                    "system:authenticated".to_string(),
                ]),
                resource_attributes: Some(ResourceAttributes {
                    namespace: Some(namespace.to_string()),
                    verb: Some(verb.to_string()),
                    resource: Some(resource.to_string()),
                    name: name.map(str::to_string),
                    ..ResourceAttributes::default()
                }),
                ..SubjectAccessReviewSpec::default()
            },
            ..SubjectAccessReview::default()
        };
        let review = Api::<SubjectAccessReview>::all(self.client.clone())
            .create(&PostParams::default(), &review)
            .await
            .kube_context(format!(
                "review whether {user} can {verb} {target} in {namespace}"
            ))?;
        Ok(review.status.is_some_and(|status| status.allowed))
    }

    /// The namespace `name`, if it exists.
    pub async fn get_namespace(&self, name: &str) -> Result<Option<Namespace>> {
        self.cluster_api::<Namespace>()
            .get_opt(name)
            .await
            .kube_context(format!("get namespace {name}"))
    }

    /// Create namespace `name` with `labels`, and delete it when the test
    /// ends. The delete is registered first, so it also covers a create the
    /// API server applied but reported as failed.
    pub async fn create_namespace(
        &self,
        cx: &testkit::Context,
        name: &str,
        labels: &[(&str, &str)],
    ) -> Result<Namespace> {
        self.delete_namespace_on_cleanup(cx, name);
        let namespace = Namespace {
            metadata: ObjectMeta {
                name: Some(name.to_string()),
                labels: Some(
                    labels
                        .iter()
                        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                        .collect(),
                ),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        self.cluster_api::<Namespace>()
            .create(&PostParams::default(), &namespace)
            .await
            .kube_context(format!("create namespace {name}"))
    }

    /// Delete namespace `name`, if it exists, when the test ends, without
    /// waiting for it to go.
    pub fn delete_namespace_on_cleanup(&self, cx: &testkit::Context, name: &str) {
        let api = self.cluster_api::<Namespace>();
        let owned = name.to_string();
        cx.on_cleanup(format!("delete namespace {name}"), async move || {
            delete_ignoring_missing(&api, &owned).await
        });
    }

    /// Replace the labels of namespace `name` with what `update` leaves of
    /// them.
    pub async fn update_namespace_labels(
        &self,
        name: &str,
        update: impl FnOnce(&mut BTreeMap<String, String>),
    ) -> Result<Namespace> {
        let api = self.cluster_api::<Namespace>();
        let mut namespace = api
            .get(name)
            .await
            .kube_context(format!("get namespace {name}"))?;
        update(namespace.metadata.labels.get_or_insert_default());
        api.replace(name, &PostParams::default(), &namespace)
            .await
            .kube_context(format!("replace namespace {name}"))
    }

    /// The names of the Agent Sandbox `Sandbox` objects in `namespace`.
    pub async fn sandbox_object_names_in(&self, namespace: &str) -> Result<Vec<String>> {
        let list = self
            .sandbox_api_in(namespace)
            .list(&ListParams::default())
            .await
            .kube_context(format!("list Sandbox objects in {namespace}"))?;
        Ok(list
            .items
            .into_iter()
            .filter_map(|object| object.metadata.name)
            .collect())
    }

    /// The API for Agent Sandbox `Sandbox` objects in `namespace`.
    pub fn sandbox_api_in(&self, namespace: &str) -> Api<DynamicObject> {
        Api::namespaced_with(self.client.clone(), namespace, &self.sandbox_resource)
    }

    /// The one Agent Sandbox `Sandbox` object the driver keeps for the
    /// sandbox named `name` in the release's namespace.
    pub async fn sandbox_object(&self, name: &str) -> Result<DynamicObject> {
        self.sandbox_object_in(&self.namespace, name).await
    }

    /// The one Agent Sandbox `Sandbox` object the driver keeps for the
    /// sandbox named `name` in `namespace`.
    pub async fn sandbox_object_in(&self, namespace: &str, name: &str) -> Result<DynamicObject> {
        let list = self
            .sandbox_api_in(namespace)
            .list(&ListParams::default().labels(&format!("{SANDBOX_NAME_LABEL}={name}")))
            .await
            .kube_context(format!("list Sandbox objects for {name} in {namespace}"))?;
        match <[DynamicObject; 1]>::try_from(list.items) {
            Ok([object]) => Ok(object),
            Err(items) => Err(Error::msg(format!(
                "expected one Sandbox object for {name} in {namespace}, found {}",
                items.len()
            ))),
        }
    }

    /// Replace a `Sandbox` object with `object`, which must carry the
    /// resource version it was read at.
    pub async fn replace_sandbox_object(&self, object: &DynamicObject) -> Result<DynamicObject> {
        let namespace = object
            .metadata
            .namespace
            .as_deref()
            .ok_or_else(|| Error::msg("Sandbox object has no namespace"))?;
        let name = object
            .metadata
            .name
            .as_deref()
            .ok_or_else(|| Error::msg("Sandbox object has no name"))?;
        self.sandbox_api_in(namespace)
            .replace(name, &PostParams::default(), object)
            .await
            .kube_context(format!("replace Sandbox object {namespace}/{name}"))
    }
}

/// The sandbox ID the driver labelled `object` with.
pub fn sandbox_id(object: &DynamicObject) -> Result<&str> {
    object
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(SANDBOX_ID_LABEL))
        .map(String::as_str)
        .ok_or_else(|| Error::msg(format!("Sandbox object has no {SANDBOX_ID_LABEL} label")))
}

/// Whether `pod` has passed its readiness checks.
pub fn is_ready(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|status| status.conditions.as_ref())
        .into_iter()
        .flatten()
        .any(|condition| condition.type_ == "Ready" && condition.status == "True")
}

/// Whether `pod` is in the `Running` phase.
pub fn is_running(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|status| status.phase.as_deref())
        == Some("Running")
}

/// The number of `container`'s port named `name` in `pod`.
pub fn container_port(pod: &Pod, container: &str, name: &str) -> Option<i32> {
    pod.spec
        .iter()
        .flat_map(|spec| &spec.containers)
        .filter(|candidate| candidate.name == container)
        .flat_map(|candidate| candidate.ports.iter().flatten())
        .find(|port| port.name.as_deref() == Some(name))
        .map(|port| port.container_port)
}

/// `text` without ANSI escape sequences, such as the gateway's console
/// styling.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
