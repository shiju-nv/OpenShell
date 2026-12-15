// SPDX-License-Identifier: Apache-2.0

//! What the app-listener installers publish, and the cluster state both
//! app-listener suites read.
//!
//! The tmachine `k3s-app-listener*` installers publish:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_APP_LISTENER_CA` | A PEM file with the CA that signed the listener's certificate |
//! | `OPENSHELL_TEST_APP_LISTENER_DOMAIN` | The listener's base domain; services are `<label>[--<service>].<domain>` |
//! | `OPENSHELL_TEST_APP_LISTENER_PORT` | The listener's port, configured even where the listener is disabled |
//! | `OPENSHELL_TEST_APP_LISTENER_TOPOLOGY` | `dedicated`, or `shared` for a shared supervisor pool |

use std::net::IpAddr;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Pod, Service};
use kube_support::kube::api::{DeleteParams, ListParams};
use kube_support::{Cluster, KubeResultExt as _, SANDBOX_ID_LABEL, k8s_openapi, kube};
use serde_json::Value;
use testkit::{Context, Error, Result, ResultExt as _, Sandbox};

/// The sandboxes' application: HTTP and WebSocket echo on loopback port
/// [`APP_TARGET`]. Its JSON answers carry the request's headers and a
/// per-start `boot` ID and PID.
pub const APP: &str = include_str!("../fixtures/app.py");
pub const APP_TARGET: &str = "8080";
/// The container that runs the supervisor, in dedicated and shared Pods.
pub const SUPERVISOR_CONTAINER: &str = "supervisor";
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);

const CA_ENV: &str = "OPENSHELL_TEST_APP_LISTENER_CA";
const DOMAIN_ENV: &str = "OPENSHELL_TEST_APP_LISTENER_DOMAIN";
const PORT_ENV: &str = "OPENSHELL_TEST_APP_LISTENER_PORT";
const TOPOLOGY_ENV: &str = "OPENSHELL_TEST_APP_LISTENER_TOPOLOGY";

/// The application CA the installer published.
pub fn ca() -> Result<Vec<u8>> {
    let path = testkit::required_env(CA_ENV, "the application listener's CA certificate")?;
    std::fs::read(&path).context(format!("read {CA_ENV} {path}"))
}

/// The listener's base domain.
pub fn domain() -> Result<String> {
    testkit::required_env(DOMAIN_ENV, "the application listener's base domain")
}

/// The listener's port.
pub fn port() -> Result<u16> {
    let port = testkit::required_env(PORT_ENV, "the application listener's port")?;
    port.parse()
        .map_err(|_| Error::msg(format!("{PORT_ENV} is not a port: {port:?}")))
}

/// How the installer runs supervisors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topology {
    /// One supervisor Pod per sandbox.
    Dedicated,
    /// A shared supervisor pool, which serves every sandbox.
    Shared,
}

impl Topology {
    pub fn from_env() -> Result<Self> {
        let topology = testkit::required_env(TOPOLOGY_ENV, "the supervisor topology")?;
        match topology.as_str() {
            "dedicated" => Ok(Self::Dedicated),
            "shared" => Ok(Self::Shared),
            other => Err(Error::msg(format!(
                "{TOPOLOGY_ENV} must be dedicated or shared, got {other:?}"
            ))),
        }
    }

    /// Labels selecting the supervisor Pods that may serve `sandbox`: its
    /// dedicated supervisor, or the release's shared pool.
    pub async fn supervisor_labels(
        self,
        cluster: &Cluster,
        sandbox: &str,
    ) -> Result<Vec<(String, String)>> {
        Ok(match self {
            Self::Dedicated => {
                let object = cluster.sandbox_object(sandbox).await?;
                vec![
                    (
                        SANDBOX_ID_LABEL.to_string(),
                        kube_support::sandbox_id(&object)?.to_string(),
                    ),
                    (
                        "openshell.ai/component".to_string(),
                        "supervisor".to_string(),
                    ),
                ]
            }
            Self::Shared => vec![
                (
                    "app.kubernetes.io/component".to_string(),
                    "supervisor".to_string(),
                ),
                (
                    "app.kubernetes.io/instance".to_string(),
                    cluster.release().to_string(),
                ),
            ],
        })
    }
}

/// A label selector string for `labels`.
pub fn selector(labels: &[(String, String)]) -> String {
    labels
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// A sandbox running [`APP`], exposed unnamed on [`APP_TARGET`], with the
/// gateway service URL the CLI printed for it.
pub struct ExposedApp {
    pub sandbox: Sandbox,
    pub service_url: String,
}

impl ExposedApp {
    /// Create sandbox `suffix` running [`APP`], exposed unnamed, and wait
    /// until it is Ready.
    pub async fn start(cx: &Context, suffix: &str) -> Result<Self> {
        let builder = cx
            .cli_sandbox(suffix)
            .image(testkit::python_image())
            .args(["--expose", APP_TARGET, "--output", "json", "--detach"])
            .command(["python3", "-c", APP]);
        let name = builder.name().to_string();
        let created: Value = builder
            .run()
            .await?
            .success()
            .context(format!("create sandbox {name}"))?
            .json()?;
        let sandbox = cx.adopt(&name).await?;
        let service_url = created["service_urls"][""]
            .as_str()
            .ok_or_else(|| Error::msg(format!("no unnamed service URL in {created}")))?
            .to_string();
        sandbox.wait_ready().await?;
        Ok(Self {
            sandbox,
            service_url,
        })
    }

    pub fn name(&self) -> &str {
        self.sandbox.name()
    }

    /// The host label of the unnamed service, the first label of the gateway
    /// service URL, such as `default--<sandbox>` in
    /// `http://default--<sandbox>.openshell.localhost:8080/`.
    pub fn label(&self) -> Result<String> {
        self.service_url
            .split_once("://")
            .and_then(|(_, rest)| rest.split('.').next())
            .filter(|label| !label.is_empty())
            .map(str::to_string)
            .ok_or_else(|| Error::msg(format!("no host label in service URL {}", self.service_url)))
    }
}

pub fn pod_name(pod: &Pod) -> &str {
    pod.metadata.name.as_deref().unwrap_or_default()
}

pub fn pod_ip(pod: &Pod) -> Result<IpAddr> {
    let ip = pod
        .status
        .as_ref()
        .and_then(|status| status.pod_ip.as_deref())
        .ok_or_else(|| Error::msg(format!("Pod {} has no IP", pod_name(pod))))?;
    ip.parse()
        .map_err(|_| Error::msg(format!("Pod {} has IP {ip:?}", pod_name(pod))))
}

/// The driver's per-sandbox app Service: named `os-app-<id>`, or labelled
/// `openshell.ai/component=app-service`. The listener is reached by Pod IP,
/// so neither topology may have one.
fn is_app_service(service: &Service) -> bool {
    service
        .metadata
        .name
        .as_deref()
        .is_some_and(|name| name.starts_with("os-app-"))
        || service
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get("openshell.ai/component"))
            .is_some_and(|component| component == "app-service")
}

/// Fail if the release's namespace has any app Service.
pub async fn expect_no_app_services(cluster: &Cluster) -> Result {
    let found: Vec<_> = cluster
        .api::<Service>()
        .list(&ListParams::default())
        .await
        .kube_context("list Services")?
        .items
        .iter()
        .filter(|service| is_app_service(service))
        .filter_map(|service| service.metadata.name.clone())
        .collect();
    testkit::ensure!(found.is_empty(), "found app Services {found:?}");
    Ok(())
}

/// Delete `name` through `api` when the test ends, if it still exists.
pub fn delete_on_cleanup<K>(cx: &Context, api: kube::Api<K>, name: &str)
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug + Send + Sync + 'static,
{
    let owned = name.to_string();
    cx.on_cleanup(format!("delete {name}"), async move || {
        match api.delete(&owned, &DeleteParams::default()).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.code == 404 => Ok(()),
            Err(error) => Err(error).kube_context(format!("delete {owned}")),
        }
    });
}
