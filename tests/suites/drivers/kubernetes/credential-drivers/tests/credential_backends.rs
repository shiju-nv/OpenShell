// SPDX-License-Identifier: Apache-2.0

//! The gateway's credential driver keeps a provider's credential in its
//! backend: a Kubernetes Secret in the release's namespace with
//! `kubernetes-secrets`, or a KV entry in OpenBao with `vault`. The test
//! looks for the credential's unique value among the entries the driver
//! manages, so it doesn't depend on how the driver names them, then checks
//! that the entry it found is gone once the provider is deleted.
//!
//! The environment names the driver in `OPENSHELL_TEST_CREDENTIAL_DRIVER`.
//! With `vault` it also publishes the OpenBao pod, whose KV API the test
//! reads through the API server's pod proxy:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_VAULT_NAMESPACE` | The namespace of the OpenBao pod |
//! | `OPENSHELL_TEST_VAULT_POD` | The OpenBao pod |
//! | `OPENSHELL_TEST_VAULT_TOKEN` | A token that may read the gateway's KV entries |

use k8s_openapi::api::core::v1::Secret;
use kube_support::kube::api::ListParams;
use kube_support::kube::client::Body;
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi, kube};
use serde_json::Value;
use testkit::policy::{Access, Endpoint as _};
use testkit::{Context, Credential, Error, Profile, ResultExt as _, is_placeholder_for};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const DRIVER_ENV: &str = "OPENSHELL_TEST_CREDENTIAL_DRIVER";
const VAULT_NAMESPACE_ENV: &str = "OPENSHELL_TEST_VAULT_NAMESPACE";
const VAULT_POD_ENV: &str = "OPENSHELL_TEST_VAULT_POD";
const VAULT_TOKEN_ENV: &str = "OPENSHELL_TEST_VAULT_TOKEN";
const CREDENTIAL_KEY: &str = "E2E_BACKEND_API_KEY";
/// The label the `kubernetes-secrets` driver puts on the Secrets it manages.
const MANAGED_SECRETS: &str = "app.kubernetes.io/managed-by=openshell";
/// The KV v2 mount the `vault` driver uses by default.
const VAULT_MOUNT: &str = "secret";
/// Where under the mount the `vault` driver keeps provider credentials.
const VAULT_CREDENTIALS: &str = "openshell/provider-credentials";

/// The KV v2 API path of `section`, `data` or `metadata`, for `path` under
/// [`VAULT_MOUNT`].
fn kv_path(section: &str, path: &str) -> String {
    format!("{VAULT_MOUNT}/{section}/{path}")
}

/// Where the gateway's credential driver keeps credentials.
enum Backend {
    KubernetesSecrets(Cluster),
    Vault(OpenBao),
}

impl Backend {
    async fn from_env() -> testkit::Result<Self> {
        let driver = testkit::required_env(DRIVER_ENV, "the gateway's credential driver")?;
        let cluster = Cluster::from_env().await?;
        match driver.as_str() {
            "kubernetes-secrets" => Ok(Self::KubernetesSecrets(cluster)),
            "vault" => Ok(Self::Vault(OpenBao::from_env(&cluster)?)),
            other => Err(Error::msg(format!(
                "{DRIVER_ENV} is {other}; expected kubernetes-secrets or vault"
            ))),
        }
    }

    /// The name of the entry the driver manages that stores `value`: a
    /// Secret's name, or a KV path under [`VAULT_CREDENTIALS`].
    async fn find(&self, value: &str) -> testkit::Result<Option<String>> {
        match self {
            Self::KubernetesSecrets(cluster) => {
                let secrets = cluster
                    .api::<Secret>()
                    .list(&ListParams::default().labels(MANAGED_SECRETS))
                    .await
                    .kube_context(format!("list Secrets labelled {MANAGED_SECRETS}"))?;
                Ok(secrets
                    .items
                    .into_iter()
                    .find(|secret| {
                        secret
                            .data
                            .as_ref()
                            .is_some_and(|data| data.values().any(|s| s.0 == value.as_bytes()))
                    })
                    .and_then(|secret| secret.metadata.name))
            }
            Self::Vault(openbao) => {
                let Some(listed) = openbao
                    .get(&format!(
                        "{}?list=true",
                        kv_path("metadata", VAULT_CREDENTIALS)
                    ))
                    .await?
                else {
                    return Ok(None);
                };
                let keys = listed["data"]["keys"].as_array().ok_or_else(|| {
                    Error::msg(format!(
                        "OpenBao listed {VAULT_CREDENTIALS} without keys: {listed}"
                    ))
                })?;
                for key in keys.iter().filter_map(Value::as_str) {
                    let path = format!("{VAULT_CREDENTIALS}/{key}");
                    if let Some(entry) = openbao.get(&kv_path("data", &path)).await?
                        && entry["data"]["data"]["value"].as_str() == Some(value)
                    {
                        return Ok(Some(path));
                    }
                }
                Ok(None)
            }
        }
    }

    /// Whether the entry [`Backend::find`] named still exists.
    async fn exists(&self, entry: &str) -> testkit::Result<bool> {
        match self {
            Self::KubernetesSecrets(cluster) => Ok(cluster
                .api::<Secret>()
                .get_opt(entry)
                .await
                .kube_context(format!("get Secret {entry}"))?
                .is_some()),
            // The driver deletes the entry's metadata, which removes every
            // version, so reading its data answers 404.
            Self::Vault(openbao) => Ok(openbao.get(&kv_path("data", entry)).await?.is_some()),
        }
    }
}

/// OpenBao's HTTP API, reached through the API server's pod proxy, which
/// connects to the pod over TLS without verifying its certificate.
struct OpenBao {
    client: kube::Client,
    /// The proxy URI of the pod's `v1/` API.
    api: String,
    token: String,
}

impl OpenBao {
    /// The port OpenBao serves its API on.
    const PORT: u16 = 8200;

    fn from_env(cluster: &Cluster) -> testkit::Result<Self> {
        let namespace =
            testkit::required_env(VAULT_NAMESPACE_ENV, "the namespace of the OpenBao pod")?;
        let pod = testkit::required_env(VAULT_POD_ENV, "the OpenBao pod")?;
        Ok(Self {
            client: cluster.client().clone(),
            api: format!(
                "/api/v1/namespaces/{namespace}/pods/https:{pod}:{}/proxy/v1/",
                Self::PORT
            ),
            token: testkit::required_env(VAULT_TOKEN_ENV, "an OpenBao token")?,
        })
    }

    /// The JSON OpenBao answers `GET v1/{path}` with, or `None` when it
    /// answers 404 with no errors, as it does for a missing KV entry.
    async fn get(&self, path: &str) -> testkit::Result<Option<Value>> {
        let what = format!("OpenBao GET v1/{path}");
        let request = http::Request::get(format!("{}{path}", self.api))
            .header("X-Vault-Token", &self.token)
            .body(Body::empty())
            .map_err(|error| Error::from_error(&error).context(&what))?;
        // `Client::request` would parse OpenBao's JSON errors as a Kubernetes
        // `Status`, which loses OpenBao's status code and message.
        let response = self.client.send(request).await.kube_context(&what)?;
        let status = response.status();
        let body = response
            .into_body()
            .collect_bytes()
            .await
            .kube_context(&what)?;
        let reply = || format!("{what}: HTTP {status}: {}", String::from_utf8_lossy(&body));
        let json: Value = serde_json::from_slice(&body).context(reply())?;
        if status.is_success() {
            Ok(Some(json))
        } else if status == http::StatusCode::NOT_FOUND
            && json["errors"].as_array().is_some_and(Vec::is_empty)
        {
            Ok(None)
        } else {
            Err(Error::msg(reply()))
        }
    }
}

/// A provider's credential is stored in the configured backend, `provider
/// get` does not show it, a sandbox gets a placeholder for it rather than
/// the value, and deleting the provider deletes the backend's entry.
#[testkit::test]
async fn provider_credential_is_stored_in_backend(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let backend = Backend::from_env().await?;
    let provider = cx.name("cred");
    let value = format!("example-e2e-{}", cx.run_id());

    // The endpoint binds the static credential so the gateway injects its
    // placeholder into the sandbox; nothing connects to it.
    let profile = Profile::new(&provider)
        .credential(
            Credential::new("api_key")
                .env_var(CREDENTIAL_KEY)
                .required()
                .auth_style("header")
                .header_name("x-api-key"),
        )
        .endpoint("api.backend.example", 443, |ep| {
            ep.rest(Access::Full);
        })
        .to_yaml()?;
    cx.install_provider(&provider, &profile, &[(CREDENTIAL_KEY, &value)])
        .await?;
    let shown = cx.cli(["provider", "get", &provider]).await?.success()?;
    testkit::ensure!(
        !shown.stdout.contains(&value) && !shown.stderr.contains(&value),
        "provider get {provider} exposed the credential value"
    );
    let entry = backend.find(&value).await?.ok_or_else(|| {
        Error::msg(format!(
            "the backend has no entry with the credential of provider {provider}"
        ))
    })?;

    // The sandbox resolves the credential through the backend, so this
    // checks the driver's read path as well as its write path.
    let sandbox = cx
        .sandbox("cred")
        .providers([provider.as_str()])
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let env = sandbox.env_var(CREDENTIAL_KEY).await?;
    testkit::ensure!(
        !env.contains(&value),
        "the sandbox has the raw credential in {CREDENTIAL_KEY}"
    );
    testkit::ensure!(
        is_placeholder_for(&env, CREDENTIAL_KEY),
        "expected a placeholder for {CREDENTIAL_KEY} in the sandbox; got {env:?}"
    );
    // The gateway refuses to delete a provider a sandbox still uses.
    sandbox.delete().await?;

    cx.cli(["provider", "delete", &provider])
        .await?
        .success()
        .context(format!("delete provider {provider}"))?;
    testkit::ensure!(
        !backend.exists(&entry).await?,
        "the backend still has entry {entry} of deleted provider {provider}"
    );
    Ok(())
}
