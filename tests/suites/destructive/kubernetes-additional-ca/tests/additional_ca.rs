// SPDX-License-Identifier: Apache-2.0

//! CA retirement on the disposable `k3s-additional-ca-shared` installer.
//! A Helm upgrade removes the gateway's destination CA and rolls its Pod;
//! the sandbox consumes the new trust snapshot only when stopped and started.
//! Cleanup restores the release's original CA configuration even on failure.

use std::time::Duration;

use host_server_support::{HttpRecorder, TEST_HOST, TestCa, allow_host};
use kube_support::{CHART_ENV, Cluster, KUBECONFIG_ENV, wait_until_serving};
use shared_supervisor_support::generation;
use testkit::policy::{self, Access, Endpoint as _};
use testkit::{Context, Error, ExecOutput, Poll, Result, ResultExt as _, Sandbox, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const BODY: &str = "additional-ca-rollover-fixture";
const MARKER: &str = "/sandbox/ca-rollover-marker";
const PUBLIC_URL: &str = "https://example.com/";
const FETCH: &str = r#"
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=10) as response:
    sys.stdout.write(response.read().decode())
"#;

/// Removing a CA and restarting the gateway preserves a running shared
/// generation's trust. Stop/start keeps the same sandbox and its files, but
/// creates a new generation that rejects the retired CA and trusts public roots.
#[testkit::test]
async fn shared_generation_retires_ca_after_gateway_restart_and_stop_start(
    cx: &mut Context,
) -> Result {
    testkit::require_disposable_gateway()?;
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let release = Release::from_cluster(&cluster)?;
    let (gateway_uid, source) = gateway_ca_source(&cluster).await?;
    let restore = release.clone();
    cx.on_cleanup(
        "restore the gateway's additional destination CA",
        async move || restore.set_ca_source(&source, false).await,
    );

    let identity = TestCa::from_env()?.leaf(&[TEST_HOST])?;
    let server = HttpRecorder::start_tls(&identity, BODY).await?;
    let private_url = format!("https://{TEST_HOST}:{}/", server.port);
    let mut policy = policy::base();
    allow_host(&mut policy, "additional_ca", server.port)
        .rest(Access::Full)
        .enforce()
        .path("/**");
    policy::allow(
        &mut policy,
        "public",
        "example.com",
        443,
        testkit::PYTHON_BINARIES,
    )
    .rest(Access::Full)
    .enforce()
    .path("/**");
    let sandbox = cx.python_sandbox("roll", policy).create_ready().await?;
    let before = generation(&cluster, sandbox.name()).await?;
    fetch(&sandbox, &private_url).await?.expect_stdout(BODY)?;
    fetch(&sandbox, PUBLIC_URL).await?;
    sandbox
        .run_python(
            "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.argv[2])",
            &[MARKER, sandbox.id()],
        )
        .await?;

    release.set_ca_source("", true).await?;
    wait_until_serving(cx).await?;
    let pods = cluster.gateway_pods().await?;
    testkit::ensure!(
        pods.len() == 1 && pods[0].metadata.uid.as_deref() != Some(gateway_uid.as_str()),
        "removing the CA must replace the gateway Pod"
    );
    fetch(&sandbox, &private_url).await?.expect_stdout(BODY)?;
    testkit::ensure!(
        generation(&cluster, sandbox.name()).await? == before,
        "gateway restart must leave the already-ready sandbox generation running"
    );

    sandbox.stop().await?;
    let restarted = sandbox.start().await?;
    testkit::ensure!(
        restarted.id == sandbox.id(),
        "stop/start replaced the sandbox"
    );
    let after = generation(&cluster, sandbox.name()).await?;
    testkit::ensure!(
        after.runtime != before.runtime,
        "stop/start must allocate a fresh runtime generation"
    );
    sandbox
        .run_python(
            "import pathlib,sys; sys.stdout.write(pathlib.Path(sys.argv[1]).read_text())",
            &[MARKER],
        )
        .await?
        .expect_stdout(sandbox.id())?;
    fetch(&sandbox, PUBLIC_URL).await?;
    let alerts_before = server.unknown_ca_alerts();
    let requests_before = server.requests().len();
    sandbox
        .exec(["python3", "-c", FETCH, private_url.as_str()])
        .await?
        .failure()
        .context("the restarted generation still trusts the retired CA")?;
    poll_until(
        "upstream TLS unknown_ca alert for the retired CA",
        Duration::from_secs(10),
        Duration::from_millis(50),
        async || {
            Ok(if server.unknown_ca_alerts() > alerts_before {
                Poll::Ready(())
            } else {
                Poll::Pending("no TLS unknown_ca alert received".to_string())
            })
        },
    )
    .await?;
    testkit::ensure!(
        server.requests().len() == requests_before,
        "the retired-CA request reached HTTP instead of failing during TLS"
    );
    fetch(&sandbox, PUBLIC_URL).await?;
    Ok(())
}

/// Retry expected control-channel reconnection while a gateway rolls. The
/// caller still checks the fixture body; expected CA rejection uses exec directly.
async fn fetch(sandbox: &Sandbox, url: &str) -> Result<ExecOutput> {
    poll_until(
        "sandbox HTTPS fetch after gateway reconnection",
        Duration::from_mins(2),
        Duration::from_secs(1),
        async || match sandbox.exec(["python3", "-c", FETCH, url]).await {
            Ok(output) if output.exit_code == 0 => Ok(Poll::Ready(output)),
            Ok(output) => Ok(Poll::Pending(format!("{output:?}"))),
            Err(error) => Ok(Poll::Pending(error.to_string())),
        },
    )
    .await
}

/// The fixture has one gateway Pod mounting the operator's source ConfigMap.
async fn gateway_ca_source(cluster: &Cluster) -> Result<(String, String)> {
    let pods = cluster.gateway_pods().await?;
    let [pod] = pods.as_slice() else {
        return Err(Error::msg("CA rollover needs exactly one gateway Pod"));
    };
    let uid = pod
        .metadata
        .uid
        .clone()
        .ok_or_else(|| Error::msg("gateway Pod has no UID"))?;
    let source = pod
        .spec
        .as_ref()
        .into_iter()
        .flat_map(|spec| spec.volumes.iter().flatten())
        .find(|volume| volume.name == "additional-ca-source")
        .and_then(|volume| volume.config_map.as_ref())
        .map(|source| source.name.clone())
        .ok_or_else(|| Error::msg("gateway has no additional CA source ConfigMap"))?;
    Ok((uid, source))
}

#[derive(Clone)]
struct Release {
    chart: String,
    kubeconfig: String,
    namespace: String,
    name: String,
}

impl Release {
    fn from_cluster(cluster: &Cluster) -> Result<Self> {
        Ok(Self {
            chart: testkit::required_env(CHART_ENV, "the installed Helm chart")?,
            kubeconfig: testkit::required_env(KUBECONFIG_ENV, "the test cluster kubeconfig")?,
            namespace: cluster.namespace().to_string(),
            name: cluster.release().to_string(),
        })
    }

    async fn set_ca_source(&self, source: &str, wait: bool) -> Result {
        let setting = format!("supervisor.network.additionalCaConfigMapName={source}");
        let mut command = tokio::process::Command::new("helm");
        command.args([
            "upgrade",
            &self.name,
            &self.chart,
            "--kubeconfig",
            &self.kubeconfig,
            "--namespace",
            &self.namespace,
            "--reuse-values",
            "--set-string",
            &setting,
            "--timeout",
            "3m",
        ]);
        if wait {
            command.arg("--wait");
        }
        let timeout = if wait {
            Duration::from_mins(4)
        } else {
            Duration::from_mins(1)
        };
        let output = testkit::with_deadline("update the gateway's additional CA", timeout, async {
            command
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output()
                .await
                .context("run helm upgrade for CA rollover")
        })
        .await?;
        testkit::ensure!(
            output.status.success(),
            "CA rollover helm upgrade failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
}
