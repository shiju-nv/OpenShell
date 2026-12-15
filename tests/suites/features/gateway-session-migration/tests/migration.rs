// SPDX-License-Identifier: Apache-2.0

//! An exclusive HA gateway fixture: one Deployment gateway, external PostgreSQL,
//! four shared supervisors, metrics, and the default rollout/drain settings.
//! Uses the cluster contract in kube-support, not ambient Kubernetes access.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;
use std::time::Duration;

use kube_support::k8s_openapi::api::{apps::v1::Deployment, core::v1::Pod};
use kube_support::kube::api::{ListParams, Patch, PatchParams};
use kube_support::{Cluster, KubeResultExt as _};
use serde_json::json;
use testkit::{Cli, CliChild, CliOutput, Context, Error, Poll, Result, ResultExt as _};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::{Child, ChildStdout, Command};

const TIMEOUT: Duration = Duration::from_secs(180);
const INTERVAL: Duration = Duration::from_secs(1);
const SANDBOXES: usize = 12;

fn main() -> std::process::ExitCode {
    testkit::main()
}

#[derive(Clone)]
struct Fleet {
    cluster: Cluster,
    cli: Cli,
    kubeconfig: String,
}

impl Fleet {
    async fn new(cx: &Context) -> Result<Self> {
        Ok(Self {
            cluster: Cluster::from_env().await?,
            cli: cx.cli_handle(),
            kubeconfig: testkit::required_env(kube_support::KUBECONFIG_ENV, "the fixture cluster")?,
        })
    }

    async fn pods(&self) -> Result<Vec<Pod>> {
        Ok(self
            .cluster
            .api::<Pod>()
            .list(&ListParams::default())
            .await
            .kube_context("list fixture pods")?
            .items)
    }

    fn is_gateway(&self, pod: &Pod) -> bool {
        pod.metadata.labels.as_ref().is_some_and(|labels| {
            labels
                .get("app.kubernetes.io/name")
                .is_some_and(|name| name == "openshell")
                && labels
                    .get("app.kubernetes.io/instance")
                    .is_some_and(|release| release == self.cluster.release())
        })
    }

    async fn gateways(&self) -> Result<Vec<String>> {
        Ok(self
            .pods()
            .await?
            .into_iter()
            .filter(|pod| self.is_gateway(pod) && ready(pod))
            .filter_map(|pod| pod.metadata.name)
            .collect())
    }

    async fn scale(&self, replicas: i32) -> Result {
        self.patch(json!({"spec": {"replicas": replicas}})).await
    }

    async fn patch(&self, patch: serde_json::Value) -> Result {
        self.cluster
            .api::<Deployment>()
            .patch(
                self.cluster.release(),
                &PatchParams::default(),
                &Patch::Merge(patch),
            )
            .await
            .kube_context("patch gateway Deployment")?;
        Ok(())
    }

    async fn metric(&self, pod: &str, name: &str) -> Result<usize> {
        let request = http::Request::get(format!(
            "/api/v1/namespaces/{}/pods/{pod}:9090/proxy/metrics",
            self.cluster.namespace()
        ))
        .body(Vec::new())
        .map_err(|error| Error::from_error(&error))
        .context("build gateway metrics request")?;
        let metrics = self
            .cluster
            .client()
            .request_text(request)
            .await
            .kube_context("read gateway metrics")?;
        metrics
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name} ")))
            .ok_or_else(|| Error::msg(format!("{pod} did not publish {name}")))?
            .parse::<usize>()
            .map_err(|error| Error::from_error(&error))
            .context("parse gateway gauge")
    }

    async fn distribution(&self, replicas: usize) -> Result<BTreeMap<String, usize>> {
        testkit::poll_until(
            "established session redistribution",
            TIMEOUT,
            INTERVAL,
            async || {
                let pods = self.gateways().await?;
                let mut counts = BTreeMap::new();
                for pod in pods {
                    match self
                        .metric(&pod, "openshell_server_supervisor_sessions")
                        .await
                    {
                        Ok(count) => {
                            counts.insert(pod, count);
                        }
                        Err(error) => return Ok(Poll::Pending(error.to_string())),
                    }
                }
                if counts.len() == replicas
                    && counts.values().sum::<usize>() == SANDBOXES
                    && counts.values().all(|count| *count > 0)
                {
                    eprintln!("established session distribution: {counts:?}");
                    Ok(Poll::Ready(counts))
                } else {
                    Ok(Poll::Pending(format!("{counts:?}")))
                }
            },
        )
        .await
    }

    async fn pin(&self, pod: &str) -> Result<PinnedGateway> {
        let mut forward = Command::new("kubectl")
            .args([
                "--kubeconfig",
                &self.kubeconfig,
                "--namespace",
                self.cluster.namespace(),
                "port-forward",
                "--address=127.0.0.1",
                &format!("pod/{pod}"),
                ":8080",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("start gateway port-forward")?;
        let mut stdout = BufReader::new(
            forward
                .stdout
                .take()
                .ok_or_else(|| Error::msg("port-forward stdout missing"))?,
        );
        let endpoint =
            testkit::with_deadline("gateway port-forward", Duration::from_secs(30), async {
                let mut line = String::new();
                stdout
                    .read_line(&mut line)
                    .await
                    .context("read port-forward address")?;
                let port = line
                    .strip_prefix("Forwarding from 127.0.0.1:")
                    .and_then(|line| line.split_once(" -> "))
                    .map(|(port, _)| port)
                    .ok_or_else(|| Error::msg(format!("unexpected port-forward output: {line}")))?;
                Ok(format!("https://127.0.0.1:{port}"))
            })
            .await?;
        let mut args = Vec::new();
        // Both explicit flags retain the registered gateway's TLS credentials
        // while selecting a particular Pod's endpoint.
        if let Some(name) = &self.cli.gateway().name {
            args.extend(["--gateway".to_string(), name.clone()]);
        }
        args.extend(["--gateway-endpoint".to_string(), endpoint]);
        Ok(PinnedGateway {
            cli: self.cli.clone(),
            args,
            _forward: forward,
            _stdout: stdout,
        })
    }

    async fn data_plane(&self) -> Result<BTreeMap<String, (String, Vec<i32>)>> {
        Ok(self
            .pods()
            .await?
            .into_iter()
            .filter(|pod| {
                pod.metadata.labels.as_ref().is_some_and(|labels| {
                    labels
                        .get("openshell.ai/boundary-role")
                        .is_some_and(|role| role == "workload")
                        || labels
                            .get("app.kubernetes.io/name")
                            .is_some_and(|name| name == "openshell-supervisor")
                })
            })
            .map(|pod| {
                let restarts = pod
                    .status
                    .and_then(|status| status.container_statuses)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|status| status.restart_count)
                    .collect();
                (
                    pod.metadata.name.unwrap_or_default(),
                    (pod.metadata.uid.unwrap_or_default(), restarts),
                )
            })
            .collect())
    }

    async fn first_gateway(&self) -> Result<String> {
        testkit::poll_until("a ready gateway", TIMEOUT, INTERVAL, async || {
            Ok(match self.gateways().await?.into_iter().next() {
                Some(pod) => Poll::Ready(pod),
                None => Poll::Pending("no ready gateways".to_string()),
            })
        })
        .await
    }
}

struct PinnedGateway {
    cli: Cli,
    args: Vec<String>,
    _forward: Child,
    _stdout: BufReader<ChildStdout>,
}

impl PinnedGateway {
    fn args(&self, args: &[&str]) -> Vec<String> {
        self.args
            .iter()
            .cloned()
            .chain(args.iter().map(|arg| (*arg).to_string()))
            .collect()
    }

    async fn exec(&self, sandbox: &str, script: &str) -> Result<CliOutput> {
        self.cli
            .run(self.args(&[
                "sandbox", "exec", "--name", sandbox, "--no-tty", "--", "sh", "-c", script,
            ]))
            .await?
            .success()
    }

    fn stream(&self, sandbox: &str) -> Result<CliChild> {
        self.cli.spawn(self.args(&["sandbox", "exec", "--name", sandbox, "--no-tty", "--", "sh", "-c",
            "echo stream-start; while [ ! -f /sandbox/release ]; do sleep 1; done; echo stream-finished"]))
    }
}

fn ready(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_none()
        && pod
            .status
            .as_ref()
            .and_then(|status| status.conditions.as_ref())
            .is_some_and(|conditions| {
                conditions
                    .iter()
                    .any(|condition| condition.type_ == "Ready" && condition.status == "True")
            })
}

/// An established shared-supervisor fleet redistributes on scale-out, then
/// active local and peer streams finish during a surge rollout without
/// restarting supervisors or workload processes.
#[testkit::test]
async fn established_sessions_scale_out_and_active_relays_drain(cx: &mut Context) -> Result {
    cx.expect_compute_driver("kubernetes").await?;
    let fleet = Fleet::new(cx).await?;
    let deployment = fleet
        .cluster
        .api::<Deployment>()
        .get(fleet.cluster.release())
        .await
        .kube_context("read gateway fixture")?;
    let initial_replicas = deployment.spec.and_then(|spec| spec.replicas).unwrap_or(1);
    testkit::ensure!(
        initial_replicas == 1,
        "the exclusive migration fixture must start with one gateway"
    );
    let restore = fleet.clone();
    cx.on_cleanup("restore gateway replica count", async move || {
        restore.scale(initial_replicas).await
    });

    let names: Vec<_> = (0..SANDBOXES).map(|i| cx.name(&format!("s{i}"))).collect();
    let cleanup = fleet.clone();
    let delete = names.clone();
    // The original endpoint may be a local port-forward to a Pod replaced by
    // this test. Clean up through a currently ready Pod, under testkit's hook
    // supervision, rather than keeping an obsolete connection for cleanup.
    cx.on_cleanup("delete migration sandboxes", async move || {
        let pod = cleanup
            .gateways()
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::msg("no ready gateway for sandbox cleanup"))?;
        let gateway = cleanup.pin(&pod).await?;
        for name in delete {
            gateway
                .cli
                .run(gateway.args(&["sandbox", "delete", &name]))
                .await?
                .success()?;
        }
        Ok(())
    });
    let mut before = BTreeMap::new();
    for (i, name) in names.iter().enumerate() {
        let sandbox = cx
            .sandbox(&format!("s{i}"))
            .keep()
            .image(testkit::base_image())
            .command([
                "sh",
                "-c",
                "echo $$ > /sandbox/main.pid; exec sleep infinity",
            ])
            .create_ready()
            .await?;
        before.insert(
            name.clone(),
            sandbox
                .exec(["cat", "/sandbox/main.pid"])
                .await?
                .success()?
                .stdout,
        );
    }
    fleet.distribution(1).await?;
    let identities = fleet.data_plane().await?;
    testkit::ensure!(
        identities.len() == SANDBOXES + 4,
        "expected twelve workloads and four shared supervisors: {identities:?}"
    );
    for replicas in [2, 3] {
        fleet.scale(replicas).await?;
        fleet
            .distribution(usize::try_from(replicas).map_err(|error| Error::from_error(&error))?)
            .await?;
    }

    let original: BTreeSet<_> = fleet.gateways().await?.into_iter().collect();
    let mut streams = Vec::new();
    let mut forwards = Vec::new();
    for pod in &original {
        let gateway = fleet.pin(pod).await?;
        let mut stream = gateway.stream(&names[0])?;
        stream
            .stdout_until(Duration::from_secs(30), |line| line == "stream-start")
            .await?;
        streams.push(stream);
        forwards.push(gateway);
    }
    fleet
        .patch(json!({"spec": {"template": {"metadata": {"annotations": {
            "openshell.ai/migration-test": cx.run_id()
        }}}}}))
        .await?;
    let terminating =
        testkit::poll_until("an old gateway draining", TIMEOUT, INTERVAL, async || {
            Ok(
                match fleet
                    .pods()
                    .await?
                    .into_iter()
                    .find(|pod| {
                        pod.metadata
                            .name
                            .as_ref()
                            .is_some_and(|name| original.contains(name))
                            && pod.metadata.deletion_timestamp.is_some()
                    })
                    .and_then(|pod| pod.metadata.name)
                {
                    Some(name) => Poll::Ready(name),
                    None => Poll::Pending("no terminating gateway".to_string()),
                },
            )
        })
        .await?;
    let replacement = testkit::poll_until("a ready replacement", TIMEOUT, INTERVAL, async || {
        Ok(
            match fleet
                .gateways()
                .await?
                .into_iter()
                .find(|name| !original.contains(name))
            {
                Some(name) => Poll::Ready(name),
                None => Poll::Pending("no ready replacement".to_string()),
            },
        )
    })
    .await?;
    // Observe the old process and streams beyond the ten-second control
    // cleanup budget: the relay drain must be what keeps them alive.
    let hold_until = tokio::time::Instant::now() + Duration::from_secs(12);
    while tokio::time::Instant::now() < hold_until {
        testkit::ensure!(
            fleet
                .pods()
                .await?
                .iter()
                .any(|pod| pod.metadata.name.as_ref() == Some(&terminating)),
            "gateway exited with active relays"
        );
        for stream in &mut streams {
            testkit::ensure!(
                stream.try_wait()?.is_none(),
                "active stream exited during drain"
            );
        }
        tokio::time::sleep(INTERVAL).await;
    }
    fleet
        .pin(&replacement)
        .await?
        .exec(&names[0], "touch /sandbox/release")
        .await?;
    for stream in streams {
        stream
            .output(Duration::from_secs(45))
            .await?
            .expect_stdout("stream-finished\n")?;
    }
    testkit::poll_until(
        "all original gateways replaced",
        TIMEOUT,
        INTERVAL,
        async || {
            let pods = fleet.pods().await?;
            if pods.iter().any(|pod| {
                pod.metadata
                    .name
                    .as_ref()
                    .is_some_and(|name| original.contains(name))
            }) {
                Ok(Poll::Pending("old gateways still present".to_string()))
            } else {
                Ok(Poll::Ready(()))
            }
        },
    )
    .await?;
    fleet.distribution(3).await?;
    let gateway = fleet.pin(&fleet.first_gateway().await?).await?;
    for name in &names {
        let output = gateway.exec(name, "cat /sandbox/main.pid").await?;
        testkit::ensure!(
            output.stdout == before[name],
            "workload PID changed for {name}"
        );
    }
    testkit::ensure!(
        fleet.data_plane().await? == identities,
        "workload or supervisor Pod identity/restart count changed"
    );
    Ok(())
}
