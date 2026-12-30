// SPDX-License-Identifier: Apache-2.0

//! A sandbox keeps working through every replica of a high-availability
//! gateway while the replicas scale up and down, restart one at a time, and
//! roll during a file transfer.
//!
//! The environment runs two or more gateway replicas sharing a database. The
//! tests change the gateway's replica count and
//! delete its Pods, so they run only against a disposable gateway, one at a
//! time; the first scales the gateway back when it finishes, even on failure.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use kube_support::k8s_openapi::api::core::v1::Pod;
use kube_support::kube::api::DeleteParams;
use kube_support::{
    Cluster, GATEWAY_CONTAINER, KubeResultExt as _, Steps, container_port, is_ready,
};
use sha2::{Digest, Sha256};
use testkit::{Context, Error, Poll, Result, ResultExt as _, Sandbox, poll_until, with_deadline};
use tokio::net::{TcpListener, TcpStream};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const HA_SYNC_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
const HA_SYNC_TIMEOUT: Duration = Duration::from_mins(10);
const PODS_TIMEOUT: Duration = Duration::from_mins(4);
const POD_DELETE_TIMEOUT: Duration = Duration::from_secs(90);

/// Exec works through every gateway Pod and through the configured endpoint,
/// and sandbox create works through the configured endpoint, initially, after
/// scaling up by one replica, after scaling back, and after deleting each Pod
/// in turn.
#[testkit::test]
async fn sandbox_exec_rebalances_across_gateway_scale_and_rollout(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    let replicas = cluster.ha_gateway_replicas().await?;
    let mut steps = Steps::start();

    let mut pods = wait_for_gateway_pods(&cluster, replicas)
        .await
        .context(format!("the gateway starts with {replicas} ready replicas"))?;

    let sandbox = create_sandbox_through_configured_gateway(cx, "init", "initial").await?;
    assert_exec_through_all_pods(cx, &pods, sandbox.name(), "initial").await?;
    exec_through_configured_gateway(cx, sandbox.name(), "ha-rebalance-client-initial").await?;
    steps.done("initial sandbox checked through every replica");

    let restore = cluster.clone();
    cx.on_cleanup(
        format!("scale the gateway back to {replicas} replicas"),
        async move || restore.scale_gateway(replicas).await,
    );

    cluster.scale_gateway(replicas + 1).await?;
    pods = wait_for_gateway_pods(&cluster, replicas + 1).await?;
    steps.done("gateway scaled up");
    assert_exec_through_all_pods(cx, &pods, sandbox.name(), "scale-up").await?;
    exec_through_configured_gateway(cx, sandbox.name(), "ha-rebalance-client-scale-up").await?;
    create_sandbox_through_configured_gateway(cx, "up", "scale-up")
        .await?
        .delete()
        .await?;
    steps.done("checked after scaling up");

    cluster.scale_gateway(replicas).await?;
    pods = wait_for_gateway_pods(&cluster, replicas).await?;
    steps.done("gateway scaled down");
    assert_exec_through_all_pods(cx, &pods, sandbox.name(), "scale-down").await?;
    exec_through_configured_gateway(cx, sandbox.name(), "ha-rebalance-client-scale-down").await?;
    create_sandbox_through_configured_gateway(cx, "down", "scale-down")
        .await?
        .delete()
        .await?;

    for (index, pod) in pods.clone().into_iter().enumerate() {
        delete_gateway_pod(&cluster, &pod.name).await?;
        pods = wait_for_gateway_pods(&cluster, replicas)
            .await
            .context(format!("gateway Pods recover after deleting {}", pod.name))?;
        steps.done(&format!("gateway Pod {} deleted and replaced", pod.name));
        assert_exec_through_all_pods(cx, &pods, sandbox.name(), &format!("delete-{}", pod.name))
            .await
            .context(format!("after deleting {}", pod.name))?;
        exec_through_configured_gateway(
            cx,
            sandbox.name(),
            &format!("ha-rebalance-client-delete-{}", pod.name),
        )
        .await
        .context(format!("after deleting {}", pod.name))?;
        create_sandbox_through_configured_gateway(
            cx,
            &format!("del{index}"),
            &format!("delete-{index}"),
        )
        .await
        .context(format!("after deleting {}", pod.name))?
        .delete()
        .await?;
        steps.done(&format!("checked after deleting {}", pod.name));
    }
    Ok(())
}

/// An upload and a download each finish intact while every gateway Pod is
/// deleted in turn under them.
#[testkit::test]
async fn sandbox_file_sync_survives_gateway_pod_rolls(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    let replicas = cluster.ha_gateway_replicas().await?;

    wait_for_gateway_pods(&cluster, replicas).await?;

    let sandbox = cx
        .sandbox("sync")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;

    let tmpdir = tempfile::tempdir()?;
    let upload_dir = tmpdir.path().join("ha-sync-upload");
    std::fs::create_dir_all(&upload_dir)?;
    std::fs::write(upload_dir.join("marker.txt"), "ha-sync-marker")?;
    let payload = upload_dir.join("payload.bin");
    write_deterministic_payload(&payload, HA_SYNC_PAYLOAD_BYTES)?;
    let expected_hash = sha256_file(&payload)?;

    run_cli_during_gateway_pod_roll(
        cx,
        &cluster,
        replicas,
        &[
            "sandbox",
            "upload",
            sandbox.name(),
            path_str(&upload_dir)?,
            "/sandbox/ha-sync",
            "--no-git-ignore",
        ],
        "upload",
    )
    .await?;

    let remote_payload = "/sandbox/ha-sync/ha-sync-upload/payload.bin";
    let remote_hash = sandbox
        .exec([
            "sh",
            "-c",
            &format!("sha256sum {remote_payload} | awk '{{print $1}}'"),
        ])
        .await?
        .success()
        .context("the uploaded payload is readable in the sandbox")?;
    testkit::ensure!(
        remote_hash.stdout.contains(&expected_hash),
        "uploaded payload SHA-256 mismatch; expected {expected_hash}, got:\n{}",
        remote_hash.stdout
    );

    let download_dir = tmpdir.path().join("ha-sync-download");
    std::fs::create_dir_all(&download_dir)?;
    run_cli_during_gateway_pod_roll(
        cx,
        &cluster,
        replicas,
        &[
            "sandbox",
            "download",
            sandbox.name(),
            "/sandbox/ha-sync/ha-sync-upload",
            path_str(&download_dir)?,
        ],
        "download",
    )
    .await?;

    // The download lands below the requested name in an existing directory.
    let downloaded = download_dir.join("ha-sync-upload");
    let actual_hash = sha256_file(&downloaded.join("payload.bin"))?;
    testkit::ensure!(
        expected_hash == actual_hash,
        "downloaded payload SHA-256 mismatch after gateway pod rolls: expected {expected_hash}, got {actual_hash}"
    );
    let marker = std::fs::read_to_string(downloaded.join("marker.txt"))
        .context("read the downloaded marker")?;
    testkit::ensure!(
        marker == "ha-sync-marker",
        "downloaded marker mismatch: {marker:?}"
    );
    Ok(())
}

#[derive(Clone, Debug)]
struct GatewayPod {
    name: String,
    ready: bool,
    address: Option<SocketAddr>,
}

async fn gateway_pods(cluster: &Cluster) -> Result<Vec<GatewayPod>> {
    Ok(cluster
        .gateway_pods()
        .await?
        .into_iter()
        .filter_map(|pod| {
            let name = pod.metadata.name.clone()?;
            let ip = pod
                .status
                .as_ref()
                .and_then(|status| status.pod_ip.as_deref())
                .and_then(|ip| ip.parse::<IpAddr>().ok());
            let port = container_port(&pod, GATEWAY_CONTAINER, "grpc")
                .and_then(|port| u16::try_from(port).ok());
            Some(GatewayPod {
                name,
                ready: is_ready(&pod),
                address: ip.zip(port).map(SocketAddr::from),
            })
        })
        .collect())
}

/// Wait until exactly `expected` gateway Pods are Ready.
async fn wait_for_gateway_pods(cluster: &Cluster, expected: i32) -> Result<Vec<GatewayPod>> {
    poll_until(
        &format!("{expected} ready gateway Pods"),
        PODS_TIMEOUT,
        Duration::from_secs(2),
        async || {
            let pods = gateway_pods(cluster).await?;
            Ok(
                if pods.len() == usize::try_from(expected).unwrap_or(0)
                    && pods.iter().all(|pod| pod.ready)
                {
                    Poll::Ready(pods)
                } else {
                    Poll::Pending(format!(
                        "pods={:?}",
                        pods.iter()
                            .map(|pod| format!("{} ready={}", pod.name, pod.ready))
                            .collect::<Vec<_>>()
                    ))
                },
            )
        },
    )
    .await
}

/// Delete gateway Pod `name` and wait until it is gone.
async fn delete_gateway_pod(cluster: &Cluster, name: &str) -> Result {
    let api = cluster.api::<Pod>();
    api.delete(name, &DeleteParams::default())
        .await
        .kube_context(format!("delete gateway Pod {name}"))?;
    poll_until(
        &format!("gateway Pod {name} to be deleted"),
        POD_DELETE_TIMEOUT,
        Duration::from_secs(1),
        async || {
            Ok(
                match api
                    .get_opt(name)
                    .await
                    .kube_context(format!("get gateway Pod {name}"))?
                {
                    None => Poll::Ready(()),
                    Some(_) => Poll::Pending("still present".into()),
                },
            )
        },
    )
    .await
}

async fn roll_gateway_pods(cluster: &Cluster, pods: Vec<GatewayPod>, expected: i32) -> Result {
    for pod in pods {
        delete_gateway_pod(cluster, &pod.name).await?;
        wait_for_gateway_pods(cluster, expected).await?;
    }
    Ok(())
}

/// A TCP listener on the test host's loopback that forwards each connection
/// to one gateway Pod, so the CLI reaches that Pod alone under a name its
/// server certificate holds.
struct PodForward {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl PodForward {
    async fn start(target: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                tokio::spawn(async move {
                    #[allow(
                        clippy::disallowed_methods,
                        reason = "standalone test suite has no openshell-core dependency and enables TCP_NODELAY below"
                    )]
                    let Ok(mut upstream) = TcpStream::connect(target).await else {
                        return;
                    };
                    let _ = client.set_nodelay(true);
                    let _ = upstream.set_nodelay(true);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        Ok(Self { port, task })
    }
}

impl Drop for PodForward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Run `sandbox exec ... printf marker` through gateway Pod `pod` alone, with
/// the configured gateway's credentials.
async fn exec_through_pod(cx: &Context, pod: &GatewayPod, sandbox: &str, marker: &str) -> Result {
    let target = pod
        .address
        .ok_or_else(|| Error::msg(format!("gateway Pod {} has no IP or grpc port", pod.name)))?;
    let forward = PodForward::start(target).await?;
    let cli = cx.cli_handle();
    let scheme = if cli.gateway().endpoint.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let endpoint = format!("{scheme}://127.0.0.1:{}", forward.port);
    let mut args = Vec::new();
    if let Some(name) = &cli.gateway().name {
        args.extend(["--gateway", name.as_str()]);
    }
    args.extend([
        "--gateway-endpoint",
        &endpoint,
        "sandbox",
        "exec",
        "--name",
        sandbox,
        "--no-tty",
        "--",
        "printf",
        "%s",
        marker,
    ]);
    let output = cli.run(args).await?;
    testkit::ensure!(
        output.exit_code == 0 && output.output().contains(marker),
        "exec through {} ({endpoint} -> {target}) exited {}; expected marker {marker:?}; output:\n{}",
        pod.name,
        output.exit_code,
        output.output()
    );
    Ok(())
}

async fn exec_through_configured_gateway(cx: &Context, sandbox: &str, marker: &str) -> Result {
    let output = cx
        .cli([
            "sandbox", "exec", "--name", sandbox, "--no-tty", "--", "printf", "%s", marker,
        ])
        .await?;
    testkit::ensure!(
        output.exit_code == 0 && output.output().contains(marker),
        "exec through the configured gateway exited {}; expected marker {marker:?}; output:\n{}",
        output.exit_code,
        output.output()
    );
    Ok(())
}

/// Create a sandbox named `cx.name(suffix)` with the CLI through the
/// configured gateway, wait until it is Ready, and exec in it.
async fn create_sandbox_through_configured_gateway(
    cx: &Context,
    suffix: &str,
    phase: &str,
) -> Result<Sandbox> {
    let sandbox = cx
        .cli_sandbox(suffix)
        .create_ready()
        .await
        .context(format!(
            "sandbox create and readiness watch through the configured gateway ({phase})"
        ))?;
    exec_through_configured_gateway(cx, sandbox.name(), &format!("ha-create-watch-{phase}"))
        .await?;
    Ok(sandbox)
}

async fn assert_exec_through_all_pods(
    cx: &Context,
    pods: &[GatewayPod],
    sandbox: &str,
    phase: &str,
) -> Result {
    for pod in pods {
        let marker = format!("ha-rebalance-{phase}-{}", pod.name);
        exec_through_pod(cx, pod, sandbox, &marker).await?;
    }
    Ok(())
}

/// Run the CLI with `args` while every gateway Pod is deleted in turn, and
/// require both to succeed.
async fn run_cli_during_gateway_pod_roll(
    cx: &Context,
    cluster: &Cluster,
    replicas: i32,
    args: &[&str],
    operation: &str,
) -> Result {
    let pods = wait_for_gateway_pods(cluster, replicas).await?;
    let child = cx.cli_spawn(args)?;
    let (rolled, output) = with_deadline(
        &format!("{operation} command and gateway Pod roll"),
        HA_SYNC_TIMEOUT,
        async {
            let roll = async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                roll_gateway_pods(cluster, pods, replicas).await
            };
            Ok(tokio::join!(roll, child.output(HA_SYNC_TIMEOUT)))
        },
    )
    .await?;
    rolled.context(format!(
        "gateway Pod roll while the {operation} command was running"
    ))?;
    output?
        .success()
        .context(format!("{operation} during the gateway Pod roll"))?;
    Ok(())
}

fn write_deterministic_payload(path: &Path, size: usize) -> Result {
    let payload = (0..size)
        .map(|offset| u8::try_from(offset % 251).expect("byte value fits"))
        .collect::<Vec<_>>();
    std::fs::write(path, payload).context(format!("write {}", path.display()))
}

fn sha256_file(path: &Path) -> Result<String> {
    let data = std::fs::read(path).context(format!("read {}", path.display()))?;
    Ok(format!("{:x}", Sha256::digest(&data)))
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::msg(format!("{} is not UTF-8", path.display())))
}
