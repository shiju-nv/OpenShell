// SPDX-License-Identifier: Apache-2.0

//! A detached `--no-keep` sandbox leaves no Kubernetes objects behind once
//! its main command exits, whether the command succeeds or fails.
//!
//! Conformance (`detached_no_keep_sandbox_is_removed_after_main_exits`)
//! checks that the gateway forgets the sandbox. This checks that the driver
//! also removed its `Sandbox` object and Pods, in every namespace. Ported from
//! the Kubernetes half of `e2e/rust/tests/ephemeral_cleanup.rs`.

use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use kube_support::kube::api::ListParams;
use kube_support::kube::{Api, Resource};
use kube_support::{Cluster, KubeResultExt as _, SANDBOX_ID_LABEL, k8s_openapi};
use testkit::{Context, Poll, ResultExt as _, Sandbox, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// How long the gateway may take to remove an ephemeral sandbox after its
/// main command exits, and the driver its objects after that.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(60);

/// Two detached `--no-keep` sandboxes, one whose main command exits 0 and one
/// that exits 17, leave no Pod or `Sandbox` object once the gateway removes
/// them.
#[testkit::test]
async fn detached_no_keep_sandbox_leaves_no_kubernetes_objects(
    cx: &mut Context,
) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    let mut ephemerals = Vec::new();
    for (suffix, code) in [("ez", 0), ("ef", 17)] {
        // The builder knows the sandbox's name before it exists, so the main
        // command can wait for a file named after it.
        let builder = cx.cli_sandbox(suffix);
        let release_path = format!("/sandbox/.ephemeral-release-{}", builder.name());
        let script =
            format!("while [ ! -e '{release_path}' ]; do sleep 0.1; done; sleep 1; exit {code}");
        let sandbox = builder
            .args(["--no-keep"])
            .command(["sh", "-c", &script])
            .create()
            .await?;
        ephemerals.push(Ephemeral {
            sandbox,
            release_path,
            code,
        });
    }

    let mut ids = Vec::new();
    for ephemeral in &ephemerals {
        ephemeral.sandbox.wait_ready().await?;
        let id = ephemeral.sandbox.id().to_string();
        // The lookup must find the live objects, so that finding none after
        // the sandbox exits shows they were removed.
        let live = objects_of(&cluster, &id).await?;
        testkit::ensure!(
            live.iter().any(|object| object.starts_with("Pod "))
                && live.iter().any(|object| object.starts_with("Sandbox ")),
            "the running sandbox {id} should have a labelled Pod and Sandbox object: {live:?}"
        );
        ids.push(id);
        ephemeral
            .sandbox
            .exec(["touch", ephemeral.release_path.as_str()])
            .await?
            .success()?;
    }
    for (ephemeral, id) in ephemerals.iter().zip(&ids) {
        let exited = format!("ephemeral sandbox exited {}", ephemeral.code);
        ephemeral
            .sandbox
            .wait_absent(CLEANUP_TIMEOUT)
            .await
            .context(exited.clone())?;
        expect_no_objects(&cluster, id).await.context(exited)?;
    }
    Ok(())
}

/// A `--no-keep` sandbox whose main command exits `code` once
/// `release_path` exists.
struct Ephemeral {
    sandbox: Sandbox,
    release_path: String,
    code: i32,
}

/// Wait until no Pod or `Sandbox` object in any namespace carries the
/// sandbox ID `id`.
async fn expect_no_objects(cluster: &Cluster, id: &str) -> testkit::Result {
    poll_until(
        &format!("the driver to remove the objects of sandbox {id}"),
        CLEANUP_TIMEOUT,
        Duration::from_secs(1),
        async || {
            let left = objects_of(cluster, id).await?;
            Ok(if left.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending(format!("{left:?} remain"))
            })
        },
    )
    .await
}

/// The Pods and `Sandbox` objects, in every namespace, labelled with the
/// sandbox ID `id`, as `kind name`.
async fn objects_of(cluster: &Cluster, id: &str) -> testkit::Result<Vec<String>> {
    let selector = ListParams::default().labels(&format!("{SANDBOX_ID_LABEL}={id}"));
    let pods = Api::<Pod>::all(cluster.client().clone())
        .list(&selector)
        .await
        .kube_context(format!("list Pods of sandbox {id}"))?
        .items;
    let objects = cluster
        .sandbox_api_all()
        .list(&selector)
        .await
        .kube_context(format!("list Sandbox objects of sandbox {id}"))?
        .items;
    Ok(named("Pod", pods)
        .chain(named("Sandbox", objects))
        .collect())
}

/// `kind name` for each named object in `objects`.
fn named<K: Resource>(kind: &str, objects: Vec<K>) -> impl Iterator<Item = String> {
    objects.into_iter().filter_map(move |object| {
        object
            .meta()
            .name
            .clone()
            .map(|name| format!("{kind} {name}"))
    })
}
