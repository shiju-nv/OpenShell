// SPDX-License-Identifier: Apache-2.0

//! GPU workloads run in sandboxes that request a GPU with `--gpu`.
//!
//! The workloads come from a manifest that `mise run e2e:workloads:build`
//! writes (see this suite's README). Each entry names an image and the
//! command to run in it, and whether the command should pass or fail. The
//! suite needs a gateway whose compute driver can give a sandbox a GPU.

use std::path::Path;

use serde::Deserialize;
use testkit::sdk::{DeleteOptions, SandboxPhase};
use testkit::{Context, DELETE_TIMEOUT, Error, READY_TIMEOUT, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The path of the workload manifest.
const MANIFEST_ENV: &str = "OPENSHELL_TEST_GPU_WORKLOAD_MANIFEST";
const SUCCESS_MARKER: &str = "OPENSHELL_GPU_WORKLOAD_SUCCESS";
const FAILURE_MARKER: &str = "OPENSHELL_GPU_WORKLOAD_FAILURE";

#[derive(Debug, Deserialize)]
struct Manifest {
    workloads: Vec<Workload>,
}

#[derive(Debug, Deserialize)]
struct Workload {
    name: String,
    image: String,
    command: Vec<String>,
    expect: Expectation,
    #[serde(default)]
    requirements: Requirements,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Expectation {
    Pass,
    Fail,
}

impl Expectation {
    /// The phase the sandbox ends in.
    fn phase(self) -> SandboxPhase {
        match self {
            Self::Pass => SandboxPhase::Completed,
            Self::Fail => SandboxPhase::Error,
        }
    }

    /// The marker the workload prints.
    fn marker(self) -> &'static str {
        match self {
            Self::Pass => SUCCESS_MARKER,
            Self::Fail => FAILURE_MARKER,
        }
    }

    fn accepts_exit_code(self, code: i32) -> bool {
        (code == 0) == (self == Self::Pass)
    }
}

#[derive(Debug, Default, Deserialize)]
struct Requirements {
    #[serde(default)]
    gpu: bool,
}

/// The manifest's GPU workloads. A missing, empty, or unreadable manifest
/// fails the test.
fn gpu_workloads() -> testkit::Result<Vec<Workload>> {
    let path = testkit::required_env(MANIFEST_ENV, "the GPU workload manifest")?;
    let contents = std::fs::read_to_string(Path::new(&path))
        .context(format!("read the GPU workload manifest {path}"))?;
    let manifest: Manifest = serde_yml::from_str(&contents)
        .map_err(|err| Error::msg(format!("parse the GPU workload manifest {path}: {err}")))?;
    let workloads: Vec<_> = manifest
        .workloads
        .into_iter()
        .filter(|workload| workload.requirements.gpu)
        .collect();
    testkit::ensure!(
        !workloads.is_empty(),
        "the GPU workload manifest {path} has no workloads that require a GPU"
    );
    for workload in &workloads {
        testkit::ensure!(
            !workload.command.is_empty(),
            "workload {} in {path} has no command",
            workload.name
        );
    }
    Ok(workloads)
}

/// Run `workload` with `sandbox create --gpu --from <image> -- <command>` in
/// a sandbox named `name`, and check that it ends as the manifest expects.
async fn run_workload(cx: &Context, name: &str, workload: &Workload) -> testkit::Result {
    let expect = workload.expect;
    let mut args = vec![
        "sandbox",
        "create",
        "--name",
        name,
        "--no-tty",
        "--gpu",
        "--from",
        &workload.image,
        "--",
    ];
    args.extend(workload.command.iter().map(String::as_str));
    // `cx.cli` allows five minutes; pulling a CUDA image and running the
    // workload can take longer.
    let output = cx.cli_spawn(args)?.output(READY_TIMEOUT).await?;
    let printed = output.output();
    testkit::ensure!(
        expect.accepts_exit_code(output.exit_code),
        "expected to {expect:?}, but `{}` exited {}:\n{printed}",
        output.command,
        output.exit_code
    );

    let sandbox = cx.adopt(name).await.context(format!(
        "`{}` exited {}:\n{printed}",
        output.command, output.exit_code
    ))?;
    // The phase can trail the CLI's exit by a status update.
    let finished = sandbox.wait_finished().await?;
    testkit::ensure!(
        finished.phase == expect.phase() && finished.exit_code == Some(output.exit_code),
        "left sandbox {name} in phase {:?} with exit code {:?}; expected {:?} with Some({})",
        finished.phase,
        finished.exit_code,
        expect.phase(),
        output.exit_code
    );
    testkit::ensure!(
        printed.contains(expect.marker()),
        "did not print {}:\n{printed}",
        expect.marker()
    );
    Ok(())
}

/// Delete sandbox `name` if it exists and wait until it is gone, so the next
/// workload can have the GPU.
async fn delete_sandbox(cx: &Context, name: &str) -> testkit::Result {
    let client = cx.client();
    client
        .delete_sandbox(
            name,
            DeleteOptions {
                allow_missing: true,
            },
        )
        .await
        .context(format!("delete sandbox {name}"))?;
    client
        .wait_deleted(name, DELETE_TIMEOUT, None)
        .await
        .context(format!("wait for sandbox {name} to be deleted"))?;
    Ok(())
}

/// Each GPU workload in the manifest, run with `sandbox create --gpu --from
/// <image> -- <command>`, ends as the manifest expects. One that should pass
/// exits 0, prints the success marker and leaves the sandbox Completed. One
/// that should fail exits non-zero, prints the failure marker and leaves the
/// sandbox in Error with that exit code.
///
/// The workloads run one at a time, since a host with one GPU can't give it
/// to two sandboxes at once. Each sandbox is deleted before the next workload
/// starts. Every workload runs, and the test reports all that failed; if a
/// sandbox can't be deleted, the test stops there.
#[testkit::test]
async fn gpu_workloads_end_as_the_manifest_expects(cx: &mut Context) -> testkit::Result {
    let mut failures = Vec::new();
    for (index, workload) in gpu_workloads()?.iter().enumerate() {
        let name = cx.name(&format!("gpu{index}"));
        cx.track(&name);
        let label = format!("workload {} ({})", workload.name, workload.image);
        if let Err(err) = run_workload(cx, &name, workload).await {
            failures.push(format!("{label}: {err}"));
        }
        if let Err(err) = delete_sandbox(cx, &name).await {
            failures.push(format!(
                "{label}: {err}; stopped, since the sandbox may still hold the GPU"
            ));
            break;
        }
    }
    testkit::ensure!(failures.is_empty(), "{}", failures.join("\n\n"));
    Ok(())
}
