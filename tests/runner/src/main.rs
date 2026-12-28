// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `openshell-test-runner`: build a test family for tmachine guests, and run
//! it in one tmachine environment.
//!
//! Run it through `nix run .#openshell-test-runner -- <command>`, which
//! provides the guest cross-compilation toolchain, QEMU, Ansible, and the
//! tmachine configuration.

use std::ffi::OsString;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};

use crate::execute::{Run, Status};

mod bundle;
mod disruption;
mod execute;
mod matrix;
mod test_env;

#[derive(Parser)]
#[command(name = "openshell-test-runner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a test family's bundle for the guest into a directory, for
    /// `run --bundle`.
    Build(BuildArgs),
    /// Boot a tmachine environment with OpenShell installed, run a test
    /// family in it, and check the results.
    Run(Box<RunArgs>),
    /// Print the rows of a matrix file as the JSON a GitHub Actions job's
    /// `strategy.matrix` reads.
    Matrix(MatrixArgs),
}

/// The tests to build or run.
#[derive(Args)]
struct Selection {
    /// The test family: the path of a workspace under `tests/suites/`, e.g.
    /// `conformance` or `drivers/kubernetes`.
    #[arg(long)]
    family: String,
    /// Only these packages of the family [default: every package].
    #[arg(long = "package", short = 'p', value_name = "PACKAGE")]
    packages: Vec<String>,
}

#[derive(Args)]
struct BuildArgs {
    #[command(flatten)]
    selection: Selection,
    /// The directory to write the bundle to. It must be empty or missing.
    #[arg(long, value_name = "DIR")]
    out: PathBuf,
}

#[derive(Args)]
struct RunArgs {
    /// The tmachine environment to boot, e.g. `ubuntu-k3s`.
    #[arg(long)]
    environment: String,
    /// The environment's boot files. Without it, the program named by
    /// TMACHINE_RESOLVE_ENVIRONMENT prints them (the `nix run
    /// .#openshell-test-runner` wrapper sets it).
    #[arg(long, value_name = "DIR")]
    environment_dir: Option<PathBuf>,
    /// The tmachine installer that installs OpenShell, e.g. `k3s`.
    #[arg(long)]
    installer: String,
    /// Run `--suite` from this matrix file, such as
    /// `tests/suites/ci-matrix.yaml`: its family, package, disruption, test
    /// threads and test timeout, as if they were given as flags.
    #[arg(long, value_name = "FILE", requires = "suite")]
    matrix: Option<PathBuf>,
    /// A name under `suites` in the `--matrix` file, e.g. `features/cdi`.
    #[arg(long, requires = "matrix")]
    suite: Option<String>,
    /// The test family: the path of a workspace under `tests/suites/`, e.g.
    /// `conformance` or `drivers/kubernetes`.
    #[arg(long, required_unless_present = "matrix", conflicts_with = "matrix")]
    family: Option<String>,
    /// Only these packages of the family [default: every package].
    #[arg(
        long = "package",
        short = 'p',
        value_name = "PACKAGE",
        conflicts_with = "matrix"
    )]
    packages: Vec<String>,
    /// Narrow the tests that run; repeat to run the tests that match any
    /// filter. Without `--program` a filter is a nextest filterset, e.g.
    /// `test(/^smoke::/)`. With it, a filter is a part of a test's name, e.g.
    /// `smoke::`, as the program takes them.
    #[arg(long, value_name = "FILTER")]
    filter: Vec<String>,
    /// Run the family's bundle that `build` wrote to this directory instead
    /// of building it. `--package` then selects the tests to run from it.
    #[arg(long, value_name = "DIR", conflicts_with = "program")]
    bundle: Option<PathBuf>,
    /// Run this prebuilt testkit program, such as `openshell-conformance`,
    /// instead of building the family's tests. It must be a static binary for
    /// the guest's architecture (a `*-unknown-linux-musl` build) with the
    /// `nextest` subcommand.
    #[arg(long, value_name = "PATH", conflicts_with = "packages")]
    program: Option<PathBuf>,
    /// Maximum number of tests nextest runs at once [default: 1].
    #[arg(long, value_name = "N", conflicts_with = "matrix")]
    test_threads: Option<NonZeroUsize>,
    /// Terminate each test after this many seconds instead of two minutes. It
    /// applies to every test in the run, so put slow tests in rows of their
    /// own. It must be shorter than the whole run's limit.
    #[arg(
        long,
        value_name = "SECS",
        conflicts_with_all = ["program", "matrix"],
        value_parser = clap::value_parser!(u64).range(1..execute::RUN_TIMEOUT.as_secs())
    )]
    test_timeout: Option<u64>,
    /// The gateway name the installer registers with the CLI. The k3s and
    /// `binaries` installers register `openshell`.
    #[arg(long, default_value = "openshell")]
    gateway: String,
    /// For a continuity family: run each scenario's `seed` test, apply this
    /// disruption to the environment, and then run each `verify` test, e.g.
    /// `gateway-restart`.
    #[arg(
        long,
        value_name = "NAME",
        value_parser = disruption::find,
        conflicts_with_all = ["filter", "program", "matrix"]
    )]
    disruption: Option<&'static disruption::Disruption>,
    /// Keep the VM running after the tests until Enter is pressed.
    #[arg(long)]
    keep: bool,
    /// Where to write `junit.xml`, `nextest.log` and, after a failure, the
    /// guest's diagnostics.
    #[arg(long, default_value = "artifacts/test-results")]
    results: PathBuf,
}

#[derive(Args)]
struct MatrixArgs {
    /// The matrix file, such as `tests/suites/ci-matrix.yaml`.
    #[arg(long, value_name = "FILE")]
    file: PathBuf,
    /// Only the suites whose path is this workspace or under it, e.g.
    /// `drivers` for `drivers/kubernetes`.
    #[arg(long)]
    family: Option<String>,
    /// Include the rows whose installer runs the standalone Kubernetes
    /// compute driver, which needs its binary in the integration inputs.
    #[arg(long)]
    kubernetes_driver: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    // A SIGTERM from CI cancellation must not leave QEMU holding the SSH port.
    let result = match cli.command {
        Command::Build(args) => tmachine::until_signal(build(args)).await,
        Command::Run(args) => tmachine::until_signal(run(*args)).await,
        Command::Matrix(args) => Ok(print_matrix(&args)),
    };
    match result {
        // Exit at once: a blocking build or stdin read would otherwise hold
        // up the runtime's shutdown.
        Err(status) => std::process::exit(status),
        Ok(Ok(code)) => code,
        Ok(Err(error)) => {
            eprintln!("error: {error:#}");
            annotate("E2E suites: runner error", &format!("{error:#}"));
            ExitCode::from(execute::ERROR_EXIT)
        }
    }
}

async fn build(args: BuildArgs) -> Result<ExitCode> {
    let root = repo_root()?;
    let Selection { family, packages } = args.selection;
    let out = args.out;
    // The build blocks, so it runs off the runtime thread to keep the signal
    // handlers responsive.
    tokio::task::spawn_blocking(move || {
        bundle::build(&root, &family, &packages, &out)?;
        eprintln!("==> wrote the {family} bundle to {}", out.display());
        anyhow::Ok(())
    })
    .await
    .context("build task panicked")??;
    Ok(ExitCode::SUCCESS)
}

fn print_matrix(args: &MatrixArgs) -> Result<ExitCode> {
    let matrix = matrix::Matrix::load(&args.file)?;
    check_suites(&matrix)?;
    let select = matrix::Select {
        family: args.family.as_deref(),
        kubernetes_driver: args.kubernetes_driver,
    };
    let jobs = matrix.jobs(&select)?;
    println!("{}", serde_json::json!({ "include": jobs }));
    Ok(ExitCode::SUCCESS)
}

/// Check every suite's flags, so a bad value fails before any job starts.
fn check_suites(matrix: &matrix::Matrix) -> Result<()> {
    for (name, suite) in matrix.suites() {
        let argv = ["runner", "run", "--environment", "-", "--installer", "-"]
            .map(String::from)
            .into_iter()
            .chain(suite.flags());
        parse_run(argv).with_context(|| format!("suite {name}"))?;
    }
    Ok(())
}

/// `argv`, a `run` command line, with the `--matrix` suite's flags in place
/// of `--matrix` and `--suite`, parsed again so they get the checks typed
/// flags get.
fn with_suite(
    argv: impl IntoIterator<Item = OsString>,
    file: &Path,
    name: &str,
) -> Result<RunArgs> {
    let matrix = matrix::Matrix::load(file)?;
    let flags = matrix.suite(name)?.flags();
    let mut argv = argv.into_iter();
    let mut kept = Vec::new();
    while let Some(arg) = argv.next() {
        match arg.to_str() {
            Some("--matrix" | "--suite") => {
                argv.next();
            }
            Some(arg) if arg.starts_with("--matrix=") || arg.starts_with("--suite=") => {}
            _ => kept.push(arg),
        }
    }
    kept.extend(flags.into_iter().map(OsString::from));
    parse_run(kept).with_context(|| format!("suite {name} in {}", file.display()))
}

fn parse_run<T: Into<OsString> + Clone>(argv: impl IntoIterator<Item = T>) -> Result<RunArgs> {
    // Keep clap's first line, without its usage and help hint.
    let cli = Cli::try_parse_from(argv).map_err(|error| {
        let message = error.to_string();
        let line = message.lines().next().unwrap_or_default();
        anyhow::anyhow!("{}", line.trim_start_matches("error: "))
    })?;
    match cli.command {
        Command::Run(args) => Ok(*args),
        _ => unreachable!("the command line is a run"),
    }
}

async fn run(args: RunArgs) -> Result<ExitCode> {
    let args = match (&args.matrix, &args.suite) {
        (Some(file), Some(suite)) => with_suite(std::env::args_os(), file, suite)?,
        _ => args,
    };
    let root = repo_root()?;
    let family = args.family.as_deref().context("--family is required")?;
    let packages = &args.packages;
    family_workspace(&root, family)?;
    let results = std::path::absolute(&args.results)
        .with_context(|| format!("resolve {}", args.results.display()))?;

    let mut filters = args.filter.clone();
    let bundle = if let Some(program) = &args.program {
        eprintln!("==> using the prebuilt {}", program.display());
        bundle::program(program)?
    } else if let Some(dir) = &args.bundle {
        eprintln!("==> using the prebuilt bundle {}", dir.display());
        // A prebuilt bundle may hold more packages than were asked for.
        filters = bundle::narrow(packages, &filters);
        bundle::prebuilt(dir, family, packages)?
    } else {
        // The builds block, so they run off the runtime thread to keep the
        // signal handlers responsive.
        tokio::task::spawn_blocking({
            let (root, family, packages) = (root.clone(), family.to_string(), packages.clone());
            move || bundle::build_temp(&root, &family, &packages)
        })
        .await
        .context("build task panicked")??
    };

    let tmachine = load_tmachine()?;
    let status = execute::run(
        &tmachine,
        &Run {
            environment: &args.environment,
            environment_dir: args.environment_dir.as_deref(),
            installer: &args.installer,
            gateway: &args.gateway,
            bundle: &bundle,
            filters: &filters,
            test_threads: args.test_threads,
            test_timeout: args.test_timeout.and_then(NonZeroU64::new),
            results: &results,
            keep: args.keep,
            disruption: args.disruption,
        },
    )
    .await;

    let label = format!("{} / {} / {family}", args.environment, args.installer);
    eprintln!("\n{label}: {status}");
    eprintln!("Results: {}", results.display());
    match &status {
        Status::Passed => {}
        Status::Failed => annotate("E2E suites: test failure", &format!("{label}: {status}")),
        Status::Error(_) => annotate("E2E suites: runner error", &format!("{label}: {status}")),
    }
    Ok(status.exit_code())
}

/// The workspace directory of `family`, a relative path under
/// `tests/suites/` such as `drivers/kubernetes`. Each part of the path must be a
/// plain name, so it can't be absolute or leave `tests/suites/`.
fn family_workspace(root: &Path, family: &str) -> Result<PathBuf> {
    let plain = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    ensure!(
        family.split('/').all(plain),
        "--family must be the path of a workspace under tests/suites/, such as conformance or drivers/kubernetes, got {family:?}"
    );
    Ok(root.join("tests/suites").join(family))
}

/// On GitHub Actions, show `message` as an error on the run's summary page.
fn annotate(title: &str, message: &str) {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return;
    }
    let message = message
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A");
    println!("::error title={title}::{message}");
}

/// Load the tmachine configuration. Its playbooks are store paths, and its
/// relative inputs resolve against TMACHINE_ARTIFACTS.
fn load_tmachine() -> Result<tmachine::config::Config> {
    let path = std::env::var_os("TMACHINE_CONFIG").context(
        "TMACHINE_CONFIG is not set; run through `nix run .#openshell-test-runner`, which provides it",
    )?;
    tmachine::config::Config::load(Path::new(&path))
}

fn repo_root() -> Result<PathBuf> {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("run git rev-parse")?;
    ensure!(
        output.status.success(),
        "not inside the OpenShell repository"
    );
    Ok(PathBuf::from(String::from_utf8(output.stdout)?.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threads_accepts_a_positive_count_for_programs_and_bundles() {
        let args = [
            "runner",
            "run",
            "--environment",
            "ubuntu-k3s",
            "--installer",
            "k3s",
            "--family",
            "conformance",
            "--test-threads",
        ];
        assert!(Cli::try_parse_from(args.into_iter().chain(["0", "--program", "p"])).is_err());
        for source in ["--program", "--bundle"] {
            let cli = Cli::try_parse_from(args.into_iter().chain(["4", source, "p"])).unwrap();
            let Command::Run(run) = cli.command else {
                panic!("not run")
            };
            assert_eq!(run.test_threads.map(NonZeroUsize::get), Some(4));
        }
    }

    #[test]
    fn test_timeout_is_seconds_below_the_run_limit_for_nextest_bundles() {
        let args = [
            "runner",
            "run",
            "--environment",
            "ubuntu-k3s",
            "--installer",
            "k3s-ha",
            "--family",
            "drivers/kubernetes",
            "--test-timeout",
        ];
        let parse = |extra: &[&str]| Cli::try_parse_from(args.iter().chain(extra));
        let Command::Run(run) = parse(&["1200", "--bundle", "b"]).unwrap().command else {
            panic!("not run")
        };
        assert_eq!(run.test_timeout, Some(1200));
        assert!(parse(&["2699"]).is_ok());
        for bad in ["0", "2700", "1.5", "20m"] {
            assert!(parse(&[bad]).is_err(), "{bad}");
        }
        assert!(parse(&["1200", "--program", "p"]).is_err());
    }

    /// The repository's matrix file reads and every suite's flags parse.
    /// Branch Checks runs this; the Nix build, which sees only the runner's
    /// sources, skips it.
    #[test]
    fn the_ci_matrix_is_valid() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../suites/ci-matrix.yaml");
        if path.exists()
            && let Err(error) = matrix::Matrix::load(&path).and_then(|m| check_suites(&m))
        {
            panic!("{error:#}");
        }
    }

    #[test]
    fn family_is_a_path_under_tests_suites() {
        let root = Path::new("/repo");
        assert_eq!(
            family_workspace(root, "conformance").unwrap(),
            Path::new("/repo/tests/suites/conformance")
        );
        assert_eq!(
            family_workspace(root, "drivers/podman").unwrap(),
            Path::new("/repo/tests/suites/drivers/podman")
        );
        for family in [
            "",
            "/etc",
            "drivers/",
            "drivers//podman",
            "../tests",
            "drivers/../..",
            ".",
            "..",
            "drivers/.",
            "a b",
        ] {
            assert!(family_workspace(root, family).is_err(), "{family:?}");
        }
    }
}
