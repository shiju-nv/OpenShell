// SPDX-License-Identifier: Apache-2.0

//! make and gcc building the small C project in the make image
//! (`make/Dockerfile`).

use testkit::{Context, ResultExt as _, policy};

const IMAGE_ENV: &str = "OPENSHELL_TEST_MAKE_IMAGE";
const DEFAULT_IMAGE: &str = "ghcr.io/ai-openshell/openshell/e2e-workloads:make-latest";
const PROJECT: &str = "/sandbox/project";

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// `make` builds a C program in a sandbox, the program runs, and `make -q`
/// then finds nothing to rebuild.
#[testkit::test]
async fn make_builds_a_c_program(cx: &mut Context) -> testkit::Result {
    let image = testkit::image_from_env(IMAGE_ENV, DEFAULT_IMAGE);
    let sandbox = cx
        .sandbox("make")
        .image(image)
        .policy(policy::base())
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;

    sandbox
        .exec(["make", "--version"])
        .await?
        .success()
        .context("run make --version")?;
    sandbox
        .exec(["make", "-C", PROJECT])
        .await?
        .success()
        .context("build the project")?;
    sandbox
        .exec([&format!("{PROJECT}/hello")])
        .await?
        .expect_stdout("hello from make\n")?;
    sandbox
        .exec(["make", "-C", PROJECT, "-q"])
        .await?
        .success()
        .context("make -q after the build: something needs rebuilding")?;
    Ok(())
}
