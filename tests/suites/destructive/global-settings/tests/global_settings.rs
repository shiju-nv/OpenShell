// SPDX-License-Identifier: Apache-2.0

//! A gateway-global setting overrides the same key on every sandbox, blocks
//! sandbox writes to it, and hands control back when it is deleted.

use std::time::Duration;

use serde_json::Value;
use testkit::{Context, Poll, Sandbox, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// A registered boolean setting that does not change what these tests do.
/// Conformance expects it to have no global value, so the test deletes it
/// when it finishes, even on failure.
const KEY: &str = "ocsf_json_enabled";
/// How the CLI shows a setting with no value.
const UNSET: &str = "<unset>";

/// A sandbox setting reads back and deletes while the key has no global value;
/// a global value then blocks sandbox writes and deletes, and once deleted,
/// sandbox writes work again.
#[testkit::test]
async fn global_setting_overrides_sandbox_setting(cx: &mut Context) -> testkit::Result {
    testkit::require_disposable_gateway()?;
    let cli = cx.cli_handle();
    cx.on_cleanup(format!("delete global setting {KEY}"), async move || {
        delete_global_setting(&cli).await
    });
    delete_global_setting(&cx.cli_handle()).await?;

    let sandbox = cx
        .sandbox("gs")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    expect_sandbox_setting(cx, &sandbox, UNSET, "unset").await?;

    set_sandbox_setting(cx, &sandbox, "true").await?.success()?;
    expect_sandbox_setting(cx, &sandbox, "true", "sandbox").await?;

    let deleted = cx
        .cli(["settings", "delete", sandbox.name(), "--key", KEY])
        .await?
        .success()?;
    testkit::ensure!(
        deleted.output().contains("Deleted sandbox setting"),
        "expected the sandbox delete to confirm:\n{}",
        deleted.output()
    );
    expect_sandbox_setting(cx, &sandbox, UNSET, "unset").await?;

    // Set it on the sandbox again, so the global value has one to override.
    set_sandbox_setting(cx, &sandbox, "true").await?.success()?;

    let set_global = cx
        .cli([
            "settings", "set", "--global", "--key", KEY, "--value", "false", "--yes",
        ])
        .await?
        .success()?;
    testkit::ensure!(
        set_global
            .output()
            .contains(&format!("Set global setting {KEY}=false")),
        "expected the global set to confirm:\n{}",
        set_global.output()
    );

    let blocked_set = set_sandbox_setting(cx, &sandbox, "true").await?.failure()?;
    testkit::ensure!(
        blocked_set.output().contains("is managed"),
        "expected the sandbox set to fail because the key is managed globally:\n{}",
        blocked_set.output()
    );
    cx.cli(["settings", "delete", sandbox.name(), "--key", KEY])
        .await?
        .failure()?;

    let global = read_global_setting(cx).await?;
    testkit::ensure!(
        global == "false",
        "expected global {KEY} to be false, got {global}"
    );

    let deleted_global = cx
        .cli(["settings", "delete", "--global", "--key", KEY, "--yes"])
        .await?
        .success()?;
    testkit::ensure!(
        deleted_global
            .output()
            .contains(&format!("Deleted global setting {KEY}")),
        "expected the global delete to confirm:\n{}",
        deleted_global.output()
    );
    let global = read_global_setting(cx).await?;
    testkit::ensure!(
        global == UNSET,
        "expected global {KEY} to be unset after delete, got {global}"
    );

    set_sandbox_setting(cx, &sandbox, "false")
        .await?
        .success()?;
    expect_sandbox_setting(cx, &sandbox, "false", "sandbox").await
}

async fn delete_global_setting(cli: &testkit::Cli) -> testkit::Result {
    cli.run(["settings", "delete", "--global", "--key", KEY, "--yes"])
        .await?
        .success()?;
    Ok(())
}

async fn set_sandbox_setting(
    cx: &Context,
    sandbox: &Sandbox,
    value: &str,
) -> testkit::Result<testkit::CliOutput> {
    cx.cli([
        "settings",
        "set",
        sandbox.name(),
        "--key",
        KEY,
        "--value",
        value,
    ])
    .await
}

/// Wait until `settings get` for the sandbox shows [`KEY`] with `value` from
/// `scope`.
async fn expect_sandbox_setting(
    cx: &Context,
    sandbox: &Sandbox,
    value: &str,
    scope: &str,
) -> testkit::Result {
    poll_until(
        &format!(
            "{KEY} on sandbox {} to be {value} ({scope})",
            sandbox.name()
        ),
        Duration::from_secs(10),
        Duration::from_secs(1),
        async || {
            let settings: Value = cx
                .cli(["settings", "get", sandbox.name(), "--json"])
                .await?
                .success()?
                .json()?;
            let setting = &settings["settings"][KEY];
            Ok(if setting["value"] == value && setting["scope"] == scope {
                Poll::Ready(())
            } else {
                Poll::Pending(format!("{KEY} is {setting}"))
            })
        },
    )
    .await
}

/// The gateway-global value of [`KEY`] as the CLI shows it, [`UNSET`] if none.
async fn read_global_setting(cx: &Context) -> testkit::Result<String> {
    let settings: Value = cx
        .cli(["settings", "get", "--global", "--json"])
        .await?
        .success()?
        .json()?;
    Ok(settings["settings"][KEY]
        .as_str()
        .unwrap_or(UNSET)
        .to_string())
}
