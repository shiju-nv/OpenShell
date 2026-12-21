// SPDX-License-Identifier: Apache-2.0

//! The upstream `modelcontextprotocol/conformance` client scenarios, with the
//! reference client in a sandbox, so its MCP traffic crosses the sandbox's
//! MCP proxy.
//!
//! Each test runs one scenario. The upstream runner runs on the test host,
//! starts its MCP test server on a random port, and runs `runner-shim.mjs` as
//! its client command. The shim posts the server URL to a bridge this test
//! serves on loopback. The bridge sets the sandbox's policy to allow that
//! server, runs the reference client in the sandbox against it at
//! `host.openshell.internal`, and returns the client's output, which the
//! runner then checks. The runner gets a clean environment, without gateway
//! configuration or credentials.
//!
//! The environment publishes the conformance image, built from `image/`, as
//! [`IMAGE_ENV`], and the runner directory as [`RUNNER_ENV`]; the README
//! describes both.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use host_server_support::TEST_HOST;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use testkit::sdk::{ExecOptions, WorkspaceScopedClient};
use testkit::{Context, Result, ResultExt as _, Sandbox, policy};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::Mutex;

/// The conformance image built from `image/Dockerfile`, for the sandbox.
const IMAGE_ENV: &str = "OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE";
/// The runner directory on the test host, laid out as the README describes.
const RUNNER_ENV: &str = "OPENSHELL_TEST_MCP_CONFORMANCE_RUNNER";
/// The MCP revision the scenarios run under.
const SPEC_VERSION: &str = "2025-11-25";
/// How long the reference client may run in the sandbox.
const CLIENT_TIMEOUT: Duration = Duration::from_mins(2);
/// How long the runner waits for one client run: the bridge's policy reload
/// (`policy::set` waits up to two minutes) and the client, plus a minute of
/// slack. The row's `test_timeout` in `ci-matrix.yaml` must exceed sandbox
/// readiness, this and teardown.
const RUNNER_TIMEOUT: Duration = Duration::from_mins(5);
/// The scenario variables the runner sets for its client command. The
/// bridge rejects any others, so the runner can't set the client's
/// environment.
const SCENARIO_ENV: &[&str] = &[
    "MCP_CONFORMANCE_SCENARIO",
    "MCP_CONFORMANCE_CONTEXT",
    "MCP_CONFORMANCE_PROTOCOL_VERSION",
];
/// Where the image keeps the conformance checkout.
const CONFORMANCE_DIR: &str = "/opt/mcp-conformance";
const MAX_BRIDGE_REQUEST: usize = 256 * 1024;

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The client initializes a session through the proxy.
#[testkit::test]
async fn initialize(cx: &mut Context) -> testkit::Result {
    run_scenario(cx, "initialize", EVERYTHING_CLIENT).await
}

/// The client lists and calls a tool through the proxy.
#[testkit::test]
async fn tools_call(cx: &mut Context) -> testkit::Result {
    run_scenario(cx, "tools_call", "test2.ts").await
}

/// A form elicitation request reaches the client through the proxy, and its
/// reply applies the schema defaults (SEP-1034).
#[testkit::test]
async fn elicitation_sep1034_client_defaults(cx: &mut Context) -> testkit::Result {
    run_scenario(cx, "elicitation-sep1034-client-defaults", EVERYTHING_CLIENT).await
}

/// The reference client that handles most scenarios.
const EVERYTHING_CLIENT: &str = "everything-client.ts";

/// Run the upstream runner for `scenario`, with the bridge running `client`
/// (a file in `examples/clients/typescript`) for it. Fails unless the runner
/// passes the scenario.
async fn run_scenario(cx: &Context, scenario: &str, client: &'static str) -> Result {
    let image = testkit::required_env(
        IMAGE_ENV,
        "the MCP conformance image built from tests/suites/features/mcp-conformance/image",
    )?;
    let runner = PathBuf::from(testkit::required_env(
        RUNNER_ENV,
        "the directory with the upstream MCP conformance runner and its Node",
    )?);

    // The server's port is known only once the runner starts it, so the
    // sandbox starts without network access and the bridge allows it.
    let sandbox = cx
        .sandbox("mcp")
        .image(&image)
        .policy(policy::from_yaml(&client_policy(""))?)
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let bridge = Bridge {
        client: cx.client().clone(),
        sandbox: Arc::new(sandbox),
        script: client,
        // The runner runs one client at a time; this keeps it that way.
        running: Arc::new(Mutex::new(())),
    };
    let port = bridge.serve().await?;

    let home = tempfile::tempdir().context("create the runner's home")?;
    let output = runner_command(&runner, home.path(), scenario, port)
        .spawn()
        .context(format!(
            "start the conformance runner in {}",
            runner.display()
        ))?
        .wait_with_output()
        .await
        .context("wait for the conformance runner")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    testkit::ensure!(
        output.status.success(),
        "MCP conformance scenario {scenario} failed ({}):\n{stdout}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// The upstream runner for `scenario`, with the bridge on `bridge_port`. It
/// gets a clean environment and `home`, so it sees no gateway configuration
/// or credentials.
fn runner_command(runner: &Path, home: &Path, scenario: &str, bridge_port: u16) -> Command {
    let node = runner.join("bin/node");
    let shim = format!(
        "{} {}",
        node.display(),
        runner.join("openshell/runner-shim.mjs").display()
    );
    let mut command = Command::new(&node);
    command
        .arg(runner.join("conformance/dist/index.js"))
        .args(["client", "--command", &shim, "--scenario", scenario])
        .args(["--spec-version", SPEC_VERSION, "--expected-failures"])
        .arg(runner.join("openshell/expected-failures.yml"))
        .args(["--timeout", &RUNNER_TIMEOUT.as_millis().to_string()])
        .current_dir(home)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env(
            "MCP_CONFORMANCE_BRIDGE_URL",
            format!("http://127.0.0.1:{bridge_port}/run"),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

/// What the shim posts to `/run`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunRequest {
    server_url: String,
    #[serde(default)]
    env: HashMap<String, String>,
}

/// What the bridge answers: the client's exit code and output, which the
/// shim passes on to the runner.
#[derive(Serialize)]
struct ClientRun {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

impl ClientRun {
    /// A failed run, for a request the bridge couldn't run the client for.
    fn failed(error: &testkit::Error) -> Self {
        Self {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("the bridge could not run the client: {error}\n"),
        }
    }
}

/// The bridge the shim posts to: it runs the reference client in the sandbox
/// for each `POST /run`.
#[derive(Clone)]
struct Bridge {
    client: WorkspaceScopedClient,
    sandbox: Arc<Sandbox>,
    script: &'static str,
    running: Arc<Mutex<()>>,
}

impl Bridge {
    /// Serve on a loopback port, until the test ends, and return the port.
    async fn serve(self) -> Result<u16> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind the bridge")?;
        let port = listener
            .local_addr()
            .context("read the bridge address")?
            .port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let bridge = self.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| bridge.clone().handle(request));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Ok(port)
    }

    async fn handle(
        self,
        request: Request<Incoming>,
    ) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
        if request.method() != Method::POST || request.uri().path() != "/run" {
            return Ok(reply(StatusCode::NOT_FOUND, "not found".into()));
        }
        let body = match Limited::new(request.into_body(), MAX_BRIDGE_REQUEST)
            .collect()
            .await
        {
            Ok(body) => body.to_bytes(),
            Err(error) => {
                return Ok(reply(
                    StatusCode::BAD_REQUEST,
                    format!("read the request: {error}"),
                ));
            }
        };
        let request: RunRequest = match serde_json::from_slice(&body) {
            Ok(request) => request,
            Err(error) => return Ok(reply(StatusCode::BAD_REQUEST, error.to_string())),
        };
        if let Some(name) = request
            .env
            .keys()
            .find(|name| !SCENARIO_ENV.contains(&name.as_str()))
        {
            return Ok(reply(
                StatusCode::BAD_REQUEST,
                format!("env has the unsupported variable {name}"),
            ));
        }
        let run = self
            .run_client(&request.server_url, request.env)
            .await
            .unwrap_or_else(|error| ClientRun::failed(&error));
        let body = serde_json::to_string(&run).unwrap_or_default();
        let mut response = Response::new(Full::new(Bytes::from(body)));
        response.headers_mut().insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/json"),
        );
        Ok(response)
    }

    /// Allow the runner's server at `server_url` and run the reference
    /// client against it in the sandbox.
    async fn run_client(
        &self,
        server_url: &str,
        env: HashMap<String, String>,
    ) -> Result<ClientRun> {
        let _running = self.running.lock().await;
        let (port, path) = runner_server(server_url)?;
        // Each client run gets the server the runner started for it.
        policy::set(
            &self.sandbox,
            &policy::from_yaml(&client_policy(&mcp_server_policy(port, &path)))?,
        )
        .await?;

        let command = [
            format!("{CONFORMANCE_DIR}/node_modules/.bin/tsx"),
            format!("examples/clients/typescript/{}", self.script),
            format!("http://{TEST_HOST}:{port}{path}"),
        ];
        let options = ExecOptions {
            workdir: Some(CONFORMANCE_DIR.to_string()),
            environment: env,
            timeout: Some(CLIENT_TIMEOUT),
            ..ExecOptions::default()
        };
        let result = self
            .client
            .exec(self.sandbox.name(), &command, options)
            .await
            .context(format!(
                "run the reference client in sandbox {}",
                self.sandbox.name()
            ))?;
        Ok(ClientRun {
            exit_code: result.exit_code,
            stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&result.stderr).into_owned(),
        })
    }
}

fn reply(status: StatusCode, error: String) -> Response<Full<Bytes>> {
    let body = serde_json::json!({ "error": error }).to_string();
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
}

/// The port and path of the runner's test server. The runner shares the
/// host's network and reports its server on loopback, which the sandbox
/// reaches as `host.openshell.internal`.
fn runner_server(url: &str) -> Result<(u16, String)> {
    let uri: Uri = url.parse().map_err(|error| {
        testkit::Error::msg(format!(
            "the runner reported an invalid server URL {url:?}: {error}"
        ))
    })?;
    testkit::ensure!(
        uri.scheme_str() == Some("http")
            && matches!(uri.host(), Some("localhost" | "127.0.0.1" | "[::1]")),
        "the runner's server URL {url:?} isn't plain HTTP on loopback"
    );
    let port = uri
        .port_u16()
        .ok_or_else(|| testkit::Error::msg(format!("the server URL {url:?} has no port")))?;
    Ok((port, uri.path().to_string()))
}

/// The client sandbox's policy: the conformance image's files, and the
/// `network_policies` section `network`, or no network access when empty.
fn client_policy(network: &str) -> String {
    let network = if network.is_empty() {
        "network_policies: {}\n"
    } else {
        network
    };
    format!(
        "version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/bin, /usr, /lib, /lib64, /proc, /sys, /dev/urandom, /etc, /opt, /var/log]
  read_write: [/sandbox, /tmp, /dev/null, /home/sandbox]
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
{network}"
    )
}

/// A `network_policies` section that lets the reference client speak MCP to
/// the runner's server on `port` and `path`. The values are JSON, which is
/// valid YAML, so they need no escaping.
fn mcp_server_policy(port: u16, path: &str) -> String {
    let endpoint = serde_json::json!({
        "host": TEST_HOST,
        "port": port,
        "path": path,
        "protocol": "mcp",
        "enforcement": "enforce",
        "mcp": {
            "versions": [SPEC_VERSION],
            "max_body_bytes": 131_072,
            "allow_all_known_mcp_methods": true,
        },
        "rules": [{"allow": {}}],
    });
    let binaries = serde_json::json!([
        {"path": "/usr/bin/env"},
        {"path": "/usr/local/bin/node"},
        {"path": format!("{CONFORMANCE_DIR}/node_modules/.bin/*")},
    ]);
    format!(
        "network_policies:\n  mcp_conformance:\n    name: mcp_conformance\n    endpoints: [{endpoint}]\n    binaries: {binaries}\n"
    )
}
