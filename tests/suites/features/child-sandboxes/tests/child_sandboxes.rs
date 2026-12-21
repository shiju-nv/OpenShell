// SPDX-License-Identifier: Apache-2.0

//! Child sandboxes and the MCP tools that manage them:
//! - the CLI creates, lists and deletes children, and refuses to delete a
//!   parent that still has one;
//! - a child follows its parent's policy and loses a provider its parent
//!   loses;
//! - an agent in a sandbox manages its children through
//!   `http://openshell.local/mcp`, and creates them only from templates
//!   labelled for agents;
//! - a host client uses the tools through `openshell mcp serve`.
//!
//! The gateway must have `experimental_enable_child_sandboxes = true` under
//! `[openshell.gateway]`. It must also write its OCSF events as JSONL
//! (`OPENSHELL_OCSF_JSON=1`) to a directory the tests can read, named by
//! `OPENSHELL_TEST_GATEWAY_OCSF_DIR`. Under `openshell-test-runner`, the
//! tmachine `k3s-child-sandboxes` installer does both
//! (`deploy/helm/openshell/ci/values-child-sandboxes.yaml`); against your own
//! gateway, set the variable yourself. A missing variable fails the test that
//! reads it; it never skips it.
//!
//! Each test creates its parent before its children, so cleanup deletes the
//! children first.

use std::time::Duration;

use host_server_support::{HttpRecorder, TEST_HOST, allow_host};
use sandbox_clients_support::{Request, http};
use serde_json::{Value, json};
use testkit::policy::{self, Access, Endpoint as _};
use testkit::{
    CliChild, Context, Credential, Error, Poll, Profile, Result, ResultExt as _, Sandbox,
    poll_until,
};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The directory the gateway writes its OCSF events to, as JSONL files.
const AUDIT_DIR_ENV: &str = "OPENSHELL_TEST_GATEWAY_OCSF_DIR";
const AUDIT_DIR_NEEDS: &str =
    "a gateway that writes its OCSF events as JSONL to the directory the variable names";

/// The label a template needs before an agent may create children from it.
const AGENT_USABLE_LABEL: &str = "openshell.ai/agent-usable=true";

/// The variable the test templates set in their sandboxes.
const TEMPLATE_MARK: &str = "E2E_TEMPLATE_MARK";

/// How long one MCP reply may take. `create_sandbox` waits up to 45 seconds
/// for the sandbox to be ready.
const REPLY_TIMEOUT: Duration = Duration::from_secs(90);

/// How long a sandbox created through MCP may take to become ready, after the
/// first `create_sandbox` call has waited its 45 seconds. With the 25 seconds
/// the agent test waits for its detached job and the 10 seconds for the audit
/// event, the waits of one test stay well inside the suite's 300 second
/// `test_timeout`, so a slow step fails with its own message.
const CHILD_READY_TIMEOUT: Duration = Duration::from_secs(90);

/// How long a parent's policy may take to reach its children.
const POLICY_SYNC_TIMEOUT: Duration = Duration::from_mins(1);

/// Sends the JSON-RPC request in `argv[1]` to the MCP endpoint a sandbox
/// serves its agent, and prints the status and body of the reply as one JSON
/// line. A request that fails without a reply is a result, not a crash. The
/// timeout matches [`REPLY_TIMEOUT`].
const MCP_CLIENT: &str = r#"
import json, sys, urllib.error, urllib.request

request = urllib.request.Request(
    "http://openshell.local/mcp",
    data=sys.argv[1].encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
try:
    with urllib.request.urlopen(request, timeout=90) as response:
        status, body = response.status, response.read()
except urllib.error.HTTPError as error:
    status, body = error.code, error.read()
except OSError as error:
    print(json.dumps({"error": str(error)}))
    sys.exit(0)
print(json.dumps({"status": status, "body": body.decode(errors="replace")}))
"#;

/// A long-running sandbox from the Python test image, which has the
/// `python3` the tests run their clients with.
async fn create_parent(cx: &Context, suffix: &str) -> Result<Sandbox> {
    cx.sandbox(suffix)
        .image(testkit::python_image())
        .command(["sleep", "infinity"])
        .create_ready()
        .await
}

/// A child of `parent` from the Python test image, created with
/// `sandbox create --parent`, because the SDK builder takes no parent yet.
async fn create_child(cx: &Context, suffix: &str, parent: &Sandbox) -> Result<Sandbox> {
    cx.cli_sandbox(suffix)
        .image(testkit::python_image())
        .args(["--parent", parent.name()])
        .command(["sleep", "infinity"])
        .create_ready()
        .await
}

/// The CLI creates a child under a parent and lists it there. A child of a
/// child is refused, and so is deleting a parent that has a child; once the
/// child is deleted, the parent can be.
#[testkit::test]
async fn children_are_created_listed_and_deleted_from_the_cli(cx: &mut Context) -> Result {
    let parent = create_parent(cx, "r").await?;
    let child = create_child(cx, "c", &parent).await?;

    let grandchild = cx
        .cli_sandbox("g")
        .image(testkit::python_image())
        .args(["--parent", child.name(), "--detach"])
        .run()
        .await?
        .failure()
        .context("create a child of a child")?;
    testkit::ensure!(
        grandchild
            .report_text()
            .contains("only one level of child sandboxes is supported"),
        "a child of a child was refused for another reason: {}",
        grandchild.output()
    );

    let children = ["sandbox", "list", "--parent", parent.name()];
    let listed = cx
        .cli_find_listed(&children, "sandboxes", child.name())
        .await?
        .ok_or_else(|| {
            Error::msg(format!(
                "{} is not listed under its parent {}",
                child.name(),
                parent.name()
            ))
        })?;
    testkit::ensure!(
        listed["parent"]["name"] == parent.name(),
        "{} is listed with another parent: {listed}",
        child.name()
    );
    testkit::ensure!(
        cx.cli_find_listed(&children, "sandboxes", parent.name())
            .await?
            .is_none(),
        "{} is listed among its own children",
        parent.name()
    );
    let all = cx.cli(["sandbox", "list"]).await?.success()?;
    testkit::ensure!(
        all.stdout.contains("PARENT"),
        "`sandbox list` shows no PARENT column while a child exists:\n{}",
        all.stdout
    );

    let refused = cx
        .cli(["sandbox", "delete", parent.name()])
        .await?
        .failure()
        .context("delete a parent that has a child")?;
    let reason = format!(
        "sandbox '{}' has 1 child sandbox; delete them first",
        parent.name()
    );
    testkit::ensure!(
        refused.report_text().contains(&reason),
        "deleting a parent that has a child was refused for another reason: {}",
        refused.output()
    );

    cx.cli(["sandbox", "delete", child.name()])
        .await?
        .success()?;
    // The gateway refuses the parent until the child's delete finishes.
    poll_until(
        &format!("the delete of {} to be accepted", parent.name()),
        Duration::from_mins(1),
        Duration::from_secs(1),
        async || {
            let deleted = cx.cli(["sandbox", "delete", parent.name()]).await?;
            if deleted.exit_code == 0 {
                return Ok(Poll::Ready(()));
            }
            testkit::ensure!(
                deleted.report_text().contains("still being deleted"),
                "deleting the parent after its child failed: {}",
                deleted.output()
            );
            Ok(Poll::Pending(deleted.report_text()))
        },
    )
    .await?;
    child.wait_absent(testkit::DELETE_TIMEOUT).await?;
    parent.wait_absent(testkit::DELETE_TIMEOUT).await
}

/// Whether a request from `sandbox` to the host server on `port` gets its
/// answer. A request the sandbox's policy denies gets none.
async fn reaches_host_server(sandbox: &Sandbox, port: u16) -> Result<bool> {
    let reply = http(sandbox, TEST_HOST, port, &Request::get("/")).await?;
    Ok(reply.status() == Some(200))
}

/// Wait until `sandbox` can reach the host server on `port`, or until it
/// can't, as `reachable` says.
async fn wait_for_host_server(sandbox: &Sandbox, port: u16, reachable: bool) -> Result {
    let what = format!(
        "sandbox {} to be {} to reach the host server",
        sandbox.name(),
        if reachable { "able" } else { "unable" }
    );
    poll_until(
        &what,
        POLICY_SYNC_TIMEOUT,
        Duration::from_secs(2),
        async || {
            let reply = http(sandbox, TEST_HOST, port, &Request::get("/")).await?;
            Ok(if (reply.status() == Some(200)) == reachable {
                Poll::Ready(())
            } else {
                Poll::Pending(format!("{reply:?}"))
            })
        },
    )
    .await
}

/// A child starts with its parent's policy and follows it: when the parent's
/// policy starts to allow a host server the child reaches it too, and when
/// the parent's policy stops allowing it the child no longer does.
#[testkit::test]
async fn a_child_follows_its_parents_policy_on_the_network(cx: &mut Context) -> Result {
    let server = HttpRecorder::start("ok").await?;
    let closed = policy::base();
    let mut open = policy::base();
    allow_host(&mut open, "host_server", server.port);

    let parent = cx
        .python_sandbox("r", closed.clone())
        .create_ready()
        .await?;
    let child = create_child(cx, "c", &parent).await?;
    testkit::ensure!(
        !reaches_host_server(&child, server.port).await?,
        "{} reaches the host server while its parent's policy allows no network access",
        child.name()
    );

    policy::set(&parent, &open).await?;
    testkit::ensure!(
        reaches_host_server(&parent, server.port).await?,
        "{} can't reach the host server its policy allows",
        parent.name()
    );
    wait_for_host_server(&child, server.port, true).await?;

    policy::set(&parent, &closed).await?;
    wait_for_host_server(&child, server.port, false).await
}

/// Whether `provider` is attached to `sandbox`, as the gateway lists it.
async fn has_provider(cx: &Context, sandbox: &Sandbox, provider: &str) -> Result<bool> {
    let attached = ["sandbox", "provider", "list", sandbox.name()];
    Ok(cx
        .cli_find_listed(&attached, "providers", provider)
        .await?
        .is_some())
}

/// A child gets its parent's providers, and loses one when it is detached
/// from the parent.
#[testkit::test]
async fn a_child_loses_a_provider_its_parent_loses(cx: &mut Context) -> Result {
    const KEY: &str = "E2E_CHILD_SANDBOXES_API_KEY";
    let provider = cx.name("prov");
    // The endpoint makes the profile a complete one; nothing connects to it.
    let profile = Profile::new(&provider)
        .credential(
            Credential::new("api_key")
                .env_var(KEY)
                .required()
                .auth_style("header")
                .header_name("x-api-key"),
        )
        .endpoint("api.child-sandboxes.example", 443, |ep| {
            ep.rest(Access::Full);
        })
        .to_yaml()?;
    cx.install_provider(&provider, &profile, &[(KEY, "sk-e2e-child-sandboxes")])
        .await?;

    let parent = cx
        .sandbox("r")
        .image(testkit::python_image())
        .command(["sleep", "infinity"])
        .providers([provider.clone()])
        .create_ready()
        .await?;
    let child = create_child(cx, "c", &parent).await?;
    testkit::ensure!(
        has_provider(cx, &child, &provider).await?,
        "{} did not get its parent's provider {provider}",
        child.name()
    );

    cx.cli(["sandbox", "provider", "detach", parent.name(), &provider])
        .await?
        .success()?;
    // The gateway detaches the provider from the children in the same step
    // as from the parent, so this holds as soon as the detach returns. A
    // wait here would also pass on the periodic sync alone.
    testkit::ensure!(
        !has_provider(cx, &child, &provider).await?,
        "{} still has the provider {provider} its parent lost",
        child.name()
    );
    Ok(())
}

/// Something that calls the MCP tools: an agent in a sandbox, or a client on
/// the host.
trait Mcp {
    /// Send one JSON-RPC request and return the whole reply.
    async fn request(&mut self, method: &str, params: Value) -> Result<Value>;

    /// Call one tool and return its result: `structuredContent` and
    /// `isError`.
    async fn tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        let reply = self
            .request("tools/call", json!({"name": name, "arguments": arguments}))
            .await?;
        Ok(reply["result"].clone())
    }
}

/// An agent in `sandbox`, which reaches the tools at
/// `http://openshell.local/mcp`.
struct Agent<'a> {
    sandbox: &'a Sandbox,
}

impl Mcp for Agent<'_> {
    async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let sent = self
            .sandbox
            .run_python(MCP_CLIENT, &[&request.to_string()])
            .await?
            .last_json()?;
        testkit::ensure!(
            sent["status"] == 200,
            "MCP {method} from sandbox {} got no reply with status 200: {sent}",
            self.sandbox.name()
        );
        let body = sent["body"].as_str().unwrap_or_default();
        serde_json::from_str(body).context(format!("parse the reply to MCP {method}: {body}"))
    }
}

/// A host client of `openshell mcp serve`, which speaks MCP over the CLI's
/// stdin and stdout, one JSON-RPC message per line.
struct Bridge {
    cli: CliChild,
    next_id: u64,
}

impl Bridge {
    fn start(cx: &Context) -> Result<Self> {
        Ok(Self {
            cli: cx.cli_spawn(["mcp", "serve"])?,
            next_id: 0,
        })
    }
}

impl Mcp for Bridge {
    async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        self.next_id += 1;
        let request =
            json!({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params});
        self.cli
            .write_stdin(format!("{request}\n").as_bytes())
            .await
            .context(format!("send MCP {method} to `openshell mcp serve`"))?;
        let reply = self.cli.stdout_line(REPLY_TIMEOUT).await?;
        serde_json::from_str(&reply).context(format!(
            "parse the reply of `openshell mcp serve` to MCP {method}: {reply}"
        ))
    }
}

/// Fail unless the tool call that returned `result` succeeded.
fn expect_success(result: &Value) -> Result {
    testkit::ensure!(result["isError"] == false, "the tool call failed: {result}");
    Ok(())
}

/// Fail unless `result`'s `structuredContent` holds `expected` under `key`.
fn expect_content(result: &Value, key: &str, expected: impl Into<Value>) -> Result {
    let expected = expected.into();
    testkit::ensure!(
        result["structuredContent"][key] == expected,
        "expected {key} to be {expected} in {result}"
    );
    Ok(())
}

/// Call `create_sandbox` with `arguments` until the sandbox is ready, and
/// return that result. A call that ends before the sandbox is ready returns
/// `timed_out: true`, not an error, and the same call again keeps waiting.
async fn create_until_ready(mcp: &mut impl Mcp, arguments: &Value) -> Result<Value> {
    poll_until(
        &format!("sandbox {} to be ready", arguments["name"]),
        CHILD_READY_TIMEOUT,
        Duration::from_secs(1),
        async || {
            let result = mcp.tool("create_sandbox", arguments.clone()).await?;
            expect_success(&result)?;
            let content = &result["structuredContent"];
            if content["timed_out"] == true {
                return Ok(Poll::Pending(result.to_string()));
            }
            testkit::ensure!(
                content["ready"] != false,
                "the sandbox will not become ready: {result}"
            );
            Ok(Poll::Ready(result))
        },
    )
    .await
}

/// The gateway's OCSF events, from its JSONL files in `dir`
/// (`openshell-ocsf.<date>.log`). The directory can hold other things, such
/// as the gateway's own log or a subdirectory, and a file can be rotated away
/// while this reads: those are skipped. A line that is not a whole JSON
/// value, such as one the gateway is still writing, is left out.
fn audit_events(dir: &str) -> Result<Vec<Value>> {
    let mut events = Vec::new();
    for entry in
        std::fs::read_dir(dir).context(format!("read the gateway's OCSF directory {dir}"))?
    {
        let path = entry
            .context(format!("read the gateway's OCSF directory {dir}"))?
            .path();
        let is_ocsf_log = path.is_file()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("openshell-ocsf"));
        if !is_ocsf_log {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        events.extend(
            String::from_utf8_lossy(&bytes)
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok()),
        );
    }
    Ok(events)
}

/// An agent in a sandbox creates a child through MCP, runs commands in it,
/// including one that outlives the call that started it, and deletes it.
/// Another sandbox, and the agent's own, read as missing. The gateway records
/// an audit event for a command the agent ran.
#[testkit::test]
async fn an_agent_in_a_sandbox_manages_its_children_through_mcp(cx: &mut Context) -> Result {
    let audit_dir = testkit::required_env(AUDIT_DIR_ENV, AUDIT_DIR_NEEDS)?;
    // The other root starts while the agent's root does.
    let other_root = cx
        .sandbox("o")
        .image(testkit::python_image())
        .command(["sleep", "infinity"])
        .create()
        .await?;
    let root = create_parent(cx, "r").await?;
    other_root.wait_ready().await?;
    let mut agent = Agent { sandbox: &root };
    let worker = cx.name("w");
    // Tracked after the roots, so cleanup deletes the child before them.
    cx.track(&worker);

    let create = json!({"name": worker});
    let created = agent.tool("create_sandbox", create.clone()).await?;
    expect_success(&created)?;
    expect_content(&created, "already_existed", false)?;
    let again = create_until_ready(&mut agent, &create).await?;
    expect_content(&again, "already_existed", true)?;

    let ran = agent
        .tool(
            "exec",
            json!({"name": worker, "command": ["sh", "-c", "echo hello; exit 3"]}),
        )
        .await?;
    expect_content(&ran, "exit_code", 3)?;
    expect_content(&ran, "stdout", "hello\n")?;

    // Long work is started detached, as the exec tool's description says,
    // and outlives the exec that started it.
    let start = "mkdir -p /tmp/jobs/t1 || exit 1; setsid sh -c 'sleep 5; echo done > /tmp/jobs/t1/out \
                 2> /tmp/jobs/t1/err; echo $? > /tmp/jobs/t1/exit.tmp; mv /tmp/jobs/t1/exit.tmp \
                 /tmp/jobs/t1/exit' < /dev/null > /dev/null 2>&1 &";
    let started = agent
        .tool(
            "exec",
            json!({"name": worker, "command": ["sh", "-c", start]}),
        )
        .await?;
    expect_content(&started, "exit_code", 0)?;
    let check = "[ -d /tmp/jobs/t1 ] || { echo no such job; exit 0; }; for i in $(seq 25); do \
                 [ -f /tmp/jobs/t1/exit ] && break; sleep 1; done; cat /tmp/jobs/t1/exit 2>/dev/null \
                 || echo running";
    let waited = agent
        .tool(
            "exec",
            json!({"name": worker, "command": ["sh", "-c", check]}),
        )
        .await?;
    expect_content(&waited, "stdout", "0\n")?;
    let output = agent
        .tool(
            "exec",
            json!({"name": worker, "command": ["cat", "/tmp/jobs/t1/out"]}),
        )
        .await?;
    expect_content(&output, "stdout", "done\n")?;

    // Another root, and the caller itself, read as missing.
    for name in [other_root.name(), root.name()] {
        let refused = agent
            .tool("exec", json!({"name": name, "command": ["true"]}))
            .await?;
        expect_content(&refused, "error", "not_found")?;
    }

    // The gateway writes each event when it happens, so the wait only covers
    // the file reaching the reader.
    poll_until(
        &format!("an audit event for the exec that exited 3 in {worker}"),
        Duration::from_secs(10),
        Duration::from_millis(250),
        async || {
            let events = audit_events(&audit_dir)?;
            let recorded = events.iter().any(|event| {
                event["api"]["operation"] == "exec"
                    && event["unmapped"]["target"] == worker.as_str()
                    && event["unmapped"]["exit_code"] == "3"
            });
            Ok(if recorded {
                Poll::Ready(())
            } else {
                Poll::Pending(format!("{} events in {audit_dir}", events.len()))
            })
        },
    )
    .await?;

    let deleted = agent.tool("delete", json!({"name": worker})).await?;
    expect_content(&deleted, "deleting", true)
}

/// Create a sandbox template whose sandboxes get [`TEMPLATE_MARK`] set to
/// `mark`, labelled for agents when `agent_usable` is true. Cleanup deletes
/// it after the sandboxes created later.
async fn create_template(cx: &Context, name: &str, mark: &str, agent_usable: bool) -> Result {
    // Deleting a missing template succeeds, so register the delete before the
    // create.
    let cli = cx.cli_handle();
    let owned = name.to_string();
    cx.on_cleanup(format!("delete sandbox template {name}"), async move || {
        cli.run(["sandbox", "template", "delete", &owned])
            .await?
            .success()?;
        Ok(())
    });
    let env = format!("{TEMPLATE_MARK}={mark}");
    let mut args = vec!["sandbox", "template", "create", name, "--env", &env];
    if agent_usable {
        args.extend(["--label", AGENT_USABLE_LABEL]);
    }
    cx.cli(args)
        .await?
        .success()
        .context(format!("create sandbox template {name}"))?;
    Ok(())
}

/// The tool list names only the templates labelled for agents. An agent
/// creates a child from one, and the child runs with the template's
/// settings. An unlabelled template and a missing one are refused with the
/// same answer.
#[testkit::test]
async fn an_agent_creates_children_only_from_templates_marked_for_agents(
    cx: &mut Context,
) -> Result {
    let approved = cx.name("ta");
    let unlabelled = cx.name("tp");
    let missing = cx.name("tn");
    let mark = format!("from-template-{}", cx.run_id());
    create_template(cx, &approved, &mark, true).await?;
    create_template(cx, &unlabelled, &mark, false).await?;

    let root = create_parent(cx, "r").await?;
    let mut agent = Agent { sandbox: &root };

    // The agent learns the templates it may use from the tool list.
    let tools = agent.request("tools/list", json!({})).await?;
    let create_tool = tools["result"]["tools"]
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool["name"] == "create_sandbox"))
        .ok_or_else(|| Error::msg(format!("the tool list has no create_sandbox: {tools}")))?;
    let offered = create_tool["inputSchema"]["properties"]["template"]["enum"]
        .as_array()
        .ok_or_else(|| Error::msg(format!("create_sandbox offers no templates: {create_tool}")))?;
    testkit::ensure!(
        offered.contains(&json!(approved)) && !offered.contains(&json!(unlabelled)),
        "expected create_sandbox to offer {approved} and not {unlabelled}: {create_tool}"
    );

    let worker = cx.name("t");
    // Tracked after the root, so cleanup deletes the child before it.
    cx.track(&worker);
    let create = json!({"name": worker, "template": approved});
    let created = agent.tool("create_sandbox", create.clone()).await?;
    expect_success(&created)?;
    create_until_ready(&mut agent, &create).await?;

    // The child runs with the template's settings, not a copy of its parent's.
    let print_mark = format!("printf %s \"${TEMPLATE_MARK}\"");
    let ran = agent
        .tool(
            "exec",
            json!({"name": worker, "command": ["sh", "-c", print_mark]}),
        )
        .await?;
    expect_content(&ran, "exit_code", 0)?;
    expect_content(&ran, "stdout", mark.as_str())?;

    // An unlabelled template and a missing one get the same answer, so an
    // agent cannot learn which templates exist.
    let refused_child = cx.name("x");
    cx.track(&refused_child);
    for template in [&unlabelled, &missing] {
        let refused = agent
            .tool(
                "create_sandbox",
                json!({"name": refused_child, "template": template}),
            )
            .await?;
        testkit::ensure!(
            refused["isError"] == true,
            "creating a child from {template} was not refused: {refused}"
        );
        expect_content(
            &refused,
            "message",
            format!("template '{template}' is not available to agents"),
        )?;
    }
    Ok(())
}

/// A host client talks to `openshell mcp serve` over stdio: it creates a
/// sandbox, runs a command in it, and is refused an argument MCP does not
/// offer. The bridge exits when its input ends.
#[testkit::test]
async fn a_host_client_uses_the_tools_through_mcp_serve(cx: &mut Context) -> Result {
    let mut bridge = Bridge::start(cx)?;
    let init = bridge
        .request("initialize", json!({"protocolVersion": "2025-06-18"}))
        .await?;
    testkit::ensure!(
        init["result"]["protocolVersion"] == "2025-06-18",
        "the bridge did not accept the protocol version: {init}"
    );

    let name = cx.name("b");
    cx.track(&name);
    let create = json!({"name": name});
    let created = bridge.tool("create_sandbox", create.clone()).await?;
    expect_success(&created)?;
    create_until_ready(&mut bridge, &create).await?;

    let ran = bridge
        .tool(
            "exec",
            json!({"name": name, "command": ["echo", "from the host"]}),
        )
        .await?;
    expect_content(&ran, "exit_code", 0)?;
    expect_content(&ran, "stdout", "from the host\n")?;

    let refused = bridge
        .tool(
            "exec",
            json!({"name": name, "command": ["true"], "env": {"A": "1"}}),
        )
        .await?;
    expect_content(
        &refused,
        "message",
        "'env' is not available over MCP; users can set it with the CLI",
    )?;

    bridge.cli.output(Duration::from_secs(30)).await?;
    Ok(())
}
