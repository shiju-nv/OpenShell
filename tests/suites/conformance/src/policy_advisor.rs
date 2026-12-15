// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Policy advisor: the sandbox's `policy.local` API, the draft rule a denied
//! connection produces, and how a reviewed or auto-approved rule reaches the
//! sandbox.
//!
//! Ported from the policy-advisor scenarios of the old `conformance/cli` suite
//! and the `e2e/policy-advisor` scripts. Adapted from the `policy-advisor`
//! suite in ai-openshell/openshell#4629 by Evan Lezar. Requests to
//! `policy.local` and upstream run inside the sandbox; settings and drafts go
//! through the gateway's gRPC API, and reviews through the CLI. The upstream
//! server runs on the test host ([`host_server_support`]).

use std::time::{Duration, Instant};

use host_server_support::{HttpRecorder, TEST_HOST};
use sandbox_clients_support::{self as clients, http};
use serde_json::{Value, json};
use testkit::sdk::raw::proto;
use testkit::{Context, Error, PYTHON_BINARIES, Poll, ResultExt as _, Sandbox, policy, poll_until};

const READY_TIMEOUT: Duration = Duration::from_mins(4);
const PROPOSAL_TIMEOUT: Duration = Duration::from_secs(90);
const RELOAD_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// How long `/wait` may block for a review.
const WAIT_TIMEOUT: Duration = Duration::from_mins(1);
const PROPOSALS_ENABLED: &str = "agent_policy_proposals_enabled";
const APPROVAL_MODE: &str = "proposal_approval_mode";

/// With proposals enabled, `policy.local` serves the current policy and
/// recent denials, accepts a proposed rule, reports its state, and the rule
/// reaches the reviewer's draft policy.
#[testkit::test]
async fn policy_local_accepts_proposals(cx: &mut Context) -> testkit::Result {
    let sandbox = create(cx, "pl", None).await?;
    enable_proposals(&sandbox).await?;
    let binary = bash_path(&sandbox).await?;
    wait_policy_local(cx, &sandbox).await?;

    let denials = policy_local(&sandbox, "GET", "/v1/denials?last=1", "", 200).await?;
    testkit::ensure!(
        denials["denials"].is_array() && denials["log_available"].is_boolean(),
        "policy.local returned an invalid denials response: {denials}"
    );

    let rule_name = format!("conformance_local_{}", cx.run_id());
    let payload = serde_json::json!({
        "intent_summary": "Allow Bash to read the conformance path on example.invalid.",
        "operations": [{
            "addRule": {
                "ruleName": &rule_name,
                "rule": {
                    "name": &rule_name,
                    "endpoints": [{
                        "host": "example.invalid",
                        "port": 443,
                        "protocol": "rest",
                        "enforcement": "enforce",
                        "rules": [{"allow": {"method": "GET", "path": "/conformance"}}]
                    }],
                    "binaries": [{"path": &binary}]
                }
            }
        }]
    })
    .to_string();
    let chunk_id = submit(&sandbox, &payload).await?;

    let state = policy_local(
        &sandbox,
        "GET",
        &format!("/v1/proposals/{chunk_id}"),
        "",
        200,
    )
    .await?;
    testkit::ensure!(
        state["chunk_id"] == chunk_id.as_str()
            && state["rule_name"] == rule_name.as_str()
            && state["binary"] == binary.as_str()
            && matches!(state["status"].as_str(), Some("pending" | "approved")),
        "policy.local returned the wrong proposal: {state}"
    );

    let draft = sandbox.draft_policy().await?;
    testkit::ensure!(
        draft
            .chunks
            .iter()
            .any(|chunk| chunk.id == chunk_id && chunk.rule_name == rule_name),
        "the submitted rule {rule_name} ({chunk_id}) is not in the draft policy: {:?}",
        draft
            .chunks
            .iter()
            .map(|chunk| (&chunk.id, &chunk.rule_name))
            .collect::<Vec<_>>()
    );
    Ok(())
}

/// An L7 denial tells the agent what was denied. A proposal for it blocks on
/// `/wait` until the reviewer decides: approved, `/wait` returns once the
/// sandbox has loaded the rule, and the retried request reaches upstream;
/// rejected, it returns the reviewer's reason. Both reviews share one
/// sandbox to save a sandbox start.
#[testkit::test]
async fn reviewed_proposals_wake_wait(cx: &mut Context) -> testkit::Result {
    let server = HttpRecorder::start("ok").await?;
    let sandbox = cx
        .python_sandbox(
            "rv",
            read_only_policy("notes", server.port, PYTHON_BINARIES)?,
        )
        .create_ready()
        .await?;
    enable_proposals(&sandbox).await?;
    wait_policy_local(cx, &sandbox).await?;

    let path = format!("/notes/{}", cx.run_id());
    let put = clients::Request::new("PUT", &path).body("note");
    let denied = http(&sandbox, TEST_HOST, server.port, &put).await?;
    let body = json_body(&denied);
    testkit::ensure!(
        denied.status() == Some(403)
            && body["error"] == "policy_denied"
            && body["layer"] == "l7"
            && body["protocol"] == "rest"
            && body["method"] == "PUT"
            && body["next_steps"]
                .as_array()
                .is_some_and(|steps| !steps.is_empty()),
        "expected a structured L7 denial with next steps; got {denied:?}"
    );
    let binary = body["binary"]
        .as_str()
        .filter(|binary| binary.starts_with('/'))
        .ok_or_else(|| Error::msg(format!("the denial names no binary: {body}")))?
        .to_string();

    let approved = submit(
        &sandbox,
        &write_proposal(
            &format!("notes_write_{}", cx.run_id()),
            server.port,
            &path,
            &binary,
        ),
    )
    .await?;
    // A short wait times out on a pending proposal, so the wait below blocks
    // until the review rather than seeing a decision already made.
    let pending = wait_for(&sandbox, &approved, Duration::from_secs(1)).await?;
    testkit::ensure!(
        pending["status"] == "pending" && pending["timed_out"] == true,
        "expected /wait to time out on the pending proposal; got {pending}"
    );
    let waited = review_while_waiting(cx, &sandbox, &approved, Review::Approve).await?;
    testkit::ensure!(
        waited["status"] == "approved"
            && waited["rejection_reason"] == ""
            && waited["policy_reloaded"] == true,
        "expected /wait to return approved with the policy reloaded; got {waited}"
    );
    let retried = http(&sandbox, TEST_HOST, server.port, &put).await?;
    testkit::ensure!(
        retried.status() == Some(200),
        "expected the approved PUT to reach upstream; got {retried:?}"
    );
    let upstream: Vec<String> = server
        .requests()
        .iter()
        .map(|request| format!("{} {}", request.method(), request.path()))
        .collect();
    testkit::ensure!(
        upstream == [format!("PUT {path}")],
        "expected only the approved PUT upstream; got {upstream:?}"
    );

    let rejected = submit(
        &sandbox,
        &write_proposal(
            &format!("notes_all_{}", cx.run_id()),
            server.port,
            "/**",
            &binary,
        ),
    )
    .await?;
    let reason = "scope to the note path only, not every path";
    let waited = review_while_waiting(cx, &sandbox, &rejected, Review::Reject(reason)).await?;
    testkit::ensure!(
        waited["status"] == "rejected" && waited["rejection_reason"] == reason,
        "expected /wait to return rejected with the reviewer's reason; got {waited}"
    );
    Ok(())
}

/// Regression for #2821: with auto approval, a binary denied on an endpoint
/// that another binary already reaches through a read-only REST rule gets a
/// draft rule with the same endpoint contract, not an L4 one. The draft
/// approves itself, the sandbox loads it, the other binary's rule is
/// unchanged, and the endpoint still enforces read-only REST.
#[testkit::test]
async fn existing_endpoint_denial_auto_approves_binary(cx: &mut Context) -> testkit::Result {
    const RULE: &str = "registry";
    // Only named in the policy, never run: any binary but the client's.
    const OTHER_BINARY: &str = "/usr/bin/cargo";
    let server = HttpRecorder::start("ok").await?;
    let sandbox = cx
        .python_sandbox("ee", read_only_policy(RULE, server.port, &[OTHER_BINARY])?)
        .create_ready()
        .await?;
    sandbox
        .set_setting(
            APPROVAL_MODE,
            proto::setting_value::Value::StringValue("auto".to_string()),
        )
        .await?;

    let get = clients::Request::get("/config.json");
    let denied = http(&sandbox, TEST_HOST, server.port, &get).await?;
    testkit::ensure!(
        denied.status() != Some(200) && server.requests().is_empty(),
        "expected the GET from a binary outside the rule to be denied; got {denied:?}"
    );

    let what = format!("an auto-approved draft rule (check for a global {APPROVAL_MODE} override)");
    let chunk = poll_until(&what, PROPOSAL_TIMEOUT, POLL_INTERVAL, async || {
        let chunks = sandbox.draft_policy().await?.chunks;
        Ok(
            match chunks.iter().find(|chunk| chunk.status == "approved") {
                Some(chunk) => Poll::Ready(chunk.clone()),
                None => Poll::Pending(format!("drafts {chunks:#?}")),
            },
        )
    })
    .await?;
    testkit::ensure!(
        chunk.validation_result.contains("no new findings") && chunk.application_error.is_empty(),
        "expected a clean auto-approved draft; got {chunk:#?}"
    );

    let rules = sandbox
        .config()
        .await?
        .policy
        .map(|policy| policy.network_policies)
        .unwrap_or_default();
    let binaries = |name: &str| -> Option<Vec<String>> {
        let rule = rules.get(name)?;
        Some(rule.binaries.iter().map(|b| b.path.clone()).collect())
    };
    testkit::ensure!(
        binaries(RULE) == Some(vec![OTHER_BINARY.to_string()]),
        "expected {RULE} unchanged; got {:#?}",
        rules.get(RULE)
    );
    testkit::ensure!(
        binaries(&chunk.rule_name) == Some(vec![chunk.binary.clone()]),
        "expected a rule {} for {} alone; got {:#?}",
        chunk.rule_name,
        chunk.binary,
        rules.get(&chunk.rule_name)
    );
    // One endpoint from each rule, both still read-only REST: none fell back
    // to L4.
    let read_only = proto::NetworkAccessPreset::ReadOnly as i32;
    let on_server: Vec<_> = rules
        .values()
        .flat_map(|rule| &rule.endpoints)
        .filter(|endpoint| endpoint.host == TEST_HOST && endpoint.port == u32::from(server.port))
        .collect();
    testkit::ensure!(
        on_server.len() == 2
            && on_server
                .iter()
                .all(|endpoint| endpoint.protocol == "rest" && endpoint.access == read_only),
        "expected two read-only REST endpoints on the server; got {on_server:#?}"
    );

    poll_until(
        "the approved rule to reach the sandbox",
        RELOAD_TIMEOUT,
        POLL_INTERVAL,
        async || {
            let reply = http(&sandbox, TEST_HOST, server.port, &get).await?;
            Ok(if reply.status() == Some(200) {
                Poll::Ready(())
            } else {
                Poll::Pending(format!("{reply:?}"))
            })
        },
    )
    .await?;
    let put = clients::Request::new("PUT", "/config.json").body("{}");
    let write = http(&sandbox, TEST_HOST, server.port, &put).await?;
    testkit::ensure!(
        write.status() == Some(403) && json_body(&write)["error"] == "policy_denied",
        "expected the read-only endpoint to deny a PUT; got {write:?}"
    );
    Ok(())
}

/// In a sandbox with no network rules, a denied connection to an IP address
/// produces one mechanistic L4 draft rule for that endpoint and binary.
#[testkit::test]
async fn denied_address_produces_draft_rule(cx: &mut Context) -> testkit::Result {
    let sandbox = create(cx, "mp", Some(no_network_policy())).await?;
    enable_proposals(&sandbox).await?;

    let config = sandbox.config().await?;
    let rules = config
        .policy
        .as_ref()
        .map(|policy| policy.network_policies.len())
        .unwrap_or_default();
    testkit::ensure!(
        rules == 0,
        "the effective policy has {rules} network rules; expected none"
    );

    let probe = sandbox
        .exec([
            "bash",
            "-c",
            "printf 'BINARY=%s\\n' \"$(readlink -f /proc/$$/exe)\"; \
             if exec 3<>/dev/tcp/1.1.1.1/443; then echo UNEXPECTED_ALLOWED; exit 1; else echo DENIED; fi",
        ])
        .await?
        .success()
        .context("the connection to 1.1.1.1:443 must be denied")?;
    testkit::ensure!(
        probe.stdout.lines().any(|line| line == "DENIED"),
        "the connection to 1.1.1.1:443 was not denied: stdout {:?}",
        probe.stdout
    );
    let binary = probe
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("BINARY="))
        .filter(|binary| is_bash_path(binary))
        .ok_or_else(|| Error::msg(format!("no Bash path in probe output: {:?}", probe.stdout)))?
        .to_string();

    expect_draft(
        &sandbox,
        "allow_1_1_1_1_443",
        ("1.1.1.1", 443),
        &binary,
        &probe.stderr,
    )
    .await
}

/// In a sandbox with no network rules, a denied connection to a new hostname
/// stays denied and produces one mechanistic L4 draft rule for it.
#[testkit::test]
async fn denied_hostname_produces_draft_rule(cx: &mut Context) -> testkit::Result {
    let sandbox = create(cx, "nh", Some(no_network_policy())).await?;
    let binary = bash_path(&sandbox).await?;

    let probe = sandbox
        .exec([
            "bash",
            "-c",
            "if exec 3<>/dev/tcp/pypi.org/80; then echo UNEXPECTED_ALLOWED; exit 1; else echo DENIED; fi",
        ])
        .await?
        .success()
        .context("the connection to pypi.org:80 must be denied")?;
    testkit::ensure!(
        probe.stdout.lines().any(|line| line == "DENIED"),
        "the connection to pypi.org:80 was not denied: stdout {:?}",
        probe.stdout
    );

    expect_draft(
        &sandbox,
        "allow_pypi_org_80",
        ("pypi.org", 80),
        &binary,
        &probe.stderr,
    )
    .await
}

async fn create(
    cx: &Context,
    suffix: &str,
    policy: Option<proto::SandboxPolicy>,
) -> testkit::Result<Sandbox> {
    let mut builder = cx.sandbox(suffix).command(["sleep", "infinity"]);
    if let Some(policy) = policy {
        builder = builder.policy(policy);
    }
    let sandbox = builder.create_ready().await?;
    Ok(sandbox)
}

/// Filesystem access the tests need, and no network rules.
fn no_network_policy() -> proto::SandboxPolicy {
    let paths = |paths: &[&str]| paths.iter().map(ToString::to_string).collect();
    proto::SandboxPolicy {
        version: 1,
        filesystem: Some(proto::FilesystemPolicy {
            include_workdir: true,
            read_only: paths(&[
                "/usr",
                "/bin",
                "/lib",
                "/lib64",
                "/proc",
                "/dev/urandom",
                "/app",
                "/etc",
                "/var/log",
            ]),
            read_write: paths(&["/sandbox", "/tmp", "/dev/null"]),
        }),
        landlock: Some(proto::LandlockPolicy {
            compatibility: "best_effort".to_string(),
        }),
        ..proto::SandboxPolicy::default()
    }
}

/// Enable proposals for the sandbox and check the effective value, which a
/// global override could change.
async fn enable_proposals(sandbox: &Sandbox) -> testkit::Result {
    sandbox
        .set_setting(
            PROPOSALS_ENABLED,
            proto::setting_value::Value::BoolValue(true),
        )
        .await?;
    let config = sandbox.config().await?;
    let value = config
        .settings
        .get(PROPOSALS_ENABLED)
        .and_then(|setting| setting.value.as_ref())
        .and_then(|value| value.value.clone());
    testkit::ensure!(
        value == Some(proto::setting_value::Value::BoolValue(true)),
        "effective {PROPOSALS_ENABLED} is {value:?}; check for a global override"
    );
    Ok(())
}

async fn bash_path(sandbox: &Sandbox) -> testkit::Result<String> {
    let output = sandbox
        .exec([
            "bash",
            "-c",
            "printf '%s\\n' \"$(readlink -f /proc/$$/exe)\"",
        ])
        .await?
        .success()?;
    let path = output.stdout.trim();
    testkit::ensure!(
        is_bash_path(path),
        "expected one absolute Bash path; got {:?}",
        output.stdout
    );
    Ok(path.to_string())
}

fn is_bash_path(path: &str) -> bool {
    path.starts_with('/') && !path.contains('\n') && path.rsplit('/').next() == Some("bash")
}

/// Send an HTTP request to `policy.local` from inside the sandbox and parse
/// the JSON body, requiring `expected_status`.
async fn policy_local(
    sandbox: &Sandbox,
    method: &str,
    path: &str,
    body: &str,
    expected_status: u16,
) -> testkit::Result<Value> {
    const SCRIPT: &str = "method=$1; path=$2; body=$3; exec 3<>/dev/tcp/policy.local/80 || exit 1; \
        printf '%s %s HTTP/1.1\\r\\nHost: policy.local\\r\\nContent-Type: application/json\\r\\nContent-Length: %s\\r\\nConnection: close\\r\\n\\r\\n' \"$method\" \"$path\" \"${#body}\" >&3; \
        printf '%s' \"$body\" >&3; cat <&3";
    let output = sandbox
        .exec([
            "bash",
            "-c",
            SCRIPT,
            "policy-local-http",
            method,
            path,
            body,
        ])
        .await?
        .success()
        .context(format!("{method} http://policy.local{path}"))?;
    let (headers, json) = output.stdout.split_once("\r\n\r\n").ok_or_else(|| {
        Error::msg(format!(
            "{method} http://policy.local{path} returned no complete HTTP response: {:?}",
            output.stdout
        ))
    })?;
    testkit::ensure!(
        headers.starts_with(&format!("HTTP/1.1 {expected_status} "))
            && headers.lines().any(|line| {
                line.to_ascii_lowercase()
                    .starts_with("content-type: application/json")
            }),
        "{method} http://policy.local{path} did not return {expected_status} with JSON: {headers}"
    );
    serde_json::from_str(json).map_err(|error| {
        Error::msg(format!(
            "{method} http://policy.local{path} returned invalid JSON ({error}): {json}"
        ))
    })
}

/// Wait until `policy.local` serves the current policy, which is local, and
/// answers a proposal lookup, which also needs the supervisor's session with
/// the gateway.
async fn wait_policy_local(cx: &Context, sandbox: &Sandbox) -> testkit::Result {
    let readiness = format!("/v1/proposals/test-{}-readiness", cx.run_id());
    let check = async || {
        let current = policy_local(sandbox, "GET", "/v1/policy/current", "", 200).await?;
        testkit::ensure!(
            current["format"] == "yaml"
                && current["policy_yaml"]
                    .as_str()
                    .is_some_and(|yaml| yaml.contains("version: 1")),
            "policy.local returned an invalid current policy: {current}"
        );
        let lookup = policy_local(sandbox, "GET", &readiness, "", 404).await?;
        testkit::ensure!(
            lookup["error"] == "chunk_not_found",
            "policy.local proposal lookup returned {lookup}"
        );
        Ok(())
    };
    // Until it is ready, a request can fail in any way, so every failure is
    // pending.
    poll_until("policy.local", READY_TIMEOUT, POLL_INTERVAL, async || {
        Ok(match check().await {
            Ok(()) => Poll::Ready(()),
            Err(error) => Poll::Pending(error.to_string()),
        })
    })
    .await
}

/// Submit a proposal of one rule through `policy.local` and return its
/// chunk ID.
async fn submit(sandbox: &Sandbox, payload: &str) -> testkit::Result<String> {
    let submitted = policy_local(sandbox, "POST", "/v1/proposals", payload, 202).await?;
    let chunk_id = submitted["accepted_chunk_ids"]
        .as_array()
        .filter(|ids| ids.len() == 1)
        .and_then(|ids| ids[0].as_str())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            Error::msg(format!(
                "policy.local did not accept one proposal: {submitted}"
            ))
        })?
        .to_string();
    testkit::ensure!(
        submitted["status"] == "submitted"
            && submitted["accepted_chunks"] == 1
            && submitted["rejected_chunks"] == 0,
        "policy.local did not submit one rule: {submitted}"
    );
    Ok(chunk_id)
}

/// A proposal of a rule `name` that lets `binary` send `PUT path` to `port`
/// on the test host.
fn write_proposal(name: &str, port: u16, path: &str, binary: &str) -> String {
    json!({
        "intent_summary": format!("Allow the test client to write {path}."),
        "operations": [{
            "addRule": {
                "ruleName": name,
                "rule": {
                    "name": name,
                    "endpoints": [{
                        "host": TEST_HOST,
                        "port": port,
                        "protocol": "rest",
                        "enforcement": "enforce",
                        "rules": [{"allow": {"method": "PUT", "path": path}}]
                    }],
                    "binaries": [{"path": binary}]
                }
            }
        }]
    })
    .to_string()
}

/// `GET /v1/proposals/{chunk_id}/wait`, which `policy.local` holds for up to
/// `timeout`, in whole seconds.
async fn wait_for(sandbox: &Sandbox, chunk_id: &str, timeout: Duration) -> testkit::Result<Value> {
    let path = format!(
        "/v1/proposals/{chunk_id}/wait?timeout={}",
        timeout.as_secs()
    );
    policy_local(sandbox, "GET", &path, "", 200).await
}

/// A reviewer's decision on a draft rule.
enum Review<'a> {
    Approve,
    /// Reject, with the reason the agent gets back.
    Reject(&'a str),
}

/// Review a draft rule of `sandbox` with the CLI, as a reviewer does, while
/// the agent waits on it, and return what `/wait` returned.
async fn review_while_waiting(
    cx: &Context,
    sandbox: &Sandbox,
    chunk_id: &str,
    decision: Review<'_>,
) -> testkit::Result<Value> {
    let mut args = vec!["rule"];
    match decision {
        Review::Approve => args.push("approve"),
        Review::Reject(_) => args.push("reject"),
    }
    args.extend([sandbox.name(), "--chunk-id", chunk_id]);
    if let Review::Reject(reason) = decision {
        args.extend(["--reason", reason]);
    }
    let review = async { cx.cli(args).await?.success() };
    let (waited, _) = tokio::try_join!(wait_for(sandbox, chunk_id, WAIT_TIMEOUT), review)?;
    Ok(waited)
}

/// A policy whose rule `name` lets `binaries` read, but not write, the test
/// host at `port` over REST.
fn read_only_policy(
    name: &str,
    port: u16,
    binaries: &[&str],
) -> testkit::Result<proto::SandboxPolicy> {
    policy::base_with(&format!(
        r"network_policies:
  {name}:
    name: {name}
    endpoints:
      - host: {TEST_HOST}
        port: {port}
        protocol: rest
        enforcement: enforce
        access: read-only
    binaries: {binaries}
",
        binaries = policy::binaries_yaml(binaries),
    ))
}

/// The JSON body of `reply`'s response, or `null`.
fn json_body(reply: &clients::Http) -> Value {
    reply
        .response
        .as_ref()
        .and_then(|response| serde_json::from_slice(&response.body).ok())
        .unwrap_or(Value::Null)
}

/// Wait for the draft policy to contain a chunk, then require exactly one:
/// pending or approved, for `rule`, scoped to `binary` and an L4 `endpoint`.
async fn expect_draft(
    sandbox: &Sandbox,
    rule: &str,
    endpoint: (&str, u32),
    binary: &str,
    probe_stderr: &str,
) -> testkit::Result {
    let started = Instant::now();
    let chunks = loop {
        match sandbox.draft_policy().await {
            Ok(draft) if !draft.chunks.is_empty() => break draft.chunks,
            Ok(_) | Err(_) if started.elapsed() < PROPOSAL_TIMEOUT => {
                tokio::time::sleep(POLL_INTERVAL).await;
            }
            Ok(_) => {
                return Err(Error::msg(format!(
                    "no draft rule for {}:{} after {PROPOSAL_TIMEOUT:?}; probe stderr: {probe_stderr}",
                    endpoint.0, endpoint.1
                )));
            }
            Err(error) => return Err(error),
        }
    };

    testkit::ensure!(
        chunks.len() == 1,
        "expected one draft rule; got {chunks:#?}"
    );
    let chunk = &chunks[0];
    let proposed = chunk.proposed_rule.as_ref();
    let endpoints: Vec<(&str, u32, &str)> = proposed
        .map(|rule| {
            rule.endpoints
                .iter()
                .map(|e| (e.host.as_str(), e.port, e.protocol.as_str()))
                .collect()
        })
        .unwrap_or_default();
    let binaries: Vec<&str> = proposed
        .map(|rule| rule.binaries.iter().map(|b| b.path.as_str()).collect())
        .unwrap_or_default();
    testkit::ensure!(
        matches!(chunk.status.as_str(), "pending" | "approved")
            && chunk.rule_name == rule
            && chunk.binary == binary
            && binaries == [binary]
            // An empty protocol is an L4 rule.
            && endpoints == [(endpoint.0, endpoint.1, "")]
            && chunk.rationale.contains(&format!("{}:{}", endpoint.0, endpoint.1)),
        "expected one pending or approved L4 draft rule {rule} for {binary} and {}:{}; got {chunk:#?}",
        endpoint.0,
        endpoint.1
    );
    Ok(())
}
