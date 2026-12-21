// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The supervisor's agent trace relay.
//!
//! The tests need a gateway whose OTLP export and agent trace relay point at
//! the environment's collector ([`otlp_support`]). Each names its spans with
//! [`Context::name`] and checks only those, so the tests share the collector
//! with each other and with the gateway's own traces. `features/otlp-relay-inactive`
//! tests the relay without a collector.

use std::collections::HashMap;
use std::time::Duration;

use base64::Engine as _;
use otlp_support::{Collector, SANDBOX_ID_KEY, SOURCE_KEY, SOURCE_VALUE, Span};
use testkit::sdk::SandboxPhase;
use testkit::{Context, Error, Poll, Result, ResultExt as _, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const ENV_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
const ENV_PROTOCOL: &str = "OTEL_EXPORTER_OTLP_PROTOCOL";
const ENV_COLLECTOR: &str = "OPENSHELL_OTLP_ENDPOINT";
const RELAY_ENDPOINT: &str = "http://192.0.0.8:4318";

/// Posts the base64 body from `OTLP_BODY_B64` to the relay and prints the
/// status plus the complete environment, one `ENV key=value` line each, so
/// the test can check values and prove the collector address is nowhere.
const EXPORT_SCRIPT: &str = r#"
import base64, os, requests
body = base64.b64decode(os.environ["OTLP_BODY_B64"])
url = os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] + "/v1/traces"
response = requests.post(url, data=body, headers={"Content-Type": "application/x-protobuf"}, timeout=10)
print("STATUS", response.status_code)
for key, value in sorted(os.environ.items()):
    if key != "OTLP_BODY_B64":
        print("ENV " + key + "=" + value)
"#;

/// A main process that posts one span with the payload embedded, and exits
/// as soon as the POST returns: 0 if the relay accepted it.
fn exit_script(body_b64: &str) -> String {
    format!(
        r#"
import base64, os, requests
body = base64.b64decode("{body_b64}")
url = os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] + "/v1/traces"
response = requests.post(url, data=body, headers={{"Content-Type": "application/x-protobuf"}}, timeout=10)
raise SystemExit(0 if response.status_code == 200 else 1)
"#
    )
}

/// A span exported from a sandbox reaches the collector within 5 seconds,
/// with the supervisor's attribution in place of the agent's spoofed values.
/// The workload gets the relay endpoint and protocol, and never the
/// collector's address.
#[testkit::test]
async fn agent_span_reaches_collector_with_attribution(cx: &mut Context) -> testkit::Result {
    let collector = Collector::from_env()?;
    let span = cx.name("span");
    let body = format!("OTLP_BODY_B64={}", encoded_request(&span));
    let (run, sandbox) = cx
        .cli_sandbox("otlp")
        .image(testkit::python_image())
        .args(["--env", &body, "--no-auto-providers"])
        .command(["python3", "-c", EXPORT_SCRIPT])
        .run_sandbox()
        .await?;
    let output = run.success()?.output();

    testkit::ensure!(
        output.contains("STATUS 200"),
        "the relay did not accept the export:\n{output}"
    );
    for expected in [
        format!("ENV {ENV_ENDPOINT}={RELAY_ENDPOINT}"),
        format!("ENV {ENV_PROTOCOL}=http/protobuf"),
    ] {
        testkit::ensure!(
            output.contains(&expected),
            "the workload environment lacks {expected}:\n{output}"
        );
    }
    testkit::ensure!(
        !output.contains(ENV_COLLECTOR),
        "{ENV_COLLECTOR} is visible inside the sandbox:\n{output}"
    );
    let host_port = collector.host_port();
    testkit::ensure!(
        !output.contains(host_port),
        "the collector address {host_port} appears in the sandbox environment:\n{output}"
    );

    let spans = collector
        .wait_for_spans(&[&span], Duration::from_secs(5))
        .await?;
    for received in &spans[&span] {
        expect_attribution(received, sandbox.id())?;
    }
    Ok(())
}

/// Sends the gRPC request in `GRPC_FRAME_B64` to the relay address over
/// HTTP/2 with prior knowledge, as an exporter fixed to OTLP/gRPC does, and
/// prints the response headers and trailers.
const GRPC_EXPORT_SCRIPT: &str = r#"printf %s "$GRPC_FRAME_B64" | base64 -d | curl -sS --http2-prior-knowledge \
  -H 'content-type: application/grpc' -H 'te: trailers' --data-binary @- -D - -o /dev/null \
  "$OTEL_EXPORTER_OTLP_ENDPOINT/opentelemetry.proto.collector.trace.v1.TraceService/Export""#;

/// A span exported over OTLP/gRPC to the same relay address reaches the
/// collector with attribution.
#[testkit::test]
async fn grpc_span_reaches_collector_with_attribution(cx: &mut Context) -> testkit::Result {
    let collector = Collector::from_env()?;
    let span = cx.name("grpc-span");
    let message = otlp_support::encoded_trace_request(
        &span,
        &[
            ("service.name", "e2e-agent"),
            (SANDBOX_ID_KEY, "spoofed"),
            (SOURCE_KEY, "infrastructure"),
        ],
    );
    let mut frame = vec![0u8];
    frame.extend_from_slice(
        &u32::try_from(message.len())
            .map_err(|error| Error::msg(error.to_string()))?
            .to_be_bytes(),
    );
    frame.extend_from_slice(&message);
    let env = format!(
        "GRPC_FRAME_B64={}",
        base64::engine::general_purpose::STANDARD.encode(frame)
    );
    let (run, sandbox) = cx
        .cli_sandbox("otlpgrpc")
        .image(testkit::python_image())
        .args(["--env", &env, "--no-auto-providers"])
        .command(["bash", "-c", GRPC_EXPORT_SCRIPT])
        .run_sandbox()
        .await?;
    let output = run.success()?.output();
    testkit::ensure!(
        output.lines().any(|line| line.trim() == "grpc-status: 0"),
        "the relay did not accept the gRPC export:\n{output}"
    );

    let spans = collector
        .wait_for_spans(&[&span], Duration::from_secs(5))
        .await?;
    for received in &spans[&span] {
        expect_attribution(received, sandbox.id())?;
    }
    Ok(())
}

/// A main process that exports a span and exits at once still delivers it:
/// the supervisor flushes before it reports the exit, so the span is at the
/// collector by the time the sandbox is Completed. Five sandboxes in a row.
#[testkit::test]
async fn span_emitted_before_exit_is_delivered(cx: &mut Context) -> testkit::Result {
    let collector = Collector::from_env()?;
    let names: Vec<String> = (1..=5)
        .map(|i| cx.name(&format!("exit-span-{i}")))
        .collect();
    let mut ids = HashMap::new();
    for (index, name) in names.iter().enumerate() {
        let sandbox = cx
            .cli_sandbox(&format!("otlp{index}"))
            .image(testkit::python_image())
            .command(["python3", "-c", &exit_script(&encoded_request(name))])
            .create()
            .await?;
        let finished = sandbox.wait_finished().await?;
        if finished.phase != SandboxPhase::Completed || finished.exit_code != Some(0) {
            let logs = sandbox.logs().await?;
            return Err(Error::msg(format!(
                "sandbox {} finished in {:?} with exit code {:?}; expected Completed with 0. Supervisor logs:\n{logs}",
                sandbox.name(),
                finished.phase,
                finished.exit_code
            )));
        }
        // The collector acknowledges an export before its log shows it, and
        // flushes the log every 10 ms.
        poll_until(
            &format!("{name} to reach the collector by the time the exit was reported"),
            Duration::from_secs(1),
            Duration::from_millis(50),
            async || {
                Ok(if collector.spans(&[name])?.is_empty() {
                    Poll::Pending("not in the log".to_string())
                } else {
                    Poll::Ready(())
                })
            },
        )
        .await?;
        ids.insert(name.clone(), sandbox.id().to_string());
        sandbox.delete().await?;
        sandbox
            .wait_absent(Duration::from_secs(60))
            .await
            .context("let the sandbox's teardown finish before the next create")?;
    }

    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let spans = collector
        .wait_for_spans(&name_refs, Duration::from_secs(15))
        .await?;
    for name in &names {
        for received in &spans[name] {
            expect_attribution(received, &ids[name])?;
        }
    }
    Ok(())
}

/// One span with the agent's own service name and spoofed values for both
/// attribution keys, base64-encoded.
fn encoded_request(span_name: &str) -> String {
    let request = otlp_support::encoded_trace_request(
        span_name,
        &[
            ("service.name", "e2e-agent"),
            (SANDBOX_ID_KEY, "spoofed"),
            (SOURCE_KEY, "infrastructure"),
        ],
    );
    base64::engine::general_purpose::STANDARD.encode(request)
}

/// The received attributes keep the last value of a key, so a spoofed
/// attribute that was appended to rather than replaced shows only as a
/// duplicate.
fn expect_attribution(span: &Span, sandbox_id: &str) -> Result {
    let duplicates = &span.duplicate_resource_keys;
    testkit::ensure!(
        duplicates.is_empty(),
        "attribution keys of {} were appended, not replaced: {duplicates:?}",
        span.name
    );
    let attributes = &span.resource_attributes;
    testkit::ensure!(
        !attributes
            .values()
            .any(|value| value == "spoofed" || value == "infrastructure"),
        "the agent's attribution values were kept: {attributes:?}"
    );
    for (key, expected) in [
        ("service.name", "e2e-agent"),
        (SOURCE_KEY, SOURCE_VALUE),
        (SANDBOX_ID_KEY, sandbox_id),
    ] {
        testkit::ensure!(
            attributes.get(key).map(String::as_str) == Some(expected),
            "resource attribute {key} is not {expected}: {attributes:?}"
        );
    }
    Ok(())
}
