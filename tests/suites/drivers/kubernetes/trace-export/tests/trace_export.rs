// SPDX-License-Identifier: Apache-2.0

//! The gateway and its Kubernetes compute driver export their spans to the
//! environment's OTLP collector (see `otlp-support`), and the driver's spans
//! join the gateway's trace.
//!
//! Ported from `e2e/rust/tests/kubernetes_tracing.rs`, which read the spans
//! back from a Jaeger collector's query API.

use std::time::Duration;

use otlp_support::{Collector, Span};
use testkit::{Context, Error, Poll, poll_until};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const GATEWAY_SERVICE: &str = "openshell-gateway";
const DRIVER_SERVICE: &str = "openshell-driver-kubernetes";
const GATEWAY_REQUEST: &str = "openshell.v1.OpenShell/CreateSandbox";
const DRIVER_RPC: &str = "openshell.compute.v1.ComputeDriver/CreateSandbox";
const DRIVER_PROVISION: &str = "kubernetes.provision";
const EXPORT_TIMEOUT: Duration = Duration::from_secs(90);

/// Creating a sandbox exports the driver's provision span for it, in the
/// same trace as the gateway's request span and driver RPC client span, so
/// trace context reached the driver. Every one succeeded and carries the
/// resource of a Kubernetes gateway.
#[testkit::test]
async fn gateway_and_driver_spans_reach_the_collector(cx: &mut Context) -> testkit::Result {
    cx.expect_compute_driver("kubernetes").await?;
    let collector = Collector::from_env()?;
    let sandbox = cx.sandbox("tr").create_ready().await?;

    let (provision, client, request) = poll_until(
        &format!(
            "the collector to receive the spans of creating {}",
            sandbox.name()
        ),
        EXPORT_TIMEOUT,
        Duration::from_secs(1),
        async || {
            let spans = collector.spans(&[GATEWAY_REQUEST, DRIVER_RPC, DRIVER_PROVISION])?;
            Ok(match find_spans(&spans, sandbox.name()) {
                Ok(found) => Poll::Ready(found),
                Err(missing) => Poll::Pending(missing),
            })
        },
    )
    .await?;

    for span in [&provision, &client, &request] {
        expect_exported(span)?;
    }
    Ok(())
}

/// The driver's provision span for `sandbox`, and the gateway's driver RPC
/// client span and request span in the same trace, or which one hasn't
/// arrived.
fn find_spans(spans: &[Span], sandbox: &str) -> Result<(Span, Span, Span), String> {
    let provision = find(spans, DRIVER_SERVICE, DRIVER_PROVISION, |span| {
        span.span_attributes.get("sandbox.name").map(String::as_str) == Some(sandbox)
    })?;
    let client = find(spans, GATEWAY_SERVICE, DRIVER_RPC, |span| {
        span.trace_id == provision.trace_id
    })?;
    let request = find(spans, GATEWAY_SERVICE, GATEWAY_REQUEST, |span| {
        span.trace_id == provision.trace_id
    })?;
    Ok((provision.clone(), client.clone(), request.clone()))
}

/// The first `service` span named `name` that `matches`.
fn find<'a>(
    spans: &'a [Span],
    service: &str,
    name: &str,
    matches: impl Fn(&Span) -> bool,
) -> Result<&'a Span, String> {
    spans
        .iter()
        .find(|span| {
            span.name == name
                && span
                    .resource_attributes
                    .get("service.name")
                    .map(String::as_str)
                    == Some(service)
                && matches(span)
        })
        .ok_or_else(|| format!("no matching {service} span {name} yet"))
}

/// `span` succeeded and carries the resource of a Kubernetes gateway.
fn expect_exported(span: &Span) -> testkit::Result {
    let resource = &span.resource_attributes;
    let non_empty = |key: &str| resource.get(key).is_some_and(|value| !value.is_empty());
    if span.error {
        return Err(Error::msg(format!(
            "span {} has an error status",
            span.name
        )));
    }
    testkit::ensure!(
        non_empty("service.version")
            && non_empty("openshell.gateway.name")
            && resource
                .get("openshell.gateway.compute_driver")
                .map(String::as_str)
                == Some("kubernetes"),
        "span {} lacks the resource of a Kubernetes gateway: {resource:?}",
        span.name
    );
    Ok(())
}
