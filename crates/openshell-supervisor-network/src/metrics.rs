// SPDX-License-Identifier: Apache-2.0

//! Egress latency observations for the supervisor's process-wide recorder.

use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ::metrics::{Unit, describe_histogram, histogram};

use crate::l7::L7Protocol;
use crate::policy_engine::PolicyEngine;
use crate::policy_types::{EgressAuthorization, NetworkAction, NetworkInput};

const POLICY_EVALUATION: &str = "openshell_supervisor_policy_evaluation_duration_seconds";
const REQUEST_INSPECTION: &str = "openshell_supervisor_request_inspection_duration_seconds";
const UPSTREAM_CONNECT: &str = "openshell_supervisor_upstream_connect_duration_seconds";

pub const LATENCY_HISTOGRAMS: [&str; 3] = [POLICY_EVALUATION, REQUEST_INSPECTION, UPSTREAM_CONNECT];

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Enable observations after installing the process-wide recorder.
pub fn describe_latency_histograms() {
    describe_histogram!(
        POLICY_EVALUATION,
        Unit::Seconds,
        "Egress policy evaluation duration."
    );
    describe_histogram!(
        REQUEST_INSPECTION,
        Unit::Seconds,
        "Time to inspect a request or message."
    );
    describe_histogram!(
        UPSTREAM_CONNECT,
        Unit::Seconds,
        "Time to establish a new upstream connection."
    );
    ENABLED.store(true, Ordering::Release);
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Scope {
    Connection,
    Request,
    Message,
}

impl Scope {
    const fn label(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::Request => "request",
            Self::Message => "message",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Route {
    Direct,
    Proxy,
}

impl Route {
    const fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxy => "proxy",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    Success,
    Denied,
    Error,
    Timeout,
    Cancelled,
    Incomplete,
}

impl Outcome {
    const fn label(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Incomplete => "incomplete",
        }
    }

    pub(crate) fn from_io(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Error,
        }
    }
}

#[derive(Debug)]
pub(crate) enum Stage {
    PolicyEvaluation(Scope),
    Inspection(Scope, &'static str),
    UpstreamConnect(Route),
}

pub(crate) const fn inspection_type(protocol: L7Protocol) -> &'static str {
    match protocol {
        L7Protocol::Rest => "rest",
        L7Protocol::Graphql => "graphql",
        L7Protocol::JsonRpc => "json-rpc",
        L7Protocol::Mcp => "mcp",
        L7Protocol::Websocket => "websocket",
        L7Protocol::Sql => "tcp",
    }
}

#[derive(Debug)]
pub(crate) struct Timer {
    stage: Stage,
    started: Option<Instant>,
    paused: Option<Instant>,
    excluded: Duration,
}

impl Timer {
    pub(crate) fn new(stage: Stage) -> Self {
        Self {
            stage,
            started: ENABLED.load(Ordering::Acquire).then(Instant::now),
            paused: None,
            excluded: Duration::ZERO,
        }
    }

    pub(crate) fn select_inspector(&mut self, protocol: L7Protocol) {
        if let Stage::Inspection(_, kind) = &mut self.stage {
            *kind = inspection_type(protocol);
        }
    }

    pub(crate) fn pause(&mut self) {
        if self.started.is_some() && self.paused.is_none() {
            self.paused = Some(Instant::now());
        }
    }

    pub(crate) fn resume(&mut self) {
        if let Some(paused) = self.paused.take() {
            self.excluded += paused.elapsed();
        }
    }

    pub(crate) fn finish(&mut self, outcome: Outcome) {
        let Some(started) = self.started.take() else {
            return;
        };
        let ended = self.paused.unwrap_or_else(Instant::now);
        let elapsed = (ended - started).saturating_sub(self.excluded);
        let result = outcome.label();
        match self.stage {
            Stage::PolicyEvaluation(scope) => {
                histogram!(POLICY_EVALUATION, "scope" => scope.label(), "result" => result)
                    .record(elapsed);
            }
            Stage::Inspection(scope, kind) => {
                histogram!(REQUEST_INSPECTION, "scope" => scope.label(), "inspection_type" => kind, "result" => result)
                    .record(elapsed);
            }
            Stage::UpstreamConnect(route) => {
                histogram!(UPSTREAM_CONNECT, "route" => route.label(), "result" => result)
                    .record(elapsed);
            }
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let outcome = match self.stage {
            Stage::UpstreamConnect(_) => Outcome::Cancelled,
            Stage::Inspection(..) | Stage::PolicyEvaluation(_) => Outcome::Incomplete,
        };
        self.finish(outcome);
    }
}

pub(crate) fn evaluate<T, E>(
    scope: Scope,
    operation: impl FnOnce() -> Result<T, E>,
    allowed: impl FnOnce(&T) -> bool,
) -> Result<T, E> {
    let mut timer = Timer::new(Stage::PolicyEvaluation(scope));
    let result = operation();
    timer.finish(match result.as_ref().map(allowed) {
        Ok(true) => Outcome::Success,
        Ok(false) => Outcome::Denied,
        Err(_) => Outcome::Error,
    });
    result
}

pub(crate) fn authorize_egress(
    engine: &PolicyEngine,
    input: &NetworkInput,
) -> miette::Result<EgressAuthorization> {
    evaluate(
        Scope::Connection,
        || engine.authorize_egress(input),
        |authorization| matches!(authorization.action, NetworkAction::Allow { .. }),
    )
}

pub(crate) async fn connect<T>(
    route: Route,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let mut timer = Timer::new(Stage::UpstreamConnect(route));
    let result = operation.await;
    timer.finish(
        result
            .as_ref()
            .map_or_else(Outcome::from_io, |_| Outcome::Success),
    );
    result
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::pin::pin;

    use tokio::io::AsyncWriteExt as _;

    use super::*;
    use crate::l7::jsonrpc::{JsonRpcInspectionMode, inspect_jsonrpc_request};
    use crate::l7::provider::{BodyLength, L7Request};

    #[tokio::test]
    async fn jsonrpc_inspection_pauses_for_body_collection() {
        describe_latency_histograms();
        let timer = RefCell::new(Timer::new(Stage::Inspection(Scope::Request, "json-rpc")));
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let mut request = L7Request {
            action: "POST".to_owned(),
            target: "/rpc".to_owned(),
            query_params: HashMap::new(),
            raw_header: format!(
                "POST /rpc HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body_length: BodyLength::ContentLength(body.len() as u64),
        };
        let (mut client, mut workload) = tokio::io::duplex(128);
        let mut inspect = pin!(inspect_jsonrpc_request(
            &mut client,
            &mut request,
            128,
            JsonRpcInspectionMode::JsonRpc.into(),
            |update| update(&mut timer.borrow_mut()),
        ));
        assert!(futures::poll!(inspect.as_mut()).is_pending());
        assert!(timer.borrow().paused.is_some());

        workload.write_all(body).await.unwrap();
        let info = inspect.await.unwrap();
        assert!(timer.borrow().paused.is_none());
        assert_eq!(info.calls[0].method, "ping");
    }
}
