// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Platform-owned failure causes, independent of service diagnostic text.

/// Retains why HTTP request processing failed across middleware and relay layers.
///
/// Explicit policy denials have no failure kind. Remote status codes are retained
/// without status messages or metadata, which may contain workload data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpRequestFailureKind {
    StageTimeout,
    ChainTimeout,
    RequestBodyTimeout,
    WholeBodyTimeout,
    StreamIdleTimeout,
    RemoteStatus(tonic::Code),
    InProcessService,
    Unavailable,
    InvalidResult,
    Capacity,
    HeaderMutation,
    Io,
    Cancelled,
    /// The relay stopped the request after its policy generation changed.
    StalePolicyGeneration,
    PolicyEvaluation,
}

impl HttpRequestFailureKind {
    /// Returns a fixed category safe for operator diagnostics and span attributes.
    #[must_use]
    pub const fn category(self) -> &'static str {
        match self {
            Self::StageTimeout
            | Self::ChainTimeout
            | Self::RequestBodyTimeout
            | Self::WholeBodyTimeout
            | Self::StreamIdleTimeout => "timeout",
            Self::RemoteStatus(_) => "remote_status",
            Self::InProcessService => "in_process_service",
            Self::Unavailable => "unavailable",
            Self::InvalidResult => "protocol",
            Self::Capacity => "capacity",
            Self::HeaderMutation => "header_mutation",
            Self::Io => "io",
            Self::Cancelled => "cancelled",
            Self::StalePolicyGeneration => "stale_policy_generation",
            Self::PolicyEvaluation => "policy_evaluation",
        }
    }

    /// Identifies the platform deadline; a remote `DEADLINE_EXCEEDED` is a status.
    #[must_use]
    pub const fn deadline_scope(self) -> Option<&'static str> {
        match self {
            Self::StageTimeout => Some("stage"),
            Self::ChainTimeout => Some("chain"),
            Self::RequestBodyTimeout => Some("request_body"),
            Self::WholeBodyTimeout => Some("whole_body"),
            Self::StreamIdleTimeout => Some("stream_idle"),
            _ => None,
        }
    }
}

impl std::fmt::Display for HttpRequestFailureKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.category())
    }
}

impl std::error::Error for HttpRequestFailureKind {}

/// A platform failure identified where it occurs. The sandbox response code
/// and the diagnostic cause can differ for the same failure.
#[derive(Clone, Copy, Debug)]
pub enum PlatformFailure {
    StageTimeout,
    ChainTimeout,
    WholeBodyTimeout,
    StreamIdleTimeout,
    BindingNotDescribed,
    SessionCapacityExhausted,
    HeadInputOverCapacity,
    ResponseInputUnrepresentable,
    HookVersionsMixed,
    BodyOverLimit(&'static str),
    Capacity(&'static str),
    InvalidResult(&'static str),
    StreamClosed(&'static str),
}

impl PlatformFailure {
    pub fn details(self) -> (&'static str, crate::HttpFailureCode, HttpRequestFailureKind) {
        use crate::HttpFailureCode as Code;
        use HttpRequestFailureKind as Kind;

        match self {
            Self::StageTimeout => ("middleware_timeout", Code::Timeout, Kind::StageTimeout),
            Self::ChainTimeout => (
                "middleware_chain_timeout",
                Code::Timeout,
                Kind::ChainTimeout,
            ),
            Self::WholeBodyTimeout => (
                "middleware_body_timeout",
                Code::Timeout,
                Kind::WholeBodyTimeout,
            ),
            Self::StreamIdleTimeout => (
                "middleware_stall_timeout",
                Code::StreamIdleTimeout,
                Kind::StreamIdleTimeout,
            ),
            Self::BindingNotDescribed => (
                "binding_not_described",
                Code::Unavailable,
                Kind::Unavailable,
            ),
            Self::SessionCapacityExhausted => (
                "session_capacity_exhausted",
                Code::Unavailable,
                Kind::Capacity,
            ),
            Self::HeadInputOverCapacity => (
                "head_input_over_capacity",
                Code::CannotInspect,
                Kind::Capacity,
            ),
            Self::ResponseInputUnrepresentable => (
                "response_input_unrepresentable",
                Code::CannotInspect,
                Kind::InvalidResult,
            ),
            Self::HookVersionsMixed => (
                crate::MIDDLEWARE_HOOK_VERSIONS_MIXED,
                Code::HookVersionsMixed,
                Kind::InvalidResult,
            ),
            Self::BodyOverLimit(reason) => (reason, Code::BodyOverLimit, Kind::Capacity),
            Self::Capacity(reason) => (reason, Code::LifecycleViolation, Kind::Capacity),
            Self::InvalidResult(reason) => (reason, Code::LifecycleViolation, Kind::InvalidResult),
            Self::StreamClosed(reason) => (reason, Code::LifecycleViolation, Kind::Io),
        }
    }
}
