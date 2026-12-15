// SPDX-License-Identifier: Apache-2.0

//! Bounded, secret-free description of how credential preparation finished.

use std::future::Future;

use openshell_core::secrets::{CredentialSubstitutions, UnresolvedPlaceholderError};
use openshell_core::token_grant_failure::{TokenGrantFailure, TokenGrantFailureKind};
use tracing::Span;
use tracing::instrument::{Instrument as _, Instrumented};

use crate::l7::correlation::{RequestCorrelation, RequestStage};

/// What one credential preparation step did.
pub enum CredentialPreparation {
    Prepared {
        mechanism: &'static str,
        placement: &'static str,
    },
    NotNeeded,
    Refused(&'static str),
    Failed(&'static str),
    Stale,
    GrantRefused(GrantFailure),
    GrantFailed(GrantFailure),
}

/// A token grant failure's bounded code and stage.
pub struct GrantFailure {
    code: &'static str,
    stage: &'static str,
}

impl CredentialPreparation {
    /// Classify a placeholder rewrite.
    pub fn from_static_rewrite(
        result: Result<CredentialSubstitutions, &UnresolvedPlaceholderError>,
    ) -> Self {
        match result {
            Ok(substitutions) if substitutions.is_empty() => Self::NotNeeded,
            Ok(substitutions) => Self::Prepared {
                mechanism: static_mechanism(substitutions),
                placement: static_placement(substitutions),
            },
            Err(error) if error.is_endpoint_mismatch() || error.is_placement_mismatch() => {
                Self::Refused("credential_resolution_refused")
            }
            Err(_) => Self::Failed("credential_resolution_failed"),
        }
    }

    /// Classify token-grant acquisition and header injection.
    pub fn from_token_grant(result: Result<(), TokenGrantFailure>) -> Self {
        let failure = match result {
            Ok(()) => {
                return Self::Prepared {
                    mechanism: "token_grant",
                    placement: "header",
                };
            }
            Err(failure) => failure,
        };
        let detail = GrantFailure {
            code: failure.code(),
            stage: failure.stage().code(),
        };
        match failure.kind() {
            TokenGrantFailureKind::ProviderAuthorizationRequired
            | TokenGrantFailureKind::WorkloadIdentityRejected => Self::GrantRefused(detail),
            TokenGrantFailureKind::Configuration
            | TokenGrantFailureKind::Timeout
            | TokenGrantFailureKind::Unavailable
            | TokenGrantFailureKind::Unclassified => Self::GrantFailed(detail),
        }
    }

    fn record(&self, span: &Span) {
        let (preparation, failure_reason) = match self {
            Self::Prepared {
                mechanism,
                placement,
            } => {
                span.record("openshell.credential.mechanism", *mechanism);
                span.record("openshell.credential.placement", *placement);
                ("prepared", None)
            }
            Self::NotNeeded => ("not_needed", None),
            Self::Refused(reason) => ("refused", Some(*reason)),
            Self::Failed(reason) => ("failed", Some(*reason)),
            Self::Stale => ("stale", Some("credential_generation_stale")),
            Self::GrantRefused(detail) => {
                detail.record(span);
                ("refused", Some("token_grant_refused"))
            }
            Self::GrantFailed(detail) => {
                detail.record(span);
                ("failed", Some("token_grant_failed"))
            }
        };
        span.record("openshell.credential.preparation", preparation);
        if let Some(reason) = failure_reason {
            span.record("otel.status_code", "ERROR");
            span.record("openshell.request.failure_reason", reason);
        } else {
            span.record("otel.status_code", "OK");
        }
    }
}

impl GrantFailure {
    fn record(&self, span: &Span) {
        span.record("openshell.credential.failure_code", self.code);
        span.record("openshell.credential.failure_stage", self.stage);
    }
}

fn static_mechanism(substitutions: CredentialSubstitutions) -> &'static str {
    let plain = substitutions.path || substitutions.query || substitutions.header;
    match (plain, substitutions.basic) {
        (true, true) => "static,basic",
        (false, true) => "basic",
        _ => "static",
    }
}

fn static_placement(substitutions: CredentialSubstitutions) -> &'static str {
    let header = substitutions.header || substitutions.basic;
    match (substitutions.path, substitutions.query, header) {
        (true, true, true) => "path,query,header",
        (true, true, false) => "path,query",
        (true, false, true) => "path,header",
        (true, false, false) => "path",
        (false, true, true) => "query,header",
        (false, true, false) => "query",
        (false, false, _) => "header",
    }
}

/// A `CredentialPrepare` stage that must be finished with its preparation
/// result. Dropping it unfinished records the stage as cancelled.
pub struct CredentialStage {
    span: Span,
    finished: bool,
}

impl CredentialStage {
    pub fn open(correlation: Option<&RequestCorrelation>) -> Self {
        Self {
            span: correlation.map_or_else(Span::none, |correlation| {
                correlation.stage(RequestStage::CredentialPrepare)
            }),
            finished: false,
        }
    }

    pub fn in_scope<T>(&self, operation: impl FnOnce() -> T) -> T {
        self.span.in_scope(operation)
    }

    pub fn instrumented<F: Future>(&self, future: F) -> Instrumented<F> {
        future.instrument(self.span.clone())
    }

    pub fn finish(mut self, preparation: &CredentialPreparation) {
        preparation.record(&self.span);
        self.finished = true;
    }
}

impl Drop for CredentialStage {
    fn drop(&mut self) {
        if !self.finished {
            self.span.record("otel.status_code", "ERROR");
            self.span
                .record("openshell.request.failure_reason", "cancelled");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::collections::HashMap;

    use opentelemetry_sdk::trace::Sampler;

    use super::*;
    use crate::l7::provider::{BodyLength, L7Request};
    use crate::test_support::request_tracing::{RequestTracing, span_attribute};

    #[tokio::test]
    async fn unfinished_stage_records_cancelled() {
        let _lock = openshell_otel_test_support::tracing_test_lock().await;
        let capture = RequestTracing::new(Some(Sampler::AlwaysOn));
        tracing::subscriber::with_default(capture.subscriber(), || {
            let request = L7Request {
                action: "GET".into(),
                target: "/".into(),
                query_params: HashMap::new(),
                raw_header: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                body_length: BodyLength::None,
            };
            let correlation =
                RequestCorrelation::new(&request, &crate::l7::relay::L7EvalContext::default());
            drop(CredentialStage::open(Some(&correlation)));
        });
        let stage = capture
            .spans()
            .into_iter()
            .find(|span| span.name == "openshell.credential.prepare")
            .expect("credential stage");
        capture.shutdown();
        assert!(matches!(
            stage.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        assert_eq!(
            span_attribute(&stage, "openshell.request.failure_reason").map(|value| value.as_str()),
            Some(Cow::Borrowed("cancelled"))
        );
        assert_eq!(
            span_attribute(&stage, "openshell.credential.preparation"),
            None
        );
    }
}
