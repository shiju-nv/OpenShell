// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Inclusion checks against the sandbox schema. They need cvc5: set `CVC5`
//! to its absolute path, or the tests are skipped.

use std::time::Duration;

use openshell_policy_cedar_analysis::{AnalysisError, Analyzer, AnalyzerConfig, Implication};

const GRANTS: &str = r#"
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
) when { context.binary_path == "/usr/bin/gh" || context.ancestors.contains("/usr/bin/gh") };
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
) when { context.binary_path == "/usr/bin/git" };
"#;

/// Revokes `/bin/bash` at the endpoint, matching descendants too.
const REVOKE_BASH: &str = r#"
forbid (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
) when { context.binary_path == "/bin/bash" || context.ancestors.contains("/bin/bash") };
"#;

fn analyzer() -> Option<Analyzer> {
    let path = std::env::var_os("CVC5")?;
    Some(Analyzer::new(AnalyzerConfig::new(path)).expect("analyzer"))
}

#[tokio::test]
async fn a_set_with_a_forbid_added_implies_the_set_without_it() {
    let Some(analyzer) = analyzer() else { return };
    let narrowed = format!("{GRANTS}\n{REVOKE_BASH}");
    assert_eq!(
        analyzer.implies(&narrowed, GRANTS).await.expect("answer"),
        Implication::Holds
    );
}

#[tokio::test]
async fn the_reverse_finds_the_request_the_forbid_denies() {
    let Some(analyzer) = analyzer() else { return };
    let narrowed = format!("{GRANTS}\n{REVOKE_BASH}");
    let Implication::Violated(found) = analyzer.implies(GRANTS, &narrowed).await.expect("answer")
    else {
        panic!("revoking bash must deny some request the grants allowed");
    };
    assert_eq!(found.action, "NetworkConnect");
    // The only requests denied are ones bash is part of.
    assert!(found.request.contains("/bin/bash"), "{}", found.request);
}

#[tokio::test]
async fn an_ill_typed_policy_is_refused() {
    let Some(analyzer) = analyzer() else { return };
    let bad = r#"permit (principal, action == Sandbox::Action::"NetworkConnect", resource) when { context.nope == 1 };"#;
    assert!(matches!(
        analyzer.implies(bad, GRANTS).await,
        Err(AnalysisError::InvalidPolicy(_))
    ));
}

#[tokio::test]
async fn a_missing_solver_is_unavailable() {
    let analyzer = Analyzer::new(AnalyzerConfig::new("/nonexistent/cvc5")).expect("analyzer");
    assert!(matches!(
        analyzer.implies(GRANTS, GRANTS).await,
        Err(AnalysisError::Unavailable(_))
    ));
}

#[tokio::test]
async fn a_check_past_its_limit_is_stopped() {
    let Some(path) = std::env::var_os("CVC5") else {
        return;
    };
    let mut config = AnalyzerConfig::new(path);
    config.check_timeout = Duration::from_millis(1);
    let analyzer = Analyzer::new(config).expect("analyzer");
    let narrowed = format!("{GRANTS}\n{REVOKE_BASH}");
    assert!(matches!(
        analyzer.implies(GRANTS, &narrowed).await,
        Err(AnalysisError::TimedOut)
    ));
}

#[tokio::test]
async fn the_solver_reports_its_version() {
    let Some(analyzer) = analyzer() else { return };
    let version = analyzer.solver_version().await.expect("version");
    assert!(version.contains("cvc5 version 1.3.1"), "{version}");
}

#[tokio::test]
async fn text_over_the_source_bounds_is_refused_before_parsing() {
    let Some(analyzer) = analyzer() else { return };
    let oversized = format!(
        "{GRANTS}\n// {}",
        "x".repeat(openshell_policy_cedar::MAX_POLICY_SOURCE_BYTES)
    );
    assert!(matches!(
        analyzer.implies(&oversized, GRANTS).await,
        Err(AnalysisError::InvalidPolicy(_))
    ));
    let nested = format!(
        "permit (principal, action, resource) when {{ {}true{} }};",
        "(".repeat(openshell_policy_cedar::MAX_POLICY_NESTING + 1),
        ")".repeat(openshell_policy_cedar::MAX_POLICY_NESTING + 1),
    );
    assert!(matches!(
        analyzer.implies(&nested, GRANTS).await,
        Err(AnalysisError::InvalidPolicy(_))
    ));
}
