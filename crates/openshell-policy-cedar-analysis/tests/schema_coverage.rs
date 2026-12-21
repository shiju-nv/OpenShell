// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Every construct the sandbox schema offers can be analyzed. Needs cvc5 at
//! `CVC5`; skipped otherwise.

use openshell_policy_cedar_analysis::{Analyzer, AnalyzerConfig, Implication};

const EVERY_CONSTRUCT: &str = r#"
permit (principal, action == Sandbox::Action::"ReadFile", resource in Sandbox::FilesystemPath::"/usr");
permit (principal, action == Sandbox::Action::"WriteFile", resource == Sandbox::FilesystemPath::"/tmp");
permit (
    principal,
    action == Sandbox::Action::"NetworkConnect",
    resource
) when {
    resource.host like "*.github.com" && resource.port == 443 &&
    (context.binary_globs.contains("/usr/bin/*") || context.binary_aliases.contains("/usr/bin/python3")) &&
    context has destination_ip && context.destination_ip.isInRange(ip("10.0.5.0/24"))
};
permit (
    principal,
    action == Sandbox::Action::"HttpRequest",
    resource == Sandbox::NetworkEndpoint::"api.github.com:443"
) when {
    context.method == "GET" && context.path like "/repos/*" &&
    context.query.hasTag("page") && context.query.getTag("page") == "1" &&
    context.graphql_fields.contains("viewer") && context.mcp_tool == "" &&
    principal.user == Sandbox::User::"sandbox"
};
forbid (principal, action, resource == Sandbox::NetworkEndpoint::"169.254.169.254:80");
"#;

#[tokio::test]
async fn every_schema_construct_compiles_and_is_decided() {
    let Some(path) = std::env::var_os("CVC5") else {
        return;
    };
    let analyzer = Analyzer::new(AnalyzerConfig::new(path)).expect("analyzer");
    assert_eq!(
        analyzer
            .implies(EVERY_CONSTRUCT, EVERY_CONSTRUCT)
            .await
            .expect("every construct is analyzable"),
        Implication::Holds
    );
    // And a real difference in one of them is found.
    let widened = EVERY_CONSTRUCT.replace("10.0.5.0/24", "10.0.0.0/16");
    assert!(matches!(
        analyzer.implies(&widened, EVERY_CONSTRUCT).await.expect("answer"),
        Implication::Violated(found) if found.action == "NetworkConnect"
    ));
}
