// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The only test in its binary, since it sets the process environment.

use openshell_otel::{OtlpExportConfig, OtlpTarget, OtlpTls, Protocol, ServiceName};
use openshell_otel_test_support::{OtlpTestCollector, ServerTls, TestPki, spawn_trace_export};

async fn delivered(endpoint: &str, protocol: Protocol, tls: Option<&OtlpTls>) -> bool {
    let mut target = OtlpTarget::new(&OtlpExportConfig {
        endpoint,
        service_name: ServiceName::Fixed("ca-test"),
        service_version: None,
        resource_attributes: Vec::new(),
    })
    .unwrap()
    .with_protocol(protocol);
    if let Some(tls) = tls {
        target = target.with_tls(tls.clone());
    }
    let provider = target.tracer_provider().unwrap();
    spawn_trace_export(provider, "ca-span")
        .await
        .unwrap()
        .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
#[allow(unsafe_code)]
async fn a_ca_file_replaces_the_platform_roots() {
    let platform = TestPki::generate();
    let configured = TestPki::generate();
    let roots = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(roots.path(), &platform.ca_pem).unwrap();
    // Nothing else in this binary reads the environment.
    unsafe { std::env::set_var("SSL_CERT_FILE", roots.path()) };
    let ca_file = OtlpTls::from_pem(Some(configured.ca_pem.as_bytes()), None).unwrap();

    let server = ServerTls::server_only(&platform);
    for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
        let collector =
            OtlpTestCollector::start_with_tls(&server, protocol == Protocol::HttpProtobuf).await;
        let endpoint = collector.endpoint();
        assert!(
            delivered(endpoint, protocol, None).await,
            "{protocol:?}: the platform roots trust the collector"
        );
        assert!(
            !delivered(endpoint, protocol, Some(&ca_file)).await,
            "{protocol:?}: a CA file that does not trust the collector replaces them"
        );
    }
}
