// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Refresh-managed workload credential handles.
//!
//! The test serves a token issuer and a resource from one host server. The
//! gateway calls the issuer on `127.0.0.1`, so the gateway must run on the
//! machine that runs the tests; the sandbox reaches the resource through
//! `host.openshell.internal`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use host_server_support::{HttpRecorder, Request, Response, TEST_HOST};
use provider_refresh::{Case, Tokens, check_rotations_and_revocation};
use serde_json::json;
use testkit::sdk::raw::proto;
use testkit::{Context, PYTHON_BINARIES};

fn main() -> std::process::ExitCode {
    testkit::main()
}

const TOKEN_ENV: &str = "REFRESH_E2E_ACCESS_TOKEN";

/// A shell command that requests `resource_url` twice with the credential
/// from the environment, as a bearer token and as the password of HTTP Basic
/// `x-access-token`, and prints `ok` if the resource accepts both and `failed`
/// otherwise.
fn probe(resource_url: &str) -> String {
    format!(
        r#"if python3 -c 'import os, base64, urllib.request; token = os.environ["{TOKEN_ENV}"]; auths = ["Bearer " + token, "Basic " + base64.b64encode(("x-access-token:" + token).encode()).decode()]; [urllib.request.urlopen(urllib.request.Request("{resource_url}", headers={{"Authorization": auth}}), timeout=5).read() for auth in auths]'; then echo ok; else echo failed; fi"#
    )
}

/// One long-running process keeps its original environment while the
/// gateway rotates an OAuth client-credentials token twice, each rotation
/// invalidating the last token. The process still reaches the resource with
/// the newest token. Reconfiguring the refresh revokes the process's handle,
/// and a new process gets a working one.
#[testkit::test]
async fn long_running_process_survives_rotations_and_reconfigure_revokes(
    cx: &mut Context,
) -> testkit::Result {
    let tokens = Tokens::default();
    let issuer = issuer(&tokens).await?;
    let port = issuer.port;
    let case = Case {
        name: "refresh",
        token_env: TOKEN_ENV,
        strategy: proto::ProviderCredentialRefreshStrategy::Oauth2ClientCredentials,
        cli_strategy: "oauth2-client-credentials",
        token_url: format!("http://127.0.0.1:{port}/token"),
        material: &[("client_id", "e2e-client")],
        secret_material: &[("client_secret", "e2e-client-secret")],
        port,
        path: "/probe",
        binaries: PYTHON_BINARIES,
        probe: probe(&format!("http://{TEST_HOST}:{port}/probe")),
    };
    check_rotations_and_revocation(cx, &case, &tokens, &[&issuer]).await
}

/// An OAuth issuer and the resource it guards. Each `POST /token` mints a
/// token. `GET /probe` answers `204` to the current token, as a bearer token
/// or as the password of HTTP Basic `x-access-token`, and `401` to anything
/// else.
async fn issuer(tokens: &Tokens) -> testkit::Result<HttpRecorder> {
    let tokens = tokens.clone();
    HttpRecorder::serve(
        move |request: &Request| match (request.method(), request.path()) {
            ("POST", "/token") => Response::json(&json!({
                "access_token": tokens.mint("access-token"),
                "expires_in": 300,
                "token_type": "Bearer",
            })),
            ("GET", "/probe") => {
                let token = tokens.current();
                let accepted = [
                    format!("Bearer {token}"),
                    format!("Basic {}", BASE64.encode(format!("x-access-token:{token}"))),
                ];
                if request
                    .header("authorization")
                    .is_some_and(|auth| accepted.contains(&auth))
                {
                    Response::new(204)
                } else {
                    Response::new(401)
                }
            }
            _ => Response::new(401),
        },
    )
    .await
}
