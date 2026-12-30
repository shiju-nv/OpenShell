// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The gateway exchanges SPIRE JWT-SVIDs through an in-cluster Service.
//! The shared supervisor injects the resulting credentials into requests
//! to a protected target on the test host.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use host_server_support::{HttpRecorder, Request, Response, TEST_HOST, TestCa};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use kube_support::Cluster;
use serde_json::json;
use spire_support::{
    CALL_TIMEOUT, CLIENT_ASSERTION_TYPE, Spire, TOKEN_TYPE_ACCESS_TOKEN, expose_token_service,
};
use testkit::policy::{Access, Endpoint as _};
use testkit::sdk::raw::proto;
use testkit::{
    Context, Credential, Error, Poll, Profile, Result, ResultExt as _, Sandbox, poll_until,
};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// How long the route servers wait for a request before closing the
/// connection.
const ROUTE_READ_TIMEOUT: Duration = Duration::from_secs(30);
const USER_SUBJECT_TOKEN: &str = "stored-user-token";
const INTERMEDIATE_TOKEN: &str = "intermediate-token";
const FINAL_ACCESS_TOKEN: &str = "final-access-token";
const ISSUER: &str = "https://spire.openshell.local";
const IDENTITY_AUDIENCE: &str = "identity-proxy";
const IDENTITY_JWT_AUDIENCE: &str = "https://identity.openshell-e2e.test";
const IDENTITY_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const SUBJECT_TOKEN_ENV: &str = "subject_token";

async fn register(cx: &Context, cluster: &Cluster, sandbox: &Sandbox) -> Result<String> {
    let gateway = spire_support::gateway_id(cluster).await?;
    spire_support::register(
        cx,
        cluster,
        &Spire::from_env()?,
        &gateway,
        sandbox,
        &spire_support::broker_agent_parent_id(),
    )
    .await?;
    Ok(spire_support::spiffe_id(&gateway, sandbox.id()))
}

/// After the stored user token expires, the gateway refreshes it and the same
/// sandbox exchanges the renewed token without seeing either credential.
#[testkit::test]
async fn exchange_uses_renewed_subject_in_running_sandbox(cx: &mut Context) -> testkit::Result {
    let cluster = Cluster::from_env().await?;
    // Refresh requires HTTPS even for in-cluster Services.
    let tls = TestCa::from_env()?.leaf(&[TEST_HOST])?;
    let issuer = HttpRecorder::serve_tls(&tls, |request| {
        let form = token_form(request);
        if is_post(request, "/refresh")
            && form.get("grant_type").map(String::as_str) == Some("refresh_token")
            && form.get("refresh_token").map(String::as_str) == Some("alice-refresh")
            && form.get("client_id").map(String::as_str) == Some("reader")
        {
            return token_response(Some("alice-renewed"), 3600);
        }
        token_response(None, 0)
    })
    .await?;
    let exchange = HttpRecorder::serve(|request| {
        let form = token_form(request);
        let token = match form.get("subject_token").map(String::as_str) {
            Some("alice-original") => Some("intermediate-original"),
            Some("alice-renewed") => Some("intermediate-renewed"),
            Some("intermediate-original") => Some("final-original"),
            Some("intermediate-renewed") => Some("final-renewed"),
            _ => None,
        };
        token_response(token, 300)
    })
    .await?;
    let endpoint = expose_token_service(cx, &cluster, exchange.port).await?;
    let target = HttpRecorder::serve(|request| {
        let expected = format!("Bearer final-{}", request.path().trim_start_matches('/'));
        Response::new(if request.headers("authorization") == [expected] {
            200
        } else {
            401
        })
    })
    .await?;
    let provider = cx.name("refresh-exchange");
    let profile = Profile::new(&provider)
        .credential(Credential::new(SUBJECT_TOKEN_ENV).required().refresh(
            proto::ProviderCredentialRefresh {
                strategy: proto::ProviderCredentialRefreshStrategy::Oauth2RefreshToken as i32,
                token_url: format!("https://{TEST_HOST}:{}/refresh", issuer.port),
                ..Default::default()
            },
        ))
        .credential(
            Credential::new("access_token")
                .auth_style("bearer")
                .header_name("Authorization")
                .token_grant(proto::ProviderCredentialTokenGrant {
                    audience: "reader".into(),
                    cache_ttl: seconds(0),
                    ..token_exchange(&endpoint)
                }),
        )
        .endpoint(TEST_HOST, target.port, |ep| {
            ep.rest(Access::ReadOnly)
                .allow_plaintext_credentials()
                .enforce()
                .path("/**");
        })
        .binaries(["/**"])
        .to_yaml()?;
    cx.install_provider(
        &provider,
        &profile,
        &[(SUBJECT_TOKEN_ENV, "alice-original")],
    )
    .await?;
    let sandbox = cx
        .sandbox("renew")
        .image(testkit::python_image())
        .providers([provider.as_str()])
        .create_ready()
        .await?;
    register(cx, &cluster, &sandbox).await?;
    let script = format!(
        r#"import http.client, os, sys
assert 'subject_token' not in os.environ
assert all(value not in os.environ.values() for value in ('alice-original', 'alice-renewed', 'alice-refresh'))
c = http.client.HTTPConnection({TEST_HOST:?}, {}, timeout=10)
c.request('GET', '/' + sys.argv[1])
print(c.getresponse().status)
"#,
        target.port
    );
    sandbox
        .poll_exec(
            "exchange with the original subject",
            CALL_TIMEOUT,
            ["python3", "-c", &script, "original"],
            |output| output.exit_code == 0 && output.stdout.trim() == "200",
        )
        .await?;
    // Mark the original subject expired. The background worker must replace it
    // before the same sandbox can reach the renewed route.
    cx.cli_with_env(
        &[("USER_REFRESH_TOKEN", "alice-refresh")],
        [
            "provider",
            "refresh",
            "configure",
            &provider,
            "--credential-key",
            SUBJECT_TOKEN_ENV,
            "--strategy",
            "oauth2-refresh-token",
            "--material",
            "client_id=reader",
            "--secret-material-env",
            "refresh_token=USER_REFRESH_TOKEN",
            "--credential-expires-at",
            "0",
        ],
    )
    .await?
    .success()?;
    poll_until(
        "exchange with the renewed subject",
        Duration::from_secs(90),
        Duration::from_secs(1),
        async || {
            let result = sandbox.run_python(&script, &["renewed"]).await?;
            Ok(if result.stdout.trim() == "200" {
                Poll::Ready(())
            } else {
                Poll::Pending(result.stdout)
            })
        },
    )
    .await
}

/// Two sandboxes, each with its own provider, request the same host and
/// port at the same time. Each request carries its provider's bearer token,
/// from a two-stage token exchange, and its own signed JWT-SVID, from a
/// client-credentials grant; the target checks both. Repeat requests use the
/// cached credentials. A failed grant returns 502 and sends the target no
/// bytes, and the other credential stays cached. No credential reaches the
/// workload.
#[testkit::test]
async fn independent_grants_across_sandboxes(cx: &mut Context) -> testkit::Result {
    let cluster = Cluster::from_env().await?;
    let bundle = Arc::new(OnceLock::<Bundle>::new());
    let observations = Arc::new(GrantObservations::default());
    let token = HttpRecorder::serve({
        let observations = Arc::clone(&observations);
        let bundle = Arc::clone(&bundle);
        move |request| {
            let Some(bundle) = bundle.get() else {
                return Response::new(503);
            };
            match request.path() {
                "/identity-token" => issue_identity(request, &observations, bundle),
                _ => exchange_token(request, &observations, bundle),
            }
        }
    })
    .await?;
    let endpoint = expose_token_service(cx, &cluster, token.port).await?;
    let target = HttpRecorder::serve({
        let observations = Arc::clone(&observations);
        let bundle = Arc::clone(&bundle);
        move |request| {
            protected_target(
                request,
                &observations,
                bundle.get().expect("registered sandboxes"),
            )
        }
    })
    .await?;
    let target_port = target.port;

    let mut sandboxes = Vec::new();
    for instance in ["a", "b"] {
        let provider = cx.name(&format!("grants-{instance}"));
        let profile = grants_profile(&provider, &endpoint, target_port, instance).to_yaml()?;
        let subject = format!("{USER_SUBJECT_TOKEN}-{instance}");
        cx.install_provider(&provider, &profile, &[(SUBJECT_TOKEN_ENV, &subject)])
            .await?;
        let sandbox = cx
            .sandbox(&format!("pte{instance}"))
            .image(testkit::python_image())
            .providers([provider.as_str()])
            .create_ready()
            .await?;
        sandboxes.push(sandbox);
    }
    let [a, b] = &sandboxes[..] else {
        unreachable!("two sandboxes")
    };
    let subjects = [
        register(cx, &cluster, a).await?,
        register(cx, &cluster, b).await?,
    ];
    let authorities = Bundle::fetch(subjects, endpoint).await?;
    bundle.get_or_init(|| authorities);

    let mut after_first = None;
    for round in ["first", "cached"] {
        let (from_a, from_b) = tokio::join!(
            probe(a, target_port, "/resource/a", false),
            probe(b, target_port, "/resource/b", false),
        );
        from_a.context(format!("the {round} request from sandbox A"))?;
        from_b.context(format!("the {round} request from sandbox B"))?;
        if round == "first" {
            let issued = observations.issued();
            testkit::ensure!(
                issued
                    .iter()
                    .all(|(service, identity)| *service > 0 && *identity > 0),
                "each provider did not acquire both credentials: {issued:?}"
            );
            after_first = Some(issued);
        }
    }
    testkit::ensure!(
        observations.target_rejected.load(Ordering::SeqCst) == 0,
        "the target rejected a request with mismatched or untrusted credentials, even if a retry then passed"
    );
    let issued = observations.issued();
    testkit::ensure!(
        Some(issued) == after_first,
        "repeat requests acquired credentials again instead of using the caches: {after_first:?} after the first round, {issued:?} after the cached round"
    );

    let target_bytes = target.received();
    // An audience override forces acquisition of only the failing credential;
    // the other stays cached from the successful requests.
    let (from_a, from_b) = tokio::join!(
        probe(a, target_port, "/deny-service/a", true),
        probe(b, target_port, "/deny-identity/b", true),
    );
    from_a.context("the request from sandbox A whose service grant fails")?;
    from_b.context("the request from sandbox B whose identity grant fails")?;
    testkit::ensure!(
        observations.service_denied.load(Ordering::SeqCst) > 0,
        "the token endpoint saw no request for the denied service audience"
    );
    testkit::ensure!(
        observations.identity_denied.load(Ordering::SeqCst) > 0,
        "the identity endpoint saw no request for the denied identity audience"
    );
    testkit::ensure!(
        target.received() == target_bytes,
        "a failed grant forwarded request bytes to the target"
    );
    Ok(())
}

/// A sandbox with two providers, each bound to its own path, reaches one
/// target. A transient grant failure on B returns 502 with a request ID the
/// token endpoint also saw, closes the tunnel, and shows in the sandbox's
/// status as a retryable failure. Then requests to A, B and A on one client
/// connection each carry only their own route's token, over one upstream
/// connection, and the success clears the reported failure. The failed
/// grant sends the target nothing.
#[testkit::test]
async fn routes_recover_and_select_a_b_a_on_one_connection(cx: &mut Context) -> testkit::Result {
    let cluster = Cluster::from_env().await?;
    let grants = Arc::new(RouteGrantState::default());
    let token = HttpRecorder::builder()
        .read_timeout(ROUTE_READ_TIMEOUT)
        .serve({
            let grants = Arc::clone(&grants);
            move |request| route_token(request, &grants)
        })
        .await?;
    let endpoint = expose_token_service(cx, &cluster, token.port).await?;
    let target = HttpRecorder::builder()
        .read_timeout(ROUTE_READ_TIMEOUT)
        .serve(route_target)
        .await?;
    let target_port = target.port;

    let mut providers = Vec::new();
    for route in ["a", "b"] {
        let provider = cx.name(&format!("route-{route}"));
        let profile = route_profile(&provider, &endpoint, target_port, route).to_yaml()?;
        let stored = format!("stored-{route}");
        cx.install_provider(&provider, &profile, &[(SUBJECT_TOKEN_ENV, &stored)])
            .await?;
        providers.push(provider);
    }
    let sandbox = cx
        .sandbox("pter")
        .image(testkit::python_image())
        .providers(providers.iter().map(String::as_str))
        .create_ready()
        .await?;

    register(cx, &cluster, &sandbox).await?;
    grants.fail_next_b.store(true, Ordering::SeqCst);
    // The supervisor mediates direct workload connections as CONNECT.
    // HTTPConnection keeps one client socket for the A/B/A run.
    let failure_script = format!(
        r#"import http.client, uuid
first = http.client.HTTPConnection({TEST_HOST:?}, {target_port}, timeout=10)
first.request('GET', '/b/failure', headers={{'Authorization': 'Bearer stale-value'}})
failed = first.getresponse()
failed.read()
assert failed.status == 502, 'the controlled grant failure must return 502'
request_id = failed.getheader('x-openshell-request-id', '')
assert str(uuid.UUID(request_id)) == request_id, 'the refusal must carry a canonical request ID'
print('failed-request-id=' + request_id)
assert failed.will_close, 'the failed tunnel must close'
first.close()
"#
    );
    let recovery_script = format!(
        r#"import http.client
recovered = http.client.HTTPConnection({TEST_HOST:?}, {target_port}, timeout=10)
connection = None
for path in ['/a/first', '/b/second', '/a/third']:
    recovered.request('GET', path, headers={{'Authorization': 'Bearer stale-value'}})
    if connection is None:
        connection = recovered.sock
    assert recovered.sock is connection, 'client connection was replaced'
    response = recovered.getresponse()
    response.read()
    assert response.status == 200, 'upstream rejected the selected credential'
    assert recovered.sock is connection and connection.fileno() >= 0, 'keepalive connection closed'
recovered.close()
print('route-recovery-a-b-a-ok')
"#
    );

    // Registration propagation can itself cause a 502. Only the token
    // endpoint's controlled failure starts the recovery check.
    let failed = sandbox
        .poll_exec(
            "the controlled route B failure",
            CALL_TIMEOUT,
            ["python3", "-c", &failure_script],
            |_| !grants.fail_next_b.load(Ordering::SeqCst),
        )
        .await?
        .success()?;
    let request_id = failed
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("failed-request-id="))
        .ok_or_else(|| Error::msg("the workload did not print the refusal's request ID"))?
        .to_string();
    // An authorized reader sees the cause of the refused grant.
    let reported = wait_for_grant_failure(&sandbox, Some(&request_id)).await?;
    let recovered = sandbox.run_python(&recovery_script, &[]).await?;
    testkit::ensure!(
        recovered.stdout.contains("route-recovery-a-b-a-ok"),
        "the A/B/A requests did not finish: {}",
        recovered.stdout
    );
    // The matching grant's later success clears it.
    wait_for_grant_failure(&sandbox, None).await?;
    sandbox.delete().await?;
    sandbox.wait_absent(Duration::from_secs(60)).await?;
    // Only EOF on every connection proves the byte count includes all that
    // reached the target.
    target
        .wait_closed(Duration::from_secs(35))
        .await
        .context("the route target saw EOF on every accepted connection")?;

    testkit::ensure!(
        grants.failed_request_id.lock().expect("lock").as_deref() == Some(request_id.as_str()),
        "the token endpoint and the refused response named different exchanges"
    );
    let expected_failure = [
        ("request_id", json!(request_id)),
        ("code", json!("unavailable")),
        ("recovery_action", json!("retry")),
        ("stage", json!("token_endpoint")),
        ("upstream_http_status", json!(503)),
        ("provider", json!(providers[1])),
        ("credential_key", json!("access_token")),
    ];
    testkit::ensure!(
        reported["destination_port"] == json!(target_port),
        "the reported failure names destination port {}, not {target_port}",
        reported["destination_port"]
    );
    for (key, expected) in expected_failure {
        testkit::ensure!(
            reported["failure"][key] == expected,
            "the reported failure's {key} is {}, not {expected}",
            reported["failure"][key]
        );
    }

    let requests = target.requests();
    let summary: Vec<(usize, &str)> = requests
        .iter()
        .map(|request| (request.connection, request.path()))
        .collect();
    testkit::ensure!(
        requests.len() == 3,
        "the target saw {summary:?}; the failed grant must not reach it"
    );
    testkit::ensure!(
        target.received() == requests.iter().map(|request| request.size).sum::<usize>(),
        "part of the failed request reached the target"
    );
    for ((request, path), token) in requests
        .iter()
        .zip(["/a/first", "/b/second", "/a/third"])
        .zip(["Bearer final-a", "Bearer final-b", "Bearer final-a"])
    {
        testkit::ensure!(
            request.path() == path && request.connection == requests[0].connection,
            "the target saw {summary:?}; expected the A/B/A paths on one upstream connection"
        );
        testkit::ensure!(
            request.headers("authorization") == [token],
            "{path} did not carry exactly its own route's token"
        );
    }
    let exchanges = grants.final_requests.lock().expect("lock").clone();
    testkit::ensure!(
        exchanges == ["b", "a", "b"],
        "final exchanges for routes {exchanges:?}; expected B (failed), A, B and A from cache"
    );
    Ok(())
}

struct Bundle {
    keys: JwkSet,
    subjects: [String; 2],
    endpoint: String,
}

impl Bundle {
    async fn fetch(subjects: [String; 2], endpoint: String) -> Result<Self> {
        // A cached install disk may predate the current signing key.
        let kubeconfig = testkit::required_env(kube_support::KUBECONFIG_ENV, "the test cluster")?;
        let spire = Spire::from_env()?;
        let output = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::process::Command::new("kubectl")
                .env("KUBECONFIG", kubeconfig)
                .args([
                    "-n",
                    spire.namespace(),
                    "exec",
                    "statefulset/spire-server",
                    "-c",
                    "spire-server",
                    "--",
                    "/opt/spire/bin/spire-server",
                    "bundle",
                    "show",
                    "-format",
                    "spiffe",
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| Error::msg("timed out fetching SPIRE bundle"))?
        .context("run kubectl")?;
        testkit::ensure!(
            output.status.success(),
            "fetch SPIRE bundle: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut bundle: serde_json::Value =
            serde_json::from_slice(&output.stdout).context("parse SPIRE bundle")?;
        bundle["keys"]
            .as_array_mut()
            .ok_or_else(|| Error::msg("missing SPIRE keys"))?
            .retain(|key| key["use"] == "jwt-svid");
        let keys =
            serde_json::from_value::<JwkSet>(bundle).context("parse SPIRE JWT authorities")?;
        testkit::ensure!(!keys.keys.is_empty(), "no JWT authorities in SPIRE bundle");
        Ok(Self {
            keys,
            subjects,
            endpoint,
        })
    }

    fn verify(&self, index: usize, token: &str, audience: &str) -> bool {
        let Ok(header) = jsonwebtoken::decode_header(token) else {
            return false;
        };
        let Some(jwk) = header.kid.as_deref().and_then(|kid| self.keys.find(kid)) else {
            return false;
        };
        let Ok(key) = DecodingKey::from_jwk(jwk) else {
            return false;
        };
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[audience]);
        validation.sub = Some(self.subjects[index].clone());
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
        openshell_crypto::jwt::decode::<serde_json::Value>(token, &key, &validation).is_ok()
    }
}

#[derive(Default)]
struct GrantObservations {
    service_issued: [AtomicUsize; 2],
    identity_issued: [AtomicUsize; 2],
    service_denied: AtomicUsize,
    identity_denied: AtomicUsize,
    target_rejected: AtomicUsize,
}

impl GrantObservations {
    fn issued(&self) -> [(usize, usize); 2] {
        std::array::from_fn(|index| {
            (
                self.service_issued[index].load(Ordering::SeqCst),
                self.identity_issued[index].load(Ordering::SeqCst),
            )
        })
    }
}

/// The gateway trades the stored subject token for an intermediate token
/// addressed to the sandbox's SPIFFE ID, then redeems it as that sandbox.
fn exchange_token(
    request: &Request,
    observations: &GrantObservations,
    bundle: &Bundle,
) -> Response {
    let form = token_form(request);
    let field = |name: &str| form.get(name).map_or("", String::as_str);
    let valid = is_post(request, "/token")
        && field("grant_type") == "urn:ietf:params:oauth:grant-type:token-exchange"
        && field("client_assertion_type") == CLIENT_ASSERTION_TYPE
        && field("subject_token_type") == TOKEN_TYPE_ACCESS_TOKEN
        && field("requested_token_type") == TOKEN_TYPE_ACCESS_TOKEN
        && !field("client_assertion").is_empty();
    let mut access_token = None;
    for (index, instance) in ["a", "b"].into_iter().enumerate() {
        if !valid {
            break;
        }
        if field("subject_token") == format!("{USER_SUBJECT_TOKEN}-{instance}")
            && bundle.subjects[index] == field("audience")
            && field("scope").is_empty()
        {
            access_token = Some(format!("{INTERMEDIATE_TOKEN}-{instance}"));
        } else if field("subject_token") == format!("{INTERMEDIATE_TOKEN}-{instance}")
            && field("scope") == "service.read"
            && bundle.verify(index, field("client_assertion"), &bundle.endpoint)
        {
            if field("audience") == format!("service-{instance}") {
                observations.service_issued[index].fetch_add(1, Ordering::SeqCst);
                access_token = Some(format!("{FINAL_ACCESS_TOKEN}-{instance}"));
            } else if field("audience") == format!("denied-service-{instance}") {
                observations.service_denied.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
    token_response(access_token.as_deref(), 600)
}

/// A client-credentials grant that checks the sandbox's JWT-SVID and
/// returns it as the access token. No new grant type or sandbox-visible
/// credential is needed to exercise custom-header injection.
fn issue_identity(
    request: &Request,
    observations: &GrantObservations,
    bundle: &Bundle,
) -> Response {
    let form = token_form(request);
    let field = |name: &str| form.get(name).map_or("", String::as_str);
    let mut access_token = None;
    for (index, instance) in ["a", "b"].into_iter().enumerate() {
        let valid = is_post(request, "/identity-token")
            && field("grant_type") == "client_credentials"
            && field("client_assertion_type") == IDENTITY_ASSERTION_TYPE
            && field("scope") == "identity.read"
            && bundle.verify(
                index,
                field("client_assertion"),
                &identity_jwt_audience(instance),
            );
        if valid && field("audience") == format!("{IDENTITY_AUDIENCE}-{instance}") {
            observations.identity_issued[index].fetch_add(1, Ordering::SeqCst);
            access_token = Some(field("client_assertion"));
        } else if valid && field("audience") == format!("denied-identity-{instance}") {
            observations.identity_denied.fetch_add(1, Ordering::SeqCst);
        }
    }
    token_response(access_token, 900)
}

/// Accepts `GET /resource/<instance>` only with exactly one bearer token and
/// one JWT-SVID, both for that instance.
fn protected_target(
    request: &Request,
    observations: &GrantObservations,
    bundle: &Bundle,
) -> Response {
    let bearer = request.headers("authorization");
    let identity = request.headers("x-workload-jwt");
    let ok = ["a", "b"].into_iter().enumerate().any(|(index, instance)| {
        request.method() == "GET"
            && request.path() == format!("/resource/{instance}")
            && bearer == [format!("Bearer {FINAL_ACCESS_TOKEN}-{instance}")]
            && identity.len() == 1
            && bundle.verify(index, &identity[0], &identity_jwt_audience(instance))
    });
    if ok {
        Response::text("independent-grants-ok")
    } else {
        // Keep the rejection even if the workload retries and a later
        // request gets the right credentials.
        observations.target_rejected.fetch_add(1, Ordering::SeqCst);
        Response::text("credential-verification-failed").status(401)
    }
}

fn identity_jwt_audience(instance: &str) -> String {
    format!("{IDENTITY_JWT_AUDIENCE}/{instance}")
}

/// Request `path` from the target with agent-supplied credentials the
/// supervisor must replace, and fail if any credential reaches the workload.
/// `expect_denied` expects the supervisor's 502 refusal with a request ID.
/// Retries while the exec fails, as when a grant is still settling.
async fn probe(sandbox: &Sandbox, target_port: u16, path: &str, expect_denied: bool) -> Result {
    let url = format!("http://{TEST_HOST}:{target_port}{path}");
    let expect_denied_python = if expect_denied { "True" } else { "False" };
    let expected = if expect_denied {
        "grant-denied"
    } else {
        "independent-grants-ok"
    };
    // The script prints fixed markers only, so its output never holds a
    // credential.
    let script = format!(
        r#"import base64, json, os, re, urllib.error, urllib.request, uuid

def contains_credential(value):
    if any(marker in value for marker in (
        "stored-user-token", "intermediate-token", "final-access-token", "openshell:resolve:"
    )):
        return True
    for token in re.findall(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value):
        try:
            payload = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            if claims.get("iss") == "{ISSUER}":
                return True
        except (ValueError, UnicodeError, AttributeError):
            pass
    return False

if any(contains_credential(value) for value in os.environ.values()):
    raise SystemExit("provider credential material reached the workload environment")
request = urllib.request.Request({url:?}, headers={{
    "Authorization": "Bearer agent-supplied",
    "X-Workload-Jwt": "agent-supplied",
}})
try:
    with urllib.request.urlopen(request, timeout=10) as response:
        body = response.read().decode()
    if contains_credential(body):
        raise SystemExit("provider credential material reached the workload response")
    if {expect_denied_python}:
        raise SystemExit("failed grant unexpectedly reached the target")
    print(body)
except urllib.error.HTTPError as error:
    body = error.read().decode()
    if contains_credential(body):
        raise SystemExit("provider credential material reached the workload error")
    if not {expect_denied_python} or error.code != 502:
        raise SystemExit("unexpected HTTP status " + str(error.code))
    # The refusal names the exchange with an opaque ID and nothing else.
    request_id = error.headers.get("x-openshell-request-id", "")
    if str(uuid.UUID(request_id)) != request_id:
        raise SystemExit("refusal did not carry a canonical request ID")
    print("grant-denied")
"#
    );
    let output = sandbox
        .poll_exec(
            &format!("{path} to answer from sandbox {}", sandbox.name()),
            CALL_TIMEOUT,
            ["python3", "-c", &script],
            |output| output.exit_code == 0,
        )
        .await?;
    testkit::ensure!(
        output.stdout.trim() == expected,
        "{path} from sandbox {} printed {:?}, not {expected}",
        sandbox.name(),
        output.stdout.trim()
    );
    Ok(())
}

/// A profile with two grants for one request: a token-exchange bearer token
/// and a client-credentials JWT-SVID header. Each has a path whose audience
/// the token endpoints deny.
fn grants_profile(
    profile_type: &str,
    token_endpoint: &str,
    target_port: u16,
    instance: &str,
) -> Profile {
    Profile::new(profile_type)
        .display_name("Token exchange test")
        .credential(Credential::new(SUBJECT_TOKEN_ENV).required())
        .credential(
            Credential::new("access_token")
                .auth_style("bearer")
                .header_name("Authorization")
                .token_grant(proto::ProviderCredentialTokenGrant {
                    audience: format!("service-{instance}"),
                    scopes: vec!["service.read".to_string()],
                    audience_overrides: vec![audience_override(
                        &format!("/deny-service/{instance}"),
                        &format!("denied-service-{instance}"),
                    )],
                    cache_ttl: seconds(300),
                    ..token_exchange(token_endpoint)
                }),
        )
        .credential(
            Credential::new("workload_identity")
                .auth_style("header")
                .header_name("X-Workload-Jwt")
                .token_grant(proto::ProviderCredentialTokenGrant {
                    grant_type: proto::ProviderCredentialTokenGrantType::ClientCredentials as i32,
                    token_endpoint: token_endpoint.replace("/token", "/identity-token"),
                    audience: format!("{IDENTITY_AUDIENCE}-{instance}"),
                    scopes: vec!["identity.read".to_string()],
                    jwt_svid_audience: identity_jwt_audience(instance),
                    client_assertion_type: IDENTITY_ASSERTION_TYPE.to_string(),
                    audience_overrides: vec![audience_override(
                        &format!("/deny-identity/{instance}"),
                        &format!("denied-identity-{instance}"),
                    )],
                    cache_ttl: seconds(600),
                    ..proto::ProviderCredentialTokenGrant::default()
                }),
        )
        .endpoint(TEST_HOST, target_port, |ep| {
            ep.rest(Access::ReadWrite)
                .allow_plaintext_credentials()
                .enforce()
                .path("/**");
        })
        .binaries(["/**"])
}

/// A profile with one token-exchange bearer grant bound to `/<route>/**`.
/// Each route has its own audience, so the token endpoint can tell which
/// endpoint's grant the supervisor selected.
fn route_profile(
    profile_type: &str,
    token_endpoint: &str,
    target_port: u16,
    route: &str,
) -> Profile {
    Profile::new(profile_type)
        .display_name("Token exchange route test")
        .credential(Credential::new(SUBJECT_TOKEN_ENV).required())
        .credential(
            Credential::new("access_token")
                .auth_style("bearer")
                .header_name("Authorization")
                .token_grant(proto::ProviderCredentialTokenGrant {
                    audience: format!("audience-{route}"),
                    cache_ttl: seconds(300),
                    ..token_exchange(token_endpoint)
                }),
        )
        .endpoint(TEST_HOST, target_port, |ep| {
            ep.rest(Access::ReadWrite)
                .allow_plaintext_credentials()
                .enforce()
                .path(&format!("/{route}/**"));
        })
        .binaries(["/**"])
}

/// A token-exchange grant at `token_endpoint` that trades the provider's
/// stored subject token, authenticating with a JWT-SVID for the endpoint.
fn token_exchange(token_endpoint: &str) -> proto::ProviderCredentialTokenGrant {
    proto::ProviderCredentialTokenGrant {
        grant_type: proto::ProviderCredentialTokenGrantType::TokenExchange as i32,
        token_endpoint: token_endpoint.to_string(),
        jwt_svid_audience: token_endpoint.to_string(),
        client_assertion_type: CLIENT_ASSERTION_TYPE.to_string(),
        requested_token_type: TOKEN_TYPE_ACCESS_TOKEN.to_string(),
        subject_token: Some(proto::ProviderCredentialTokenGrantSubjectToken {
            source: "provider_credential".to_string(),
            credential: SUBJECT_TOKEN_ENV.to_string(),
            subject_token_type: TOKEN_TYPE_ACCESS_TOKEN.to_string(),
        }),
        ..proto::ProviderCredentialTokenGrant::default()
    }
}

fn audience_override(
    path: &str,
    audience: &str,
) -> proto::ProviderCredentialTokenGrantAudienceOverride {
    proto::ProviderCredentialTokenGrantAudienceOverride {
        path: path.to_string(),
        audience: audience.to_string(),
        ..proto::ProviderCredentialTokenGrantAudienceOverride::default()
    }
}

fn seconds(seconds: i64) -> Option<prost_types::Duration> {
    Some(prost_types::Duration { seconds, nanos: 0 })
}

/// Ignore earlier registration failures while the controlled failure propagates.
async fn wait_for_grant_failure(
    sandbox: &Sandbox,
    expected_id: Option<&str>,
) -> Result<serde_json::Value> {
    let what = if expected_id.is_some() {
        "to report the controlled token-grant failure"
    } else {
        "to clear its token-grant failure"
    };
    poll_until(
        &format!("sandbox {} {what}", sandbox.name()),
        Duration::from_secs(30),
        Duration::from_secs(1),
        async || {
            let failure = sandbox.get_json().await?["last_token_grant_failure"].clone();
            let matches = match expected_id {
                Some(id) => failure["failure"]["request_id"].as_str() == Some(id),
                None => failure.is_null(),
            };
            Ok(if matches {
                Poll::Ready(failure)
            } else {
                Poll::Pending(format!("last_token_grant_failure is {failure}"))
            })
        },
    )
    .await
}

#[derive(Default)]
struct RouteGrantState {
    fail_next_b: AtomicBool,
    final_requests: Mutex<Vec<String>>,
    failed_request_id: Mutex<Option<String>>,
}

/// The route grants' token endpoint. It records each final exchange's
/// route, and fails the next one for B with a 503 when `fail_next_b` is set.
fn route_token(request: &Request, state: &RouteGrantState) -> Response {
    let form = token_form(request);
    let field = |name: &str| form.get(name).map_or("", String::as_str);
    let subject = field("subject_token");
    let route = match subject {
        "stored-a" | "intermediate-a" => "a",
        "stored-b" | "intermediate-b" => "b",
        _ => "",
    };
    let final_exchange = subject.starts_with("intermediate-");
    let valid = !route.is_empty()
        && is_post(request, "/token")
        && !field("client_assertion").is_empty()
        && !field("audience").is_empty()
        && (!final_exchange || field("audience") == format!("audience-{route}"));
    let fail = if valid && final_exchange {
        state
            .final_requests
            .lock()
            .expect("lock")
            .push(route.to_owned());
        route == "b" && state.fail_next_b.swap(false, Ordering::SeqCst)
    } else {
        false
    };
    if fail {
        *state.failed_request_id.lock().expect("lock") = request.header("x-openshell-request-id");
        Response::json(&json!({"error": "temporary_failure"})).status(503)
    } else if valid {
        let stage = if final_exchange {
            "final"
        } else {
            "intermediate"
        };
        Response::json(
            &json!({"access_token": format!("{stage}-{route}"), "token_type": "Bearer", "expires_in": 300}),
        )
    } else {
        Response::json(&json!({"error": "unexpected_route_exchange"})).status(400)
    }
}

/// The route grants' target. It keeps each connection open across requests,
/// and accepts a request only with exactly its route's token.
fn route_target(request: &Request) -> Response {
    let expected = if request.path().starts_with("/a/") {
        "Bearer final-a"
    } else {
        "Bearer final-b"
    };
    let status = if request.headers("authorization") == [expected] {
        200
    } else {
        401
    };
    Response::new(status).keep_alive()
}

fn is_post(request: &Request, path: &str) -> bool {
    request.method() == "POST" && request.path() == path
}

fn token_form(request: &Request) -> HashMap<String, String> {
    url::form_urlencoded::parse(request.body.as_bytes())
        .into_owned()
        .collect()
}

fn token_response(access_token: Option<&str>, ttl: u64) -> Response {
    match access_token {
        Some(access_token) => Response::json(
            &json!({"access_token": access_token, "token_type": "Bearer", "expires_in": ttl}),
        ),
        None => Response::json(&json!({"error": "invalid_grant"})).status(400),
    }
}
