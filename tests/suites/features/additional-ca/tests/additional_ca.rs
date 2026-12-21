// SPDX-License-Identifier: Apache-2.0

//! Sandbox egress trusts the gateway's additional destination CA
//! (`openshell.supervisor.network.additional_ca_bundle`).
//!
//! The environment configures the gateway with a CA and publishes its
//! certificate and key (see `TestCa::from_env` in `host-server-support`). The
//! test signs a certificate for its own TLS server with it.
//!
//! The driver suites check CA delivery. The destructive
//! `kubernetes-additional-ca` suite checks retirement across gateway restart
//! and sandbox stop/start without disrupting other tests.

use host_server_support::{HttpRecorder, TEST_HOST, TestCa, allow_host};
use testkit::policy::{self, Access, Endpoint as _};
use testkit::{Context, PYTHON_BINARIES, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// A name the server's certificate doesn't cover.
const MISMATCH_HOST: &str = "mismatch.openshell.internal";
/// A public host whose certificate chains to a system root.
const PUBLIC_HOST: &str = "example.com";
const BODY: &str = r#"{"additional_ca":"trusted"}"#;

/// The address ranges a sandbox may reach `host.openshell.internal` at,
/// across drivers.
const HOST_RANGES: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];

/// Prints the body of `argv[1]` fetched with the workload's default trust.
/// A failed request is retried, since a policy reload while the sandbox
/// starts can deny it once.
const FETCH: &str = r#"
import sys, time, urllib.request

for attempt in range(6):
    if attempt:
        time.sleep(1)
    try:
        with urllib.request.urlopen(sys.argv[1], timeout=30) as response:
            sys.stdout.write(response.read().decode())
        break
    except Exception as error:
        failure = f"{type(error).__name__}: {error}"
else:
    sys.exit(failure)
"#;

/// Connects to `argv[1]:argv[2]` and starts a TLS handshake with the
/// workload's default trust, presenting `argv[3]` as the server name. Prints
/// why certificate verification rejected it, and fails if it didn't.
const HANDSHAKE: &str = r#"
import socket, ssl, sys

host, port, server_name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
address = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)[0][4]
with socket.create_connection(address, timeout=15) as sock:
    try:
        ssl.create_default_context().wrap_socket(sock, server_hostname=server_name).close()
    except ssl.SSLCertVerificationError as error:
        print(error.verify_message)
        sys.exit(0)
sys.exit(f"the handshake as {server_name} succeeded")
"#;

/// The workload trusts a server whose certificate the additional CA signed,
/// rejects a name its certificate does not cover and an unrelated issuer,
/// and still trusts public hosts through the system roots.
#[testkit::test]
async fn additional_ca_trusts_matching_and_public_hosts_and_rejects_mismatch(
    cx: &mut Context,
) -> testkit::Result {
    let identity = TestCa::from_env()?.leaf(&[TEST_HOST])?;
    let server = HttpRecorder::start_tls(&identity, BODY).await?;

    let untrusted_identity = TestCa::new()?.leaf(&[TEST_HOST])?;
    let untrusted = HttpRecorder::start_tls(&untrusted_identity, BODY).await?;

    let mut policy = policy::base();
    allow_host(&mut policy, "additional_ca", server.port)
        .rest(Access::Full)
        .enforce()
        .path("/**");
    allow_host(&mut policy, "untrusted_issuer", untrusted.port)
        .rest(Access::Full)
        .enforce()
        .path("/**");
    let mismatch = policy::allow(
        &mut policy,
        "additional_ca_mismatch",
        MISMATCH_HOST,
        server.port,
        PYTHON_BINARIES,
    );
    mismatch.rest(Access::Full).enforce().path("/**");
    mismatch.allowed_ips = HOST_RANGES.iter().map(ToString::to_string).collect();
    policy::allow(&mut policy, "public", PUBLIC_HOST, 443, PYTHON_BINARIES)
        .rest(Access::Full)
        .enforce()
        .path("/**");
    let sandbox = cx.python_sandbox("aca", policy).create_ready().await?;
    let port = server.port.to_string();

    sandbox
        .run_python(FETCH, &[&format!("https://{TEST_HOST}:{port}/")])
        .await?
        .expect_stdout(BODY)
        .context(format!(
            "the workload should trust {TEST_HOST}, whose certificate the additional CA signed"
        ))?;

    let rejected = sandbox
        .run_python(HANDSHAKE, &[TEST_HOST, &port, MISMATCH_HOST])
        .await
        .context(format!(
            "a handshake with {TEST_HOST}'s server as {MISMATCH_HOST} should fail verification"
        ))?
        .stdout
        .to_lowercase();
    testkit::ensure!(
        ["mismatch", "doesn't match"]
            .iter()
            .any(|reason| rejected.contains(reason)),
        "a handshake with {TEST_HOST}'s server as {MISMATCH_HOST} should fail the hostname \
         check, not: {rejected}"
    );

    let untrusted_url = format!("https://{TEST_HOST}:{}/", untrusted.port);
    sandbox
        .exec(["python3", "-c", FETCH, untrusted_url.as_str()])
        .await?
        .failure()
        .context("a policy-permitted host signed by an unrelated CA must be rejected")?;

    sandbox
        .run_python(FETCH, &[&format!("https://{PUBLIC_HOST}/")])
        .await
        .context(format!(
            "the workload should still trust {PUBLIC_HOST} through the system roots"
        ))?;
    Ok(())
}
