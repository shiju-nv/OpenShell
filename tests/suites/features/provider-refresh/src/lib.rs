// SPDX-License-Identifier: Apache-2.0

//! The scenario the provider-refresh tests share: a long-running sandbox
//! process keeps a refresh-managed credential working across rotations, and
//! loses it when the refresh is reconfigured. Each test supplies a fake
//! token issuer, the resource the credential reaches, and a probe; see
//! [`check_rotations_and_revocation`].

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use host_server_support::{HttpRecorder, Request, Response, TEST_HOST, TestCa};
use testkit::policy::{self, Access, Endpoint as _};
use testkit::sdk::raw::proto;
use testkit::{Context, Credential, Poll, Profile, Result, Sandbox, poll_until};

/// Set (to anything) when the gateway doesn't run on the test host, as in a
/// k3s pod. The gateway then calls the test host's servers as [`TEST_HOST`]
/// over HTTPS, with a certificate from the environment's additional CA, which
/// it must trust. Unset, it calls them on `127.0.0.1` over plain HTTP, which
/// token endpoints accept only on loopback.
pub const GATEWAY_REMOTE_ENV: &str = "OPENSHELL_TEST_GATEWAY_REMOTE";

/// A server on the test host that the gateway calls, such as a token issuer.
pub struct GatewayServer {
    pub server: HttpRecorder,
    /// The server's origin for the gateway, such as `http://127.0.0.1:1234`.
    pub gateway_origin: String,
    /// The server's origin for sandboxes, through [`TEST_HOST`].
    pub sandbox_origin: String,
}

impl GatewayServer {
    /// Serve `handler` where the gateway can call it ([`GATEWAY_REMOTE_ENV`]).
    pub async fn serve(
        handler: impl Fn(&Request) -> Response + Send + Sync + 'static,
    ) -> Result<Self> {
        if std::env::var_os(GATEWAY_REMOTE_ENV).is_none() {
            let server = HttpRecorder::serve(handler).await?;
            let port = server.port;
            return Ok(Self {
                server,
                gateway_origin: format!("http://127.0.0.1:{port}"),
                sandbox_origin: format!("http://{TEST_HOST}:{port}"),
            });
        }
        let identity = TestCa::from_env()?.leaf(&[TEST_HOST])?;
        let server = HttpRecorder::serve_tls(&identity, handler).await?;
        let origin = format!("https://{TEST_HOST}:{}", server.port);
        Ok(Self {
            server,
            gateway_origin: origin.clone(),
            sandbox_origin: origin,
        })
    }
}

/// The credential value the provider starts with, before any refresh.
pub const BOOTSTRAP_TOKEN: &str = "bootstrap-token";
/// Rotations the long-running process must survive. A polling supervisor
/// picks up each on its next poll, about 10s later. More rotations than the
/// supervisor retains credential generations are covered by
/// `stable_handle_survives_twelve_rotations_and_state_reconstruction` in
/// openshell-core.
const ROTATIONS: usize = 2;
/// How long a rotation or revocation may take to reach the sandbox.
const PROBE_TIMEOUT: Duration = Duration::from_secs(45);
const PROBE_INTERVAL: Duration = Duration::from_millis(100);

/// The tokens a fake issuer has minted: how many, and the current one. A new
/// token invalidates every earlier one, including [`BOOTSTRAP_TOKEN`].
#[derive(Clone)]
pub struct Tokens(Arc<Mutex<(u32, String)>>);

impl Default for Tokens {
    fn default() -> Self {
        Self(Arc::new(Mutex::new((0, BOOTSTRAP_TOKEN.to_string()))))
    }
}

impl Tokens {
    /// Mint `<prefix>-<n>` as the current token, and return it.
    pub fn mint(&self, prefix: &str) -> String {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 += 1;
        state.1 = format!("{prefix}-{}", state.0);
        state.1.clone()
    }

    pub fn current(&self) -> String {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clone()
    }

    pub fn mints(&self) -> u32 {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).0
    }
}

/// A refresh strategy under test and the resource its credential reaches on
/// the test host.
pub struct Case<'a> {
    /// The provider name prefix.
    pub name: &'a str,
    pub token_env: &'a str,
    pub strategy: proto::ProviderCredentialRefreshStrategy,
    /// The strategy as `provider refresh configure --strategy` names it.
    pub cli_strategy: &'a str,
    /// The issuer, which the gateway calls.
    pub token_url: String,
    pub material: &'a [(&'a str, &'a str)],
    pub secret_material: &'a [(&'a str, &'a str)],
    /// The resource's port on [`TEST_HOST`], and the paths the credential and
    /// the sandbox policy allow there.
    pub port: u16,
    pub path: &'a str,
    pub binaries: &'a [&'a str],
    /// A shell command that uses the credential from the environment and
    /// prints `ok` when the resource accepts it and `failed` when it doesn't.
    pub probe: String,
}

/// Install a provider for `case`, configure its refresh and mint a token,
/// then start a sandbox whose main process keeps its original environment.
/// That process reaches the resource with each newly minted token, and loses
/// access when the refresh is reconfigured, while a new process gets a
/// working handle. No secret material reaches the sandbox environment.
/// `tokens` counts the issuer's mints; `servers` are the fake's servers,
/// whose requests a failure reports.
pub async fn check_rotations_and_revocation(
    cx: &mut Context,
    case: &Case<'_>,
    tokens: &Tokens,
    servers: &[&HttpRecorder],
) -> testkit::Result {
    let seen = || format!("the fake saw {}", summary(servers));
    let provider = cx.name(case.name);
    let profile = profile(&provider, case).to_yaml()?;
    cx.install_provider(&provider, &profile, &[(case.token_env, BOOTSTRAP_TOKEN)])
        .await?;
    let refresh = cx.provider_refresh(&provider, case.token_env);
    let configure = async || {
        refresh
            .configure(case.cli_strategy, case.material, case.secret_material)
            .await?
            .success()
    };
    let rotate = async || {
        let before = tokens.mints();
        refresh.rotate().await?.success()?;
        let after = tokens.mints();
        testkit::ensure!(
            after > before,
            "a rotation left the issuer's mint count at {after}; {}",
            seen()
        );
        Ok(())
    };
    configure().await?;
    // Start the sandbox with a minted token. The fake then rejects the
    // bootstrap token, so the first probe can only pass with the mint.
    rotate().await?;

    let mut sandbox_policy = policy::base();
    policy::allow(
        &mut sandbox_policy,
        "refresh_probe",
        TEST_HOST,
        case.port,
        case.binaries,
    )
    .rest(Access::Full)
    .enforce()
    .path(case.path);
    let sandbox = cx
        .sandbox("probe")
        .image(testkit::python_image())
        .providers([provider.as_str()])
        .policy(sandbox_policy)
        .command(["sh", "-c", &main_process(case.token_env, &case.probe)])
        .create_ready()
        .await?;

    let env = sandbox.exec(["env"]).await?.success()?.stdout;
    for (name, value) in case.secret_material {
        testkit::ensure!(
            !env.contains(value.trim()),
            "the secret refresh material {name} reached the sandbox environment"
        );
    }

    let first = trigger_probe(&sandbox).await?;
    testkit::ensure!(
        first == "ok",
        "the first probe from the long-running process printed {first:?}; {}",
        seen()
    );
    let context = |error: testkit::Error| error.context(seen());
    for _ in 0..ROTATIONS {
        rotate().await?;
        wait_for_probe(
            &sandbox,
            "ok",
            "the long-running process to use the latest minted token",
        )
        .await
        .map_err(context)?;
    }

    configure().await?;
    wait_for_probe(
        &sandbox,
        "failed",
        "reconfiguring the refresh to revoke the long-running process's handle",
    )
    .await
    .map_err(context)?;

    rotate().await?;
    poll_until(
        "a new process to reach the resource after reconfiguring",
        PROBE_TIMEOUT,
        Duration::from_millis(500),
        async || {
            let fresh = sandbox.exec(["sh", "-c", &case.probe]).await?;
            Ok(if fresh.stdout.trim() == "ok" {
                Poll::Ready(())
            } else {
                Poll::Pending(format!(
                    "the probe exited {} printing {:?}: {}",
                    fresh.exit_code,
                    fresh.stdout.trim(),
                    fresh.stderr.trim()
                ))
            })
        },
    )
    .await
    .map_err(context)?;
    let old = trigger_probe(&sandbox).await?;
    testkit::ensure!(
        old == "failed",
        "the long-running process's revoked handle worked again after a new token was issued: {old:?}"
    );
    Ok(())
}

/// A profile whose credential `case.token_env` refreshes from
/// `case.token_url` with every material the case configures, and is bound to
/// the resource.
fn profile(id: &str, case: &Case<'_>) -> Profile {
    let material = |name: &str, secret: bool| proto::ProviderCredentialRefreshMaterial {
        name: name.to_string(),
        required: true,
        secret,
        ..proto::ProviderCredentialRefreshMaterial::default()
    };
    let seconds = |seconds| Some(prost_types::Duration { seconds, nanos: 0 });
    let materials = case
        .material
        .iter()
        .map(|(name, _)| material(name, false))
        .chain(
            case.secret_material
                .iter()
                .map(|(name, _)| material(name, true)),
        )
        .collect();
    Profile::new(id)
        .display_name("Provider refresh test")
        .credential(
            Credential::new("access_token")
                .env_var(case.token_env)
                .required()
                .auth_style("bearer")
                .header_name("authorization")
                .refresh(proto::ProviderCredentialRefresh {
                    strategy: case.strategy as i32,
                    token_url: case.token_url.clone(),
                    refresh_before: seconds(30),
                    max_lifetime: seconds(300),
                    material: materials,
                    ..proto::ProviderCredentialRefresh::default()
                }),
        )
        .endpoint(TEST_HOST, case.port, |ep| {
            ep.rest(Access::Full).enforce().path(case.path);
        })
        .binaries(case.binaries.iter().copied())
}

/// The requests `servers` have read, without their headers, for a failure
/// report.
fn summary(servers: &[&HttpRecorder]) -> String {
    let requests: Vec<String> = servers
        .iter()
        .flat_map(|server| server.requests())
        .map(|request| format!("{} {}", request.method(), request.path()))
        .collect();
    format!("{requests:?}")
}

/// The main process: exit 64 unless `token_env` holds a stable handle, then
/// run `probe` whenever `/sandbox/probe-trigger` appears, and write what it
/// printed to `/sandbox/probe-result`, by rename so a reader never sees it
/// empty, and its stderr to `/sandbox/probe-error`.
fn main_process(token_env: &str, probe: &str) -> String {
    format!(
        r#"case "${token_env}" in
  openshell:resolve:env:s*_{token_env}) ;;
  *) echo "{token_env} is not a credential handle" >&2; exit 64 ;;
esac
while true; do
  if [ -f /sandbox/probe-trigger ]; then
    rm -f /sandbox/probe-trigger
    ( {probe} ) > /sandbox/probe-result.tmp 2> /sandbox/probe-error
    mv /sandbox/probe-result.tmp /sandbox/probe-result
  fi
  sleep 0.1
done"#
    )
}

/// Ask the main process to run its probe, and return what it printed.
async fn trigger_probe(sandbox: &Sandbox) -> Result<String> {
    let polls = PROBE_TIMEOUT.as_millis() / PROBE_INTERVAL.as_millis();
    let interval = PROBE_INTERVAL.as_secs_f64();
    let output = sandbox
        .exec([
            "sh".to_string(),
            "-c".to_string(),
            format!(
                "rm -f /sandbox/probe-result; touch /sandbox/probe-trigger; \
                 for _ in $(seq {polls}); do \
                   if [ -f /sandbox/probe-result ]; then cat /sandbox/probe-result; exit 0; fi; \
                   sleep {interval}; \
                 done; exit 1"
            ),
        ])
        .await?
        .success()?;
    Ok(output.stdout.trim().to_string())
}

/// Trigger the main process's probe until it prints `expected`.
async fn wait_for_probe(sandbox: &Sandbox, expected: &str, what: &str) -> Result {
    poll_until(
        what,
        PROBE_TIMEOUT,
        Duration::from_millis(500),
        async || {
            let result = trigger_probe(sandbox).await?;
            Ok(if result == expected {
                Poll::Ready(())
            } else {
                let error = sandbox
                    .exec(["cat", "/sandbox/probe-error"])
                    .await
                    .map(|output| output.stdout)
                    .unwrap_or_default();
                Poll::Pending(format!(
                    "the probe printed {result:?}; its stderr: {}",
                    error.trim()
                ))
            })
        },
    )
    .await
}
