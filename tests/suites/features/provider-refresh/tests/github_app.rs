// SPDX-License-Identifier: Apache-2.0

//! A GitHub App installation token reaches `gh` and Git in a sandbox.
//!
//! The test fakes GitHub on the test host: an installation-token endpoint the
//! gateway calls on `127.0.0.1`, and an HTTPS REST API and smart-HTTP Git
//! remote that the sandbox reaches through `host.openshell.internal`. The
//! HTTPS server's certificate comes from the environment's additional CA,
//! which the supervisor trusts for sandbox egress, so the environment must
//! publish one (`OPENSHELL_TEST_ADDITIONAL_CA_CERT`) and the gateway must run
//! on the machine that runs the tests. The test host needs `git`, whose
//! `http-backend` serves the repository.
//!
//! Ported from `e2e/rust/tests/provider_github_app.rs`.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use host_server_support::{HttpRecorder, Request, Response, TEST_HOST, TestCa};
use provider_refresh::{Case, Tokens, check_rotations_and_revocation};
use serde_json::json;
use tempfile::TempDir;
use testkit::sdk::raw::proto;
use testkit::{Context, Error, Result, ResultExt as _};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// The variable `gh` reads a GitHub Enterprise host's token from.
const TOKEN_ENV: &str = "GH_ENTERPRISE_TOKEN";
const INSTALLATION_ID: &str = "123";
const README_PATH: &str = "/repos/e2e/repo/contents/README.md";
/// The README's content; the probe compares it in single quotes.
const README: &str = "GitHub App installation token E2E";
/// Git runs `git-remote-https` for HTTPS, which the policy matches through
/// its `git` ancestor.
const BINARIES: &[&str] = &["/usr/bin/gh", "/usr/bin/git"];

/// A shell command that reads a file through the REST API with `gh` and clones
/// or fetches the repository with Git, each with the token from the
/// environment. Prints `ok` if both succeed, `failed` if both fail, and
/// `mixed` if only one does, which no step of the scenario accepts.
fn probe(port: u16) -> String {
    let base = format!("https://{TEST_HOST}:{port}");
    format!(
        r#"export GIT_TERMINAL_PROMPT=0
api=0
git=0
if [ "$(timeout 15s gh api --hostname {TEST_HOST} {base}{README_PATH} --jq .name)" = README.md ]; then api=1; fi
auth="Authorization: Basic $(printf 'x-access-token:%s' "${TOKEN_ENV}" | base64 -w0)"
if [ -d /sandbox/repo/.git ]; then
  timeout 15s git -c protocol.version=0 -c http.extraHeader="$auth" -C /sandbox/repo fetch --quiet origin && git=1
else
  timeout 15s git -c protocol.version=0 -c http.extraHeader="$auth" clone --quiet {base}/repo.git /sandbox/repo && git=1
fi
if [ "$git" = 1 ] && [ "$(cat /sandbox/repo/README.md)" != '{README}' ]; then git=0; fi
case "$api:$git" in
  1:1) echo ok ;;
  0:0) echo failed ;;
  *) echo mixed ;;
esac"#
    )
}

/// One long-running process keeps its original environment while the
/// gateway mints two more installation tokens, each invalidating the last.
/// `gh` and Git in that process still reach GitHub with the newest token.
/// Reconfiguring the refresh revokes the process's handle, and a new process
/// gets a working one. The App's private key never reaches the sandbox.
#[testkit::test]
async fn github_app_tokens_reach_gh_and_git_across_rotations_and_reconfigure_revokes(
    cx: &mut Context,
) -> testkit::Result {
    let tokens = Tokens::default();
    let repository = repository()?;
    let issuer = issuer(&tokens).await?;
    let github = github(&tokens, repository.path()).await?;
    let private_key = rsa_private_key()?;
    let case = Case {
        name: "github-app",
        token_env: TOKEN_ENV,
        strategy: proto::ProviderCredentialRefreshStrategy::GithubAppInstallation,
        cli_strategy: "github-app-installation",
        token_url: format!(
            "http://127.0.0.1:{}/app/installations/{{installation_id}}/access_tokens",
            issuer.port
        ),
        material: &[
            ("client_id", "e2e-client"),
            ("installation_id", INSTALLATION_ID),
            ("repository_ids", "[42]"),
            ("permissions", r#"{"contents":"read"}"#),
        ],
        secret_material: &[("private_key", &private_key)],
        port: github.port,
        path: "/**",
        binaries: BINARIES,
        probe: probe(github.port),
    };
    check_rotations_and_revocation(cx, &case, &tokens, &[&issuer, &github]).await
}

/// GitHub's installation-token endpoint, over plain HTTP. `POST
/// /app/installations/123/access_tokens` with an App JWT and the configured
/// repository and permission scope mints an installation token.
async fn issuer(tokens: &Tokens) -> Result<HttpRecorder> {
    let tokens = tokens.clone();
    let path = format!("/app/installations/{INSTALLATION_ID}/access_tokens");
    HttpRecorder::serve(move |request: &Request| {
        if (request.method(), request.path()) != ("POST", path.as_str()) {
            return Response::new(404);
        }
        let scope: serde_json::Value = serde_json::from_str(&request.body).unwrap_or_default();
        let app_jwt = request
            .header("authorization")
            .is_some_and(|auth| auth.starts_with("Bearer ey"));
        if !app_jwt || scope != json!({"repository_ids": [42], "permissions": {"contents": "read"}})
        {
            return Response::new(422);
        }
        // The gateway caps the lifetime at the profile's maximum.
        Response::json(&json!({
            "token": tokens.mint("installation-token"),
            "expires_at": "2099-01-01T00:00:00Z",
        }))
        .status(201)
    })
    .await
}

/// GitHub's REST API and a Git remote over HTTPS, with a certificate from the
/// environment's additional CA. The API answers the current token as `Bearer`
/// or `token`, and the Git remote `/repo.git` answers it as the password of
/// HTTP Basic `x-access-token`, from the repository in `root`.
async fn github(tokens: &Tokens, root: &Path) -> Result<HttpRecorder> {
    let identity = TestCa::from_env()?.leaf(&[TEST_HOST])?;
    let tokens = tokens.clone();
    let root = root.to_path_buf();
    HttpRecorder::serve_tls(&identity, move |request: &Request| {
        let token = tokens.current();
        let auth = request.header("authorization").unwrap_or_default();
        // The request target includes any query string, which Git's
        // `info/refs?service=...` needs.
        match (request.method(), request.path()) {
            (_, path) if path.starts_with("/repo.git/") => {
                if auth != format!("Basic {}", BASE64.encode(format!("x-access-token:{token}"))) {
                    return Response::new(401);
                }
                git_http_backend(request, &root)
                    .unwrap_or_else(|error| Response::text(error.to_string()).status(500))
            }
            ("GET", README_PATH) => {
                if auth != format!("Bearer {token}") && auth != format!("token {token}") {
                    return Response::new(401);
                }
                Response::json(&json!({"name": "README.md", "private": true}))
            }
            _ => Response::new(404),
        }
    })
    .await
}

/// Answer a smart-HTTP Git request with the host's `git http-backend`. It
/// blocks the test's runtime while it runs, which takes milliseconds for this
/// one-commit repository.
fn git_http_backend(request: &Request, root: &Path) -> Result<Response> {
    let (path, query) = request
        .path()
        .split_once('?')
        .unwrap_or((request.path(), ""));
    let mut child = host_git()
        .arg("http-backend")
        .env("GIT_PROJECT_ROOT", root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("PATH_INFO", path)
        .env("QUERY_STRING", query)
        .env("REQUEST_METHOD", request.method())
        .env(
            "CONTENT_TYPE",
            request.header("content-type").unwrap_or_default(),
        )
        .env("CONTENT_LENGTH", request.body.len().to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("run git http-backend")?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::msg("git http-backend has no stdin"))?;
    // Write from another thread, so a backend that answers before reading all
    // of its input can't fill its output pipe and deadlock.
    let body = request.body.clone().into_bytes();
    let writer = std::thread::spawn(move || stdin.write_all(&body));
    let output = child
        .wait_with_output()
        .context("wait for git http-backend")?;
    writer
        .join()
        .map_err(|_| Error::msg("the git http-backend input writer panicked"))?
        .context("write the request to git http-backend")?;
    testkit::ensure!(
        output.status.success(),
        "git http-backend exited {}",
        output.status
    );
    cgi_response(&output.stdout)
}

/// The HTTP response for CGI output: headers, a blank line, then the body.
fn cgi_response(output: &[u8]) -> Result<Response> {
    let split = output
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| Error::msg("git http-backend printed no CGI headers"))?;
    let head = String::from_utf8_lossy(&output[..split]);
    let mut response = Response::new(200);
    for line in head.lines() {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| Error::msg(format!("malformed CGI header {line:?}")))?;
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("status") {
            let code = value
                .split(' ')
                .next()
                .and_then(|code| code.parse().ok())
                .ok_or_else(|| Error::msg(format!("malformed CGI status {value:?}")))?;
            response = response.status(code);
        } else {
            response = response.header(name, value);
        }
    }
    Ok(response.body(output[split + 4..].to_vec()))
}

/// A temporary directory holding the bare repository `repo.git`, with one
/// commit holding [`README`].
fn repository() -> Result<TempDir> {
    let root = TempDir::new().context("create the repository directory")?;
    let seed = root.path().join("seed");
    std::fs::create_dir(&seed).context("create the seed repository directory")?;
    std::fs::write(seed.join("README.md"), format!("{README}\n"))
        .context("write the seed README")?;
    git(&seed, &["init", "--quiet", "--initial-branch=main"])?;
    git(&seed, &["add", "README.md"])?;
    git(
        &seed,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.invalid",
            "commit",
            "--quiet",
            "--no-gpg-sign",
            "-m",
            "Initial fixture",
        ],
    )?;
    git(
        root.path(),
        &["clone", "--quiet", "--bare", "seed", "repo.git"],
    )?;
    Ok(root)
}

/// `git` on the test host, ignoring the host's global and system
/// configuration, such as commit signing, so the fixture doesn't depend on it.
fn host_git() -> Command {
    let mut git = Command::new("git");
    git.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    git
}

fn git(dir: &Path, args: &[&str]) -> Result {
    let output = host_git()
        .args(args)
        .current_dir(dir)
        .output()
        .context("run git on the test host")?;
    testkit::ensure!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// A new RSA private key in PEM, for the App to sign its RS256 JWTs with.
fn rsa_private_key() -> Result<String> {
    openshell_crypto::pki::generate_keypair_for(&rcgen::PKCS_RSA_SHA256)
        .and_then(|key| key.serialize_pem())
        .map_err(|error| Error::msg(format!("generate the App key: {error}")))
}
