// SPDX-License-Identifier: Apache-2.0

//! `openshell mcp serve`: a local MCP server over stdio that forwards each
//! message to the gateway's `/mcp` with the CLI's login (RFC 0021).
//!
//! Stdout carries MCP messages only, one JSON-RPC message per line; the
//! client reads every line as one. Everything else goes to stderr.

use openshell_bootstrap::oidc_token::{OidcTokenBundle, load_oidc_token, store_oidc_token};
use openshell_sdk::{OpenShellClient, Refresh, RefreshError, RefreshedToken};
use serde_json::{Value, json};
use std::future::Future;
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Largest message the bridge forwards: the gateway's own limit for `/mcp`.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// Most bytes of one input line the bridge keeps in memory. A line over the
/// gateway's limit but within this one is still parsed, to answer it with its
/// own id. The rest of a longer line is read and dropped.
const MAX_LINE_BYTES: usize = 4 * MAX_MESSAGE_BYTES;

const TOO_LARGE: &str = "message is larger than the 1 MiB the gateway accepts";

/// One line of input.
enum Line {
    /// The whole line, without its line ending.
    Whole(Vec<u8>),
    /// A line longer than [`MAX_LINE_BYTES`]; its bytes were dropped.
    Cut,
}

/// Read the next line of `input` without its line ending, or `None` at the
/// end of input. Memory stays bounded however long the line is.
async fn read_line<R>(input: &mut R) -> std::io::Result<Option<Line>>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    let mut cut = false;
    let mut read_any = false;
    loop {
        let available = input.fill_buf().await?;
        if available.is_empty() {
            break;
        }
        read_any = true;
        let newline = available.iter().position(|byte| *byte == b'\n');
        let chunk = &available[..newline.unwrap_or(available.len())];
        // One byte over the limit is kept, for the `\r` of a `\r\n` ending.
        let room = (MAX_LINE_BYTES + 1).saturating_sub(line.len());
        cut |= chunk.len() > room;
        line.extend_from_slice(&chunk[..chunk.len().min(room)]);
        let used = chunk.len() + usize::from(newline.is_some());
        input.consume(used);
        if newline.is_some() {
            break;
        }
    }
    if !read_any {
        return Ok(None);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(if cut || line.len() > MAX_LINE_BYTES {
        Line::Cut
    } else {
        Line::Whole(line)
    }))
}

/// The id a reply to `message` carries, or `None` for a notification, which
/// gets no reply. A message that is not a JSON object, such as a batch, is
/// not a notification: its error is answered with a null id.
fn reply_id(message: &Value) -> Option<Value> {
    match message {
        Value::Object(request) => request.get("id").cloned(),
        _ => Some(Value::Null),
    }
}

/// What the gateway answered to one forwarded message.
pub struct Sent {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Read MCP messages from `input` and answer each on `output`, one per line.
///
/// Each message is sent on its own task, so a long `exec` never holds up a
/// `ping`; a whole reply line is written under one lock. Returns when `input`
/// closes and every call in flight has answered.
pub async fn serve<R, W, S, F>(input: R, output: W, send: S) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    S: Fn(Vec<u8>) -> F + Clone + Send + 'static,
    F: Future<Output = Result<Sent, String>> + Send,
{
    let output = Arc::new(tokio::sync::Mutex::new(output));
    let mut input = input;
    let mut calls = tokio::task::JoinSet::new();
    while let Some(line) = read_line(&mut input).await? {
        // Forget the calls that have answered, so a bridge that runs for
        // days does not keep one entry per call.
        while calls.try_join_next().is_some() {}
        let too_large = match &line {
            // Too long to read for its id, so the reply carries none.
            Line::Cut => Some(Some(rpc_error(&Value::Null, -32600, TOO_LARGE))),
            // Answer with the request's own id, so the client can match the
            // refusal. A notification has none and gets no reply.
            Line::Whole(raw) if raw.len() > MAX_MESSAGE_BYTES => {
                Some(serde_json::from_slice::<Value>(raw).map_or_else(
                    |_| Some(rpc_error(&Value::Null, -32700, "parse error")),
                    |message| reply_id(&message).map(|id| rpc_error(&id, -32600, TOO_LARGE)),
                ))
            }
            Line::Whole(_) => None,
        };
        if let Some(reply) = too_large {
            if let Some(reply) = reply {
                let mut output = output.lock().await;
                let _ = output.write_all(format!("{reply}\n").as_bytes()).await;
                let _ = output.flush().await;
            }
            continue;
        }
        let Line::Whole(raw) = line else {
            continue;
        };
        // A line that is not UTF-8 cannot be JSON: answer it as a parse
        // error, as for any other bad line, and keep reading.
        let line = String::from_utf8(raw).unwrap_or_else(|_| "\u{fffd}".to_string());
        if line.trim().is_empty() {
            continue;
        }
        let output = Arc::clone(&output);
        let send = send.clone();
        calls.spawn(async move {
            let Some(reply) = reply_to(&line, send).await else {
                return;
            };
            let mut output = output.lock().await;
            // A client that went away cannot be told anything.
            let _ = output.write_all(format!("{reply}\n").as_bytes()).await;
            let _ = output.flush().await;
        });
    }
    while calls.join_next().await.is_some() {}
    Ok(())
}

/// The reply line for one message, or none for a notification the gateway
/// accepted.
async fn reply_to<S, F>(line: &str, send: S) -> Option<String>
where
    S: Fn(Vec<u8>) -> F,
    F: Future<Output = Result<Sent, String>>,
{
    let Ok(message) = serde_json::from_str::<Value>(line) else {
        return Some(rpc_error(&Value::Null, -32700, "parse error"));
    };
    let id = reply_id(&message);
    let error = |message: String| id.as_ref().map(|id| rpc_error(id, -32000, &message));
    match send(line.as_bytes().to_vec()).await {
        // Re-encode the reply so it is one line whatever the gateway sent.
        Ok(Sent { status: 200, body }) => serde_json::from_slice::<Value>(&body).map_or_else(
            |_| error("the gateway sent a reply that is not JSON".to_string()),
            |reply| Some(reply.to_string()),
        ),
        Ok(Sent { status: 202, .. }) => None,
        Ok(Sent { status, body }) => {
            let text = String::from_utf8_lossy(&body);
            let hint = match status {
                401 => "run `openshell gateway login`",
                // The gateway routes `/mcp` only with child sandboxes on.
                404 => {
                    "this gateway does not serve /mcp: set `experimental_enable_child_sandboxes = true` in its configuration, or upgrade it"
                }
                _ => "",
            };
            let detail = [text.trim(), hint]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join("; ");
            error(format!(
                "the gateway refused the call (HTTP {status}): {detail}"
            ))
        }
        Err(message) => error(message),
    }
}

fn rpc_error(id: &Value, code: i64, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}

/// The gateway client, built on first use.
///
/// A built client is kept, and its login is refreshed by the client itself.
/// A failed build is not kept: that call answers with the fresh error and the
/// next call tries again, so a bridge started before `openshell gateway login`
/// works once the user logs in. Concurrent first calls share one attempt.
pub struct LazyClient<C, M> {
    client: tokio::sync::OnceCell<C>,
    build: M,
}

impl<C, M, F> LazyClient<C, M>
where
    C: Send + Sync,
    M: Fn() -> F + Sync,
    F: Future<Output = Result<C, String>> + Send,
{
    pub fn new(build: M) -> Self {
        Self {
            client: tokio::sync::OnceCell::new(),
            build,
        }
    }

    pub async fn get(&self) -> Result<&C, String> {
        self.client.get_or_try_init(|| (self.build)()).await
    }
}

/// Forward one message with `client`, or explain why there is no client.
pub async fn send_with(
    client: Result<&OpenShellClient, String>,
    body: &[u8],
    workspace: &str,
) -> Result<Sent, String> {
    let client = client?;
    let reply = client
        .post_mcp(body, workspace)
        .await
        .map_err(|error| send_failure(&error))?;
    Ok(Sent {
        status: reply.status.as_u16(),
        body: reply.body,
    })
}

/// Why a message did not reach the gateway. A login that could not be
/// refreshed is not a network problem, so it gets its own advice.
fn send_failure(error: &openshell_sdk::SdkError) -> String {
    if matches!(error, openshell_sdk::SdkError::Auth { .. }) {
        format!("the gateway login could not be used: {error}; run `openshell gateway login`")
    } else {
        format!("gateway unreachable: {error}")
    }
}

/// Refreshes the gateway's stored OIDC login, as the CLI does at start-up,
/// for a bridge that outlives one access token.
pub struct StoredOidcRefresher {
    pub gateway_name: String,
    pub audience: Option<String>,
    pub scopes: Option<String>,
    pub insecure: bool,
    /// The access token the client last got from here, or started with.
    pub in_use: std::sync::Mutex<Option<String>>,
}

/// Whether the stored login is one to adopt as it is: still valid, and not
/// the token the client already has. That is a login the user made after the
/// bridge started. It needs no renewal, which could fail for a login that has
/// no refresh token or whose client secret is not in the bridge's environment.
fn is_newer_login(stored: &OidcTokenBundle, in_use: Option<&str>) -> bool {
    !openshell_bootstrap::oidc_token::is_token_expired(stored)
        && in_use != Some(stored.access_token.as_str())
}

#[async_trait::async_trait]
impl Refresh for StoredOidcRefresher {
    async fn refresh(&self) -> Result<RefreshedToken, RefreshError> {
        let bundle = load_oidc_token(&self.gateway_name).ok_or_else(|| {
            RefreshError::Terminal(format!(
                "no stored login; run `openshell gateway login {}`",
                self.gateway_name
            ))
        })?;
        let in_use = self
            .in_use
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let refreshed = if is_newer_login(&bundle, in_use.as_deref()) {
            bundle
        } else {
            let refreshed = crate::oidc_auth::oidc_renew_token(
                &bundle,
                self.audience.as_deref(),
                self.scopes.as_deref(),
                self.insecure,
            )
            .await
            .map_err(|error| RefreshError::Transient(error.to_string()))?;
            if let Err(error) = store_oidc_token(&self.gateway_name, &refreshed) {
                tracing::warn!("could not store the refreshed login: {error}");
            }
            refreshed
        };
        *self
            .in_use
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(refreshed.access_token.clone());
        let token = RefreshedToken::new(refreshed.access_token);
        Ok(match refreshed.expires_at {
            Some(expires_at) => token.with_expires_at(expires_at),
            None => token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run the bridge over `input` with a gateway that answers by `answer`,
    /// and return its stdout lines.
    async fn bridge_lines(input: &str, answer: fn(&Value) -> Result<Sent, String>) -> Vec<String> {
        let (writer, mut reader) = tokio::io::duplex(1 << 20);
        let send =
            move |body: Vec<u8>| async move { answer(&serde_json::from_slice(&body).unwrap()) };
        serve(input.as_bytes(), writer, send).await.unwrap();
        let mut out = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut reader, &mut out)
            .await
            .unwrap();
        out.lines().map(str::to_string).collect()
    }

    fn gateway(message: &Value) -> Result<Sent, String> {
        let reply = |status, body: Value| {
            Ok(Sent {
                status,
                body: body.to_string().into_bytes(),
            })
        };
        match message["method"].as_str().unwrap_or_default() {
            // Pretty-printed, to check the bridge sends it as one line.
            "ping" => Ok(Sent {
                status: 200,
                body: serde_json::to_vec_pretty(
                    &json!({"jsonrpc": "2.0", "id": message["id"], "result": {}}),
                )
                .unwrap(),
            }),
            "notifications/initialized" => reply(202, Value::Null),
            "forbidden" => Ok(Sent {
                status: 403,
                body: b"requests with an Origin header are refused".to_vec(),
            }),
            "expired" => Ok(Sent {
                status: 401,
                body: Vec::new(),
            }),
            "unrouted" => Ok(Sent {
                status: 404,
                body: Vec::new(),
            }),
            _ => Err("gateway unreachable: connection refused".to_string()),
        }
    }

    #[tokio::test]
    async fn a_gateway_without_the_endpoint_says_how_to_turn_it_on() {
        let lines = bridge_lines(r#"{"jsonrpc":"2.0","id":1,"method":"unrouted"}"#, gateway).await;
        let reply: Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(
            reply["error"]["message"],
            "the gateway refused the call (HTTP 404): this gateway does not serve /mcp: set `experimental_enable_child_sandboxes = true` in its configuration, or upgrade it"
        );
    }

    #[tokio::test]
    async fn a_message_over_the_gateway_limit_is_answered_without_being_sent() {
        let big = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":"{}"}}"#,
            "x".repeat(MAX_MESSAGE_BYTES)
        );
        // An oversized notification gets no reply, as any notification.
        let big_notification = format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":"{}"}}"#,
            "x".repeat(MAX_MESSAGE_BYTES)
        );
        let input = format!(
            "{big}\n{big_notification}\n{}",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#
        );
        let lines = bridge_lines(&input, gateway).await;

        assert_eq!(lines.len(), 2, "{lines:?}");
        let refused: Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(refused["id"], 1);
        assert_eq!(refused["error"]["code"], -32600);
        let next: Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(next["id"], 2);
        assert_eq!(next["result"], json!({}));
    }

    /// A message of exactly the gateway's limit is sent: its line ending does
    /// not count toward the limit.
    #[tokio::test]
    async fn a_message_of_exactly_the_gateway_limit_is_sent() {
        let frame = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":""}"#;
        let padding = "x".repeat(MAX_MESSAGE_BYTES - frame.len());
        let message = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":"{padding}"}}"#);
        assert_eq!(message.len(), MAX_MESSAGE_BYTES);

        for ending in ["\n", "\r\n"] {
            let lines = bridge_lines(&format!("{message}{ending}"), gateway).await;
            assert_eq!(lines.len(), 1, "{lines:?}");
            let reply: Value = serde_json::from_str(&lines[0]).unwrap();
            assert_eq!(reply["id"], 1);
            assert_eq!(reply["result"], json!({}));
        }
    }

    /// A line longer than the bridge keeps is dropped as it is read, answered
    /// without an id, and the bridge keeps reading.
    #[tokio::test]
    async fn a_line_too_long_to_keep_is_answered_and_the_bridge_keeps_reading() {
        let huge = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":"{}"}}"#,
            "x".repeat(MAX_LINE_BYTES)
        );
        let input = format!("{huge}\n{}", r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
        let lines = bridge_lines(&input, gateway).await;

        assert_eq!(lines.len(), 2, "{lines:?}");
        let refused: Value = serde_json::from_str(&lines[0]).unwrap();
        assert!(refused["id"].is_null());
        assert_eq!(refused["error"]["code"], -32600);
        let next: Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(next["id"], 2);
    }

    /// A batch has no id of its own. It still gets a reply when it is too
    /// large or the gateway cannot be reached, so the client does not wait.
    #[tokio::test]
    async fn a_batch_that_cannot_be_sent_is_answered_without_an_id() {
        let oversized = format!(
            r#"[{{"jsonrpc":"2.0","id":1,"method":"ping","params":"{}"}}]"#,
            "x".repeat(MAX_MESSAGE_BYTES)
        );
        // The test gateway cannot be reached for a message with no method.
        let unsendable = r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#;
        let lines = bridge_lines(&format!("{oversized}\n{unsendable}"), gateway).await;

        assert_eq!(lines.len(), 2, "{lines:?}");
        let too_large: Value = serde_json::from_str(&lines[0]).unwrap();
        assert!(too_large["id"].is_null());
        assert_eq!(too_large["error"]["code"], -32600);
        let unreachable: Value = serde_json::from_str(&lines[1]).unwrap();
        assert!(unreachable["id"].is_null());
        assert_eq!(unreachable["error"]["code"], -32000);
    }

    #[test]
    fn a_login_made_after_the_bridge_started_is_adopted_without_renewal() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let stored = |access_token: &str, expires_at| OidcTokenBundle {
            access_token: access_token.to_string(),
            refresh_token: None,
            expires_at,
            issuer: "https://issuer.example".to_string(),
            client_id: "openshell".to_string(),
            client_credentials: false,
        };

        // A different token that is still valid is the user's newer login.
        assert!(is_newer_login(
            &stored("new", Some(now + 3600)),
            Some("old")
        ));
        assert!(is_newer_login(&stored("new", None), Some("old")));
        assert!(is_newer_login(&stored("new", Some(now + 3600)), None));
        // The token already in use, or one that has expired, needs renewal.
        assert!(!is_newer_login(
            &stored("old", Some(now + 3600)),
            Some("old")
        ));
        assert!(!is_newer_login(&stored("new", Some(now)), Some("old")));
    }

    #[test]
    fn a_login_that_cannot_be_used_is_not_reported_as_unreachable() {
        let expired = send_failure(&openshell_sdk::SdkError::auth("refresh token expired"));
        assert!(expired.contains("openshell gateway login"), "{expired}");
        assert!(!expired.contains("unreachable"), "{expired}");

        let down = send_failure(&openshell_sdk::SdkError::Connect {
            message: "connection refused".to_string(),
        });
        assert!(down.starts_with("gateway unreachable: "), "{down}");
    }

    #[tokio::test]
    async fn stdout_carries_one_json_rpc_message_per_line_and_nothing_else() {
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "",
            r#"{"jsonrpc":"2.0","id":2,"method":"forbidden"}"#,
            r#"{"jsonrpc":"2.0","id":"three","method":"expired"}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"down"}"#,
            "not json",
        ]
        .join("\n");
        let lines = bridge_lines(&input, gateway).await;

        // Five replies: the notification and the blank line get none.
        assert_eq!(lines.len(), 5, "{lines:?}");
        let mut by_id = std::collections::HashMap::new();
        for line in &lines {
            let message: Value = serde_json::from_str(line).unwrap_or_else(|_| panic!("{line}"));
            assert_eq!(message["jsonrpc"], "2.0", "{line}");
            by_id.insert(message["id"].to_string(), message);
        }
        assert_eq!(by_id["1"]["result"], json!({}));
        assert!(
            by_id["2"]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("HTTP 403")
        );
        assert!(
            by_id["\"three\""]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("openshell gateway login")
        );
        assert!(
            by_id["4"]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("unreachable")
        );
        assert_eq!(by_id["null"]["error"]["code"], -32700);
    }

    #[tokio::test]
    async fn a_login_after_the_bridge_started_works_without_a_restart() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let logged_in = Arc::new(AtomicBool::new(false));
        let builds = Arc::new(AtomicUsize::new(0));
        let client = Arc::new(LazyClient::new({
            let (logged_in, builds) = (Arc::clone(&logged_in), Arc::clone(&builds));
            move || {
                let (logged_in, builds) = (Arc::clone(&logged_in), Arc::clone(&builds));
                async move {
                    let attempt = builds.fetch_add(1, Ordering::SeqCst) + 1;
                    // A slow connect, so concurrent first calls overlap.
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    if logged_in.load(Ordering::SeqCst) {
                        Ok("client")
                    } else {
                        Err(format!("attempt {attempt}: run `openshell gateway login`"))
                    }
                }
            }
        }));
        let send = move |body: Vec<u8>| {
            let client = Arc::clone(&client);
            async move {
                client.get().await?;
                let message: Value = serde_json::from_slice(&body).unwrap();
                Ok(Sent {
                    status: 200,
                    body: json!({"jsonrpc": "2.0", "id": message["id"], "result": {}})
                        .to_string()
                        .into_bytes(),
                })
            }
        };
        let (mut stdin, input) = tokio::io::duplex(1 << 16);
        let (output, stdout) = tokio::io::duplex(1 << 16);
        let bridge = tokio::spawn(serve(tokio::io::BufReader::new(input), output, send));
        let mut stdout = tokio::io::BufReader::new(stdout).lines();
        let ping = |id: usize| format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"ping\"}}\n");

        stdin.write_all(ping(1).as_bytes()).await.unwrap();
        let first: Value =
            serde_json::from_str(&stdout.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(
            first["error"]["message"], "attempt 1: run `openshell gateway login`",
            "the call gets the error from its own attempt"
        );

        logged_in.store(true, Ordering::SeqCst);
        for id in 2..=6 {
            stdin.write_all(ping(id).as_bytes()).await.unwrap();
        }
        for _ in 2..=6 {
            let reply: Value =
                serde_json::from_str(&stdout.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(reply["result"], json!({}), "{reply}");
        }
        assert_eq!(
            builds.load(Ordering::SeqCst),
            2,
            "one failed build, then one build shared by every later call"
        );

        drop(stdin);
        bridge.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_line_that_is_not_utf8_is_a_parse_error_and_the_bridge_keeps_reading() {
        let (writer, mut reader) = tokio::io::duplex(1 << 20);
        let mut input = b"\xff\xfe not utf-8\n".to_vec();
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n");
        let send = |body: Vec<u8>| async move { gateway(&serde_json::from_slice(&body).unwrap()) };

        serve(&input[..], writer, send).await.unwrap();

        let mut out = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut reader, &mut out)
            .await
            .unwrap();
        let replies: Vec<Value> = out
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies.len(), 2, "{out}");
        let parse_error = replies.iter().find(|reply| reply["id"].is_null()).unwrap();
        assert_eq!(parse_error["error"]["code"], -32700);
        assert_eq!(parse_error["error"]["message"], "parse error");
        let ping = replies.iter().find(|reply| reply["id"] == 1).unwrap();
        assert_eq!(ping["result"], json!({}));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_call_does_not_hold_up_the_others() {
        let (writer, mut reader) = tokio::io::duplex(1 << 20);
        let send = |body: Vec<u8>| async move {
            let message: Value = serde_json::from_slice(&body).unwrap();
            if message["method"] == "slow" {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            Ok(Sent {
                status: 200,
                body: json!({"jsonrpc": "2.0", "id": message["id"], "result": {}})
                    .to_string()
                    .into_bytes(),
            })
        };
        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"slow\"}\n\
                     {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n";
        tokio::spawn(serve(input.as_bytes(), writer, send));

        let mut first = String::new();
        let mut reader = tokio::io::BufReader::new(&mut reader);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader.read_line(&mut first),
        )
        .await
        .expect("the ping is answered before the slow call ends")
        .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&first).unwrap()["id"], 2);
    }
}
