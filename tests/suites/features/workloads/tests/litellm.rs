// SPDX-License-Identifier: Apache-2.0

use host_server_support::{HttpRecorder, Response, TEST_HOST};
use serde_json::{Value, json};
use testkit::{Context, ensure, policy};

const IMAGE_ENV: &str = "OPENSHELL_TEST_LITELLM_IMAGE";
const DEFAULT_IMAGE: &str = "ghcr.io/ai-openshell/openshell/e2e-workloads:litellm-latest";

fn main() -> std::process::ExitCode {
    testkit::main()
}

// Keep the client on loopback even if the image supplies proxy variables.
const CLIENT: &str = r#"
import json, sys, time, urllib.error, urllib.request

client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
client.addheaders = [("Authorization", "Bearer " + sys.argv[1])]
base = "http://127.0.0.1:4000"
deadline = time.monotonic() + 60
while True:
    try:
        with client.open(base + "/health/readiness", timeout=3):
            pass
        break
    except urllib.error.URLError:
        if time.monotonic() >= deadline:
            raise
        time.sleep(0.25)

def chat(model):
    body = {"model": model, "messages": [{"role": "user", "content": "Hello"}]}
    request = urllib.request.Request(base + "/v1/chat/completions", json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
    try:
        with client.open(request, timeout=15) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        return {"status": error.code, "error": error.read().decode()}

print(json.dumps({"allowed": chat("allowed"), "blocked": chat("blocked")}))
"#;

/// LiteLLM accepts chat requests on localhost and reaches only the upstream
/// that the sandbox policy allows.
#[testkit::test]
async fn litellm_proxies_a_chat_request(cx: &mut Context) -> testkit::Result {
    let allowed = HttpRecorder::serve(|_| {
        Response::json(&json!({
            "id": "chatcmpl-test", "object": "chat.completion", "created": 1,
            "model": "allowed",
            "choices": [{
                "index": 0, "finish_reason": "stop",
                "message": {"role": "assistant", "content": "Hello from the fake API"}
            }]
        }))
    })
    .await?;
    let blocked = HttpRecorder::start("unexpected request").await?;
    let mut policy = policy::base();
    policy::allow(
        &mut policy,
        "chat",
        TEST_HOST,
        allowed.port,
        &["/usr/bin/python3.12"],
    );
    let key = format!("sk-workload-{}", cx.run_id());
    let sandbox = cx
        .sandbox("litellm")
        .image(testkit::image_from_env(IMAGE_ENV, DEFAULT_IMAGE))
        .policy(policy)
        .command([
            "env",
            "LITELLM_LOCAL_MODEL_COST_MAP=True",
            "LITELLM_TELEMETRY_DISABLED=True",
            &format!("LITELLM_MASTER_KEY={key}"),
            &format!("ALLOWED_URL=http://{TEST_HOST}:{}/v1", allowed.port),
            &format!("BLOCKED_URL=http://{TEST_HOST}:{}/v1", blocked.port),
            "/usr/local/litellm/bin/litellm",
            "--config",
            "/sandbox/config.yaml",
            "--host",
            "127.0.0.1",
            "--port",
            "4000",
        ])
        .create_ready()
        .await?;

    let result = sandbox.run_python(CLIENT, &[&key]).await?.last_json()?;
    ensure!(
        result["allowed"]["choices"][0]["message"]["content"] == "Hello from the fake API",
        "unexpected LiteLLM response: {result}"
    );
    let requests = allowed.requests();
    let request = requests
        .iter()
        .find(|r| r.method() == "POST" && r.path() == "/v1/chat/completions")
        .ok_or_else(|| testkit::Error::msg(format!("missing chat request: {requests:?}")))?;
    let body: Value = serde_json::from_str(&request.body)?;
    ensure!(
        body["model"] == "allowed"
            && body["messages"] == json!([{"role":"user","content":"Hello"}]),
        "unexpected chat payload: {body}"
    );
    // LiteLLM reports a refused upstream connection as 500 and forwards
    // an HTTP policy denial as 403.
    let status = result["blocked"]["status"].as_u64();
    let error = result["blocked"]["error"].as_str().unwrap_or_default();
    ensure!(
        status == Some(403)
            || (status == Some(500) && error.contains("OpenAIException - Connection error.")),
        "expected a policy denial: {result}"
    );
    // Model discovery is disabled, so only the blocked chat can produce
    // a denial for this port in the new sandbox.
    let destination = format!("{TEST_HOST}:{}", blocked.port);
    sandbox
        .logs_until(&format!("a denial for {destination}"), |logs| {
            logs.lines().iter().any(|line| {
                line.level == "OCSF"
                    && line.message.contains(" DENIED ")
                    && line
                        .message
                        .split_whitespace()
                        .any(|word| word == destination)
            })
        })
        .await?;
    ensure!(
        blocked.connections() == 0,
        "LiteLLM reached the blocked API"
    );
    Ok(())
}
