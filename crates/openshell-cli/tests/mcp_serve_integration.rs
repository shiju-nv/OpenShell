// SPDX-License-Identifier: Apache-2.0

//! `openshell mcp serve` writes nothing but JSON-RPC messages to stdout, even
//! with verbose logging and no usable gateway.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long the bridge may take to answer and exit once its stdin closes.
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Reads `pipe` to its end on another thread, so a full pipe cannot block the
/// child while the test waits for it.
fn read_in_background(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = String::new();
        pipe.read_to_string(&mut text).unwrap();
        text
    })
}

fn serve(extra_args: &[&str], envs: &[(&str, &str)]) -> (Vec<String>, String) {
    let config_dir = tempfile::tempdir().unwrap();
    let system_dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_openshell"));
    command
        .args(extra_args)
        .args(["mcp", "serve"])
        .env("XDG_CONFIG_HOME", config_dir.path())
        .env("HOME", config_dir.path())
        .env("OPENSHELL_SYSTEM_GATEWAY_DIR", system_dir.path())
        .env("OPENSHELL_NO_BROWSER", "1")
        .env_remove("OPENSHELL_GATEWAY")
        .env_remove("OPENSHELL_GATEWAY_ENDPOINT")
        .env_remove("RUST_LOG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in envs {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("run openshell mcp serve");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            concat!(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
                "\n",
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                "\n",
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                "\n",
            )
            .as_bytes(),
        )
        .unwrap();
    let stdout = read_in_background(child.stdout.take().unwrap());
    let stderr = read_in_background(child.stderr.take().unwrap());
    let deadline = Instant::now() + SERVE_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout.join().unwrap();
    let stderr = stderr.join().unwrap();
    match status {
        Some(status) => assert!(
            status.success(),
            "{status}\nstdout: {stdout}\nstderr: {stderr}"
        ),
        None => panic!(
            "`openshell mcp serve` did not exit within {SERVE_TIMEOUT:?} of its stdin closing\nstdout: {stdout}\nstderr: {stderr}"
        ),
    }
    (stdout.lines().map(str::to_string).collect(), stderr)
}

fn assert_only_json_rpc(lines: &[String], stderr: &str) {
    assert_eq!(lines.len(), 2, "stdout: {lines:?}\nstderr: {stderr}");
    for line in lines {
        let message: serde_json::Value =
            serde_json::from_str(line).unwrap_or_else(|_| panic!("not JSON-RPC: {line}"));
        assert_eq!(message["jsonrpc"], "2.0", "{line}");
    }
}

#[test]
fn without_a_gateway_every_call_gets_a_json_rpc_error() {
    let (lines, stderr) = serve(&["-vvv"], &[]);
    assert_only_json_rpc(&lines, &stderr);
    assert!(lines[0].contains("No active gateway"), "{lines:?}");
}

#[test]
fn with_an_unreachable_gateway_logs_stay_on_stderr() {
    let (lines, stderr) = serve(&["-vvv", "--gateway-endpoint", "http://127.0.0.1:0"], &[]);
    assert_only_json_rpc(&lines, &stderr);
    assert!(lines[0].contains("cannot reach the gateway"), "{lines:?}");
}
