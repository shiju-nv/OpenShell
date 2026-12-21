// SPDX-License-Identifier: Apache-2.0

// The client command the upstream MCP conformance runner runs, in the runner
// container.
//
// The MCP client under test must run in an OpenShell sandbox so its traffic
// crosses the sandbox proxy, but the runner has no gateway credentials. So
// this command doesn't speak MCP: it posts the runner's test server URL and
// scenario variables to the test's bridge, which runs the reference client in
// the sandbox, and passes on the client's output and exit code.
//
// Usage: node runner-shim.mjs <server-url>, with MCP_CONFORMANCE_BRIDGE_URL
// set to the bridge's /run URL.

import process from 'node:process';

const bridgeUrl = process.env.MCP_CONFORMANCE_BRIDGE_URL;
if (!bridgeUrl) {
  throw new Error('MCP_CONFORMANCE_BRIDGE_URL is required');
}
const serverUrl = process.argv[2];
if (!serverUrl) {
  throw new Error('usage: node runner-shim.mjs <server-url>');
}

// Forward the runner's scenario variables. The bridge decides which it
// accepts.
const env = {};
for (const [name, value] of Object.entries(process.env)) {
  if (name.startsWith('MCP_CONFORMANCE_') && name !== 'MCP_CONFORMANCE_BRIDGE_URL') {
    env[name] = value;
  }
}

const response = await fetch(bridgeUrl, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ server_url: serverUrl, env }),
  // Longer than the runner's own timeout, which ends this process first.
  signal: AbortSignal.timeout(10 * 60 * 1000),
});
const raw = await response.text();
if (!response.ok) {
  throw new Error(`bridge returned HTTP ${response.status}: ${raw.slice(0, 4096)}`);
}
const result = JSON.parse(raw);
if (typeof result.exit_code !== 'number') {
  throw new Error(`bridge returned no numeric exit_code: ${raw.slice(0, 4096)}`);
}
process.stdout.write(result.stdout ?? '');
process.stderr.write(result.stderr ?? '');
// Let stdout and stderr drain before exiting.
process.exitCode = result.exit_code;
