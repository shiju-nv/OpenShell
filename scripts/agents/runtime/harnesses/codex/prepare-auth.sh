#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Source this with HOME set to the sandbox's Codex home parent.
: "${CODEX_AUTH_ACCESS_TOKEN:?missing required env: CODEX_AUTH_ACCESS_TOKEN}"
: "${CODEX_ACCOUNT_ID:?missing required env: CODEX_ACCOUNT_ID}"
[[ "$CODEX_ACCOUNT_ID" != openshell:resolve:* ]] || {
    echo "CODEX_ACCOUNT_ID must be a literal identifier" >&2
    exit 1
}

mkdir -p "$HOME/.codex"
(umask 077; node - <<'NODE'
const fs = require("fs");
const path = `${process.env.HOME}/.codex/auth.json`;
const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
const now = Math.floor(Date.now() / 1000);
// Plan and residency claims from the host login. Without them OpenAI rejects
// residency-restricted workspaces.
const authClaims = process.env.CODEX_AUTH_CLAIMS;
const fallbackIdToken = [
  b64u({ alg: "none", typ: "JWT" }),
  b64u({
    iss: "https://auth.openai.com",
    aud: "codex",
    sub: "openshell-agent",
    ...(authClaims && { "https://api.openai.com/auth": JSON.parse(authClaims) }),
    email: "agent@openshell.local",
    iat: now,
    exp: now + 3600,
  }),
  "placeholder",
].join(".");

// Keep endpoint-bound provider placeholders verbatim. Workspace discovery
// compares the non-secret account ID locally.
fs.writeFileSync(path, JSON.stringify({
  auth_mode: "chatgpt",
  OPENAI_API_KEY: null,
  tokens: {
    id_token: process.env.CODEX_AUTH_ID_TOKEN || fallbackIdToken,
    access_token: process.env.CODEX_AUTH_ACCESS_TOKEN,
    refresh_token: process.env.CODEX_AUTH_REFRESH_TOKEN || "gateway-managed-refresh-token",
    account_id: process.env.CODEX_ACCOUNT_ID,
  },
  last_refresh: new Date().toISOString(),
}, null, 2));
NODE
)
chmod 600 "$HOME/.codex/auth.json"
