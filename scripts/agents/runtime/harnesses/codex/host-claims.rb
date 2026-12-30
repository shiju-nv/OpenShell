# frozen_string_literal: true

# SPDX-License-Identifier: Apache-2.0

# Prints the configured access token's plan and residency claims as JSON for the
# sandbox's placeholder ID token. Prints nothing when the login has no residency
# claim, because only residency-restricted workspaces need them.

require "json"

RESIDENCY = %w[chatgpt_data_residency chatgpt_compute_residency].freeze
FORWARDED = ["chatgpt_plan_type", *RESIDENCY].freeze

# The claims are in the access token, a JWT: header.payload.signature, where the
# payload is URL-safe base64 of a JSON object. Nothing is verified here.
def auth_claims(token)
  payload = token.to_s.split(".")[1]
  return {} unless payload

  JSON.parse(payload.tr("-_", "+/").unpack1("m")).fetch("https://api.openai.com/auth", {})
rescue JSON::ParserError
  {}
end

# scripts/agents/run.sh exports CODEX_AUTH_ACCESS_TOKEN from the agent manifest.
# .agents/agents/gator/agent.yaml selects tokens.access_token from ~/.codex/auth.json.
claims = auth_claims(ENV["CODEX_AUTH_ACCESS_TOKEN"]).slice(*FORWARDED)
print JSON.generate(claims) if RESIDENCY.any? { |name| claims.key?(name) }
