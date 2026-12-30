#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

# Stop at the build boundary. No image build, gateway writes, provider imports,
# credential reads, or sandbox launches are allowed in this test.
cat > "$tmp/bin/openshell" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == *'gateway info --output json' ]] || exit 90
printf '%s\n' '{"compute_drivers":[{"name":"docker"}]}'
SH
cat > "$tmp/bin/docker" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --version ]]; then echo 'Docker test stub'; exit 0; fi
[[ "$1 $2" == 'buildx build' ]] || exit 91
cp -pR "${!#}" "$CAPTURE_CONTEXT"
exit 77
SH
chmod +x "$tmp/bin/openshell" "$tmp/bin/docker"

capture_build() {
    local label="$1" task="$2" mode="$3" interval="$4" status=0
    PATH="$tmp/bin:$PATH" OPENSHELL_BIN="$tmp/bin/openshell" \
        CONTAINER_ENGINE=docker CAPTURE_CONTEXT="$tmp/$label" \
        bash "$SCRIPT_DIR/run.sh" --agent gator --gateway test --name test \
        "$mode" --poll-interval "$interval" "${@:5}" "$task" > "$tmp/$label.log" 2>&1 || status=$?
    if [[ "$status" != 77 ]]; then
        cat "$tmp/$label.log" >&2
        echo "expected to stop at image build, got $status" >&2
        exit 1
    fi
}

capture_build first 'TASK_FIRST_UNIQUE Review PR #123; authorize workflow approval' --watch 15
capture_build second 'TASK_SECOND_UNIQUE Review PR #456; do not test' --once 30 --option reviewer=team --option specialist_budget=any
if grep -R -E 'TASK_FIRST_UNIQUE|TASK_SECOND_UNIQUE' "$tmp/first" "$tmp/second"; then
    echo 'task leaked into image build context' >&2
    exit 1
fi
diff -r "$tmp/first" "$tmp/second"
grep -Fq '{{USER_PROMPT}}' "$tmp/first/openshell-agent-payload/agent-prompt.md"
grep -Fq '{{RUN_MODE}}' "$tmp/first/openshell-agent-payload/agent-prompt.md"
grep -Fq '{{OPTION_REVIEWER}}' "$tmp/first/openshell-agent-payload/agent-prompt.md"
grep -Fq '{{OPTION_SPECIALIST_BUDGET}}' "$tmp/first/openshell-agent-payload/agent-prompt.md"
echo 'ok - different assignments and runtime settings produce identical tooling build contexts'

(
    umask 077
    capture_build private-umask 'Review PR #123' --watch 15
)
ruby -e '
  source_mode, staged_mode = ARGV.map { |path| File.stat(path).mode & 0o777 }
  abort "staged policy permissions changed: %03o became %03o" % [source_mode, staged_mode] unless staged_mode == source_mode
' "$SCRIPT_DIR/../../.agents/agents/gator/policy.yaml" "$tmp/private-umask/policy.yaml"
echo 'ok - Docker build context preserves policy permissions under umask 077'

# Gator targets only ai-openshell repositories, so the launcher rejects others
# before building anything.
if PATH="$tmp/bin:$PATH" OPENSHELL_BIN="$tmp/bin/openshell" CONTAINER_ENGINE=docker \
    CAPTURE_CONTEXT="$tmp/other-repo" bash "$SCRIPT_DIR/run.sh" --agent gator --gateway test \
    --name test --once --option repo=other-org/widgets task > "$tmp/other-repo.log" 2>&1; then
    echo 'gator accepted a repository outside ai-openshell' >&2
    exit 1
fi
grep -Fq "unsupported value 'other-org/widgets' for option 'repo'" "$tmp/other-repo.log"
[[ ! -e "$tmp/other-repo" ]]
echo 'ok - gator rejects repositories outside ai-openshell'

# Exercise the complete launcher with a credential-free agent fixture. All
# external commands remain mocked; the runtime task must reach sandbox create.
mkdir -p "$tmp/agent"
cat > "$tmp/agent/agent.yaml" <<'YAML'
id: fixture
payload_version: 1
prompt_template: agent://prompt.md
harness:
  default: codex
  supported:
    codex: {}
runtime:
  options:
    reviewer:
      values: [single, team]
      default: single
    specialist_budget:
      min_integer: 0
      values: [any, "-1"]
      default: 1
YAML
printf '%s\n' '{{USER_PROMPT}}' > "$tmp/agent/prompt.md"
cat > "$tmp/bin/openshell" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
    *'gateway info --output json') echo '{"compute_drivers":[{"name":"kubernetes"}]}' ;;
    *'sandbox create'*) printf '%s\n' "$@" > "$LAUNCH_ARGS" ;;
    *) exit 90 ;;
esac
SH
image="registry.test/team/gator@sha256:$(printf 'a%.0s' {1..64})"
PATH="$tmp/bin:$PATH" OPENSHELL_BIN="$tmp/bin/openshell" \
    CODEX_AUTH_ACCOUNT_ID=fixture-account LAUNCH_ARGS="$tmp/launch.args" \
    bash "$SCRIPT_DIR/run.sh" --agent "$tmp/agent" --gateway test --name fixture \
    --image "$image" --watch 'RUNTIME_ONLY_TASK; authorize workflow approval' > "$tmp/launch.log" 2>&1
grep -Fxq "$image" "$tmp/launch.args"
grep -Fxq 'OPENSHELL_AGENT_TASK=RUNTIME_ONLY_TASK; authorize workflow approval' "$tmp/launch.args"
grep -Fxq 'OPENSHELL_AGENT_RUN_MODE=watch' "$tmp/launch.args"
grep -Fxq '/etc/openshell/agent-payload/runtime/launch.sh' "$tmp/launch.args"
grep -Fxq 'OPENSHELL_AGENT_OPTION_REVIEWER=single' "$tmp/launch.args"
grep -Fxq 'OPENSHELL_AGENT_OPTION_SPECIALIST_BUDGET=1' "$tmp/launch.args"
echo 'ok - prebuilt Kubernetes launch carries task and watch mode at runtime'

launch_fixture() {
    PATH="$tmp/bin:$PATH" OPENSHELL_BIN="$tmp/bin/openshell" \
        CODEX_AUTH_ACCOUNT_ID=fixture-account LAUNCH_ARGS="$tmp/launch.args" \
        bash "$SCRIPT_DIR/run.sh" --agent "$tmp/agent" --gateway test --name fixture \
        --image "$image" --once "$@" 'task' > "$tmp/launch.log" 2>&1
}
launch_fixture --option reviewer=team
grep -Fxq 'OPENSHELL_AGENT_OPTION_REVIEWER=team' "$tmp/launch.args"
for budget in 0 2 any -1; do
    launch_fixture --option reviewer=team --option "specialist_budget=$budget"
    grep -Fxq "OPENSHELL_AGENT_OPTION_SPECIALIST_BUDGET=$budget" "$tmp/launch.args"
done
for bad in reviewer=both unknown=team specialist_budget=-2 specialist_budget=1.5 specialist_budget=all reviewer; do
    if launch_fixture --option "$bad"; then
        echo "accepted invalid --option $bad" >&2
        exit 1
    fi
done
grep -Fq "expected NAME=VALUE" "$tmp/launch.log"
echo 'ok - runtime options use manifest defaults and reject undeclared names and values'

# The configured token can belong to a different workspace than the default host login.
mkdir -p "$tmp/home/.codex"
codex_token() {
    local payload
    payload="$(printf '{"https://api.openai.com/auth":%s}' "$1" | base64 | tr -d '=\n' | tr '/+' '_-')"
    printf 'header.%s.signature' "$payload"
}
host_token="$(codex_token '{"chatgpt_plan_type":"enterprise","chatgpt_data_residency":"eu"}')"
printf '{"tokens":{"access_token":"%s"}}' "$host_token" > "$tmp/home/.codex/auth.json"
configured_token="$(codex_token '{"chatgpt_plan_type":"enterprise","chatgpt_data_residency":"us","chatgpt_user_id":"private"}')"
HOME="$tmp/home" CODEX_AUTH_ACCESS_TOKEN="$configured_token" launch_fixture
grep -Fxq 'CODEX_AUTH_CLAIMS={"chatgpt_plan_type":"enterprise","chatgpt_data_residency":"us"}' "$tmp/launch.args"
HOME="$tmp/home" CODEX_AUTH_ACCESS_TOKEN="$(codex_token '{"chatgpt_plan_type":"plus"}')" launch_fixture
if grep -q '^CODEX_AUTH_CLAIMS=' "$tmp/launch.args"; then
    echo 'forwarded claims for a login without residency' >&2
    exit 1
fi
echo 'ok - only residency-restricted logins forward Codex plan and residency claims'

# Option-selected providers. The default identity uses a static credential; the
# app identity creates a runtime-credential provider and passes its private key
# to the CLI through the environment, never on the command line.
mkdir -p "$tmp/app-agent/providers"
cat > "$tmp/app-agent/agent.yaml" <<'YAML'
id: fixture
payload_version: 1
prompt_template: agent://prompt.md
profile_paths: [providers]
harness:
  default: codex
  supported:
    codex: {}
runtime:
  options:
    github:
      values: [user, app]
      default: user
providers:
  - id: github
    name: fixture-user
    profile: fixture-user
    option: {github: user}
    credentials:
      - env: FIXTURE_TOKEN
        source: {kind: value, value: user-token}
  - id: github-app
    name: fixture-app
    profile: github-app-gator
    option: {github: app}
    credential_mode: runtime
    refresh:
      credential_key: GITHUB_TOKEN
      strategy: github-app-installation
      materials:
        - name: client_id
          value: Iv23example
        - name: private_key
          secret: true
          source: {kind: file, path_env: FIXTURE_KEY_FILE}
YAML
printf 'id: fixture-user\n' > "$tmp/app-agent/providers/fixture-user.yaml"
printf 'id: github-app-gator\n' > "$tmp/app-agent/providers/github-app-gator.yaml"
printf '%s\n' '{{USER_PROMPT}}' > "$tmp/app-agent/prompt.md"
printf -- '-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----\n' > "$tmp/key.pem"
cat > "$tmp/bin/openshell" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$OPENSHELL_CALLS"
case "$*" in
    *'gateway info --output json') echo '{"compute_drivers":[{"name":"kubernetes"}]}' ;;
    *'provider get fixture-app'*) [[ "${APP_PROVIDER_EXISTS:-0}" == 1 ]] ;;
    *'provider get '*) exit 1 ;;
    *'provider refresh status '*) printf '%s\n' "${APP_REFRESH_STATUS:-No refresh configuration found}" ;;
    *'provider refresh configure '*) printf '%s' "${OPENSHELL_REFRESH_SECRET_1:-}" > "$REFRESH_SECRET" ;;
    *'sandbox create'*) printf '%s\n' "$@" > "$LAUNCH_ARGS" ;;
    *'profile import --file '*) cat "${*: -1}" >> "$OPENSHELL_CALLS" ;;
    *'provider create '*) printf 'token=%s\n' "${FIXTURE_TOKEN:-}" >> "$OPENSHELL_CALLS" ;;
    *) ;;
esac
SH
launch_identity() {
    : > "$tmp/openshell.calls"
    PATH="$tmp/bin:$PATH" OPENSHELL_BIN="$tmp/bin/openshell" OPENSHELL_CALLS="$tmp/openshell.calls" \
        CODEX_AUTH_ACCOUNT_ID=fixture-account LAUNCH_ARGS="$tmp/launch.args" \
        REFRESH_SECRET="$tmp/refresh.secret" \
        bash "$SCRIPT_DIR/run.sh" --agent "$tmp/app-agent" --gateway test --name fixture \
        --image "$image" --once "$@" 'task' > "$tmp/launch.log" 2>&1
}
launch_identity
grep -q 'provider create --name fixture-user --type fixture-user --credential FIXTURE_TOKEN' "$tmp/openshell.calls"
if grep -q fixture-app "$tmp/openshell.calls"; then echo 'user identity created the app provider' >&2; exit 1; fi
if FIXTURE_KEY_FILE= launch_identity --option github=app; then
    echo 'app identity launched without a private key path' >&2
    exit 1
fi
grep -q 'set FIXTURE_KEY_FILE' "$tmp/launch.log"
GATOR_CODEX_OAUTH_CLIENT_ID=codex-only FIXTURE_KEY_FILE="$tmp/key.pem" launch_identity --option github=app
grep -q 'provider create --name fixture-app --type github-app-gator --runtime-credentials' "$tmp/openshell.calls"
grep -q 'provider refresh configure fixture-app --credential-key GITHUB_TOKEN --strategy github-app-installation --material client_id=Iv23example --secret-material-env private_key=OPENSHELL_REFRESH_SECRET_1' "$tmp/openshell.calls"
if grep -q 'BEGIN PRIVATE KEY' "$tmp/openshell.calls"; then echo 'private key reached the command line' >&2; exit 1; fi
grep -q 'BEGIN PRIVATE KEY' "$tmp/refresh.secret"
if grep -q fixture-user "$tmp/openshell.calls"; then echo 'app identity created the user provider' >&2; exit 1; fi
grep -Fxq 'OPENSHELL_AGENT_OPTION_GITHUB=app' "$tmp/launch.args"
APP_PROVIDER_EXISTS=1 APP_REFRESH_STATUS=$'PROVIDER KEY STRATEGY STATUS RECOVERY EXPIRES_AT\nfixture-app GITHUB_TOKEN github_app_installation refreshed - 2099-01-01 00:00:00' \
    FIXTURE_KEY_FILE= launch_identity --option github=app --reset-refresh
if grep -Eq 'provider refresh (delete|configure|rotate)' "$tmp/openshell.calls"; then
    echo 'Codex reset changed an existing App grant' >&2
    exit 1
fi
FIXTURE_KEY_FILE="$tmp/key.pem" launch_identity --option github=app --github-provider fixture-next
grep -q 'provider refresh rotate fixture-next --credential-key GITHUB_TOKEN' "$tmp/openshell.calls"
if grep -q 'provider refresh .*fixture-app' "$tmp/openshell.calls"; then
    echo 'new App provider touched the existing grant' >&2
    exit 1
fi
echo 'ok - options select providers, and secret refresh material stays off the command line'

# Pattern options and option placeholders render one provider per repository.
mkdir -p "$tmp/repo-agent/providers"
cat > "$tmp/repo-agent/agent.yaml" <<'YAML'
id: fixture
payload_version: 1
prompt_template: agent://prompt.md
profile_paths: [providers]
harness: {default: codex, supported: {codex: {}}}
runtime:
  options:
    repo: {pattern: "acme/[a-z.-]+", default: acme/main}
providers:
  - id: repo
    name: fixture-{{OPTION_REPO_SLUG}}
    profile: fixture-{{OPTION_REPO_SLUG}}
    credentials:
      - env: FIXTURE_TOKEN
        source: {kind: host_command, command: "echo token-for-$OPENSHELL_AGENT_OPTION_REPO"}
YAML
printf 'id: fixture-{{OPTION_REPO_SLUG}}\npath: "/repos/{{OPTION_REPO}}/**"\nmain_only: yes  # only-if OPTION_REPO=acme/main\n' > "$tmp/repo-agent/providers/repo.yaml"
printf '%s\n' '{{USER_PROMPT}}' > "$tmp/repo-agent/prompt.md"
launch_repo() {
    : > "$tmp/openshell.calls"
    PATH="$tmp/bin:$PATH" OPENSHELL_BIN="$tmp/bin/openshell" OPENSHELL_CALLS="$tmp/openshell.calls" \
        CODEX_AUTH_ACCOUNT_ID=fixture-account LAUNCH_ARGS="$tmp/launch.args" \
        bash "$SCRIPT_DIR/run.sh" --agent "$tmp/repo-agent" --gateway test --name fixture \
        --image "$image" --once "$@" 'task' > "$tmp/launch.log" 2>&1
}
launch_repo --option repo=acme/widgets.next
grep -q 'provider create --name fixture-acme-widgets-next --type fixture-acme-widgets-next' "$tmp/openshell.calls"
grep -Fxq 'path: "/repos/acme/widgets.next/**"' "$tmp/openshell.calls"
grep -Fxq 'token=token-for-acme/widgets.next' "$tmp/openshell.calls"
if grep -q 'main_only' "$tmp/openshell.calls"; then echo 'kept an only-if line for another repository' >&2; exit 1; fi
launch_repo
grep -Fxq 'main_only: yes  # only-if OPTION_REPO=acme/main' "$tmp/openshell.calls"
if launch_repo --option repo=acme/WIDGETS; then echo 'accepted a value outside the pattern' >&2; exit 1; fi
echo 'ok - option patterns and placeholders render one provider per repository'

# Manifest settings go on the sandbox, except keys the gateway sets globally:
# the gateway rejects those, so the launcher skips them and warns only when
# the global value differs. Without global settings, it sets every key.
mkdir -p "$tmp/settings-agent"
cat > "$tmp/settings-agent/agent.yaml" <<'YAML'
id: fixture
payload_version: 1
prompt_template: agent://prompt.md
harness: {default: codex, supported: {codex: {}}}
settings:
  - {key: matches_global, value: true}
  - {key: differs_global, value: auto}
  - {key: unset_global, value: enabled}
YAML
printf '%s\n' '{{USER_PROMPT}}' > "$tmp/settings-agent/prompt.md"
cat > "$tmp/bin/openshell" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$OPENSHELL_CALLS"
case "$*" in
    *'gateway info --output json') echo '{"compute_drivers":[{"name":"kubernetes"}]}' ;;
    *'settings get --global --json') [[ -n "${GLOBAL_SETTINGS_FILE:-}" ]] && cat "$GLOBAL_SETTINGS_FILE" ;;
    *'sandbox create'*) printf '%s\n' "$@" > "$LAUNCH_ARGS" ;;
    *) ;;
esac
SH
launch_settings() {
    : > "$tmp/openshell.calls"
    PATH="$tmp/bin:$PATH" OPENSHELL_BIN="$tmp/bin/openshell" OPENSHELL_CALLS="$tmp/openshell.calls" \
        CODEX_AUTH_ACCOUNT_ID=fixture-account LAUNCH_ARGS="$tmp/launch.args" \
        bash "$SCRIPT_DIR/run.sh" --agent "$tmp/settings-agent" --gateway test --name fixture \
        --image "$image" --once 'task' > "$tmp/launch.log" 2>&1
}
# The unrelated value is larger than any platform's limit on process arguments.
ruby -rjson -e 'puts JSON.generate({scope: "global", settings: {
    unrelated: "x" * (4 * 1024 * 1024),
    matches_global: "true", differs_global: "manual", unset_global: "<unset>"}})' > "$tmp/global-settings.json"
if ! GLOBAL_SETTINGS_FILE="$tmp/global-settings.json" launch_settings; then
    echo 'launch failed on a large global settings response' >&2
    cut -c1-300 "$tmp/launch.log" >&2
    exit 1
fi
if grep -Eq 'settings set fixture --key (matches|differs)_global' "$tmp/openshell.calls"; then
    echo 'set a sandbox value for a globally managed key' >&2
    exit 1
fi
grep -q 'settings set fixture --key unset_global --value enabled' "$tmp/openshell.calls"
if grep -q "'matches_global'" "$tmp/launch.log"; then echo 'warned about a matching global value' >&2; exit 1; fi
grep -Fq "sets 'differs_global' globally to 'manual', not 'auto'" "$tmp/launch.log"
GLOBAL_SETTINGS_FILE= launch_settings
for key in matches_global differs_global unset_global; do
    grep -q "settings set fixture --key $key " "$tmp/openshell.calls"
done
echo 'ok - settings managed globally are skipped, and a differing global value warns'
