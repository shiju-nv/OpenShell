#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Run one phase of the continuity suite (tests/suites/continuity) against an
# already configured e2e gateway, for host lanes that restart their own
# gateway between the phases. The caller sets CONTINUITY_RUN_ID to the same
# value for both phases.

# Run every scenario's `seed` or `verify` test with nextest.
e2e_run_continuity_phase() (
  local phase=$1
  local root
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

  e2e_require_openshell_bin || return
  if [ -z "${CONTINUITY_RUN_ID:-}" ]; then
    echo "ERROR: CONTINUITY_RUN_ID must be set for both continuity phases" >&2
    return 2
  fi

  echo "==> Running continuity ${phase} tests (run ${CONTINUITY_RUN_ID})"
  cargo-nextest nextest run --locked \
    --manifest-path "${root}/tests/suites/continuity/Cargo.toml" \
    --config-file "${root}/tests/runner/src/program-nextest.toml" \
    --profile openshell --no-tests fail \
    -E "test(/::${phase}\$/)"
)
