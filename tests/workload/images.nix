# SPDX-License-Identifier: Apache-2.0

{ lib }:
let
  # Docker contexts are relative to the checkout root.
  images = {
    e2e-python = {
      context = "tests/workload";
      override = "OPENSHELL_TEST_PYTHON_IMAGE";
      buildArgs.PYTHON_VERSION = lib.trim (builtins.readFile ../../.python-version);
    };
    e2e-mcp-conformance = {
      context = "tests/suites/features/mcp-conformance/image";
      override = "OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE";
    };
    e2e-litellm = {
      context = "tests/suites/features/workloads/litellm";
      override = "OPENSHELL_TEST_LITELLM_IMAGE";
    };
    e2e-make = {
      context = "tests/suites/features/workloads/make";
      override = "OPENSHELL_TEST_MAKE_IMAGE";
    };
  };
in
lib.mapAttrs (
  name: image:
  assert builtins.match "e2e-[a-z0-9]+(-[a-z0-9]+)*" name != null;
  image
  // {
    key = lib.replaceStrings [ "-" ] [ "_" ] name;
    local = "openshell/${name}:dev";
    remotePrefix = "ghcr.io/ai-openshell/openshell/e2e-workloads:${lib.removePrefix "e2e-" name}";
    archive = "images/openshell-${name}-dev.tar";
  }
) images
