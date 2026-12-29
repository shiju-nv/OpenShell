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
  };
in
lib.mapAttrs (
  name: image:
  assert builtins.match "[a-z0-9]+(-[a-z0-9]+)*" name != null;
  image
  // {
    key = lib.replaceStrings [ "-" ] [ "_" ] name;
    local = "openshell/${name}:dev";
    remote = "ghcr.io/ai-openshell/openshell/${name}";
    archive = "images/openshell-${name}-dev.tar";
  }
) images
