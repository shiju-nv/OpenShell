# SPDX-License-Identifier: Apache-2.0

# An OTLP collector for the gateway and the agent trace relay, for the
# otlp-relay suite. Its endpoint names Podman's host alias, so it runs on
# Podman only.
{ tmachineLib, ... }:
{
  name = "otlp";
  podman = {
    container = {
      name = "openshell-otlp-collector";
      image = tmachineLib.image {
        name = "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector";
        tag = "0.166.0";
        digest = "sha256:5dfb40297a8da893e4e9b6b98d3ddbdd9082f73611170d6381e355e08b235334";
        hash = {
          aarch64 = "sha256-AoS5RRFoUdwI2f4y5c1M6qcFBzrbx2c7edeaIobbm1k=";
          x86_64 = "sha256-glZA3nfwajR7MmoAqkKTPV+K50BNIdYNHPir7j2kKBg=";
        };
      };
      ports = [
        "4317:4317"
        "127.0.0.1:13133:13133"
      ];
      volumes = [ "/var/lib/openshell-test/otlp:/otlp" ];
      args = [
        "--config"
        "/otlp/config.yaml"
      ];
      # The health_check extension reports ready once the pipelines run.
      ready = "curl -fsS -o /dev/null --retry 60 --retry-delay 1 --retry-all-errors http://127.0.0.1:13133/";
    };
    dirs = [
      (
        {
          path = "var/lib/openshell-test/otlp";
          mode = "0777";
          uid = 1000;
          gid = 1000;
        }
        // tmachineLib.containerFile
      )
    ];
    files = [
      (
        {
          path = "var/lib/openshell-test/otlp/config.yaml";
          content = builtins.readFile ./collector.yaml;
          uid = 1000;
          gid = 1000;
        }
        // tmachineLib.containerFile
      )
      (tmachineLib.gatewayOverrideFile "otlp" (builtins.readFile ./gateway.toml))
      (tmachineLib.testEnvFile "otlp" {
        OPENSHELL_TEST_OTLP_LOG = "/var/lib/openshell-test/otlp/traces.jsonl";
        OPENSHELL_TEST_OTLP_ENDPOINT = "http://host.containers.internal:4317";
      })
    ];
  };
}
