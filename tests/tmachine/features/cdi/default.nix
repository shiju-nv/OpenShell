# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Hardware-free CDI fixtures, for the cdi suite: one CDI device per scenario in
# scenarios.nix, the host files they reference, and the scenarios'
# expectations as scenarios.json.
{ pkgs, tmachineLib, ... }:
let
  lib = pkgs.lib;
  fixtureRoot = "/var/lib/openshell-test-inputs/cdi";
  scenarioDir = "/usr/local/share/openshell-test-inputs/cdi/scenarios";
  deviceKind = "tmachine.example/cdi-scenario";
  echoSocket = "${scenarioDir}/socket/echo.sock";
  cdi = import ./scenarios.nix { inherit scenarioDir; };

  fixtures = cdi.commonFixtures ++ lib.concatMap (s: s.fixtures or [ ]) cdi.scenarios;
  fixtureEntry = fx: {
    path = lib.removePrefix "/" "${scenarioDir}/${fx.path}";
    mode = fx.mode;
  };
  fixtureDirs = map (
    fx:
    fixtureEntry fx
    # The echo socket's directory keeps the label containers may connect
    # through; the layer's tmpfiles.d relabel rules skip labelled paths.
    // lib.optionalAttrs (fx.path == "socket") {
      xattrs."security.selinux" = "system_u:object_r:container_file_t:s0";
    }
  ) (lib.filter (fx: fx.type == "dir") fixtures);
  fixtureFiles = map (fx: fixtureEntry fx // { inherit (fx) content; }) (
    lib.filter (fx: fx.type == "file") fixtures
  );

  spec = (pkgs.formats.yaml { }).generate "openshell-tmachine-scenarios.yaml" {
    cdiVersion = "0.8.0";
    kind = deviceKind;
    containerEdits = cdi.specEdits;
    devices = map (s: {
      inherit (s) name;
      containerEdits = s.edits;
    }) cdi.scenarios;
  };

  scenariosJson = builtins.toJSON {
    kind = deviceKind;
    common_checks = cdi.commonChecks;
    scenarios = lib.listToAttrs (map (s: lib.nameValuePair s.name s.expect) cdi.scenarios);
  };

  local = {
    driverSettings.allow_driver_config = true;
    dirs = fixtureDirs;
    files = fixtureFiles ++ [
      {
        path = "etc/cdi/openshell-tmachine-scenarios.yaml";
        src = "${spec}";
      }
      {
        path = lib.removePrefix "/" "${fixtureRoot}/scenarios.json";
        content = scenariosJson + "\n";
      }
      {
        # The host node the device-node scenario passes through.
        path = "etc/tmpfiles.d/tmachine-cdi.conf";
        content = "c /dev/tmachine-cdi-null 0666 root root - 1:3\n";
      }
      (tmachineLib.testEnvFile "cdi" {
        OPENSHELL_TEST_CDI_SCENARIOS = "${fixtureRoot}/scenarios.json";
      })
    ];
    units = [
      (tmachineLib.unit {
        name = "openshell-cdi-device.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = builtins.readFile ./openshell-cdi-device.service;
      })
      (tmachineLib.unit {
        name = "openshell-cdi-echo.service";
        wantedBy = [ "multi-user.target" ];
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=OpenShell tmachine CDI echo socket fixture

          [Service]
          # The listener runs as container_t so containers may connect. A
          # .socket unit can't do that: SELinux policy doesn't let systemd
          # create a container_t socket.
          SELinuxContext=system_u:system_r:container_t:s0
          ExecStartPre=/bin/rm -f ${echoSocket}
          ExecStart=/usr/bin/systemd-socket-activate --inetd --listen=${echoSocket} --accept /bin/cat
          # Active only once the socket exists, and open to every user
          # (systemd-socket-activate ignores UMask=).
          ExecStartPost=/bin/sh -c 'until [ -S ${echoSocket} ]; do sleep 0.1; done; chmod 0666 ${echoSocket}'
          Restart=always
        '';
      })
    ];
  };
in
{
  name = "cdi";
  docker = local;
  podman = local;
}
