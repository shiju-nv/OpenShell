# SPDX-License-Identifier: Apache-2.0

{
  lib,
  quoteWord,
  unit,
  mkLayer,
  runtimeFact,
  testEnvFile,
}:
{
  # Docker has no Quadlet: load the image and start the container once.
  dockerFixture =
    {
      container,
      archive,
      rootless,
    }:
    {
      units = [
        (unit {
          name = "tmachine-${container.name}.service";
          requiredBy = [ "tmachine-ready.target" ];
          text = ''
            [Unit]
            Description=OpenShell test ${container.name} fixture
            Requires=tmachine-inputs.service docker.service
            After=tmachine-inputs.service docker.service
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            TimeoutStartSec=300
            ExecStart=docker load -i /mnt/tmachine-inputs/${archive}
            # The container persists from an earlier boot (the install step
            # boots once before the test session).
            ExecStart=-docker rm --force --volumes ${container.name}
            ExecStart=docker run --detach --name ${container.name} ${
              lib.concatStringsSep " " (
                map (p: "--publish ${quoteWord p}") (container.ports or [ ])
                ++ lib.mapAttrsToList (k: v: "--env ${quoteWord "${k}=${v}"}") (container.env or { })
                ++ map (v: "--volume ${quoteWord v}") (container.volumes or [ ])
                ++ [ container.image.ref ]
                ++ map quoteWord (container.args or [ ])
              )
            }
            ExecStart=${container.ready}
          '';
        })
      ];
    };

  # Docker's configuration for tests. Its packages come from
  # packages.nix (ubuntuDocker), whose scripts create the docker group and enable
  # containerd, docker.socket and docker.service.
  baseDocker = mkLayer {
    name = "base-docker";
    files = [
      {
        path = "usr/lib/sysusers.d/tmachine-docker.conf";
        content = "m tmachine docker\n";
      }
      {
        # docker.service is Type=notify and Requires=docker.socket, so
        # ordering tmachine-ready.target after it is sufficient.
        path = "etc/systemd/system/tmachine-ready.target.d/docker.conf";
        content = "[Unit]\nRequires=docker.service\nAfter=docker.service\n";
      }
      (runtimeFact {
        name = "docker";
        rootless = false;
        socket = "/var/run/docker.sock";
      })
      (testEnvFile "container-engine" {
        OPENSHELL_TEST_CONTAINER_ENGINE = "docker";
      })
    ];
  };
}
