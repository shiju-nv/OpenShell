# SPDX-License-Identifier: Apache-2.0

{
  lib,
  quoteWord,
  mkLayer,
  unit,
  homeDirs,
  runtimeFact,
  testEnvFile,
}:
let
  # A container fixture on a Podman base, as Podman Quadlet units: an `.image`
  # unit loads the image from the inputs disk and a `.container` unit runs it.
  # `ready` is a host command that succeeds once the fixture is usable; it runs
  # as ExecStartPost, so the unit is active only then. tmachine-ready.target
  # waits for the unit (for rootless, through a system unit that starts the
  # user unit, since system units can't depend on user units).
  podmanFixture =
    {
      rootless,
      archive,
      container,
    }:
    let
      inherit (container) name ready;
      # Quadlet drops empty words. systemd expands ${VAR} to exactly one
      # argument, even when the value is empty.
      execWord = arg: if arg == "" then "\${TMACHINE_EMPTY_ARG}" else quoteWord arg;
      options = lib.concatStrings (
        map (p: "PublishPort=${p}\n") (container.ports or [ ])
        ++ lib.mapAttrsToList (k: v: "Environment=${quoteWord "${k}=${v}"}\n") (container.env or { })
        ++ map (v: "Volume=${v}\n") (container.volumes or [ ])
        ++
          lib.optional ((container.args or [ ]) != [ ])
            "Exec=${lib.concatMapStringsSep " " execWord container.args}\n"
      );
      dir = if rootless then "home/tmachine/.config/containers/systemd" else "etc/containers/systemd";
      owner = lib.optionalAttrs rootless {
        uid = 1000;
        gid = 1000;
      };
      # The rootful image unit can wait for the inputs mount directly; the
      # rootless user manager is ordered after it instead (see below).
      inputsDeps = lib.optionalString (!rootless) ''
        Requires=tmachine-inputs.service
        After=tmachine-inputs.service
      '';
    in
    {
      dirs = lib.optionals rootless (homeDirs "home/tmachine/.config/containers/systemd");
      files = [
        (
          {
            path = "${dir}/${name}.image";
            content = ''
              [Unit]
              Description=Load the ${name} fixture image
              ${inputsDeps}
              [Image]
              Image=docker-archive:/mnt/tmachine-inputs/${archive}
              ImageTag=${container.image.ref}
            '';
          }
          // owner
        )
        (
          {
            path = "${dir}/${name}.container";
            content = ''
              [Unit]
              Description=OpenShell test ${name} fixture

              [Container]
              ContainerName=${name}
              Image=${name}.image
              ${options}
              [Service]
              ${lib.optionalString (builtins.elem "" (container.args or [ ])) "Environment=TMACHINE_EMPTY_ARG="}
              ExecStartPost=${ready}
              TimeoutStartSec=300

              [Install]
              WantedBy=${if rootless then "default.target" else "multi-user.target"}
            '';
          }
          // owner
        )
      ]
      ++ (
        if rootless then
          [
            {
              path = "etc/systemd/system/user@1000.service.d/tmachine-inputs.conf";
              content = "[Unit]\nWants=tmachine-inputs.service\nAfter=tmachine-inputs.service\n";
            }
          ]
        else
          [
            {
              path = "etc/systemd/system/tmachine-ready.target.d/${name}.conf";
              content = "[Unit]\nRequires=${name}.service\nAfter=${name}.service\n";
            }
          ]
      );
      units = lib.optional rootless (unit {
        name = "tmachine-ready-${name}.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=Wait for the rootless ${name} fixture
          Requires=user@1000.service
          After=user@1000.service
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=systemctl --user --machine=tmachine@ start ${name}.service
        '';
      });
    };

  basePodmanRootful = mkLayer {
    name = "base-podman-rootful";
    files = [
      {
        path = "etc/subuid";
        content = "tmachine:524288:65536\ncontainers:1000000:65536\n";
      }
      {
        path = "etc/subgid";
        content = "tmachine:524288:65536\ncontainers:1000000:65536\n";
      }
      {
        # An active podman.socket means /run/podman/podman.sock is bound.
        path = "etc/systemd/system/tmachine-ready.target.d/podman.conf";
        content = "[Unit]\nRequires=podman.socket\nAfter=podman.socket\n";
      }
      (runtimeFact {
        name = "podman";
        rootless = false;
        socket = "/run/podman/podman.sock";
      })
      (testEnvFile "container-engine" {
        OPENSHELL_TEST_CONTAINER_ENGINE = "sudo -n podman";
      })
    ];
    units = [
      (unit {
        name = "podman.socket";
        source = "/usr/lib/systemd/system/podman.socket";
        wantedBy = [ "sockets.target" ];
      })
    ];
  };

  basePodmanRootless = mkLayer {
    name = "base-podman-rootless";
    dirs = homeDirs "home/tmachine/.config/systemd/user/sockets.target.wants";
    files = [
      {
        path = "var/lib/systemd/linger/tmachine";
        content = "";
      }
      {
        # The user manager reports started only once it reaches
        # default.target, which pulls in sockets.target and podman.socket.
        path = "etc/systemd/system/tmachine-ready.target.d/podman-rootless.conf";
        content = "[Unit]\nRequires=user@1000.service\nAfter=user@1000.service\n";
      }
      (runtimeFact {
        name = "podman";
        rootless = true;
        socket = "/run/user/1000/podman/podman.sock";
      })
      (testEnvFile "container-engine" {
        OPENSHELL_TEST_CONTAINER_ENGINE = "podman";
      })
    ];
    symlinks = [
      {
        path = "home/tmachine/.config/systemd/user/sockets.target.wants/podman.socket";
        target = "/usr/lib/systemd/user/podman.socket";
        uid = 1000;
        gid = 1000;
      }
    ];
  };
in
{
  inherit podmanFixture basePodmanRootful basePodmanRootless;
}
