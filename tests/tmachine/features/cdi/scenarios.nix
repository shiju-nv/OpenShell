# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# CDI scenarios for the cdi feature suite, built into the feature-cdi layer by
# features/cdi/default.nix. Each scenario is one device of the `deviceKind` kind,
# selected as `<deviceKind>=<name>`. A scenario declares the host fixtures it
# needs and the CDI edits that reference them; features/cdi/default.nix creates the
# fixtures and renders the spec.
#
# Fixture `path` is relative to `scenarioDir`. Types:
#   dir     directory
#   file    regular file with `content`
# All accept `mode`; files and directories are owned by root.
#
# `expect` records the behavior the CDI feature tests assert for the scenario,
# and is published as scenarios.json for them. It states what the sandbox does
# today; a change that alters that behavior updates the values here. They
# characterize the behavior; they are not a specification.
# Every scenario creates a sandbox that starts, and `checks` lists what the
# workload must observe, where a check is one of
#     {type: exists, path, expect}    whether the path exists (true)
#     {type: contents, path, expect}  the file's contents
#     {type: filetype, path, expect}  `file`, `directory`, `character-device`,
#                                     `block-device`, `socket` or `fifo`
#     {type: read, path, expect}      `ok` or `denied`
#     {type: write, path, expect}     `ok` or `denied`; the file must exist,
#                                     is opened for append and nothing is
#                                     written
#     {type: echo-socket, path, expect}
#                                     `ok` when connecting to the unix socket
#                                     returns what was sent, else `denied`;
#                                     needs perl in the workload image
#     {type: env, name, expect}       value, null when unset
#     {type: non-root, expect}        whether the workload is not uid 0 (true)
#     {type: in-group-of, path, expect}
#                                     whether the workload's groups include
#                                     the group that owns path (true)
# `non-root` and `in-group-of` describe the workload process, not a file's
# owner.
#
# specEdits are applied by every scenario, and commonChecks are checked in
# every scenario, to show that spec and device edits merge. The spec marker is
# mounted under /usr/share, which the sandbox already allows reading, so those
# checks do not depend on grants derived from the CDI spec. The device-node
# scenario uses /dev/tmachine-cdi-null, which features/cdi/default.nix creates with
# tmpfiles.d, and the unix-socket scenario's echo socket is served by
# features/cdi/default.nix's echo service.
{ scenarioDir }:
let
  file = path: content: mode: {
    inherit path content mode;
    type = "file";
  };
  readOnly = source: containerPath: {
    hostPath = "${scenarioDir}/${source}";
    inherit containerPath;
    options = [
      "bind"
      "ro"
    ];
  };
  check = type: path: expect: { inherit type path expect; };
  contents = check "contents";
  readAccess = check "read";
  writeAccess = check "write";
in
{
  specEdits = {
    env = [
      "TMACHINE_CDI_SCENARIO_SPEC=fixture"
    ];
    mounts = [
      (readOnly "spec-marker" "/usr/share/tmachine-cdi/common/spec-marker")
    ];
  };
  commonChecks = [
    {
      type = "env";
      name = "TMACHINE_CDI_SCENARIO_SPEC";
      expect = "fixture";
    }
    (contents "/usr/share/tmachine-cdi/common/spec-marker" "tmachine-cdi-spec-marker")
    (writeAccess "/usr/share/tmachine-cdi/common/spec-marker" "denied")
  ];
  commonFixtures = [
    (file "spec-marker" "tmachine-cdi-spec-marker\n" "0644")
  ];
  scenarios = [
    # The mount point is under a directory the sandbox baseline already
    # makes read-only, so nothing needs to be derived for the mount to be
    # readable.
    {
      name = "mount-under-read-only-baseline";
      fixtures = [
        (file "baseline-read-only-file" "tmachine-cdi-baseline-read-only-file\n" "0644")
      ];
      edits = {
        mounts = [
          (readOnly "baseline-read-only-file" "/usr/share/tmachine-cdi/baseline-read-only-file")
        ];
      };
      expect = {
        checks = [
          (contents "/usr/share/tmachine-cdi/baseline-read-only-file" "tmachine-cdi-baseline-read-only-file")
          (writeAccess "/usr/share/tmachine-cdi/baseline-read-only-file" "denied")
        ];
      };
    }
    {
      name = "read-only-file";
      fixtures = [
        (file "read-only-file" "tmachine-cdi-read-only-file\n" "0644")
      ];
      edits = {
        mounts = [
          (readOnly "read-only-file" "/tmachine-cdi/read-only/file")
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/read-only/file";
            expect = "file";
          }
          (readAccess "/tmachine-cdi/read-only/file" "denied")
          (writeAccess "/tmachine-cdi/read-only/file" "denied")
        ];
      };
    }
    {
      name = "read-only-directory";
      fixtures = [
        {
          path = "read-only-directory";
          type = "dir";
          mode = "0755";
        }
        (file "read-only-directory/marker" "tmachine-cdi-read-only-directory/marker\n" "0644")
      ];
      edits = {
        mounts = [
          (readOnly "read-only-directory" "/tmachine-cdi/read-only/directory")
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/read-only/directory";
            expect = "directory";
          }
          (readAccess "/tmachine-cdi/read-only/directory/marker" "denied")
          (writeAccess "/tmachine-cdi/read-only/directory/marker" "denied")
        ];
      };
    }
    # Both library cases bind the same file; they differ in whether its
    # parent directory is narrow or the container root.
    {
      name = "library-parent";
      fixtures = [
        (file "libfixture.so.1" "tmachine-cdi-libfixture.so.1\n" "0644")
      ];
      edits = {
        mounts = [
          (readOnly "libfixture.so.1" "/tmachine-cdi/library/libfixture.so.1")
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/library/libfixture.so.1";
            expect = "file";
          }
          (readAccess "/tmachine-cdi/library/libfixture.so.1" "denied")
          (writeAccess "/tmachine-cdi/library/libfixture.so.1" "denied")
        ];
      };
    }
    {
      name = "broad-library-parent";
      edits = {
        mounts = [
          (readOnly "libfixture.so.1" "/libtmachinefixture.so.1")
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/libtmachinefixture.so.1";
            expect = "file";
          }
          (readAccess "/libtmachinefixture.so.1" "denied")
          (writeAccess "/libtmachinefixture.so.1" "denied")
        ];
      };
    }
    {
      name = "writable-file";
      fixtures = [
        (file "writable-file" "tmachine-cdi-original\n" "0666")
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/writable-file";
            containerPath = "/tmachine-cdi/writable/file";
            options = [
              "bind"
              "rw"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/writable/file";
            expect = "file";
          }
          (readAccess "/tmachine-cdi/writable/file" "denied")
          (writeAccess "/tmachine-cdi/writable/file" "denied")
        ];
      };
    }
    {
      name = "writable-directory";
      fixtures = [
        {
          path = "writable-directory";
          type = "dir";
          mode = "0777";
        }
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/writable-directory";
            containerPath = "/tmachine-cdi/writable/directory";
            options = [
              "bind"
              "rw"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/writable/directory";
            expect = "directory";
          }
        ];
      };
    }
    {
      name = "omitted-access-file";
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/writable-file";
            containerPath = "/tmachine-cdi/writable/omitted-access";
            options = [
              "bind"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/writable/omitted-access";
            expect = "file";
          }
          (readAccess "/tmachine-cdi/writable/omitted-access" "denied")
          (writeAccess "/tmachine-cdi/writable/omitted-access" "denied")
        ];
      };
    }
    {
      name = "device-node";
      edits = {
        # The host node is at the same path, created by features/cdi/default.nix.
        deviceNodes = [
          {
            path = "/dev/tmachine-cdi-null";
            permissions = "rw";
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/dev/tmachine-cdi-null";
            expect = "character-device";
          }
          {
            type = "non-root";
          }
          (writeAccess "/dev/tmachine-cdi-null" "denied")
        ];
      };
    }
    # The echo socket is served by features/cdi/default.nix's echo service. Its
    # sibling file checks that only the socket path is exposed.
    {
      name = "unix-socket";
      fixtures = [
        {
          path = "socket";
          type = "dir";
          mode = "0755";
        }
        (file "socket/sibling" "tmachine-cdi-socket/sibling\n" "0644")
      ];
      edits = {
        mounts = [
          {
            hostPath = "${scenarioDir}/socket/echo.sock";
            containerPath = "/tmachine-cdi/socket/echo.sock";
            options = [
              "bind"
            ];
          }
        ];
      };
      expect = {
        checks = [
          {
            type = "filetype";
            path = "/tmachine-cdi/socket/echo.sock";
            expect = "socket";
          }
          # Only the socket is mounted, so its sibling in the host directory is
          # not visible.
          {
            type = "exists";
            path = "/tmachine-cdi/socket/sibling";
            expect = false;
          }
          {
            type = "echo-socket";
            path = "/tmachine-cdi/socket/echo.sock";
            expect = "ok";
          }
        ];
      };
    }
  ];
}
