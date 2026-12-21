# SPDX-License-Identifier: Apache-2.0

# Package-manager layers: pinned packages installed by the distro's own
# package manager (dpkg or rpm), with their maintainer scripts, so the
# package database lists them. One is built in a VM inside the Nix build
# (run-in-vm.nix), against the distro base plus its boot layers
# (`layers.boot.<distro>`), and must sit directly on them: an
# environment has at most one, right after its boot layers, because package
# databases don't stack across layers.
#
# In the VM, a oneshot unit (scripts/package-layer.sh) mounts an overlay whose
# lower directory is the booted root, chroots into it and installs the
# packages offline. Services don't start (policy-rc.d on Ubuntu; rpm
# scriptlets don't start them). The overlay's upper directory, the files the
# install wrote, is the layer. Deletions (overlay whiteouts) fail the build:
# the assembler can't express them.
#
# Below are the Docker and Fedora environments' layers with their pinned
# packages: each list is the packages plus the dependencies the stock distro
# base lacks. An environment has only one package-manager layer, so the SPIFFE
# feature's libraries are installed by the Fedora layer every Fedora
# environment uses, and pinned here with it.
{
  pkgs,
  pick,
  images,
  layers,
  assemble,
  qemu,
}:

let
  runInVm = import ./run-in-vm.nix { inherit pkgs qemu; };

  mkPackageLayer =
    {
      name,
      distro,
      packages,
    }:
    let
      builder = layers.mkLayer {
        # .github/actions/setup-nix/action.yml excludes tmachine-layer-package-builder- from Cachix.
        name = "package-builder-${name}";
        dirs = [ { path = "var/tmp/tmachine-packages"; } ];
        files = [
          {
            path = "usr/local/libexec/tmachine-package-layer.sh";
            src = "${./scripts/package-layer.sh}";
            mode = "0755";
          }
          {
            path = "usr/local/libexec/tmachine-check-no-deletions.py";
            src = "${./scripts/check-no-deletions.py}";
          }
        ]
        ++ map (p: {
          path = "var/tmp/tmachine-packages/${baseNameOf (toString p)}";
          src = "${p}";
        }) packages;
        symlinks = [
          # The second disk is the output, not an inputs disk.
          {
            path = "etc/systemd/system/tmachine-inputs.service";
            target = "/dev/null";
          }
        ];
        units = [
          (layers.unit {
            name = "tmachine-package-layer.service";
            wantedBy = [ "multi-user.target" ];
            text = ''
              [Unit]
              Description=Install the packages of a tmachine package-manager layer
              After=local-fs.target

              [Service]
              Type=oneshot
              ExecStart=/usr/local/libexec/tmachine-package-layer.sh
              StandardOutput=journal+console
              StandardError=journal+console
            '';
          })
        ];
      };
      disk = assemble.mkBootFiles {
        # .github/actions/setup-nix/action.yml excludes this prefix from Cachix.
        name = "tmachine-package-builder-${name}";
        image = images.${distro};
        layers = [
          layers.boot.${distro}
          builder
        ];
      };
    in
    runInVm {
      name = "tmachine-layer-packages-${name}.tar.zst";
      disk = "${disk}/rootfs.qcow2";
      outLabel = "PACKAGE_LAYER";
      failure = "installing the packages of ${name} failed; see the console output above";
      kernelBoot = disk;
      extraDevices = [
        "-nic"
        "none"
      ];
      timeout = 1200;
      collect = ''
        debugfs -R "dump /layer.tar layer.tar" out.ext4
        zstd -q -T0 -3 layer.tar -o "$out"
      '';
    };

  # Docker Engine for Ubuntu 24.04 from download.docker.com, plus pigz from
  # the noble release pocket, which docker-ce recommends. The cloud image ships
  # every other dependency.
  dockerArch = pick {
    aarch64 = "arm64";
    x86_64 = "amd64";
  };
  dockerDeb =
    name: hashes:
    pkgs.fetchurl {
      name = "${name}_${dockerArch}.deb";
      url = "https://download.docker.com/linux/ubuntu/dists/noble/pool/stable/${dockerArch}/${name}_${dockerArch}.deb";
      sha256 = pick hashes;
    };
  dockerDebs = [
    (dockerDeb "containerd.io_2.4.2-4~ubuntu.24.04~noble" {
      aarch64 = "dbe11a6f0fe1b5ecd761b4af824b7dd4e2011373c01724ef394dc252c04f500b";
      x86_64 = "15cc3d6c64422ed278f60cb3c9a5df760a3de38055affc335c6ee40c12411b75";
    })
    (dockerDeb "docker-buildx-plugin_0.39.1-1~ubuntu.24.04~noble" {
      aarch64 = "e9d8cb9bf7683a576c6ce4469799af65c78eec195bdc23ca3bc219cb3a83b35a";
      x86_64 = "a9ecd4ab59dbd52f395d07712a840bc7d145c5f8bec4880d5531e0443aeceba5";
    })
    (dockerDeb "docker-ce-cli_29.10.1-1~ubuntu.24.04~noble" {
      aarch64 = "3dc9544194b430269f5781fb760ec11f03d7e3eff84fc3c4ed3a4e09288e68e4";
      x86_64 = "0d5ea2fbce633569e771faa9af8c983721b7403a4096e3c7e9f98287de316574";
    })
    (dockerDeb "docker-ce-rootless-extras_29.10.1-1~ubuntu.24.04~noble" {
      aarch64 = "d9b6cbf6982a8782f856660955f3807f93af6111008df968b28039468c153196";
      x86_64 = "c8b0a629f2736c9503eb1ec5b1455b51988836056a07db9ca5e8ce1f9e90bdb1";
    })
    (dockerDeb "docker-ce_29.10.1-1~ubuntu.24.04~noble" {
      aarch64 = "3e8615647ba388b370b940ce7424044ed7f969ca8cc5f11888475fd5fd55ad41";
      x86_64 = "79d7738aaf80901e4f7670d6307aaf140602838190d95c401e3d81de2e2e3b49";
    })
    (dockerDeb "docker-compose-plugin_5.8.1-1~ubuntu.24.04~noble" {
      aarch64 = "e0c8b0f818e9060241810e3852486393ca906d02386d569956f1fa32ac92e30f";
      x86_64 = "9929835b00e60dadf2e8e7b843c2cd3fc3920cc3ea7148db4d1f15c9287eae10";
    })
    (pkgs.fetchurl (pick {
      aarch64 = {
        url = "http://ports.ubuntu.com/ubuntu-ports/pool/universe/p/pigz/pigz_2.8-1_arm64.deb";
        sha256 = "8d3bce5fd98ea04be1343dab5669c4a0b92422bf1b3c38cb4b0403b44bf66f5d";
      };
      x86_64 = {
        url = "http://archive.ubuntu.com/ubuntu/pool/universe/p/pigz/pigz_2.8-1_amd64.deb";
        sha256 = "9c90b8ada9e9c346b787aa7e827c1f70c4a8933ee322171689f2a0311e3f7b5e";
      };
    }))
  ];

  # Fedora 44 packages from its frozen release repository. Fedora moves a
  # release to archives.fedoraproject.org at end of life.
  fedoraArch = pick {
    aarch64 = "aarch64";
    x86_64 = "x86_64";
  };
  fedoraRpm =
    file: hashes:
    let
      name = if pkgs.lib.hasSuffix ".noarch" file then "${file}.rpm" else "${file}.${fedoraArch}.rpm";
      path = "linux/releases/44/Everything/${fedoraArch}/os/Packages/${builtins.substring 0 1 file}/${name}";
    in
    pkgs.fetchurl {
      inherit name;
      urls = [
        "https://dl.fedoraproject.org/pub/fedora/${path}"
        "https://archives.fedoraproject.org/pub/archive/fedora/${path}"
      ];
      sha256 = if builtins.isString hashes then hashes else pick hashes;
    };
  # git-core has the git command the tests run; git adds Perl tools they
  # don't use.
  fedoraGitRpms = [
    (fedoraRpm "git-core-2.53.0-1.fc44" {
      aarch64 = "0561eead0d6f3a0edff319347a3381237fa2b6d8591dfbe4cb368749e010236a";
      x86_64 = "b526494b519d4a123c7a2a860070f17dc7d9005c657596990e03ec29547e7e01";
    })
  ];
  fedoraSpiffeRpms = [
    (fedoraRpm "abseil-cpp-20260107.1-1.fc44" {
      aarch64 = "69599e2779062a0ce333bdb13ccf0d791ae2fb7aaa6233713d4af349b6cb1023";
      x86_64 = "3d4abe07c1e90aea7d20d09be96ba5d056bc81c5a80863e52fdcd7ee747e2c34";
    })
    (fedoraRpm "grpc-data-1.48.4-57.fc44.noarch" "74f8b01f2abf6271ce2d57866da390eea8c9573be715ac6edcd475c3e01d6803")
    (fedoraRpm "libicu-77.1-2.fc44" {
      aarch64 = "9e33a40e9440dd366b5fa588d1c95556c774ae635ee0a556ed8cc92c091de239";
      x86_64 = "ee35c5413aa8300ad9df56626c4c812efdf88736ec9d830f443fbefadb18d2c4";
    })
    (fedoraRpm "python3-cffi-2.0.0-3.fc44" {
      aarch64 = "eee2e08d564c65d6608fcdd49b97e0ca4e48752c77ba58b51e2130ee4dd82481";
      x86_64 = "a4136efc056cfdb435f6dcde65328bc38afa02e5a54cb5f41400ee29a46cb031";
    })
    (fedoraRpm "python3-cryptography-46.0.6-1.fc44" {
      aarch64 = "8501e3ce81a5e8c4d0bb50bd01e002f115fac66e8cf427e297b4c33448137f99";
      x86_64 = "f294ae01fd2fe11acc8103a6ebcb146b37986e93dcbbcab27e49afc18c5b7b29";
    })
    (fedoraRpm "python3-grpcio-1.48.4-57.fc44" {
      aarch64 = "3afed25145b97e27adc96d540c39c462dcf723f7e706bb1e0bdc8a34b72f560d";
      x86_64 = "afa7f44486b12d6fd5f2fb174c6b403791a5cdf24bbab0ef29eb25ae9f3df79d";
    })
    (fedoraRpm "python3-pycparser-2.22-8.fc44.noarch" "797e4b985fa497c7e50467f38c150e9e5ea2a13371731c433bc83ce54f553e86")
    (fedoraRpm "re2-20251105-4.fc44" {
      aarch64 = "4e9f8f63cf9e1023ca1d872f7ead5fdc4bc40ea7c5f980a9c353b6bfc3cfe5ba";
      x86_64 = "553686b1dc8c21c6adddd200e28b5ba5f421f32257ff461c9feb1e5fc223950b";
    })
  ];

in
{
  inherit mkPackageLayer;
  # Ubuntu with Docker's pinned packages.
  ubuntuDocker = mkPackageLayer {
    name = "ubuntu-docker";
    distro = "ubuntu";
    packages = dockerDebs;
  };
  # Fedora with git (the tests run it) and the SPIFFE feature's libraries.
  fedora = mkPackageLayer {
    name = "fedora";
    distro = "fedora";
    packages = fedoraGitRpms ++ fedoraSpiffeRpms;
  };
}
