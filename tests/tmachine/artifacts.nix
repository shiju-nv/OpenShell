# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  rustToolchain,
  toolchains,
}:

let
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  gnuToolchain = toolchains.${if isAarch64 then "aarch64-gnu" else "x86_64-gnu"};
  muslToolchain = toolchains.${if isAarch64 then "aarch64-musl" else "x86_64-musl"};
  dockerArch = if isAarch64 then "arm64" else "amd64";
  workloads = import ../workload/images.nix { inherit (pkgs) lib; };
  imagesByName = builtins.attrValues workloads;
  forEachImage = command: pkgs.lib.concatMapStringsSep "\n" command imagesByName;
  # The store path identifies the entire checked-in Docker context, independent
  # of checkout location and host platform. Arguments can come from outside it.
  inputTag =
    image:
    "inputs-"
    + builtins.hashString "sha256" (
      builtins.toJSON {
        context = builtins.path { path = ../../. + "/${image.context}"; };
        args = image.buildArgs or { };
      }
    );
  toolchainEnv = pkgs.lib.foldl' (env: toolchain: env // toolchain.env) { } (
    builtins.attrValues toolchains
  );
in
rec {
  binaries = pkgs.writeShellApplication {
    name = "build-artifacts-binaries";
    runtimeInputs = [
      pkgs.binutils-unwrapped
      pkgs.coreutils
      pkgs.file
      pkgs.gawk
      pkgs.git
      pkgs.gnugrep
      pkgs.gnused
      rustToolchain
    ];
    runtimeEnv = toolchainEnv;
    text = ''
      root=$(git rev-parse --show-toplevel)
      cd "$root"

      # z3-sys links libstdc++ dynamically unless CXXSTDLIB says otherwise, and
      # the musl binaries must be fully static. CXXSTDLIB applies to every
      # target, so set it only for the musl build: Darwin has no libstdc++.
      CXXSTDLIB=static:-bundle=stdc++ cargo build --target ${muslToolchain.target} \
        -p openshell-cli \
        -p openshell-sandbox \
        -p openshell-prover-cli

      # Fail as the release does if a musl binary is not fully static.
      tasks/scripts/verify-static-binary.sh \
        target/${muslToolchain.target}/debug/openshell \
        target/${muslToolchain.target}/debug/openshell-sandbox \
        target/${muslToolchain.target}/debug/openshell-prover

      cargo build --target ${gnuToolchain.target} \
        -p openshell-gateway \
        -p openshell-supervisor \
        -p openshell-driver-kubernetes

      cargo build --locked --target ${gnuToolchain.target} \
        --target-dir "$root/crates/openshell-service-router-envoy/target" \
        --manifest-path crates/openshell-service-router-envoy/Cargo.toml --lib

      install -D -m 0755 \
        crates/openshell-service-router-envoy/target/${gnuToolchain.target}/debug/libopenshell_service_router_envoy.so \
        artifacts/binaries/${gnuToolchain.target}/libopenshell_service_router_envoy.so

      install -D -m 0755 \
        target/${muslToolchain.target}/debug/openshell \
        artifacts/binaries/${muslToolchain.target}/openshell

      install -D -m 0755 \
        target/${muslToolchain.target}/debug/openshell-sandbox \
        artifacts/binaries/${muslToolchain.target}/openshell-sandbox

      install -D -m 0755 \
        target/${gnuToolchain.target}/debug/openshell-gateway \
        artifacts/binaries/${gnuToolchain.target}/openshell-gateway

      install -D -m 0755 \
        target/${gnuToolchain.target}/debug/openshell-supervisor \
        artifacts/binaries/${gnuToolchain.target}/openshell-supervisor

      # For the k3s-external-driver installer.
      install -D -m 0755 \
        target/${gnuToolchain.target}/debug/openshell-driver-kubernetes \
        artifacts/binaries/${gnuToolchain.target}/openshell-driver-kubernetes

      install -D -m 0755 \
        target/${muslToolchain.target}/debug/openshell-prover \
        artifacts/binaries/${muslToolchain.target}/openshell-prover
    '';
  };

  testArchives = pkgs.writeShellApplication {
    name = "build-artifacts-test-archives";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.git
      rustToolchain
    ];
    runtimeEnv = toolchainEnv;
    text = ''
      root=$(git rev-parse --show-toplevel)
      cd "$root"
      cargo build --locked --target ${muslToolchain.target} \
        --target-dir "$root/target" \
        --manifest-path examples/supervisor-middleware-content-guard/Cargo.toml
      install -D -m 0755 \
        target/${muslToolchain.target}/debug/supervisor-middleware-content-guard \
        artifacts/test-fixtures/${muslToolchain.target}/supervisor-middleware-content-guard
    '';
  };

  workloadImages = pkgs.writeShellApplication {
    name = "workload-images";
    runtimeInputs = [
      pkgs.bash
      pkgs.coreutils
      pkgs.git
      pkgs.jq
    ];
    text = ''
      cd "$(git rev-parse --show-toplevel)"
      case "$1" in
        build|archive)
          ${forEachImage (
            image:
            let
              args = pkgs.lib.mapAttrsToList (k: v: "--build-arg=${k}=${v}") (image.buildArgs or { });
            in
            ''
              published=${image.remotePrefix}-${inputTag image}
              if [[ "$1" == archive && "''${GITHUB_ACTIONS:-}" == true ]] &&
                 docker pull --platform linux/${dockerArch} "$published"; then
                docker tag "$published" ${image.local}
              else
                docker build --platform linux/${dockerArch} --tag ${image.local} \
                  ${pkgs.lib.escapeShellArgs (args ++ [ image.context ])}
              fi
            ''
          )}
          if [[ "$1" == archive ]]; then
            mkdir -p artifacts/images
            ${forEachImage (image: "docker save --output artifacts/${image.archive} ${image.local}")}
          fi
          ;;
        push)
          ${forEachImage (image: ''
            docker tag ${image.local} "${image.remotePrefix}-$2-${dockerArch}"
            docker push "${image.remotePrefix}-$2-${dockerArch}"
          '')}
          ;;
        merge)
          bash ${../workload/merge.sh} "$2" ${
            pkgs.lib.concatMapStringsSep " " (image: "${image.remotePrefix}-${inputTag image}") imagesByName
          }
          ;;
        runner)
          # Extract the Linux host runner and Node from the sandbox client image.
          image=''${2:?usage: workload-images runner IMAGE DIRECTORY}
          runner=''${3:?usage: workload-images runner IMAGE DIRECTORY}
          mkdir "$runner"
          container=$(docker create "$image")
          trap 'docker rm "$container" >/dev/null' EXIT
          mkdir "$runner/bin"
          docker cp "$container:/usr/local/bin/node" "$runner/bin/node"
          docker cp "$container:/opt/mcp-conformance" "$runner/conformance"
          docker cp "$container:/opt/openshell" "$runner/openshell"
          ;;
        *) exit 2 ;;
      esac
    '';
  };

  testImages = pkgs.writeShellApplication {
    name = "build-artifacts-test-images";
    runtimeInputs = [
      workloadImages
      pkgs.coreutils
      pkgs.docker-client
      pkgs.git
      pkgs.gnutar
      pkgs.gzip
    ];
    text = ''
      root=$(git rev-parse --show-toplevel)
      cd "$root"

      workload-images archive

      runner=$(mktemp -d)
      trap 'rm -rf "$runner"' EXIT
      workload-images runner ${workloads.e2e-mcp-conformance.local} "$runner/host"
      chmod -R u+rwX,go+rX "$runner/host"
      mkdir -p artifacts/test-fixtures
      tar -C "$runner/host" -czf artifacts/test-fixtures/mcp-conformance-runner.tar.gz .
    '';
  };

  images = pkgs.writeShellApplication {
    name = "build-artifacts-images";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.docker-client
      pkgs.git
      testImages
    ];
    text = ''
      root=$(git rev-parse --show-toplevel)
      cd "$root"

      install -D -m 0755 \
        artifacts/binaries/${gnuToolchain.target}/openshell-gateway \
        deploy/docker/.build/prebuilt-binaries/${dockerArch}/openshell-gateway

      install -D -m 0755 \
        artifacts/binaries/${gnuToolchain.target}/openshell-supervisor \
        deploy/docker/.build/prebuilt-binaries/${dockerArch}/openshell-supervisor

      install -D -m 0755 \
        artifacts/binaries/${muslToolchain.target}/openshell-sandbox \
        deploy/docker/.build/prebuilt-binaries/${dockerArch}/openshell-sandbox

      install -D -m 0755 \
        artifacts/binaries/${gnuToolchain.target}/libopenshell_service_router_envoy.so \
        deploy/docker/.build/prebuilt-binaries/${dockerArch}/libopenshell_service_router_envoy.so

      docker build \
        --platform linux/${dockerArch} \
        --file deploy/docker/Dockerfile.gateway \
        --target gateway \
        --tag openshell/gateway:tmachine \
        .

      docker build \
        --platform linux/${dockerArch} \
        --file deploy/docker/Dockerfile.supervisor \
        --target supervisor \
        --tag openshell/supervisor:tmachine \
        .

      docker build \
        --platform linux/${dockerArch} \
        --file deploy/docker/Dockerfile.sandbox \
        --target sandbox \
        --tag openshell/sandbox:tmachine \
        .

      docker build \
        --platform linux/${dockerArch} \
        --file deploy/docker/Dockerfile.service-router-envoy \
        --target service-router-envoy \
        --tag quay.io/ai-openshell/service-router-envoy:tmachine \
        .

      mkdir -p artifacts/images

      docker save \
        --output artifacts/images/openshell-gateway-tmachine.tar \
        openshell/gateway:tmachine

      docker save \
        --output artifacts/images/openshell-supervisor-tmachine.tar \
        openshell/supervisor:tmachine

      docker save \
        --output artifacts/images/openshell-sandbox-tmachine.tar \
        openshell/sandbox:tmachine

      docker save \
        --output artifacts/images/openshell-service-router-envoy-tmachine.tar \
        quay.io/ai-openshell/service-router-envoy:tmachine

      build-artifacts-test-images
    '';
  };

  helm = pkgs.writeShellApplication {
    name = "build-artifacts-helm";
    runtimeInputs = [
      pkgs.git
      pkgs.kubernetes-helm
    ];
    text = ''
      root=$(git rev-parse --show-toplevel)
      cd "$root"

      mkdir -p artifacts/helm
      helm package deploy/helm/openshell --destination artifacts/helm
      helm package deploy/helm/openshell-workspace --destination artifacts/helm
    '';
  };

  all = pkgs.writeShellApplication {
    name = "build-artifacts";
    runtimeInputs = [
      binaries
      testArchives
      images
      helm
    ];
    text = ''
      build-artifacts-binaries
      build-artifacts-test-archives
      build-artifacts-images
      build-artifacts-helm
    '';
  };
}
