# SPDX-License-Identifier: Apache-2.0

"""Exercise the publisher's chart staging and packaging without registry writes."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION = yaml.safe_load(
    (ROOT / ".github/actions/release-helm-oci/action.yml").read_text()
)
DEV = yaml.safe_load((ROOT / ".github/workflows/release-dev.yml").read_text())
SHA_A = "a" * 40
SHA_B = "b" * 40


def run_step(name: str, work: Path, **env: str) -> None:
    step = next(step for step in ACTION["runs"]["steps"] if step["name"] == name)
    script = step["run"]
    # Isolate the action's absolute staging paths and adapt GNU sed on macOS.
    for directory in ("helm-charts", "sha-pin"):
        script = script.replace(f"/tmp/{directory}", str(work / directory))
    if sys.platform == "darwin":
        script = script.replace("sed -i ", "sed -i '' ")
    subprocess.run(
        ["bash", "-euc", script],
        cwd=ROOT,
        env={
            **os.environ,
            "RUNNER_TEMP": str(work),
            "GITHUB_OUTPUT": str(work / "output"),
            **env,
        },
        check=True,
        capture_output=True,
        text=True,
    )


def stage(work: Path, chart_version: str, app_version: str) -> dict[str, str]:
    work.mkdir()
    run_step(
        "Stage chart and patch version",
        work,
        CHART_VERSION=chart_version,
        APP_VERSION=app_version,
    )
    return {
        "GATEWAY_CHART_DIR": str(work / "gateway-chart-build"),
        "WORKSPACE_CHART_DIR": str(work / "workspace-chart-build"),
    }


def render(archive: Path, tag: str) -> tuple[str, str, str]:
    documents = list(
        yaml.safe_load_all(
            subprocess.check_output(
                [
                    "helm",
                    "template",
                    "release-test",
                    str(archive),
                    "--set",
                    "agentSandbox.preflight.enabled=false",
                    "--set",
                    "server.externalDbSecret=release-test-db",
                    "--set",
                    "workload.kind=deployment",
                    "--set",
                    "gatewayConfig.openshell\\.drivers\\.kubernetes.supervisor_topology=gateway",
                ],
                text=True,
            )
        )
    )
    images = {
        container["name"]: container["image"]
        for doc in documents
        if doc and doc["kind"] == "Deployment"
        for container in doc["spec"]["template"]["spec"]["containers"]
    }
    config = next(
        tomllib.loads(doc["data"]["gateway.toml"])
        for doc in documents
        if doc and doc["kind"] == "ConfigMap" and "gateway.toml" in doc["data"]
    )["openshell"]["drivers"]["kubernetes"]
    refs = (
        images["openshell-gateway"],
        images["supervisor"],
        config["sandbox_runtime_image"],
    )
    assert refs == tuple(
        f"quay.io/ai-openshell/{component}:{tag}"
        for component in ("gateway", "supervisor", "sandbox")
    )
    assert config["supervisor_image"] == refs[1]
    assert not any(doc and doc["kind"] == "Pod" for doc in documents)
    return refs


def test_successive_floating_dev_builds_advance_together(tmp_path: Path) -> None:
    publisher = DEV["jobs"]["release-helm"]
    inputs = next(
        step["with"] for step in publisher["steps"] if step.get("id") == "charts"
    )
    assert inputs["app-version"] == "${{ github.sha }}"
    assert inputs["pin-sha"] == "${{ github.sha }}"
    assert "tag-ghcr-dev" in publisher["needs"]
    promotion = DEV["jobs"]["tag-ghcr-dev"]
    promote = next(
        step
        for step in promotion["steps"]
        if step.get("name") == "Promote images as dev"
    )
    assert promote["env"]["SOURCE_SHA"] == "${{ github.sha }}"
    for component in ("gateway", "sandbox", "supervisor"):
        assert component in promote["run"]
    assert '-t "quay.io/ai-openshell/${component}:${SOURCE_SHA}"' in promote["run"]

    refs = []
    for sha in (SHA_A, SHA_B):
        work = tmp_path / sha
        env = stage(
            work,
            inputs["chart-version"],
            inputs["app-version"].replace("${{ github.sha }}", sha),
        )
        run_step("Package Helm chart", work, **env)
        refs.append(render(work / "helm-charts/openshell-0.0.0-dev.tgz", sha))
        workspace = yaml.safe_load(
            (Path(env["WORKSPACE_CHART_DIR"]) / "Chart.yaml").read_text()
        )
        assert workspace["version"] == "0.0.0-dev"
        assert workspace["appVersion"] == sha
    assert all(before != after for before, after in zip(*refs, strict=True))


def test_commit_specific_chart_keeps_sha_version_and_images(tmp_path: Path) -> None:
    work = tmp_path / "pinned"
    env = stage(work, "0.0.0-dev", SHA_A)
    # Package with real Helm; intercept only registry writes.
    helm = shutil.which("helm")
    assert helm
    bin_dir = work / "bin"
    bin_dir.mkdir()
    wrapper = bin_dir / "helm"
    wrapper.write_text(
        '#!/usr/bin/env bash\nif [ "$1" = push ]; then exit 0; fi\nexec "$REAL_HELM" "$@"\n'
    )
    wrapper.chmod(0o755)
    run_step(
        "Push SHA-pinned chart",
        work,
        **env,
        PIN_SHA=SHA_A,
        PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        REAL_HELM=helm,
    )
    render(work / f"sha-pin/openshell-0.0.0-dev.{SHA_A}.tgz", SHA_A)
    assert (work / f"sha-pin/openshell-workspace-0.0.0-dev.{SHA_A}.tgz").exists()


@pytest.mark.parametrize("version", ["0.6.0", "0.6.0-pre.1"])
def test_public_chart_keeps_release_version_and_images(
    tmp_path: Path, version: str
) -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/release-publish.yml").read_text()
    )
    publisher = next(
        step
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
        if step.get("uses", "").endswith("/.github/actions/release-helm-oci")
    )
    assert publisher["with"]["chart-version"] == "${{ inputs.semver }}"
    assert publisher["with"]["app-version"] == "${{ inputs.semver }}"
    assert publisher["with"]["release-kind"] == "public"
    assert "pin-sha" not in publisher["with"]
    work = tmp_path / version
    env = stage(work, version, version)
    run_step("Package Helm chart", work, **env)
    render(work / f"helm-charts/openshell-{version}.tgz", version)
    assert (work / f"helm-charts/openshell-workspace-{version}.tgz").exists()
