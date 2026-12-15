# SPDX-License-Identifier: Apache-2.0

import shutil
import subprocess

import check_proto_compatibility as checker
import pytest


@pytest.mark.skipif(shutil.which("buf") is None, reason="requires Buf")
@pytest.mark.parametrize(
    ("extra_change", "expected"),
    [
        ("", 0),
        ("public deletion", 100),
        ("unapproved endpoint deletion", 100),
        ("endpoint wire type", 100),
        ("invalid schema", None),
    ],
)
def test_only_accepted_endpoint_migration_is_exempt(
    monkeypatch, extra_change, expected
):
    before = """syntax = "proto3";
package openshell.compute.v1;
message ResolveSupervisorAppEndpointRequest {
  string sandbox_id = 1;
  string name = 2;
}
message ResolveSupervisorAppEndpointResponse {
  string sandbox_id = 1;
  SupervisorAppEndpoint supervisor_app_endpoint = 2;
}
message SupervisorAppEndpoint {
  string host = 1;
  uint32 port = 2;
  string runtime_identity = 3;
  string pool_route = 4;
  uint64 ownership_epoch = 5;
}
message GetSandboxResponse { string sandbox_id = 1; }
"""
    after = """syntax = "proto3";
package openshell.compute.v1;
message ResolveSupervisorAppEndpointRequest {
  reserved 1, 2;
  reserved "sandbox_id", "name";
  string member_id = 3;
  string runtime_address = 4;
}
message ResolveSupervisorAppEndpointResponse {
  reserved 1, 2;
  reserved "sandbox_id", "supervisor_app_endpoint";
  string member_id = 3;
  string runtime_address = 4;
  SupervisorAppEndpoint endpoint = 5;
}
message SupervisorAppEndpoint {
  string host = 1;
  uint32 port = 2;
  reserved 3, 4, 5;
  reserved "runtime_identity", "pool_route", "ownership_epoch";
}
message GetSandboxResponse { string sandbox_id = 1; }
"""
    if extra_change == "public deletion":
        after = after.replace(
            "string sandbox_id = 1;", 'reserved 1; reserved "sandbox_id";'
        )
    elif extra_change == "unapproved endpoint deletion":
        after = after.replace("string host = 1;", 'reserved 1; reserved "host";')
    elif extra_change == "endpoint wire type":
        after = after.replace("string host = 1;", "uint32 host = 1;")
    elif extra_change == "invalid schema":
        after += "invalid proto"

    def export(ref, destination):
        (destination / "proto").mkdir(parents=True)
        (destination / "buf.yaml").write_text(
            "version: v2\nmodules:\n  - path: proto\nbreaking:\n  use: [FILE]\n"
        )
        (destination / "proto/compute_driver.proto").write_text(
            before if ref == "baseline" else after
        )

    monkeypatch.setattr(checker, "export_proto", export)
    if expected is None:
        with pytest.raises(subprocess.CalledProcessError):
            checker.compare("candidate", "baseline", False)
    else:
        assert checker.compare("candidate", "baseline", False) == expected


@pytest.mark.skipif(shutil.which("buf") is None, reason="requires Buf")
@pytest.mark.parametrize("baseline_change", ["", "message", "service"])
def test_endpoint_extension_retirement_preserves_baseline_checks(
    monkeypatch, baseline_change
):
    baseline = """syntax = "proto3";
package openshell.compute.v1;
message GetSandboxRequest { string sandbox_id = 1; }
message GetSandboxResponse { string sandbox_id = 1; }
service ComputeDriver {
  rpc GetSandbox(GetSandboxRequest) returns (GetSandboxResponse);
}
"""
    extension = """
message ResolveSupervisorAppEndpointRequest { string member_id = 3; }
message ResolveSupervisorAppEndpointResponse { SupervisorAppEndpoint endpoint = 5; }
message SupervisorAppEndpoint { string host = 1; uint32 port = 2; }
service ComputeDriverAppEndpoints {
  rpc ResolveSupervisorAppEndpoint(ResolveSupervisorAppEndpointRequest)
      returns (ResolveSupervisorAppEndpointResponse);
}
"""
    after = baseline
    if baseline_change == "message":
        after = after.replace(
            "message GetSandboxResponse { string sandbox_id = 1; }", ""
        )
        after = after.replace(
            "returns (GetSandboxResponse)", "returns (GetSandboxRequest)"
        )
    elif baseline_change == "service":
        after = after[: after.index("service ComputeDriver")]

    def export(ref, destination):
        (destination / "proto").mkdir(parents=True)
        (destination / "buf.yaml").write_text(
            "version: v2\nmodules:\n  - path: proto\nbreaking:\n  use: [FILE]\n"
        )
        (destination / "proto/compute_driver.proto").write_text(
            baseline + extension if ref == "baseline" else after
        )

    monkeypatch.setattr(checker, "export_proto", export)
    assert checker.compare("candidate", "baseline", False) == (
        100 if baseline_change else 0
    )
