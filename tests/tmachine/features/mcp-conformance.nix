# SPDX-License-Identifier: Apache-2.0

# The client runs in a sandbox and the upstream runner on the host.
{ tmachineLib, ... }:
{
  name = "mcp-conformance";
  images = [ (tmachineLib.workload "e2e-mcp-conformance") ];
  install = {
    playbooks = [ "${tmachineLib.ansible}/playbooks/mcp-conformance.yaml" ];
    inputs.mcp_conformance_runner = "test-fixtures/mcp-conformance-runner.tar.gz";
  };
}
