# SPDX-License-Identifier: Apache-2.0

# The example content-guard middleware, registered with the gateway, for the
# middleware-http-hooks suite. The binary is built from the commit under
# test, so it goes in the install layer, not a cached setup layer.
{ muslTarget, tmachineLib, ... }:
{
  name = "middleware-http-hooks";
  docker.install = {
    playbooks = [ "${tmachineLib.ansible}/playbooks/content-guard.yaml" ];
    inputs.content_guard_binary = "test-fixtures/${muslTarget}/supervisor-middleware-content-guard";
  };
}
