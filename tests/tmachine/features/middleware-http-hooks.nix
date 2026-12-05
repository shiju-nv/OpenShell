# SPDX-License-Identifier: Apache-2.0

# The example content-guard middleware, registered with the gateway, for the
# middleware-http-hooks suite.
{ dockerBases, muslTarget, ... }:
{
  bases = dockerBases;
  setup = {
    playbooks = [ "ansible/playbooks/content-guard.yaml" ];
    inputs.content_guard_binary = "../../artifacts/test-fixtures/${muslTarget}/supervisor-middleware-content-guard";
  };
}
