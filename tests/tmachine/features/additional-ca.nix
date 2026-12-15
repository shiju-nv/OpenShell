# SPDX-License-Identifier: Apache-2.0

# A gateway trusting an additional destination CA whose key the tests read,
# for the additional-ca suite and the Docker driver suite in ai-openshell/desktop.
{ dockerBases, podmanBases, ... }:
{
  bases = dockerBases ++ podmanBases;
  setup.playbooks = [ "ansible/playbooks/additional-ca.yaml" ];
}
