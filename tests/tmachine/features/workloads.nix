# SPDX-License-Identifier: Apache-2.0

# The workload images, for the workloads suite.
{ tmachineLib, ... }:
{
  name = "workloads";
  images = [
    (tmachineLib.workload "e2e-litellm")
    (tmachineLib.workload "e2e-make")
  ];
}
