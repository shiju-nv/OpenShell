# SPDX-License-Identifier: Apache-2.0

# A k3s implementation's cluster fields (apply-feature.nix): its manifests,
# or a HelmChart for its helmChart, in k3s's auto-apply directory, its
# airgapImages for k3s to import, units that wait for its workloads and run
# its `setup` once, and its helmValues for OpenShell's chart as a Helm
# values file that openshell-k3s.yaml applies.
{
  pkgs,
  unit,
  airgapImage,
}:
# apply-feature.nix validates the block.
{
  name,
  cluster,
}:
let
  lib = pkgs.lib;
  namespace = cluster.namespace or null;
  manifests = cluster.manifests or [ ];
  chart = cluster.helmChart or null;
  ready = cluster.ready or [ ];
  setup = cluster.setup or null;
  helmValues = cluster.helmValues or { };
  kubectl = "/usr/local/bin/k3s kubectl";
  manifestDir = "var/lib/rancher/k3s/server/manifests";
  chartFile = "openshell-test-${name}.tgz";

  # k3s applies each file on its own, in no set order, so a manifest's
  # namespace goes first in its file.
  withNamespace =
    index: manifest:
    pkgs.runCommand "openshell-test-${name}-${toString index}.yaml" { } ''
      {
        printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n---\n' ${lib.escapeShellArg namespace}
        cat ${manifest}
      } > "$out"
    '';
  chartSpec = pkgs.writeText "openshell-test-${name}-chart.yaml" (
    builtins.toJSON {
      apiVersion = "helm.cattle.io/v1";
      kind = "HelmChart";
      metadata = {
        name = chart.releaseName or "openshell-test-${name}";
        namespace = "kube-system";
      };
      spec = {
        chart = "https://%{KUBERNETES_API}%/static/charts/${chartFile}";
        targetNamespace = namespace;
        createNamespace = true;
        valuesContent = builtins.toJSON (chart.values or { });
      };
    }
  );
  helmChart =
    if chart ? valuesFile then
      pkgs.runCommand "${name}-chart.yaml" { nativeBuildInputs = [ pkgs.yq-go ]; } ''
        yq '.spec.valuesContent |= ((load("${chart.valuesFile}") * from_json) | to_yaml)' ${chartSpec} > "$out"
      ''
    else
      chartSpec;
  workloadFiles =
    if chart != null then
      [
        {
          path = "var/lib/rancher/k3s/server/static/charts/${chartFile}";
          src = "${chart.src}";
          mode = "0644";
        }
        {
          path = "${manifestDir}/openshell-test-${name}.yaml";
          src = "${helmChart}";
          mode = "0600";
        }
      ]
    else
      lib.imap0 (index: manifest: {
        path = "${manifestDir}/openshell-test-${name}-${toString index}.yaml";
        src = if namespace == null then "${manifest}" else "${withNamespace index manifest}";
        mode = "0600";
      }) manifests;

  # JSON is valid YAML; Helm rejects the %YAML directive pkgs.formats.yaml
  # writes.
  valuesFile = lib.optional (helmValues != { }) {
    path = "etc/openshell-test/helm-values.d/${name}.yaml";
    src = "${pkgs.writeText "${name}-helm-values.yaml" (builtins.toJSON helmValues)}";
    mode = "0644";
  };

  readyUnit = "tmachine-k3s-${name}.service";
  # k3s starts the workloads together. Share one rollout budget so the
  # fixture still has time for setup before tmachine-ready.target expires.
  rolloutTimeout = 600;
  appearSlack = 60;
  # A workload may not exist yet: k3s applies manifests after it starts.
  waitFor = workload: ''
    ExecStart=/bin/sh -c 'until ${kubectl} --namespace ${namespace} get ${workload} >/dev/null 2>&1; do sleep 2; done'
    ExecStart=${kubectl} --namespace ${namespace} rollout status ${workload} --timeout=${toString rolloutTimeout}s
  '';
  readyUnits = lib.optional (ready != [ ]) (unit {
    name = readyUnit;
    requiredBy = [ "tmachine-ready.target" ];
    text = ''
      [Unit]
      Description=Wait for the ${name} fixture in k3s
      Requires=tmachine-ready-k3s.service
      After=tmachine-ready-k3s.service
      Before=tmachine-ready.target

      [Service]
      Type=oneshot
      RemainAfterExit=yes
      TimeoutStartSec=${toString (rolloutTimeout + appearSlack)}
      Environment=KUBECONFIG=/etc/rancher/k3s/k3s.yaml
      ${lib.concatMapStrings waitFor ready}
    '';
  });
  # Runs once per disk: the install disk keeps the marker for the test
  # session.
  setupPath = "usr/local/libexec/openshell-test/k3s-setup-${name}";
  setupDone = "/var/lib/openshell-test/k3s-setup-${name}.done";
  after = "tmachine-ready-k3s.service" + lib.optionalString (ready != [ ]) " ${readyUnit}";
  setupUnits = lib.optional (setup != null) (unit {
    name = "tmachine-k3s-${name}-setup.service";
    requiredBy = [ "tmachine-ready.target" ];
    text = ''
      [Unit]
      Description=Set up the ${name} fixture in k3s
      ConditionPathExists=!${setupDone}
      Requires=${after}
      After=${after}
      Before=tmachine-ready.target

      [Service]
      Type=oneshot
      RemainAfterExit=yes
      TimeoutStartSec=600
      Environment=KUBECONFIG=/etc/rancher/k3s/k3s.yaml
      ExecStart=/${setupPath}
      ExecStartPost=/bin/mkdir -p ${builtins.dirOf setupDone}
      ExecStartPost=/bin/touch ${setupDone}
    '';
  });
in
{
  inherit helmValues;
  files =
    workloadFiles
    ++ valuesFile
    ++ lib.optional (setup != null) {
      path = setupPath;
      src = "${setup}";
      mode = "0755";
    };
  units = readyUnits ++ setupUnits;
  images = map airgapImage (cluster.airgapImages or [ ]);
}
