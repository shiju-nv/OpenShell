# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  mkLayer,
  fixtures,
}:
let
  lib = pkgs.lib;
  commonFields = [
    "files"
    "dirs"
    "symlinks"
    "units"
    "nativeBuildInputs"
    "extraBuild"
    "images"
    "install"
  ];
  containerFields = [
    "name"
    "image"
    "ready"
    "ports"
    "env"
    "volumes"
    "args"
  ];
  engines = builtins.attrNames fixtures;
  runtimes = engines ++ [ "k3s" ];
  engineFields = commonFields ++ [
    "container"
    "driverSettings"
  ];

in
declaration: target:
let
  name = declaration.name or (throw "tmachine: a feature has no name");
  fail = msg: throw "tmachine: feature ${name}: ${msg}";
  body = removeAttrs declaration [ "name" ];
  fields = builtins.attrNames body;
  implementations = lib.intersectLists runtimes fields;
  runtimeSpecific = implementations != [ ];
  unexpected = lib.subtractLists runtimes fields;
  runtimeName =
    if target.runtime == null then "a base without a container runtime" else target.runtime;

  # Check field names without building any unselected implementation.
  validate =
    runtime: impl:
    let
      allowed = if builtins.elem runtime engines then engineFields else commonFields;
      unknown = lib.subtractLists allowed (builtins.attrNames impl);
      unknownContainer = lib.subtractLists containerFields (builtins.attrNames (impl.container or { }));
      prefix = if runtime == null then "" else "${runtime}.";
    in
    if !builtins.isAttrs impl then
      fail "${runtime} must be an implementation attribute set"
    else if runtime == null && (impl ? container || impl ? driverSettings) then
      fail "put container and driverSettings inside a docker or podman implementation"
    else if unknown != [ ] then
      fail "unknown field ${prefix}${builtins.head unknown}"
    else if impl ? driverSettings && builtins.match "[a-z0-9][a-z0-9-]*" name == null then
      fail "${prefix}driverSettings requires a feature name matching ^[a-z0-9][a-z0-9-]*$"
    else if impl ? container && !builtins.isAttrs impl.container then
      fail "${prefix}container must be an attribute set"
    else if unknownContainer != [ ] then
      fail "unknown container field ${prefix}container.${builtins.head unknownContainer}"
    else
      true;

  feature = if runtimeSpecific then body.${target.runtime} else body;
  container = feature.container or null;
  driverSettings = feature.driverSettings or null;

  containerSpec =
    if container == null then
      { }
    else
      fixtures.${target.runtime} {
        inherit container;
        inherit (target) rootless;
        archive = "${name}.tar";
      };

  driverFile = lib.optional (driverSettings != null) {
    path = "etc/openshell-test/gateway-overrides.d/${name}.toml";
    src = "${(pkgs.formats.toml { }).generate "${name}-gateway.toml" {
      openshell = {
        version = 2;
        drivers.${target.runtime} = driverSettings;
      };
    }}";
    mode = "0644";
  };

  files = feature.files or [ ] ++ containerSpec.files or [ ] ++ driverFile;
  dirs = feature.dirs or [ ] ++ containerSpec.dirs or [ ];
  symlinks = feature.symlinks or [ ];
  units = feature.units or [ ] ++ containerSpec.units or [ ];
  empty = files == [ ] && dirs == [ ] && symlinks == [ ] && units == [ ];
in
if runtimeSpecific && unexpected != [ ] then
  fail "only runtime implementations may appear beside name; unexpected ${lib.concatStringsSep ", " unexpected}"
else if runtimeSpecific && !builtins.elem target.runtime implementations then
  fail "runs on ${lib.concatStringsSep " or " implementations}, not ${runtimeName}"
else
  assert
    if runtimeSpecific then
      builtins.all (rt: validate rt body.${rt}) implementations
    else
      validate null body;
  {
    layers = lib.optional (!empty) (mkLayer {
      name =
        "feature-${name}"
        + lib.optionalString runtimeSpecific "-${target.runtime}${lib.optionalString target.rootless "-rootless"}";
      inherit
        files
        dirs
        symlinks
        units
        ;
      nativeBuildInputs = feature.nativeBuildInputs or [ ];
      extraBuild = feature.extraBuild or "";
    });
    images =
      feature.images or [ ]
      ++ lib.optional (container != null) {
        path = "${name}.tar";
        src = container.image;
      };
    install = feature.install or null;
  }
