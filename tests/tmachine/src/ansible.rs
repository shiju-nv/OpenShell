// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

/// The environment variable naming the directory that relative inputs are
/// resolved against (the wrappers default it to the checkout's `artifacts/`).
pub const ARTIFACTS: &str = "TMACHINE_ARTIFACTS";

/// Ansible extra-vars for a set of playbooks: `inputs` are files, resolved
/// and checked before anything runs; `vars` are literal values.
#[derive(Default)]
pub struct ExtraVars {
    /// Canonical paths of the input files, by variable name.
    pub inputs: BTreeMap<String, PathBuf>,
    pub vars: BTreeMap<String, String>,
}

impl ExtraVars {
    /// Resolve `inputs` (see [`resolve_input_in`]); a missing file is an error.
    pub fn resolve<'a>(
        inputs: impl IntoIterator<Item = (&'a String, &'a PathBuf)>,
        vars: impl IntoIterator<Item = (&'a String, &'a String)>,
    ) -> Result<Self> {
        let artifacts = std::env::var_os(ARTIFACTS).map(PathBuf::from);
        let mut resolved = Self::default();
        for (name, value) in inputs {
            ensure!(
                name != "ansible_port",
                "ansible_port is reserved for tmachine's SSH forward"
            );
            let path = resolve_input_in(artifacts.as_deref(), value)
                .with_context(|| format!("input {name:?}"))?;
            ensure!(
                resolved.inputs.insert(name.clone(), path).is_none(),
                "duplicate input {name}"
            );
        }
        for (name, value) in vars {
            ensure!(
                name != "ansible_port",
                "ansible_port is reserved for tmachine's SSH forward"
            );
            ensure!(
                !resolved.inputs.contains_key(name),
                "{name} appears in both inputs and vars"
            );
            ensure!(
                resolved.vars.insert(name.clone(), value.clone()).is_none(),
                "duplicate variable {name}"
            );
        }
        Ok(resolved)
    }

    pub fn is_empty(&self) -> bool {
        self.inputs.is_empty() && self.vars.is_empty()
    }
}

/// Where an input file is: an absolute path (a store path) as is, a relative
/// path under the artifacts directory ([`ARTIFACTS`]). The file must exist.
fn resolve_input_in(artifacts: Option<&Path>, value: &Path) -> Result<PathBuf> {
    let path = if value.is_relative() {
        let artifacts = artifacts.with_context(|| {
            format!(
                "relative input {} needs {ARTIFACTS} to be set",
                value.display()
            )
        })?;
        artifacts.join(value)
    } else {
        value.to_path_buf()
    };
    std::fs::canonicalize(&path).with_context(|| format!("input file {}", path.display()))
}

/// Directory containing the Ansible tree, derived from `ANSIBLE_CONFIG`.
pub fn ansible_root() -> Result<PathBuf> {
    let config_path =
        PathBuf::from(std::env::var("ANSIBLE_CONFIG").context("ANSIBLE_CONFIG is not set")?);
    config_path
        .parent()
        .map(Path::to_path_buf)
        .with_context(|| {
            format!(
                "ANSIBLE_CONFIG {} has no parent directory",
                config_path.display()
            )
        })
}

pub async fn run(playbook: &Path, extra_vars: &ExtraVars) -> Result<()> {
    let mut command = Command::new("ansible-playbook");
    // Newer systemd guests (Fedora) print OSC 3008 shell-integration markers
    // on every terminal session: from a profile script for login shells and
    // from pam_systemd for `become`, which Ansible runs over `ssh -tt`.
    // Ansible reports them as "Module invocation had junk after the JSON
    // data". Both emitters skip a dumb terminal, so don't forward the caller's
    // TERM.
    command.env("TERM", "dumb");
    // Ansible splits key=value arguments on whitespace, even within one argv entry.
    let mut vars = serde_json::json!({"ansible_port": crate::ssh_port().to_string()});
    for (name, path) in &extra_vars.inputs {
        vars[name] = serde_json::to_value(path)?;
    }
    for (name, value) in &extra_vars.vars {
        vars[name] = serde_json::Value::String(value.clone());
    }
    command.arg("--extra-vars").arg(vars.to_string());

    // Stop ansible-playbook if the caller is dropped, for example when the
    // runner is cancelled.
    command.kill_on_drop(true);
    let status = command
        .arg(playbook)
        .status()
        .await
        .context("run ansible-playbook")?;

    ensure!(
        status.success(),
        "ansible-playbook {} exited with {status}",
        playbook.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_vars_cannot_shadow_inputs_or_the_ssh_port() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let inputs = BTreeMap::from([("path".to_owned(), file.path().to_owned())]);
        let vars = BTreeMap::from([("path".to_owned(), "other".to_owned())]);
        assert!(ExtraVars::resolve(&inputs, &vars).is_err());
        let port = BTreeMap::from([("ansible_port".to_owned(), "22".to_owned())]);
        assert!(ExtraVars::resolve([], &port).is_err());
        assert!(
            ExtraVars::resolve([(&"ansible_port".to_owned(), &file.path().to_owned())], [])
                .is_err()
        );
    }

    #[test]
    fn inputs_resolve_under_the_artifacts_directory_or_fail() {
        let artifacts = tempfile::tempdir().unwrap();
        std::fs::create_dir(artifacts.path().join("images")).unwrap();
        std::fs::write(artifacts.path().join("images/gateway.tar"), "").unwrap();
        let canonical = std::fs::canonicalize(artifacts.path()).unwrap();
        let resolve = |value: &Path| resolve_input_in(Some(artifacts.path()), value);

        assert_eq!(
            resolve(Path::new("images/gateway.tar")).unwrap(),
            canonical.join("images/gateway.tar")
        );
        // Absolute paths (store paths) are used as they are.
        assert_eq!(
            resolve(&artifacts.path().join("images/gateway.tar")).unwrap(),
            canonical.join("images/gateway.tar")
        );
        // A missing file is an error naming the path, not a literal value.
        let error = resolve(Path::new("images/missing.tar")).unwrap_err();
        assert!(
            format!("{error:#}").contains("images/missing.tar"),
            "{error:#}"
        );
        assert!(resolve(Path::new("/nonexistent/values.yaml")).is_err());
        assert!(resolve_input_in(None, Path::new("images/gateway.tar")).is_err());
    }
}
