// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
pub struct Config {
    pub environments: Vec<Environment>,
    pub installers: Vec<Installer>,
    pub testsuites: Vec<Testsuite>,
}

#[derive(Clone, Deserialize)]
pub struct Environment {
    /// Also names the flake attribute `tmachine-envs.<name>` that builds
    /// the environment's boot files (see [`crate::EnvironmentDisk`]).
    pub name: String,
    /// Optional install-time Ansible hook for environment fixtures built from
    /// the commit under test (e.g., `middleware-http-hooks`).
    #[serde(default)]
    pub install: Option<Playbooks>,
    /// Host-built archives and overrides used by the installer's playbooks.
    #[serde(default)]
    pub images: Option<Playbooks>,
}

#[derive(Clone, Deserialize)]
pub struct Playbooks {
    pub playbooks: Vec<PathBuf>,
    #[serde(default)]
    pub inputs: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize)]
pub struct Installer {
    pub name: String,
    #[serde(flatten)]
    pub hook: Playbooks,
}

impl Installer {
    pub fn hooks<'a>(
        &'a self,
        env: &'a Environment,
    ) -> impl Iterator<Item = &'a Playbooks> + Clone {
        // Fixture hooks also run under `none`, which has no installer playbooks.
        let images = env
            .images
            .as_ref()
            .filter(|_| !self.hook.playbooks.is_empty());
        env.install.iter().chain(images).chain([&self.hook])
    }
}

#[test]
fn fixture_setup_is_independent_of_image_loading() {
    let env: Environment = serde_json::from_value(serde_json::json!({
        "name": "docker",
        "install": {"playbooks": ["boot.yaml"], "inputs": {"fixture": "fixture.txt"}},
        "images": {"playbooks": [], "inputs": {"image": "missing.tar"}}
    }))
    .unwrap();
    let mut installer: Installer = serde_json::from_value(serde_json::json!({
        "name": "none", "playbooks": []
    }))
    .unwrap();
    let inputs = |installer: &Installer| {
        installer
            .hooks(&env)
            .flat_map(|hook| hook.inputs.keys().cloned())
            .collect::<Vec<_>>()
    };
    assert_eq!(inputs(&installer), ["fixture"]);
    assert_eq!(
        installer.hooks(&env).next().unwrap().playbooks,
        [PathBuf::from("boot.yaml")]
    );
    installer.hook.playbooks.push("gateway.yaml".into());
    assert_eq!(inputs(&installer), ["fixture", "image"]);
}

#[derive(Clone, Deserialize)]
pub struct Testsuite {
    pub name: String,
    #[serde(flatten)]
    pub hook: Playbooks,
    #[serde(default)]
    pub interactive: bool,
}

fn lookup<'a, T>(
    items: &'a [T],
    kind: &str,
    name: &str,
    key: impl Fn(&T) -> &str,
) -> Result<&'a T> {
    items
        .iter()
        .find(|item| key(item) == name)
        .with_context(|| {
            let choices = items.iter().map(key).collect::<Vec<_>>().join(", ");
            format!("tmachine {kind} {name:?} is not defined; choose one of: {choices}")
        })
}

impl Config {
    pub fn environment(&self, name: &str) -> Result<&Environment> {
        lookup(&self.environments, "environment", name, |env| &env.name)
    }

    pub fn installer(&self, name: &str) -> Result<&Installer> {
        lookup(&self.installers, "installer", name, |installer| {
            &installer.name
        })
    }

    pub fn testsuite(&self, name: &str) -> Result<&Testsuite> {
        lookup(&self.testsuites, "testsuite", name, |suite| &suite.name)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let yaml = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read configuration from {}", path.display()))?;
        serde_saphyr::from_str(&yaml)
            .with_context(|| format!("failed to parse configuration from {}", path.display()))
    }
}
