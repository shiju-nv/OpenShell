// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Symbolic analysis of Cedar policies, with the cvc5 solver the gateway
//! image ships.
//!
//! The solver is found where the gateway looks for compute drivers, so no
//! configuration names it: a `libexec` directory next to the gateway binary,
//! then `~/.local/libexec/openshell`, `/usr/libexec/openshell`, and
//! `/usr/local/libexec/openshell`. Without it, analysis answers
//! [`AnalysisError::Unavailable`]; enforcement never depends on it.

use std::path::{Path, PathBuf};

use openshell_policy_cedar_analysis::{AnalysisError, Analyzer, AnalyzerConfig};
use tracing::{info, warn};

/// The solver executable's file name.
const SOLVER_NAME: &str = "cvc5";

/// The solver version Cedar's symbolic compiler is tested against. Keep in
/// step with `CVC5_VERSION` in `tasks/scripts/build-cvc5.sh`.
const EXPECTED_SOLVER_VERSION: &str = "cvc5 version 1.3.1";

/// Policy analysis for the gateway, or why there is none.
#[derive(Debug, Clone)]
pub struct PolicyAnalysis(Option<Analyzer>);

impl PolicyAnalysis {
    /// Finds the solver in the standard locations.
    pub fn discover() -> Self {
        Self::at(solver_path(&search_dirs()))
    }

    fn at(path: Option<PathBuf>) -> Self {
        Self(
            path.and_then(|path| match Analyzer::new(AnalyzerConfig::new(path)) {
                Ok(analyzer) => Some(analyzer),
                Err(error) => {
                    warn!(%error, "Cedar policy analysis disabled");
                    None
                }
            }),
        )
    }

    /// The analyzer, or [`AnalysisError::Unavailable`] when there is no solver.
    pub fn analyzer(&self) -> Result<&Analyzer, AnalysisError> {
        self.0.as_ref().ok_or_else(|| {
            AnalysisError::Unavailable(format!(
                "no {SOLVER_NAME} executable in the gateway's libexec directories"
            ))
        })
    }

    /// Starts the solver once and logs whether analysis is available.
    pub async fn log_availability(&self) {
        match self.analyzer() {
            Ok(analyzer) => match analyzer.solver_version().await {
                Ok(version) if version.contains(EXPECTED_SOLVER_VERSION) => {
                    info!(%version, "Cedar policy analysis available");
                }
                Ok(version) => warn!(
                    %version,
                    expected = EXPECTED_SOLVER_VERSION,
                    "Cedar policy analysis uses an untested solver version"
                ),
                Err(error) => warn!(%error, "Cedar policy analysis unavailable"),
            },
            Err(error) => info!(%error, "Cedar policy analysis unavailable"),
        }
    }
}

fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(prefix) = exe.parent().and_then(Path::parent)
    {
        dirs.push(prefix.join("libexec").join("openshell"));
        dirs.push(prefix.join("libexec"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/libexec/openshell"));
    }
    dirs.push(PathBuf::from("/usr/libexec/openshell"));
    dirs.push(PathBuf::from("/usr/local/libexec/openshell"));
    dirs
}

fn solver_path(dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| dir.join(SOLVER_NAME))
        .find(|path| path.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_directory_holding_the_solver_wins() {
        let empty = tempfile::tempdir().expect("tempdir");
        let first = tempfile::tempdir().expect("tempdir");
        let second = tempfile::tempdir().expect("tempdir");
        std::fs::write(first.path().join(SOLVER_NAME), b"").expect("write");
        std::fs::write(second.path().join(SOLVER_NAME), b"").expect("write");
        let dirs = [empty.path(), first.path(), second.path()].map(Path::to_path_buf);
        assert_eq!(solver_path(&dirs), Some(first.path().join(SOLVER_NAME)));
    }

    #[test]
    fn no_solver_means_analysis_is_unavailable() {
        let empty = tempfile::tempdir().expect("tempdir");
        let analysis = PolicyAnalysis::at(solver_path(&[empty.path().to_path_buf()]));
        assert!(matches!(
            analysis.analyzer(),
            Err(AnalysisError::Unavailable(_))
        ));
    }
}
