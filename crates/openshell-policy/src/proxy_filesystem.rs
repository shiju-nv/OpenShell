// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fmt::Write as _;

use openshell_core::filesystem_baseline::FilesystemBaseline;
use openshell_core::proto::{FilesystemPolicy, SandboxPolicy};

use crate::{PolicyViolation, effective_filesystem};

/// Include backend proxy paths in the effective policy before admission.
/// Returns whether the policy gained permissions.
///
/// # Errors
///
/// Returns the policy violation if the Cedar source cannot be evaluated.
pub fn apply_proxy_filesystem_baseline(
    policy: &mut SandboxPolicy,
    baseline: &FilesystemBaseline,
) -> Result<bool, PolicyViolation> {
    if baseline.read_only().is_empty() && baseline.read_write().is_empty() {
        return Ok(false);
    }
    let effective = effective_filesystem(policy)?;
    if !effective.needs_proxy_baseline && policy.network_policies.is_empty() {
        return Ok(false);
    }
    let filesystem = effective.filesystem.unwrap_or_default();
    let read_only: Vec<_> = baseline
        .read_only()
        .iter()
        .filter(|path| {
            !filesystem
                .read_only
                .iter()
                .chain(&filesystem.read_write)
                .any(|existing| contains_path(existing, path))
        })
        .collect();
    let read_write: Vec<_> = baseline
        .read_write()
        .iter()
        .filter(|path| {
            !filesystem
                .read_write
                .iter()
                .any(|existing| contains_path(existing, path))
                && !filesystem
                    .read_only
                    .iter()
                    .any(|existing| contains_path(existing, path) || contains_path(path, existing))
        })
        .collect();
    if read_only.is_empty() && read_write.is_empty() {
        return Ok(false);
    }
    if let Some(cedar) = &mut policy.cedar_policy {
        for path in read_only {
            append_cedar_grant(&mut cedar.source, path, "== Sandbox::Action::\"ReadFile\"");
        }
        for path in read_write {
            append_cedar_grant(
                &mut cedar.source,
                path,
                "in [Sandbox::Action::\"ReadFile\", Sandbox::Action::\"WriteFile\"]",
            );
        }
    } else {
        let filesystem = policy.filesystem.get_or_insert_with(|| FilesystemPolicy {
            include_workdir: true,
            ..Default::default()
        });
        filesystem.read_only.extend(read_only.into_iter().cloned());
        filesystem
            .read_write
            .extend(read_write.into_iter().cloned());
    }
    Ok(true)
}

/// Whether `candidate` preserves every filesystem grant in `previous`.
/// Writable subtrees cover both access modes. A granted workdir must stay granted.
#[must_use]
pub fn covers_filesystem_grants(candidate: &FilesystemPolicy, previous: &FilesystemPolicy) -> bool {
    (!previous.include_workdir || candidate.include_workdir)
        && previous.read_only.iter().all(|path| {
            candidate
                .read_only
                .iter()
                .chain(&candidate.read_write)
                .any(|parent| contains_path(parent, path))
        })
        && previous.read_write.iter().all(|path| {
            candidate
                .read_write
                .iter()
                .any(|parent| contains_path(parent, path))
        })
}

// Interpret POSIX components in the workload namespace on every gateway OS.
fn contains_path(parent: &str, path: &str) -> bool {
    fn components(path: &str) -> impl Iterator<Item = &str> {
        path.split('/').filter(|part| !matches!(*part, "" | "."))
    }
    let mut child = components(path);
    parent == path
        || parent.starts_with('/')
            && path.starts_with('/')
            && components(parent).all(|p| child.next() == Some(p))
}

fn append_cedar_grant(source: &mut String, path: &str, action: &str) {
    // Validated POSIX paths contain no control characters. JSON quoting escapes
    // the quote and backslash characters in a Cedar entity ID.
    let id = serde_json::Value::from(path);
    write!(
        source,
        "\npermit(principal, action {action}, resource in Sandbox::FilesystemPath::{id});"
    )
    .expect("writing to a String is infallible");
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::compute::v1::ProxyFilesystemBaseline;

    #[test]
    fn proxy_filesystem_baseline_preserves_authored_subtrees() {
        let baseline = FilesystemBaseline::try_from(ProxyFilesystemBaseline {
            read_only: vec!["/System/Library".into()],
            read_write: vec!["/tmp".into(), "/app/data".into(), "/app2".into()],
        })
        .unwrap();
        let mut policy = SandboxPolicy {
            filesystem: Some(FilesystemPolicy {
                read_only: vec!["/tmp//protected".into(), "/app/./".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!apply_proxy_filesystem_baseline(&mut policy, &baseline).unwrap());
        policy.network_policies.insert(
            "proxy".into(),
            openshell_core::proto::NetworkPolicyRule::default(),
        );
        assert!(apply_proxy_filesystem_baseline(&mut policy, &baseline).unwrap());
        assert!(!apply_proxy_filesystem_baseline(&mut policy, &baseline).unwrap());
        let filesystem = policy.filesystem.unwrap();
        assert_eq!(filesystem.read_write, ["/app2"]);
        assert!(filesystem.read_only.iter().any(|p| p == "/System/Library"));
        assert!(!filesystem.include_workdir);
    }

    #[cfg(feature = "experimental")]
    #[test]
    fn proxy_filesystem_baseline_composes_cedar_permits() {
        use openshell_core::proto::CedarPolicy;

        let path = r#"/test/"quoted"\path"#;
        let baseline = FilesystemBaseline::try_from(ProxyFilesystemBaseline {
            read_only: vec![path.into()],
            read_write: vec!["/cache".into(), "/tmp".into()],
        })
        .unwrap();
        let mut policy = SandboxPolicy {
            cedar_policy: Some(CedarPolicy {
                source: r#"permit(principal, action == Sandbox::Action::"ReadFile", resource in Sandbox::FilesystemPath::"/tmp");"#.into(),
            }),
            ..Default::default()
        };
        assert!(!apply_proxy_filesystem_baseline(&mut policy, &baseline).unwrap());
        policy.cedar_policy.as_mut().unwrap().source.push_str(
            r#"permit(principal, action == Sandbox::Action::"NetworkConnect", resource == Sandbox::NetworkEndpoint::"example.com:443"); // end of authored source"#,
        );
        assert!(apply_proxy_filesystem_baseline(&mut policy, &baseline).unwrap());
        assert!(!apply_proxy_filesystem_baseline(&mut policy, &baseline).unwrap());
        let filesystem = effective_filesystem(&policy).unwrap().filesystem.unwrap();
        assert_eq!(filesystem.read_write, ["/cache"]);
        assert!(filesystem.read_only.contains(&path.to_owned()));
        assert!(filesystem.read_only.contains(&"/tmp".to_owned()));
        assert!(policy.filesystem.is_none());
    }
}
