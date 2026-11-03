// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Validated proxy filesystem requirements from a compute driver.

use std::collections::BTreeSet;

use crate::proto::compute::v1::ProxyFilesystemBaseline;

/// Paths in the workload's POSIX namespace, sorted so declaration order does
/// not change the effective policy or its hash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilesystemBaseline {
    read_only: Vec<String>,
    read_write: Vec<String>,
}

impl TryFrom<ProxyFilesystemBaseline> for FilesystemBaseline {
    type Error = &'static str;

    fn try_from(mut value: ProxyFilesystemBaseline) -> Result<Self, Self::Error> {
        if value.read_only.len() + value.read_write.len() > 64 {
            return Err("proxy filesystem baseline has too many paths");
        }
        let mut seen = BTreeSet::new();
        for path in value.read_only.iter().chain(&value.read_write) {
            if path.len() > 4096
                || !path.starts_with('/')
                || path.chars().any(char::is_control)
                || (path != "/"
                    && path[1..]
                        .split('/')
                        .any(|part| matches!(part, "" | "." | "..")))
                || !seen.insert(path)
            {
                return Err(
                    "proxy filesystem baseline requires unique canonical POSIX absolute paths",
                );
            }
        }
        if value.read_write.iter().any(|path| path == "/") {
            return Err("proxy filesystem baseline cannot grant write access to the root");
        }
        // A writable directory also grants writes to every path below it.
        for writable in &value.read_write {
            if value.read_only.iter().any(|read_only| {
                read_only
                    .strip_prefix(writable.as_str())
                    .is_some_and(|suffix| suffix.starts_with('/'))
            }) {
                return Err("a read-only proxy path is inside a writable proxy directory");
            }
        }
        value.read_only.sort_unstable();
        value.read_write.sort_unstable();
        Ok(Self {
            read_only: value.read_only,
            read_write: value.read_write,
        })
    }
}

impl FilesystemBaseline {
    #[must_use]
    pub fn read_only(&self) -> &[String] {
        &self.read_only
    }

    #[must_use]
    pub fn read_write(&self) -> &[String] {
        &self.read_write
    }
}
