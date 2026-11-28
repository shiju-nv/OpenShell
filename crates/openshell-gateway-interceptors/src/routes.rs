// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Interceptable public gateway route classification.

use std::collections::{BTreeMap, BTreeSet};

use prost_reflect::DescriptorPool;

use crate::{InterceptorError, Result};

const SERVICE_OPEN_SHELL: &str = "openshell.v1.OpenShell";
const SERVICE_SANDBOX_UPDATES: &str = "openshell.v1.SandboxUpdates";
const SERVICE_FROZEN_POLICIES: &str = "openshell.v1.FrozenSandboxPolicies";

/// Unary sandbox-update methods that may be targeted by gateway interceptors.
pub const INTERCEPTABLE_SANDBOX_UPDATE_METHODS: &[&str] = &["UpdateSandbox"];

/// Unary frozen-policy methods that may be targeted by gateway interceptors.
/// Both carry an ordinary mutation under another name; see
/// [`OpenShellRouteIndex::ordinary_twin`].
pub const INTERCEPTABLE_FROZEN_POLICY_METHODS: &[&str] = &["CreateSandbox", "UpdateGlobalConfig"];

/// Unary `openshell.v1.OpenShell` methods that may be targeted by gateway
/// interceptors. New methods are non-interceptable until deliberately added
/// here.
pub const INTERCEPTABLE_METHODS: &[&str] = &[
    "CreateSandbox",
    "AttachSandboxProvider",
    "DetachSandboxProvider",
    "DeleteSandbox",
    "StopSandbox",
    "StartSandbox",
    "SuspendSandbox",
    "ResumeSandbox",
    "CreateSshSession",
    "ExposeService",
    "DeleteService",
    "RevokeSshSession",
    "CreateProvider",
    "ImportProviderProfiles",
    "UpdateProviderProfiles",
    "UpdateProvider",
    "ConfigureProviderRefresh",
    "RotateProviderCredential",
    "DeleteProviderRefresh",
    "DeleteProvider",
    "DeleteProviderProfile",
    "UpdateConfig",
    "SubmitPolicyAnalysis",
    "ApproveDraftChunk",
    "RejectDraftChunk",
    "ApproveAllDraftChunks",
    "EditDraftChunk",
    "UndoDraftChunk",
    "ClearDraftChunks",
];

#[derive(Debug, Clone)]
pub struct OpenShellRouteIndex {
    all_methods: BTreeSet<String>,
    unary_methods: BTreeSet<String>,
    input_types: BTreeMap<String, String>,
    output_types: BTreeMap<String, String>,
}

impl OpenShellRouteIndex {
    pub fn from_descriptor_set(bytes: &[u8]) -> Result<Self> {
        let pool = DescriptorPool::decode(bytes)
            .map_err(|e| InterceptorError::Config(format!("decode descriptor set: {e}")))?;
        Self::from_descriptor_pool(&pool)
    }

    pub(crate) fn from_descriptor_pool(pool: &DescriptorPool) -> Result<Self> {
        let open_shell = pool
            .get_service_by_name(SERVICE_OPEN_SHELL)
            .ok_or_else(|| {
                InterceptorError::Config(format!(
                    "descriptor set does not contain service '{SERVICE_OPEN_SHELL}'"
                ))
            })?;
        // SandboxUpdates is an optional extension: baseline descriptor sets
        // still need only OpenShell, but a present extension must be valid.
        let sandbox_updates = pool.get_service_by_name(SERVICE_SANDBOX_UPDATES);
        let frozen_policies = pool.get_service_by_name(SERVICE_FROZEN_POLICIES);
        let mut all_methods = BTreeSet::new();
        let mut unary_methods = BTreeSet::new();
        let mut input_types = BTreeMap::new();
        let mut output_types = BTreeMap::new();

        for service in std::iter::once(&open_shell)
            .chain(sandbox_updates.as_ref())
            .chain(frozen_policies.as_ref())
        {
            let service_name = service.full_name();
            for method in service.methods() {
                let route = format!("{service_name}/{}", method.name());
                all_methods.insert(route.clone());
                if !method.is_client_streaming() && !method.is_server_streaming() {
                    unary_methods.insert(route.clone());
                    input_types.insert(route.clone(), method.input().full_name().to_string());
                    output_types.insert(route, method.output().full_name().to_string());
                }
            }
        }

        let index = Self {
            all_methods,
            unary_methods,
            input_types,
            output_types,
        };
        index.validate_interceptable_list(SERVICE_OPEN_SHELL, INTERCEPTABLE_METHODS)?;
        if sandbox_updates.is_some() {
            index.validate_interceptable_list(
                SERVICE_SANDBOX_UPDATES,
                INTERCEPTABLE_SANDBOX_UPDATE_METHODS,
            )?;
        }
        if frozen_policies.is_some() {
            index.validate_interceptable_list(
                SERVICE_FROZEN_POLICIES,
                INTERCEPTABLE_FROZEN_POLICY_METHODS,
            )?;
        }
        Ok(index)
    }

    /// The ordinary RPC that a frozen-policy RPC carries under another name.
    ///
    /// A gate on the ordinary RPC must not be skipped by calling its twin, so
    /// the gateway refuses the twin until an interceptor binds it as well.
    #[must_use]
    pub fn ordinary_twin(service: &str, method: &str) -> Option<(&'static str, &'static str)> {
        match (service, method) {
            (SERVICE_FROZEN_POLICIES, "CreateSandbox") => {
                Some((SERVICE_OPEN_SHELL, "CreateSandbox"))
            }
            (SERVICE_FROZEN_POLICIES, "UpdateGlobalConfig") => {
                Some((SERVICE_OPEN_SHELL, "UpdateConfig"))
            }
            _ => None,
        }
    }

    #[must_use]
    pub fn is_interceptable(&self, service: &str, method: &str) -> bool {
        let allowed = match service {
            SERVICE_OPEN_SHELL => INTERCEPTABLE_METHODS,
            SERVICE_SANDBOX_UPDATES => INTERCEPTABLE_SANDBOX_UPDATE_METHODS,
            SERVICE_FROZEN_POLICIES => INTERCEPTABLE_FROZEN_POLICY_METHODS,
            _ => return false,
        };
        allowed.contains(&method) && self.unary_methods.contains(&format!("{service}/{method}"))
    }

    #[must_use]
    pub fn input_type(&self, service: &str, method: &str) -> Option<&str> {
        self.input_types
            .get(&format!("{service}/{method}"))
            .map(String::as_str)
    }

    #[must_use]
    pub fn output_type(&self, service: &str, method: &str) -> Option<&str> {
        self.output_types
            .get(&format!("{service}/{method}"))
            .map(String::as_str)
    }

    fn validate_interceptable_list(&self, service: &str, methods: &[&str]) -> Result<()> {
        let mut stale = Vec::new();
        let mut streaming = Vec::new();
        for method in methods {
            let route = format!("{service}/{method}");
            if !self.all_methods.contains(&route) {
                stale.push(route);
            } else if !self.unary_methods.contains(&route) {
                streaming.push(route);
            }
        }
        if !stale.is_empty() {
            return Err(InterceptorError::Config(format!(
                "interceptable route list has stale methods: {stale:?}"
            )));
        }
        if !streaming.is_empty() {
            return Err(InterceptorError::Config(format!(
                "interceptable route list has streaming methods: {streaming:?}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use prost::Message;
    use prost_types::{FileDescriptorSet, ServiceDescriptorProto};

    use super::*;

    fn descriptor_set() -> FileDescriptorSet {
        FileDescriptorSet::decode(openshell_core::FILE_DESCRIPTOR_SET).unwrap()
    }

    fn service_mut<'a>(
        descriptors: &'a mut FileDescriptorSet,
        name: &str,
    ) -> &'a mut ServiceDescriptorProto {
        descriptors
            .file
            .iter_mut()
            .filter(|file| file.package.as_deref() == Some("openshell.v1"))
            .flat_map(|file| &mut file.service)
            .find(|service| service.name.as_deref() == Some(name))
            .unwrap()
    }

    #[test]
    fn open_shell_only_descriptor_set_is_accepted() {
        let mut descriptors = descriptor_set();
        for file in &mut descriptors.file {
            file.service.retain(|service| {
                file.package.as_deref() == Some("openshell.v1")
                    && service.name.as_deref() == Some("OpenShell")
            });
        }

        let index = OpenShellRouteIndex::from_descriptor_set(&descriptors.encode_to_vec()).unwrap();
        for method in INTERCEPTABLE_METHODS {
            assert!(index.is_interceptable(SERVICE_OPEN_SHELL, method));
            assert!(index.input_type(SERVICE_OPEN_SHELL, method).is_some());
            assert!(index.output_type(SERVICE_OPEN_SHELL, method).is_some());
        }
        assert!(!index.is_interceptable(SERVICE_SANDBOX_UPDATES, "UpdateSandbox"));
        assert!(
            index
                .input_type(SERVICE_SANDBOX_UPDATES, "UpdateSandbox")
                .is_none()
        );
        assert!(
            index
                .output_type(SERVICE_SANDBOX_UPDATES, "UpdateSandbox")
                .is_none()
        );
    }

    #[test]
    fn missing_open_shell_service_is_rejected() {
        let mut descriptors = descriptor_set();
        for file in &mut descriptors.file {
            file.service
                .retain(|service| service.name.as_deref() != Some("OpenShell"));
        }

        let error =
            OpenShellRouteIndex::from_descriptor_set(&descriptors.encode_to_vec()).unwrap_err();
        assert!(error.to_string().contains(&format!(
            "descriptor set does not contain service '{SERVICE_OPEN_SHELL}'"
        )));
    }

    #[test]
    fn present_sandbox_updates_service_requires_update_sandbox() {
        let mut descriptors = descriptor_set();
        service_mut(&mut descriptors, "SandboxUpdates")
            .method
            .clear();

        let error =
            OpenShellRouteIndex::from_descriptor_set(&descriptors.encode_to_vec()).unwrap_err();
        assert!(error.to_string().contains("stale methods"));
        assert!(
            error
                .to_string()
                .contains("openshell.v1.SandboxUpdates/UpdateSandbox")
        );
    }

    #[test]
    fn streaming_update_sandbox_is_rejected() {
        for (client_streaming, server_streaming) in [(true, false), (false, true), (true, true)] {
            let mut descriptors = descriptor_set();
            let method = &mut service_mut(&mut descriptors, "SandboxUpdates").method[0];
            assert_eq!(method.name.as_deref(), Some("UpdateSandbox"));
            method.client_streaming = Some(client_streaming);
            method.server_streaming = Some(server_streaming);

            let error =
                OpenShellRouteIndex::from_descriptor_set(&descriptors.encode_to_vec()).unwrap_err();
            assert!(error.to_string().contains("streaming methods"));
            assert!(
                error
                    .to_string()
                    .contains("openshell.v1.SandboxUpdates/UpdateSandbox")
            );
        }
    }

    #[test]
    fn unlisted_sandbox_update_methods_are_not_interceptable() {
        let mut descriptors = descriptor_set();
        let service = service_mut(&mut descriptors, "SandboxUpdates");
        let mut future_method = service.method[0].clone();
        future_method.name = Some("FutureUnaryMethod".to_string());
        service.method.push(future_method);

        let index = OpenShellRouteIndex::from_descriptor_set(&descriptors.encode_to_vec()).unwrap();
        assert!(index.is_interceptable(SERVICE_SANDBOX_UPDATES, "UpdateSandbox"));
        assert!(!index.is_interceptable(SERVICE_SANDBOX_UPDATES, "FutureUnaryMethod"));
        assert_eq!(
            index.input_type(SERVICE_SANDBOX_UPDATES, "FutureUnaryMethod"),
            Some("openshell.v1.UpdateSandboxRequest")
        );
    }

    #[test]
    fn open_shell_allowlist_validation_remains_required() {
        let mut missing_method = descriptor_set();
        service_mut(&mut missing_method, "OpenShell")
            .method
            .retain(|method| method.name.as_deref() != Some("CreateSandbox"));
        let error =
            OpenShellRouteIndex::from_descriptor_set(&missing_method.encode_to_vec()).unwrap_err();
        assert!(error.to_string().contains("stale methods"));
        assert!(
            error
                .to_string()
                .contains("openshell.v1.OpenShell/CreateSandbox")
        );

        let mut streaming_method = descriptor_set();
        let method = service_mut(&mut streaming_method, "OpenShell")
            .method
            .iter_mut()
            .find(|method| method.name.as_deref() == Some("CreateSandbox"))
            .unwrap();
        method.server_streaming = Some(true);
        let error = OpenShellRouteIndex::from_descriptor_set(&streaming_method.encode_to_vec())
            .unwrap_err();
        assert!(error.to_string().contains("streaming methods"));
        assert!(
            error
                .to_string()
                .contains("openshell.v1.OpenShell/CreateSandbox")
        );
    }

    #[test]
    fn interceptable_entries_match_real_unary_methods() {
        OpenShellRouteIndex::from_descriptor_set(openshell_core::FILE_DESCRIPTOR_SET).unwrap();
    }

    #[test]
    fn only_explicitly_allowed_write_methods_are_interceptable() {
        let index =
            OpenShellRouteIndex::from_descriptor_set(openshell_core::FILE_DESCRIPTOR_SET).unwrap();
        assert!(index.is_interceptable("openshell.v1.OpenShell", "CreateSandbox"));
        assert!(index.is_interceptable(SERVICE_SANDBOX_UPDATES, "UpdateSandbox"));
        assert!(!index.is_interceptable(SERVICE_OPEN_SHELL, "UpdateSandbox"));
        assert!(!index.is_interceptable(SERVICE_SANDBOX_UPDATES, "CreateSandbox"));
        assert_eq!(
            index.input_type(SERVICE_OPEN_SHELL, "CreateSandbox"),
            Some("openshell.v1.CreateSandboxRequest")
        );
        assert_eq!(
            index.input_type(SERVICE_SANDBOX_UPDATES, "UpdateSandbox"),
            Some("openshell.v1.UpdateSandboxRequest")
        );
        assert_eq!(
            index.output_type(SERVICE_SANDBOX_UPDATES, "UpdateSandbox"),
            Some("openshell.v1.SandboxResponse")
        );
        assert!(
            index
                .input_type(SERVICE_OPEN_SHELL, "UpdateSandbox")
                .is_none()
        );
        // The frozen-policy twins of two ordinary mutations are bindable, and
        // each names the ordinary RPC it must not let callers skip.
        for (method, input, twin) in [
            (
                "CreateSandbox",
                "openshell.v1.CreateFrozenSandboxRequest",
                "CreateSandbox",
            ),
            (
                "UpdateGlobalConfig",
                "openshell.v1.UpdateFrozenGlobalConfigRequest",
                "UpdateConfig",
            ),
        ] {
            assert!(index.is_interceptable(SERVICE_FROZEN_POLICIES, method));
            assert_eq!(
                index.input_type(SERVICE_FROZEN_POLICIES, method),
                Some(input)
            );
            assert_eq!(
                OpenShellRouteIndex::ordinary_twin(SERVICE_FROZEN_POLICIES, method),
                Some((SERVICE_OPEN_SHELL, twin))
            );
            assert!(index.is_interceptable(SERVICE_OPEN_SHELL, twin));
        }
        assert!(!index.is_interceptable(SERVICE_FROZEN_POLICIES, "GetPolicy"));
        assert!(!index.is_interceptable(SERVICE_FROZEN_POLICIES, "GetConfig"));
        assert_eq!(
            OpenShellRouteIndex::ordinary_twin(SERVICE_OPEN_SHELL, "CreateSandbox"),
            None
        );
        assert!(index.is_interceptable("openshell.v1.OpenShell", "StopSandbox"));
        assert!(index.is_interceptable("openshell.v1.OpenShell", "StartSandbox"));
        assert!(index.is_interceptable("openshell.v1.OpenShell", "SuspendSandbox"));
        assert!(index.is_interceptable("openshell.v1.OpenShell", "ResumeSandbox"));
        assert!(index.is_interceptable("openshell.v1.OpenShell", "UpdateConfig"));
        assert!(index.is_interceptable("openshell.v1.OpenShell", "SubmitPolicyAnalysis"));
        assert!(!index.is_interceptable("openshell.v1.OpenShell", "Health"));
        assert!(!index.is_interceptable("openshell.v1.OpenShell", "GetSandbox"));
        assert!(!index.is_interceptable("openshell.v1.OpenShell", "WatchSandbox"));
        assert!(!index.is_interceptable("openshell.v1.OpenShell", "FutureUnaryMethod"));
        assert_eq!(
            index.output_type("openshell.v1.OpenShell", "CreateSandbox"),
            Some("openshell.v1.SandboxResponse")
        );
    }
}
