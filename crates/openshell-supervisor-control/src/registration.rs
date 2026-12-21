// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Launch material of a sandbox instance hosted by a supervisor shared by
//! many sandboxes.
//!
//! A sandbox instance is one running generation of a stable Sandbox resource.
//! The gateway assigns instances to the shared supervisor over the private
//! `openshell.supervisor.host.v1` stream; each assignment carries one
//! instance's [`SandboxInstanceRegistration`] as JSON launch material, which
//! the compute driver also persists with the generation so a restarted
//! gateway can recover its assignments. A registration grants the supervisor
//! exactly the per-generation gateway and Sandbox Protocol credentials it
//! carries; it confers no other identity and is never available to a sandbox.

use std::time::Duration;

use openshell_sandbox_backend::boundary_protocol::{SandboxRuntimeDescriptor, SandboxTransport};
use serde::{Deserialize, Serialize};

use crate::proto::SandboxInstanceAssignment;

/// Largest launch material one assignment may carry.
pub const MAX_LAUNCH_MATERIAL_BYTES: usize = 256 * 1024;
/// Largest gateway-wide trust and telemetry data in shared launch material.
///
/// Counts the JSON-encoded additional CA bundle and supervisor OTLP headers and
/// TLS files, leaving the rest of [`MAX_LAUNCH_MATERIAL_BYTES`] to the launch
/// credentials.
pub const MAX_SHARED_TRUST_MATERIAL_BYTES: usize = 192 * 1024;
/// Time a shared supervisor gives a withdrawn sandbox instance's workload to
/// stop before cancelling the instance.
pub const INSTANCE_REMOVAL_GRACE: Duration = Duration::from_secs(20);

/// Why launch material was refused. The message never quotes field values,
/// which include credentials.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RegistrationError(String);

impl RegistrationError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// PEM private key that never appears in `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretPem(String);

impl SecretPem {
    #[must_use]
    pub fn new(pem: String) -> Self {
        Self(pem)
    }

    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretPem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretPem([REDACTED])")
    }
}

/// Proxy interception CA issued for one generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyCaMaterial {
    pub certificate_pem: String,
    pub private_key_pem: SecretPem,
}

/// Operator-owned proxy settings retained with one sandbox generation.
///
/// Persisted in private launch material for recovery, sent over the supervisor
/// assignment stream, and staged in the hosted instance's private directory.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamProxyLaunch {
    pub url: String,
    pub no_proxy: Option<String>,
    pub credential: Option<String>,
    pub auth_allow_insecure: bool,
    pub connect_by_hostname: bool,
    pub ca_bundle_pem: Option<String>,
}

impl std::fmt::Debug for UpstreamProxyLaunch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("UpstreamProxyLaunch([REDACTED])")
    }
}

impl UpstreamProxyLaunch {
    /// Validate the same proxy boundary as dedicated supervisors, without
    /// interpreting paths in another process's filesystem.
    pub fn validate(&self) -> Result<(), RegistrationError> {
        use openshell_core::driver_utils::{
            MAX_UPSTREAM_PROXY_CREDENTIAL_BYTES, UpstreamProxySettings,
            parse_upstream_proxy_credential, validate_upstream_proxy_ca_bundle_pem,
            validate_upstream_proxy_settings,
        };

        validate_upstream_proxy_settings(&UpstreamProxySettings {
            url: Some(&self.url),
            no_proxy: self.no_proxy.as_deref(),
            auth_file: self.credential.as_ref().map(|_| "upstream-proxy-auth"),
            auth_allow_insecure: self.auth_allow_insecure.then_some(true),
            connect_by_hostname: self.connect_by_hostname.then_some(true),
            ca_bundle: self.ca_bundle_pem.as_ref().map(|_| "upstream-proxy-ca.pem"),
            auth_setting_label: Some("proxy credential Secret"),
        })
        .map_err(RegistrationError::new)?;
        if let Some(credential) = &self.credential {
            if u64::try_from(credential.len()).unwrap_or(u64::MAX)
                > MAX_UPSTREAM_PROXY_CREDENTIAL_BYTES
            {
                return Err(RegistrationError::new(
                    "proxy credential exceeds its size limit",
                ));
            }
            parse_upstream_proxy_credential(credential)
                .map_err(|error| RegistrationError::new(format!("proxy credential {error}")))?;
        }
        if let Some(pem) = &self.ca_bundle_pem {
            validate_upstream_proxy_ca_bundle_pem(pem, "shared registration", "proxy_ca_bundle")
                .map_err(RegistrationError::new)?;
        }
        Ok(())
    }
}

/// W3C trace context of the operation that created the generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationTraceContext {
    pub traceparent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracestate: Option<String>,
}

impl RegistrationTraceContext {
    /// The trace context of the current span, for the generation created in
    /// it; `None` outside an exported trace.
    #[must_use]
    pub fn current() -> Option<Self> {
        let environment = openshell_otel::current_trace_context_environment();
        let value = |name: &str| {
            environment
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        };
        value(openshell_otel::TRACEPARENT_ENV).map(|traceparent| Self {
            traceparent,
            tracestate: value(openshell_otel::TRACESTATE_ENV),
        })
    }
}

/// Trusted launch material for one sandbox instance on a shared supervisor.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxInstanceRegistration {
    /// Route handle the runtime names; also the instance's key on the host.
    pub route: String,
    pub sandbox_id: String,
    pub sandbox_name: String,
    /// Supervisor-side launch descriptor using the routed transport.
    pub runtime_descriptor: SandboxRuntimeDescriptor,
    /// Gateway-issued credentials for exactly this generation.
    pub auth: openshell_core::jwt::SupervisorAuthBundle,
    /// Encoded `MainProcessConfig` for the canonical process.
    pub main_process_spec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Workload image recorded in the instance's OCSF events.
    #[serde(default)]
    pub container_image: String,
    pub proxy_ca: ProxyCaMaterial,
    /// Operator destination CA bundle (PEM) the instance appends to its
    /// sandbox trust bundle. Omitted when unset so supervisors that refuse it
    /// still accept the material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_ca_bundle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<UpstreamProxyLaunch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_context: Option<RegistrationTraceContext>,
}

/// Trusted preparation of a physical runtime before a sandbox claims it.
///
/// Contains only public TLS trust and immutable runtime coordinates. A host
/// reserves one slot and queues authenticated connections, without starting
/// a sandbox instance or obtaining operational credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedRuntimeRegistration {
    pub route: String,
    pub runtime_descriptor: SandboxRuntimeDescriptor,
}

impl PreparedRuntimeRegistration {
    pub fn validate(&self) -> Result<(), RegistrationError> {
        openshell_sandbox_backend::runtime_routed::validate_route_handle(&self.route)
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        openshell_sandbox_backend::validate_prepared_runtime_coordinates(&self.runtime_descriptor)
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        match &self.runtime_descriptor.transport {
            SandboxTransport::RuntimeInitiatedRouted { route, .. } if route == &self.route => {
                Ok(())
            }
            _ => Err(RegistrationError::new(
                "prepared runtime requires its routed transport",
            )),
        }
    }

    pub fn to_assignment(&self) -> Result<SandboxInstanceAssignment, RegistrationError> {
        self.validate()?;
        let launch_material = serde_json::to_vec(self)
            .map_err(|_| RegistrationError::new("could not encode prepared runtime"))?;
        if launch_material.len() > MAX_LAUNCH_MATERIAL_BYTES {
            return Err(RegistrationError::new(
                "prepared runtime material is too large",
            ));
        }
        Ok(SandboxInstanceAssignment {
            route: self.route.clone(),
            generation: self.runtime_descriptor.generation.clone(),
            launch_material,
            prepared: true,
            ..Default::default()
        })
    }

    pub fn from_assignment(
        assignment: &SandboxInstanceAssignment,
    ) -> Result<Self, RegistrationError> {
        if !assignment.prepared
            || !assignment.sandbox_id.is_empty()
            || assignment.takeover.is_some()
            || assignment.launch_material.len() > MAX_LAUNCH_MATERIAL_BYTES
        {
            return Err(RegistrationError::new(
                "invalid prepared runtime assignment",
            ));
        }
        let registration: Self = serde_json::from_slice(&assignment.launch_material)
            .map_err(|_| RegistrationError::new("invalid prepared runtime material"))?;
        registration.validate()?;
        if registration.route != assignment.route
            || registration.runtime_descriptor.generation != assignment.generation
        {
            return Err(RegistrationError::new(
                "prepared assignment does not match its material",
            ));
        }
        Ok(registration)
    }

    /// Activation may supply only the logical identity. All physical
    /// coordinates, including the TLS pin, must remain exactly as prepared.
    pub fn validate_activation(
        &self,
        registration: &SandboxInstanceRegistration,
    ) -> Result<(), RegistrationError> {
        registration.validate()?;
        let mut descriptor = registration.runtime_descriptor.clone();
        descriptor.boundary_id.clear();
        if registration.route != self.route || descriptor != self.runtime_descriptor {
            return Err(RegistrationError::new(
                "activation does not match the prepared runtime",
            ));
        }
        Ok(())
    }
}

impl std::fmt::Debug for SandboxInstanceRegistration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SandboxInstanceRegistration")
            .field("route", &self.route)
            .field("sandbox_id", &self.sandbox_id)
            .field("sandbox_name", &self.sandbox_name)
            .field("runtime_descriptor", &self.runtime_descriptor)
            .field("auth", &self.auth)
            .field("workdir", &self.workdir)
            .field("container_image", &self.container_image)
            .finish_non_exhaustive()
    }
}

impl SandboxInstanceRegistration {
    /// Check that every part of the registration names the same sandbox,
    /// generation, launch session, and route.
    pub fn validate(&self) -> Result<(), RegistrationError> {
        openshell_sandbox_backend::runtime_routed::validate_route_handle(&self.route)
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        let descriptor = &self.runtime_descriptor;
        match &descriptor.transport {
            SandboxTransport::RuntimeInitiatedRouted { route, .. } if *route == self.route => {}
            _ => {
                return Err(RegistrationError::new(
                    "shared supervisor sandbox instances require this route's routed transport",
                ));
            }
        }
        openshell_sandbox_backend::validate_runtime_coordinates(descriptor)
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        if self.sandbox_id.is_empty() || descriptor.boundary_id != self.sandbox_id {
            return Err(RegistrationError::new(
                "runtime descriptor does not match the registered sandbox",
            ));
        }
        if descriptor.generation != self.auth.runtime_generation.as_str()
            || descriptor.session_id != self.auth.session_id
        {
            return Err(RegistrationError::new(
                "launch credentials do not match the runtime generation",
            ));
        }
        self.auth
            .validate()
            .map_err(|error| RegistrationError::new(error.to_string()))?;
        openshell_core::sandbox_env::MainProcessConfig::decode(&self.main_process_spec)
            .map_err(RegistrationError::new)?;
        if self.proxy_ca.certificate_pem.is_empty()
            || self.proxy_ca.private_key_pem.expose_secret().is_empty()
        {
            return Err(RegistrationError::new("proxy CA material is required"));
        }
        if let Some(proxy) = &self.upstream_proxy {
            proxy.validate()?;
        }
        Ok(())
    }

    /// Encode this registration as the launch material of one assignment.
    pub fn to_assignment(&self) -> Result<SandboxInstanceAssignment, RegistrationError> {
        let launch_material = serde_json::to_vec(self).map_err(|error| {
            RegistrationError::new(format!("encode sandbox instance registration: {error}"))
        })?;
        if launch_material.len() > MAX_LAUNCH_MATERIAL_BYTES {
            return Err(RegistrationError::new(
                "sandbox instance launch material is too large",
            ));
        }
        Ok(SandboxInstanceAssignment {
            route: self.route.clone(),
            sandbox_id: self.sandbox_id.clone(),
            generation: self.auth.runtime_generation.to_string(),
            launch_material,
            takeover: None,
            prepared: false,
        })
    }

    /// Decode persisted or transmitted launch material without validating
    /// it. Decoder errors are not reported, because they can quote field
    /// values, including credentials.
    pub fn from_launch_material(material: &[u8]) -> Result<Self, RegistrationError> {
        if material.len() > MAX_LAUNCH_MATERIAL_BYTES {
            return Err(RegistrationError::new(
                "sandbox instance launch material is too large",
            ));
        }
        serde_json::from_slice(material).map_err(|_| {
            RegistrationError::new("sandbox instance launch material is not a valid registration")
        })
    }

    /// Decode and validate one assignment's launch material, checking that
    /// the assignment's own identifiers agree with it.
    pub fn from_assignment(
        assignment: &SandboxInstanceAssignment,
    ) -> Result<Self, RegistrationError> {
        if assignment.prepared {
            return Err(RegistrationError::new(
                "prepared runtime has no sandbox registration",
            ));
        }
        let registration = Self::from_launch_material(&assignment.launch_material)?;
        if registration.route != assignment.route
            || registration.sandbox_id != assignment.sandbox_id
            || registration.auth.runtime_generation.as_str() != assignment.generation
        {
            return Err(RegistrationError::new(
                "sandbox instance assignment does not match its launch material",
            ));
        }
        registration.validate()?;
        Ok(registration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upstream_proxy() -> UpstreamProxyLaunch {
        UpstreamProxyLaunch {
            url: "https://proxy.example:3130".to_string(),
            no_proxy: Some("internal.example".to_string()),
            credential: Some("operator:private-proxy-password".to_string()),
            auth_allow_insecure: false,
            connect_by_hostname: true,
            ca_bundle_pem: None,
        }
    }

    #[test]
    fn upstream_proxy_launch_roundtrips_without_debugging_credentials() {
        let proxy = upstream_proxy();
        proxy.validate().unwrap();
        let decoded: UpstreamProxyLaunch =
            serde_json::from_slice(&serde_json::to_vec(&proxy).unwrap()).unwrap();
        decoded.validate().unwrap();
        assert_eq!(decoded.url, proxy.url);
        assert_eq!(decoded.credential, proxy.credential);
        assert_eq!(decoded.no_proxy, proxy.no_proxy);
        assert!(decoded.connect_by_hostname);
        assert!(!format!("{decoded:?}").contains("private-proxy-password"));
    }

    #[test]
    fn upstream_proxy_launch_refuses_invalid_boundaries_without_quoting_secrets() {
        let cases = [
            UpstreamProxyLaunch {
                url: "http://proxy.example:3128".to_string(),
                ..upstream_proxy()
            },
            UpstreamProxyLaunch {
                url: "http://operator:private-proxy-password@proxy.example:3128".to_string(),
                ..upstream_proxy()
            },
            UpstreamProxyLaunch {
                credential: Some("private-proxy-password".to_string()),
                ..upstream_proxy()
            },
            UpstreamProxyLaunch {
                credential: Some(format!("operator:{}", "x".repeat(4096))),
                ..upstream_proxy()
            },
            UpstreamProxyLaunch {
                ca_bundle_pem: Some("private-proxy-password".to_string()),
                ..upstream_proxy()
            },
        ];
        for proxy in cases {
            let error = proxy.validate().unwrap_err().to_string();
            assert!(!error.contains("private-proxy-password"), "{error}");
        }
        let acknowledged = UpstreamProxyLaunch {
            url: "http://proxy.example:3128".to_string(),
            auth_allow_insecure: true,
            ..upstream_proxy()
        };
        acknowledged.validate().unwrap();
    }

    #[test]
    fn assignments_must_agree_with_their_launch_material() {
        let mismatched = SandboxInstanceAssignment {
            route: "rt-0123456789abcdef".to_string(),
            sandbox_id: "sandbox".to_string(),
            generation: "gen".to_string(),
            launch_material: b"{}".to_vec(),
            takeover: None,
            prepared: false,
        };
        let error = SandboxInstanceRegistration::from_assignment(&mismatched).unwrap_err();
        assert!(error.to_string().contains("not a valid registration"));
        let oversized = SandboxInstanceAssignment {
            launch_material: vec![b' '; MAX_LAUNCH_MATERIAL_BYTES + 1],
            ..mismatched
        };
        assert!(
            SandboxInstanceRegistration::from_assignment(&oversized)
                .unwrap_err()
                .to_string()
                .contains("too large")
        );
    }
}
