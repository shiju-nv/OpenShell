// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Check service ports against the compute driver's decision for a sandbox.

use crate::proto::{IngressScope, SandboxIngressAdmission};
use std::collections::BTreeSet;

impl SandboxIngressAdmission {
    /// The backend can reach every TCP port on the sandbox's own loopback.
    pub const ALL_ISOLATED_LOOPBACK_PORTS: Self = Self {
        scope: IngressScope::IsolatedLoopback as i32,
        all_ports: true,
        ports: Vec::new(),
    };

    /// The backend cannot forward service connections.
    pub const UNSUPPORTED: Self = Self {
        scope: IngressScope::Unsupported as i32,
        all_ports: false,
        ports: Vec::new(),
    };
}

/// Validated ingress scope and port set for one sandbox.
#[derive(Debug)]
pub struct IngressAdmission {
    scope: IngressScope,
    // An absent set allows every valid port.
    ports: Option<BTreeSet<u32>>,
}

impl IngressAdmission {
    /// Read the saved decision. Drivers using legacy forwarding may omit it.
    pub fn from_status(
        admission: Option<&SandboxIngressAdmission>,
        required: bool,
    ) -> Result<Self, &'static str> {
        let Some(admission) = admission else {
            return if required {
                Err("no saved service ports for this sandbox. Recreate the sandbox")
            } else {
                Ok(Self {
                    scope: IngressScope::Unspecified,
                    ports: None,
                })
            };
        };
        let scope = IngressScope::try_from(admission.scope)
            .map_err(|_| "unknown service forwarding destination")?;
        if scope == IngressScope::Unspecified {
            return Err(
                "allowed service ports are unavailable for this sandbox. Recreate the sandbox",
            );
        }
        if (admission.all_ports && !admission.ports.is_empty())
            || (scope == IngressScope::Unsupported
                && (admission.all_ports || !admission.ports.is_empty()))
            || admission.ports.len() > 65535
        {
            return Err("invalid service port list from the compute driver");
        }
        let mut ports = BTreeSet::new();
        for &port in &admission.ports {
            if !(1..=65535).contains(&port) || !ports.insert(port) {
                return Err("allowed service ports must be unique and between 1 and 65535");
            }
        }
        Ok(Self {
            scope,
            ports: (!admission.all_ports).then_some(ports),
        })
    }

    /// The network used by admitted service connections.
    pub fn scope(&self) -> IngressScope {
        self.scope
    }

    /// Return the network scope if the driver admits the target port.
    pub fn admit_port(&self, port: u32) -> Result<IngressScope, &'static str> {
        if !(1..=65535).contains(&port) {
            return Err("target port must be between 1 and 65535");
        }
        if self.scope == IngressScope::Unsupported {
            return Err("the compute driver does not support service forwarding");
        }
        if self
            .ports
            .as_ref()
            .is_some_and(|ports| !ports.contains(&port))
        {
            return Err("the compute driver does not allow this target port");
        }
        Ok(self.scope)
    }
}
