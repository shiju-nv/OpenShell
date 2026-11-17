// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Checks the full raw `SandboxStatus` literal for the next minor release.

use openshell_sdk::raw::proto::SandboxStatus;

#[test]
fn sandbox_status_supports_an_exhaustive_rust_literal() {
    // List every field so a schema change fails to compile here.
    let status = SandboxStatus {
        agent_pod: String::new(),
        agent_fd: String::new(),
        sandbox_fd: String::new(),
        conditions: Vec::new(),
        phase: 0,
        current_policy_version: 0,
        main_process_instance_id: String::new(),
        exit_code: None,
        endpoint_statuses: Vec::new(),
        configuration_admission: None,
        configuration_activated: None,
        provisioning: None,
        restart_count: 0,
        next_restart_time: None,
        main_process_started_time: None,
        last_token_grant_failure: None,
        ingress_admission: None,
    };
    assert_eq!(status, SandboxStatus::default());
}
