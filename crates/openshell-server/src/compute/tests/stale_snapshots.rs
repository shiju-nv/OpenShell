// SPDX-License-Identifier: Apache-2.0

//! A driver snapshot from a previous runtime generation must not override the
//! current one.

use super::*;
use openshell_core::proto::{ConfigurationAdmissionState, SandboxConfigurationAdmission};

#[derive(Clone, Copy, Debug)]
enum LiveRead {
    Running,
    Suspended,
    Missing,
    Error,
}

/// Restart a stopped sandbox and connect its replacement supervisor, which
/// leaves it Provisioning until the configuration is admitted, then Ready.
/// Then apply the stop snapshot still queued from before the restart while
/// the live driver reports `live_read`. Returns the phase and whether the
/// replacement supervisor session survived.
async fn apply_queued_stop_after_restart(
    live_read: LiveRead,
    running: SandboxPhase,
) -> (SandboxPhase, bool) {
    let driver = ControlledDriver::new();
    let sandbox = sandbox_record(
        "sb-restart-stop",
        "sandbox-restart-stop",
        SandboxPhase::Stopped,
    );
    let id = sandbox.object_id();
    let queued_stop = suspended_driver_sandbox(id, sandbox.object_name());
    let runtime = test_runtime(driver.clone()).await;
    runtime.store.put_message(&sandbox).await.unwrap();

    runtime
        .start_sandbox("default", sandbox.object_name())
        .await
        .unwrap();
    register_test_supervisor_session(&runtime, id);
    runtime
        .supervisor_session_connected(id, "replacement")
        .await
        .unwrap();
    if running == SandboxPhase::Ready {
        let accepted = SandboxConfigurationAdmission {
            instance_id: "configuration-1".into(),
            state: ConfigurationAdmissionState::Accepted.into(),
            policy_version: 1,
            config_revision: 1,
            ..Default::default()
        };
        runtime
            .supervisor_session_admission(id, "session-1", "replacement", &accepted)
            .await
            .unwrap();
    }
    assert_eq!(phase_of(&runtime, id).await, running);

    driver.set_get_outcome(match live_read {
        LiveRead::Running => {
            ControlledGetOutcome::Sandbox(Box::new(ready_driver_sandbox(id, sandbox.object_name())))
        }
        LiveRead::Suspended => ControlledGetOutcome::Sandbox(Box::new(queued_stop.clone())),
        LiveRead::Missing => ControlledGetOutcome::Missing,
        LiveRead::Error => ControlledGetOutcome::Error("injected driver read outage"),
    });
    runtime.apply_sandbox_update(queued_stop).await.unwrap();

    (
        phase_of(&runtime, id).await,
        runtime
            .supervisor_sessions
            .is_current_session(id, "session-1"),
    )
}

async fn phase_of(runtime: &ComputeRuntime, id: &str) -> SandboxPhase {
    let sandbox = runtime
        .store
        .get_message::<Sandbox>(id)
        .await
        .unwrap()
        .unwrap();
    SandboxPhase::try_from(sandbox.phase()).unwrap()
}

/// Regression for #6551. Only a stop the live driver confirms may stop the
/// restarted sandbox and end its replacement supervisor session.
#[tokio::test]
async fn queued_stop_after_restart_needs_a_live_suspension() {
    use SandboxPhase::{Provisioning, Ready, Stopped};
    for (live_read, running, expected, session_kept) in [
        (LiveRead::Running, Provisioning, Provisioning, true),
        (LiveRead::Running, Ready, Ready, true),
        (LiveRead::Missing, Provisioning, Provisioning, true),
        (LiveRead::Missing, Ready, Ready, true),
        (LiveRead::Error, Provisioning, Provisioning, true),
        (LiveRead::Error, Ready, Ready, true),
        (LiveRead::Suspended, Provisioning, Stopped, false),
        (LiveRead::Suspended, Ready, Stopped, false),
    ] {
        assert_eq!(
            Box::pin(apply_queued_stop_after_restart(live_read, running)).await,
            (expected, session_kept),
            "{live_read:?} live read over {running:?}"
        );
    }
}
