// SPDX-License-Identifier: Apache-2.0

//! Outcome of a refused signal or scheduling syscall.
//!
//! The broker mediates these calls next to network ones. A mediator returns
//! [`ProcessMediationError::Denied`] only for its own refusals. Errors from the
//! kernel, such as ESRCH or an EPERM from `pidfd_send_signal`, are
//! [`ProcessMediationError::Failed`] and are not a decision about the workload.

use std::io;

use crate::linux::proc_status::thread_group_id;
use crate::linux::process_sched;
use crate::linux::seccomp_notify::{Notification, scalar_int};

/// Why the broker did not complete a signal or scheduling syscall.
#[derive(Debug)]
pub enum ProcessMediationError {
    /// The broker refused the call. The workload sees EPERM.
    Denied,
    /// The call failed with this error, which the workload also sees.
    Failed(io::Error),
}

impl ProcessMediationError {
    /// A failure with this errno.
    pub fn errno(errno: i32) -> Self {
        Self::Failed(io::Error::from_raw_os_error(errno))
    }

    /// The errno the workload sees.
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::Denied => Some(libc::EPERM),
            Self::Failed(error) => error.raw_os_error(),
        }
    }
}

impl From<io::Error> for ProcessMediationError {
    fn from(error: io::Error) -> Self {
        Self::Failed(error)
    }
}

/// Report the error that answered one signal or scheduling notification.
pub(crate) fn report_mediation_error(notification: Notification, error: &ProcessMediationError) {
    let syscall = syscall_name(i64::from(notification.syscall));
    let tid = notification.tid;
    match error {
        ProcessMediationError::Denied => {
            tracing::warn!(
                tid,
                syscall,
                "sandbox process mediation denied (tid={tid}, syscall={syscall})"
            );
            emit_denial(notification, syscall);
        }
        ProcessMediationError::Failed(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ESRCH | libc::EINVAL | libc::EFAULT | libc::EPERM)
            ) =>
        {
            tracing::debug!(tid, syscall, %error, "sandbox process syscall failed as it would natively");
        }
        ProcessMediationError::Failed(error) => {
            tracing::warn!(tid, syscall, %error, "sandbox process mediation failed (tid={tid}, syscall={syscall}): {error}");
        }
    }
}

fn emit_denial(notification: Notification, syscall: &str) {
    let target = target_pid(notification);
    let mut event = openshell_ocsf::ProcessActivityBuilder::new(openshell_ocsf::ctx::ctx())
        .activity(openshell_ocsf::ActivityId::Other)
        .action(openshell_ocsf::ActionId::Denied)
        .disposition(openshell_ocsf::DispositionId::Blocked)
        .severity(openshell_ocsf::SeverityId::Medium)
        .status(openshell_ocsf::StatusId::Failure)
        .actor_process(process(
            thread_group_id(notification.tid).unwrap_or(notification.tid),
        ))
        .message(format!("{syscall} denied for target {target}"));
    if let Ok(target) = u32::try_from(target)
        && target > 0
    {
        event = event.process(process(target));
    }
    openshell_ocsf::ocsf_emit!(event.build());
}

fn process(pid: u32) -> openshell_ocsf::Process {
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map_or_else(|_| "unknown".to_string(), |comm| comm.trim().to_string());
    openshell_ocsf::Process::new(&name, i64::from(pid))
}

fn target_pid(notification: Notification) -> i32 {
    let argument = process_sched::mediated_syscall(i64::from(notification.syscall))
        .map_or(0, |mediated| usize::from(mediated.pid_argument));
    scalar_int(notification.args[argument])
}

fn syscall_name(syscall: i64) -> &'static str {
    match syscall {
        libc::SYS_kill => "kill",
        libc::SYS_rt_sigqueueinfo => "rt_sigqueueinfo",
        libc::SYS_tkill => "tkill",
        libc::SYS_tgkill => "tgkill",
        libc::SYS_rt_tgsigqueueinfo => "rt_tgsigqueueinfo",
        _ => process_sched::mediated_syscall(syscall).map_or("unknown", |mediated| mediated.name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notification(syscall: i64, args: [u64; 6]) -> Notification {
        Notification {
            id: 1,
            tid: std::process::id(),
            syscall: i32::try_from(syscall).unwrap(),
            args,
        }
    }

    fn denial_events(syscall: i64, args: [u64; 6]) -> Vec<serde_json::Value> {
        let capture = openshell_ocsf::test_support::OcsfCapture::default();
        let _guard = capture.install();
        report_mediation_error(notification(syscall, args), &ProcessMediationError::Denied);
        capture.json_events()
    }

    #[test]
    fn denial_names_syscall_caller_and_target() {
        let target = u64::from(std::process::id());

        // Each syscall carries its target in a different argument position.
        for (syscall, name, args) in [
            (
                libc::SYS_setpriority,
                "setpriority",
                [0, target, 0, 0, 0, 0],
            ),
            (libc::SYS_kill, "kill", [target, 9, 0, 0, 0, 0]),
            (libc::SYS_tgkill, "tgkill", [target, 1, 9, 0, 0, 0]),
        ] {
            let events = denial_events(syscall, args);

            assert_eq!(events.len(), 1, "{name}");
            assert_eq!(events[0]["class_uid"], 1007);
            assert_eq!(events[0]["severity_id"], 3);
            assert_eq!(events[0]["action_id"], 2);
            assert_eq!(events[0]["actor"]["process"]["pid"], target);
            assert_eq!(events[0]["process"]["pid"], target);
            assert_eq!(
                events[0]["message"],
                format!("{name} denied for target {target}")
            );
        }
    }

    #[test]
    fn kernel_errors_emit_no_event() {
        let capture = openshell_ocsf::test_support::OcsfCapture::default();
        let _guard = capture.install();

        // A kernel EPERM, for example from a signal to a task with other
        // credentials, is not a broker decision.
        for errno in [
            libc::ESRCH,
            libc::EINVAL,
            libc::EFAULT,
            libc::EPERM,
            libc::ENOSYS,
        ] {
            report_mediation_error(
                notification(libc::SYS_kill, [4_000_000, 0, 0, 0, 0, 0]),
                &ProcessMediationError::errno(errno),
            );
        }

        assert!(capture.events().is_empty());
    }
}
