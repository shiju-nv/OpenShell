// SPDX-License-Identifier: Apache-2.0

//! Supervisor-side observations of service installation report attempts.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use metrics::{
    Unit, counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram,
};
use tokio::time::Instant;

const REPORTS: &str = "openshell_supervisor_service_discovery_reports_total";
pub const REPORT_DURATION: &str = "openshell_supervisor_service_discovery_report_duration_seconds";
const LAST_ACCEPTED: &str =
    "openshell_supervisor_service_discovery_last_accepted_timestamp_seconds";
const INSTALL: &str = "install";
const WITHDRAW: &str = "withdraw";

pub fn describe_and_initialize() {
    describe_counter!(
        REPORTS,
        Unit::Count,
        "Service discovery report attempts by outcome."
    );
    describe_histogram!(
        REPORT_DURATION,
        Unit::Seconds,
        "Time from the first send to acknowledgement for accepted reports, or from the current send to a failed or cancelled attempt."
    );
    describe_gauge!(
        LAST_ACCEPTED,
        Unit::Seconds,
        "Unix time of the latest service discovery report acknowledgement, or zero before the first acknowledgement."
    );
    gauge!(LAST_ACCEPTED).set(0.0);
    for operation in [INSTALL, WITHDRAW] {
        for result in ReportOutcome::ALL {
            let (outcome, reason) = result.labels();
            counter!(REPORTS, "operation" => operation, "outcome" => outcome, "reason" => reason)
                .increment(0);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ReportOutcome {
    Accepted,
    AckTimeout,
    Superseded,
    SendFailed,
    SessionClosed,
}

impl ReportOutcome {
    const ALL: [Self; 5] = [
        Self::Accepted,
        Self::AckTimeout,
        Self::Superseded,
        Self::SendFailed,
        Self::SessionClosed,
    ];

    const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Accepted => ("accepted", "none"),
            Self::AckTimeout => ("failed", "ack_timeout"),
            Self::Superseded => ("cancelled", "superseded"),
            Self::SendFailed => ("failed", "send_failed"),
            Self::SessionClosed => ("cancelled", "session_closed"),
        }
    }
}

pub(crate) struct ReportAttempt {
    operation: &'static str,
    started: Instant,
    first_started: Instant,
}

impl ReportAttempt {
    pub(crate) fn start(withdrawal: bool, previous: Option<Self>) -> Self {
        let first_started = previous.map(|attempt| {
            let first_started = attempt.first_started;
            attempt.finish(ReportOutcome::AckTimeout);
            first_started
        });
        let started = Instant::now();
        Self {
            operation: if withdrawal { WITHDRAW } else { INSTALL },
            started,
            first_started: first_started.unwrap_or(started),
        }
    }

    pub(crate) fn finish(self, result: ReportOutcome) {
        let (outcome, reason) = result.labels();
        let accepted = matches!(result, ReportOutcome::Accepted);
        let started = if accepted {
            self.first_started
        } else {
            self.started
        };
        counter!(REPORTS, "operation" => self.operation, "outcome" => outcome, "reason" => reason)
            .increment(1);
        histogram!(REPORT_DURATION, "operation" => self.operation, "outcome" => outcome)
            .record(started.elapsed().as_secs_f64());
        if accepted {
            static ACCEPTED: Mutex<()> = Mutex::new(());
            let _guard = ACCEPTED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            gauge!(LAST_ACCEPTED).set(timestamp.as_secs_f64());
        }
    }
}
