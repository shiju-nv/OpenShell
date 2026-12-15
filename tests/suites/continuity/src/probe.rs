// SPDX-License-Identifier: Apache-2.0

//! Reading the running sandbox's process identity before and after disruption.

#[derive(Debug)]
pub struct Probe {
    pub fingerprint: String,
    before: ProcessIdentity,
    after: ProcessIdentity,
}

#[derive(Debug)]
struct ProcessIdentity {
    boot_id: String,
    start_ticks: u64,
}

impl Probe {
    /// Parse the seed host key and the two PID 1 snapshots, each containing
    /// the kernel boot ID and the process's stat line.
    pub fn parse(output: &str) -> testkit::Result<Self> {
        let mut lines = output.lines();
        let mut next = |what: &str| {
            lines
                .next()
                .ok_or_else(|| testkit::Error::msg(format!("no {what} line")))
        };
        let fingerprint = next("seed fingerprint")?.to_string();
        let before = ProcessIdentity::parse(next("seed boot ID")?, next("seed PID 1 stat")?)?;
        let after = ProcessIdentity::parse(next("current boot ID")?, next("current PID 1 stat")?)?;
        Ok(Self {
            fingerprint,
            before,
            after,
        })
    }

    pub fn restarted(&self) -> bool {
        // Start ticks are relative to a single boot and independent of wall-clock changes.
        self.before.boot_id != self.after.boot_id
            || self.after.start_ticks > self.before.start_ticks
    }
}

impl ProcessIdentity {
    fn parse(boot_id: &str, stat: &str) -> testkit::Result<Self> {
        testkit::ensure!(!boot_id.is_empty(), "empty boot ID");
        // The command name in field 2 may hold spaces, so count fields after
        // its closing parenthesis. The start time is field 22.
        let start_ticks = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(19))
            .ok_or_else(|| testkit::Error::msg(format!("no start time in {stat:?}")))?
            .parse()
            .map_err(|err| testkit::Error::msg(format!("invalid start time in {stat:?}: {err}")))?;
        Ok(Self {
            boot_id: boot_id.to_string(),
            start_ticks,
        })
    }
}
