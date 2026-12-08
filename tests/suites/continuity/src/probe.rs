// SPDX-License-Identifier: Apache-2.0

//! Reading `sandbox_intent::verify`'s probe of the running sandbox.

/// What `verify`'s probe printed, with times in seconds since the epoch.
#[derive(Debug, PartialEq)]
pub struct Probe {
    pub seeded: u64,
    pub fingerprint: String,
    /// When the sandbox's first process started.
    pub started: u64,
}

impl Probe {
    /// Parse the probe's output: the marker's two lines, the `btime` line
    /// of `/proc/stat`, the clock tick rate, and `/proc/1/stat`.
    pub fn parse(output: &str) -> testkit::Result<Self> {
        let mut lines = output.lines();
        let mut next = |what: &str| {
            lines
                .next()
                .ok_or_else(|| testkit::Error::msg(format!("no {what} line")))
        };
        let seeded = number(next("seed time")?)?;
        let fingerprint = next("fingerprint")?.to_string();
        let boot = number(
            next("btime")?
                .strip_prefix("btime ")
                .ok_or_else(|| testkit::Error::msg("the btime line has no btime prefix"))?,
        )?;
        let ticks_per_second = number(next("clock tick")?)?;
        testkit::ensure!(ticks_per_second > 0, "the clock tick rate is 0");
        // The command name in field 2 may hold spaces, so count fields after
        // its closing parenthesis. The start time is field 22.
        let stat = next("stat")?;
        let start_ticks = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(19))
            .ok_or_else(|| testkit::Error::msg(format!("no start time in {stat:?}")))?;
        let started = boot + number(start_ticks)? / ticks_per_second;
        Ok(Self {
            seeded,
            fingerprint,
            started,
        })
    }
}

fn number(text: &str) -> testkit::Result<u64> {
    text.trim()
        .parse()
        .map_err(|err| testkit::Error::msg(format!("{text:?} is not a number: {err}")))
}
