// SPDX-License-Identifier: Apache-2.0

use std::time::Instant;

/// Prints how long each step of a slow test took, so its log shows where the
/// time went when it runs long.
pub struct Steps {
    start: Instant,
    last: Instant,
}

impl Steps {
    pub fn start() -> Self {
        let now = Instant::now();
        Self {
            start: now,
            last: now,
        }
    }

    /// Report that `step` finished.
    pub fn done(&mut self, step: &str) {
        let now = Instant::now();
        eprintln!(
            "[{:>6.1}s, +{:>5.1}s] {step}",
            (now - self.start).as_secs_f64(),
            (now - self.last).as_secs_f64(),
        );
        self.last = now;
    }
}
