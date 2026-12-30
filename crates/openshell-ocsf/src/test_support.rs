// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Helpers for asserting on emitted OCSF events in producer tests.

use std::sync::{Arc, LazyLock, Mutex};

use tracing_subscriber::layer::SubscriberExt;

use crate::events::OcsfEvent;
use crate::tracing_layers::{OCSF_TARGET, clone_current_event};

/// Tracing layer that records every OCSF event emitted while installed.
#[derive(Clone, Default)]
pub struct OcsfCapture(Arc<Mutex<Vec<OcsfEvent>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for OcsfCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() == OCSF_TARGET
            && let Some(ocsf) = clone_current_event()
        {
            self.0.lock().expect("capture lock").push(ocsf);
        }
    }
}

/// `tracing` caches callsite interest process-wide. With one live dispatcher,
/// a new callsite takes its interest from whichever thread reaches it first, so
/// a concurrent test without a subscriber can disable the callsite for this
/// capture. A second live dispatcher makes `tracing` consult all of them.
///
/// This does not set the global default, which test binaries may own.
static KEEP_CALLSITES_ENABLED: LazyLock<tracing::Dispatch> =
    LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::registry()));

impl OcsfCapture {
    /// Install as the thread's default subscriber until the guard drops.
    #[must_use]
    pub fn install(&self) -> tracing::subscriber::DefaultGuard {
        LazyLock::force(&KEEP_CALLSITES_ENABLED);
        tracing::subscriber::set_default(tracing_subscriber::registry().with(self.clone()))
    }

    /// Events captured so far.
    #[must_use]
    pub fn events(&self) -> Vec<OcsfEvent> {
        self.0.lock().expect("capture lock").clone()
    }

    /// Events captured so far, as their exported JSON.
    ///
    /// # Panics
    ///
    /// Panics if an event does not serialize.
    #[must_use]
    pub fn json_events(&self) -> Vec<serde_json::Value> {
        self.events()
            .iter()
            .map(|event| event.to_json().expect("serialize OCSF event"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::{BaseEventBuilder, test_sandbox_context};

    fn emit(message: &str) {
        crate::ocsf_emit!(
            BaseEventBuilder::new(&test_sandbox_context())
                .message(message)
                .build()
        );
    }

    #[test]
    fn captures_a_callsite_first_reached_by_a_thread_without_a_subscriber() {
        let capture = OcsfCapture::default();
        let _guard = capture.install();
        let emit_shared = || emit("shared callsite");

        std::thread::scope(|scope| {
            scope.spawn(emit_shared).join().unwrap();
        });
        emit_shared();

        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn captures_events_emitted_while_installed() {
        let capture = OcsfCapture::default();
        {
            let _guard = capture.install();
            emit("captured");
            tracing::info!("not an ocsf event");
        }
        emit("after guard dropped");

        let events = capture.events();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].base().message.as_deref(), Some("captured"));
        assert_eq!(capture.json_events()[0]["message"], "captured");
    }
}
