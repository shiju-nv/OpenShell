// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Served Agent Sandbox API version shared by one driver and its clones.
//!
//! An Agent Sandbox rollout can change which `agents.x-k8s.io` version the
//! API server serves. The driver reuses a selection for
//! [`SANDBOX_API_VERSION_REVALIDATE_INTERVAL`] and then probes again, so a
//! running driver follows the rollout without a restart.

use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;

/// How long a selected version is reused before it is probed again. Sandbox
/// resource watches check on the same cadence.
pub const SANDBOX_API_VERSION_REVALIDATE_INTERVAL: Duration = Duration::from_secs(30);

/// Gauge set to 1 for the selected Agent Sandbox API version and 0 for each
/// other supported version. The `version` label takes only supported values.
pub const SANDBOX_API_VERSION_METRIC: &str = "openshell_kubernetes_sandbox_api_version_selected";

#[derive(Debug, Clone, Copy)]
struct Selection {
    version: &'static str,
    checked_at: Instant,
}

#[derive(Debug, Default)]
pub struct SandboxApiVersionCache {
    selection: Mutex<Option<Selection>>,
    /// Serializes probes. Waiters reuse a fresh selection or retry if none exists.
    probe: AsyncMutex<()>,
}

impl SandboxApiVersionCache {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `version` as freshly selected, failing if one is cached, like
    /// `OnceCell::set`.
    #[cfg(test)]
    pub fn set(&self, version: &'static str) -> Result<(), &'static str> {
        let mut selection = self.lock();
        if selection.is_some() {
            return Err(version);
        }
        *selection = Some(Selection {
            version,
            checked_at: Instant::now(),
        });
        Ok(())
    }

    /// The cached version, if it was checked within the revalidation interval.
    pub fn fresh(&self) -> Option<&'static str> {
        self.lock()
            .filter(|selection| {
                selection.checked_at.elapsed() < SANDBOX_API_VERSION_REVALIDATE_INTERVAL
            })
            .map(|selection| selection.version)
    }

    /// The cached version regardless of age.
    pub fn cached(&self) -> Option<&'static str> {
        self.lock().map(|selection| selection.version)
    }

    pub async fn lock_probe(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.probe.lock().await
    }

    /// Stores a probe result (`None` when no supported version is served).
    pub fn store(&self, version: Option<&'static str>) {
        *self.lock() = version.map(|version| Selection {
            version,
            checked_at: Instant::now(),
        });
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Selection>> {
        self.selection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Publishes `selected` on [`SANDBOX_API_VERSION_METRIC`].
pub fn record_selected_version(supported: &[&'static str], selected: Option<&str>) {
    for version in supported {
        let value = if selected == Some(*version) { 1.0 } else { 0.0 };
        metrics::gauge!(SANDBOX_API_VERSION_METRIC, "version" => *version).set(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[tokio::test(start_paused = true)]
    async fn selection_is_reused_until_the_revalidation_interval() {
        let cache = SandboxApiVersionCache::new();
        assert_eq!(cache.fresh(), None);
        cache.set("v1beta1").unwrap();
        assert_eq!(cache.set("v1alpha1"), Err("v1alpha1"));
        tokio::time::advance(
            SANDBOX_API_VERSION_REVALIDATE_INTERVAL.saturating_sub(Duration::from_secs(1)),
        )
        .await;
        assert_eq!(cache.fresh(), Some("v1beta1"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(cache.fresh(), None);
        assert_eq!(cache.cached(), Some("v1beta1"));
        cache.store(None);
        assert_eq!(cache.cached(), None);
    }

    #[derive(Default)]
    struct GaugeRecorder(Arc<Mutex<BTreeMap<String, f64>>>);

    struct Gauge(Arc<Mutex<BTreeMap<String, f64>>>, String);

    impl metrics::GaugeFn for Gauge {
        fn increment(&self, _: f64) {}
        fn decrement(&self, _: f64) {}
        fn set(&self, value: f64) {
            self.0.lock().unwrap().insert(self.1.clone(), value);
        }
    }

    impl metrics::Recorder for GaugeRecorder {
        fn describe_counter(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }
        fn describe_gauge(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }
        fn describe_histogram(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }
        fn register_counter(
            &self,
            _: &metrics::Key,
            _: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            metrics::Counter::noop()
        }
        fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
            assert_eq!(key.name(), SANDBOX_API_VERSION_METRIC);
            let labels: Vec<_> = key
                .labels()
                .map(|label| format!("{}={}", label.key(), label.value()))
                .collect();
            metrics::Gauge::from_arc(Arc::new(Gauge(self.0.clone(), labels.join(","))))
        }
        fn register_histogram(
            &self,
            _: &metrics::Key,
            _: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    #[test]
    fn metric_marks_only_the_selected_version() {
        let recorder = GaugeRecorder::default();
        let supported = ["v1beta1", "v1alpha1"];
        let values = recorder.0.clone();
        let snapshot = || values.lock().unwrap().clone();
        metrics::with_local_recorder(&recorder, || {
            record_selected_version(&supported, Some("v1alpha1"));
        });
        assert_eq!(
            snapshot(),
            BTreeMap::from([
                ("version=v1alpha1".into(), 1.0),
                ("version=v1beta1".into(), 0.0)
            ])
        );
        metrics::with_local_recorder(&recorder, || {
            record_selected_version(&supported, Some("v1beta1"));
        });
        assert_eq!(
            snapshot(),
            BTreeMap::from([
                ("version=v1alpha1".into(), 0.0),
                ("version=v1beta1".into(), 1.0)
            ])
        );
        metrics::with_local_recorder(&recorder, || record_selected_version(&supported, None));
        assert_eq!(
            snapshot(),
            BTreeMap::from([
                ("version=v1alpha1".into(), 0.0),
                ("version=v1beta1".into(), 0.0)
            ])
        );
    }
}
