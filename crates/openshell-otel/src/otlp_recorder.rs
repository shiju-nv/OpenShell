// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use metrics_util::MetricKind;
use metrics_util::registry::{Registry, Storage};
use opentelemetry::{KeyValue, metrics as otel};

type Descriptions = Mutex<HashMap<(MetricKind, KeyName), (SharedString, &'static str)>>;

/// Metric names and the explicit bucket boundaries they share.
pub type HistogramBuckets = (&'static [&'static str], &'static [f64]);

pub struct OtlpRecorder {
    instruments: Registry<Key, Instruments>,
    descriptions: Arc<Descriptions>,
}

impl OtlpRecorder {
    /// Each entry in `buckets` sets the explicit boundaries for its metric names.
    /// Other histograms use the OpenTelemetry SDK's numeric defaults from 0 to
    /// 10,000. These boundaries are too wide for typical latencies in seconds,
    /// so a seconds histogram without explicit boundaries logs a warning.
    pub fn new(meter: otel::Meter, buckets: &'static [HistogramBuckets]) -> Self {
        let descriptions = Arc::new(Descriptions::default());
        let instruments = Registry::new(Instruments {
            meter,
            descriptions: Arc::clone(&descriptions),
            buckets,
            warned_histograms: Mutex::new(HashSet::new()),
        });
        Self {
            instruments,
            descriptions,
        }
    }

    fn describe(&self, kind: MetricKind, name: KeyName, unit: Option<Unit>, text: SharedString) {
        self.descriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((kind, name), (text, unit.map_or("", ucum_unit)));
    }
}

impl Recorder for OtlpRecorder {
    fn describe_counter(&self, name: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(MetricKind::Counter, name, unit, description);
    }

    fn describe_gauge(&self, name: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(MetricKind::Gauge, name, unit, description);
    }

    fn describe_histogram(&self, name: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(MetricKind::Histogram, name, unit, description);
    }

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        self.instruments
            .get_or_create_counter(key, |series| Counter::from_arc(Arc::clone(series)))
    }

    fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
        self.instruments
            .get_or_create_gauge(key, |series| Gauge::from_arc(Arc::clone(series)))
    }

    fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
        self.instruments
            .get_or_create_histogram(key, |series| Histogram::from_arc(Arc::clone(series)))
    }
}

struct Instruments {
    meter: otel::Meter,
    descriptions: Arc<Descriptions>,
    buckets: &'static [HistogramBuckets],
    warned_histograms: Mutex<HashSet<KeyName>>,
}

impl Instruments {
    fn description(&self, kind: MetricKind, key: &Key) -> (SharedString, &'static str) {
        self.descriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(kind, key.name_shared()))
            .cloned()
            .unwrap_or_default()
    }
}

impl Storage<Key> for Instruments {
    type Counter = Arc<CounterSeries>;
    type Gauge = Arc<GaugeSeries>;
    type Histogram = Arc<HistogramSeries>;

    fn counter(&self, key: &Key) -> Self::Counter {
        let (description, unit) = self.description(MetricKind::Counter, key);
        let instrument = self
            .meter
            .u64_counter(key.name_shared().into_inner())
            .with_description(description)
            .with_unit(unit)
            .build();
        let attributes = attributes(key);
        instrument.add(0, &attributes);
        Arc::new(CounterSeries {
            instrument,
            attributes,
            total: AtomicU64::new(0),
        })
    }

    fn gauge(&self, key: &Key) -> Self::Gauge {
        let (description, unit) = self.description(MetricKind::Gauge, key);
        let instrument = self
            .meter
            .f64_gauge(key.name_shared().into_inner())
            .with_description(description)
            .with_unit(unit)
            .build();
        let attributes = attributes(key);
        instrument.record(0.0, &attributes);
        Arc::new(GaugeSeries {
            instrument,
            attributes,
            value: Mutex::new(0.0),
        })
    }

    fn histogram(&self, key: &Key) -> Self::Histogram {
        let (description, unit) = self.description(MetricKind::Histogram, key);
        let mut builder = self
            .meter
            .f64_histogram(key.name_shared().into_inner())
            .with_description(description)
            .with_unit(unit);
        if let Some((_, boundaries)) = self
            .buckets
            .iter()
            .find(|(names, _)| names.contains(&key.name()))
        {
            builder = builder.with_boundaries(boundaries.to_vec());
        } else if key.name().ends_with("_seconds") || unit == ucum_unit(Unit::Seconds) {
            let first_registration = self
                .warned_histograms
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key.name_shared());
            if first_registration {
                tracing::warn!(
                    metric = key.name(),
                    "OTLP histogram in seconds has no explicit buckets. Using SDK defaults."
                );
            }
        }
        Arc::new(HistogramSeries {
            instrument: builder.build(),
            attributes: attributes(key),
        })
    }
}

fn attributes(key: &Key) -> Vec<KeyValue> {
    key.labels()
        .map(|label| KeyValue::new(label.key().to_owned(), label.value().to_owned()))
        .collect()
}

fn ucum_unit(unit: Unit) -> &'static str {
    match unit {
        Unit::Count => "1",
        Unit::Microseconds => "us",
        Unit::Bytes => "By",
        Unit::Kibibytes => "KiBy",
        Unit::Mebibytes => "MiBy",
        Unit::Gibibytes => "GiBy",
        Unit::Tebibytes => "TiBy",
        Unit::BitsPerSecond => "bit/s",
        Unit::KilobitsPerSecond => "kbit/s",
        Unit::MegabitsPerSecond => "Mbit/s",
        Unit::GigabitsPerSecond => "Gbit/s",
        Unit::TerabitsPerSecond => "Tbit/s",
        Unit::CountPerSecond => "1/s",
        _ => unit.as_canonical_label(),
    }
}

struct CounterSeries {
    instrument: otel::Counter<u64>,
    attributes: Vec<KeyValue>,
    total: AtomicU64,
}

impl CounterFn for CounterSeries {
    fn increment(&self, value: u64) {
        self.total.fetch_add(value, Ordering::Relaxed);
        self.instrument.add(value, &self.attributes);
    }

    fn absolute(&self, value: u64) {
        let previous = self.total.fetch_max(value, Ordering::Relaxed);
        self.instrument
            .add(value.saturating_sub(previous), &self.attributes);
    }
}

struct GaugeSeries {
    instrument: otel::Gauge<f64>,
    attributes: Vec<KeyValue>,
    value: Mutex<f64>,
}

impl GaugeSeries {
    fn update(&self, change: impl FnOnce(f64) -> f64) {
        // A delayed recording could overwrite a newer sample if it ran outside this lock.
        let mut value = self.value.lock().unwrap_or_else(PoisonError::into_inner);
        *value = change(*value);
        self.instrument.record(*value, &self.attributes);
    }
}

impl GaugeFn for GaugeSeries {
    fn increment(&self, delta: f64) {
        self.update(|value| value + delta);
    }

    fn decrement(&self, delta: f64) {
        self.update(|value| value - delta);
    }

    fn set(&self, value: f64) {
        self.update(|_| value);
    }
}

struct HistogramSeries {
    instrument: otel::Histogram<f64>,
    attributes: Vec<KeyValue>,
}

impl HistogramFn for HistogramSeries {
    fn record(&self, value: f64) {
        self.instrument.record(value, &self.attributes);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{TryLockError, mpsc};
    use std::time::Duration;

    use super::*;
    use opentelemetry::metrics::MeterProvider as _;
    use tracing_subscriber::prelude::*;

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn warns_once_per_seconds_histogram_without_explicit_buckets() {
        #[derive(Clone, Default)]
        struct WarningCount(Arc<AtomicU64>);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarningCount {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if *event.metadata().level() == tracing::Level::WARN {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let warnings = WarningCount::default();
        let subscriber = tracing_subscriber::registry().with(warnings.clone());
        let provider = opentelemetry_sdk::metrics::SdkMeterProvider::default();
        let recorder = OtlpRecorder::new(
            provider.meter("test"),
            &[(&["configured_seconds"], &[0.1, 1.0])],
        );

        tracing::subscriber::with_default(subscriber, || {
            metrics::with_local_recorder(&recorder, || {
                metrics::histogram!("configured_seconds").record(0.1);
                metrics::histogram!("unconfigured_count").record(1.0);
                assert_eq!(warnings.0.load(Ordering::Relaxed), 0);

                for result in ["success", "timeout"] {
                    metrics::histogram!("unconfigured_seconds", "result" => result).record(0.1);
                }
                assert_eq!(warnings.0.load(Ordering::Relaxed), 1);

                metrics::describe_histogram!("unconfigured_duration", Unit::Seconds, "Duration.");
                metrics::histogram!("unconfigured_duration").record(0.1);
                assert_eq!(warnings.0.load(Ordering::Relaxed), 2);
            });
        });
    }

    struct PausedMeasurement {
        entered: mpsc::Sender<()>,
        resume: Mutex<mpsc::Receiver<()>>,
    }

    impl otel::SyncInstrument<f64> for PausedMeasurement {
        fn measure(&self, _: f64, _: &[KeyValue]) {
            self.entered.send(()).unwrap();
            self.resume.lock().unwrap().recv_timeout(WAIT).unwrap();
        }
    }

    #[test]
    fn gauge_update_holds_the_lock_during_recording() {
        let (entered, recording) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let gauge = GaugeSeries {
            instrument: otel::Gauge::new(Arc::new(PausedMeasurement {
                entered,
                resume: Mutex::new(resume),
            })),
            attributes: Vec::new(),
            value: Mutex::new(0.0),
        };

        std::thread::scope(|scope| {
            scope.spawn(|| gauge.increment(1.0));
            recording.recv_timeout(WAIT).unwrap();
            let update_blocked = matches!(gauge.value.try_lock(), Err(TryLockError::WouldBlock));
            release.send(()).unwrap();
            assert!(
                update_blocked,
                "another update could overtake this recording"
            );
        });
    }
}
