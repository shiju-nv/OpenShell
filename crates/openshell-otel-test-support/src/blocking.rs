// SPDX-License-Identifier: Apache-2.0

//! Span capture for synchronous tests and for spans that close on other
//! threads.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData};
use tracing::dispatcher::WeakDispatch;
use tracing::{Dispatch, Subscriber};
use tracing_subscriber::Registry;

use crate::InMemorySpans;

/// Serialize tracing tests from synchronous code, and keep their callsites
/// enabled process-wide.
///
/// This lock does not exclude holders of [`crate::tracing_test_lock`]. Use
/// one of the two within a test binary.
pub fn blocking_tracing_test_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());

    let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    crate::install_global_registry();
    guard
}

/// Keep parent-span cleanup on the registry that created the span.
///
/// Some libraries, such as `SQLx`, move spans onto worker threads without
/// installing the test's thread-local dispatcher. `tracing-subscriber` closes
/// a child's parent through the current dispatcher, so the worker can
/// otherwise look up the parent in the unrelated global registry when it
/// drops the last reference.
struct CloseWithDispatch<S> {
    inner: S,
    dispatch: OnceLock<WeakDispatch>,
    closed: Arc<tokio::sync::Notify>,
}

impl<S: Subscriber> Subscriber for CloseWithDispatch<S> {
    fn on_register_dispatch(&self, dispatch: &Dispatch) {
        self.dispatch
            .set(dispatch.downgrade())
            .expect("test subscriber is registered once");
        self.inner.on_register_dispatch(dispatch);
    }

    fn register_callsite(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        self.inner.register_callsite(metadata)
    }

    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        self.inner.enabled(metadata)
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        self.inner.max_level_hint()
    }

    fn new_span(&self, attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        self.inner.new_span(attributes)
    }

    fn record(&self, id: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        self.inner.record(id, values);
    }

    fn record_follows_from(&self, id: &tracing::span::Id, follows: &tracing::span::Id) {
        self.inner.record_follows_from(id, follows);
    }

    fn event_enabled(&self, event: &tracing::Event<'_>) -> bool {
        self.inner.event_enabled(event)
    }

    fn event(&self, event: &tracing::Event<'_>) {
        self.inner.event(event);
    }

    fn enter(&self, id: &tracing::span::Id) {
        self.inner.enter(id);
    }

    fn exit(&self, id: &tracing::span::Id) {
        self.inner.exit(id);
    }

    fn clone_span(&self, id: &tracing::span::Id) -> tracing::span::Id {
        self.inner.clone_span(id)
    }

    fn try_close(&self, id: tracing::span::Id) -> bool {
        // The span being closed owns a strong dispatcher reference. Store
        // only a weak reference here to avoid a subscriber/dispatcher cycle.
        let dispatch = self
            .dispatch
            .get()
            .and_then(WeakDispatch::upgrade)
            .expect("a live span keeps its test dispatcher alive");
        let closed = tracing::dispatcher::with_default(&dispatch, || self.inner.try_close(id));
        if closed {
            // The simple exporter has finished before try_close returns.
            // Wake assertions only after the owning registry and layers
            // have completed cleanup, including recursive parent closure.
            self.closed.notify_waiters();
        }
        closed
    }

    fn current_span(&self) -> tracing_core::span::Current {
        self.inner.current_span()
    }

    // OpenTelemetrySpanExt downcasts through the subscriber to its layer.
    // SAFETY: Forward the unchanged TypeId to the inner subscriber, which
    // owns the returned pointer for exactly as long as this wrapper lives.
    #[allow(unsafe_code)]
    unsafe fn downcast_raw(&self, id: std::any::TypeId) -> Option<*const ()> {
        if id == std::any::TypeId::of::<Self>() {
            Some(std::ptr::from_ref(self).cast())
        } else {
            // SAFETY: The inner subscriber owns and validates this downcast.
            unsafe { self.inner.downcast_raw(id) }
        }
    }
}

/// Captures spans from the current thread until dropped, including spans
/// that close on other threads.
///
/// Holds [`blocking_tracing_test_lock`]. The exporter is private to this
/// capture, so concurrent tests that do not trace cannot add to its spans.
pub struct BlockingSpanCapture {
    _default: tracing::dispatcher::DefaultGuard,
    spans: InMemorySpans,
    closed: Arc<tokio::sync::Notify>,
    _lock: MutexGuard<'static, ()>,
}

impl BlockingSpanCapture {
    /// Installs a subscriber with the OpenTelemetry layer `layer` builds.
    #[must_use]
    pub fn install<L>(layer: impl FnOnce(&SdkTracerProvider) -> L) -> Self
    where
        L: tracing_subscriber::Layer<Registry> + Send + Sync + 'static,
    {
        use tracing_subscriber::layer::SubscriberExt as _;

        let lock = blocking_tracing_test_lock();
        let spans = InMemorySpans::default();
        let subscriber = tracing_subscriber::registry().with(layer(spans.provider()));
        let closed = Arc::new(tokio::sync::Notify::new());
        let dispatch = Dispatch::new(CloseWithDispatch {
            inner: subscriber,
            dispatch: OnceLock::new(),
            closed: Arc::clone(&closed),
        });
        Self {
            _default: tracing::dispatcher::set_default(&dispatch),
            spans,
            closed,
            _lock: lock,
        }
    }

    /// Every finished span.
    #[must_use]
    pub fn finished_spans(&self) -> Vec<SpanData> {
        self.spans.finished()
    }

    /// Wait for expected spans to finish before taking an assertion snapshot.
    ///
    /// A span can close on another thread after the operation that created it
    /// has returned. Export is synchronous once the span closes, but flushing
    /// cannot close a live span, so this awaits closure notifications.
    pub async fn wait_for_spans(
        &self,
        predicate: impl Fn(&[SpanData]) -> bool + Send + Sync,
    ) -> Vec<SpanData> {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                // notify_waiters wakes futures created before notification,
                // even before polling. Subscribe before reading so closure
                // between the snapshot and await cannot lose a wakeup.
                let notified = self.closed.notified();
                let spans = self.finished_spans();
                if predicate(&spans) {
                    return spans;
                }
                notified.await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for expected spans, got {:?}",
                self.finished_spans()
                    .iter()
                    .map(|span| &span.name)
                    .collect::<Vec<_>>()
            )
        })
    }

    /// Wait for the finished span named `name`.
    pub async fn wait_for_span(&self, name: &str) -> SpanData {
        let spans = self
            .wait_for_spans(|spans| spans.iter().any(|span| span.name == name))
            .await;
        spans
            .into_iter()
            .find(|span| span.name == name)
            .expect("the awaited snapshot contains the expected span")
    }

    /// Finished spans named `name`.
    #[must_use]
    pub fn spans_named(&self, name: &str) -> Vec<SpanData> {
        self.finished_spans()
            .into_iter()
            .filter(|span| span.name == name)
            .collect()
    }

    /// The finished span named `name`.
    pub fn span_named(&self, name: &str) -> SpanData {
        self.find_span(name, |_| true)
    }

    /// The finished span named `name` carrying `key` = `value`.
    pub fn span_with(&self, name: &str, key: &str, value: &str) -> SpanData {
        self.find_span(name, |span| {
            crate::span_attribute(span, key).as_deref() == Some(value)
        })
    }

    fn find_span(&self, name: &str, predicate: impl Fn(&SpanData) -> bool) -> SpanData {
        let spans = self.finished_spans();
        spans
            .iter()
            .find(|span| span.name == name && predicate(span))
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "no matching span {name:?}, got {:?}",
                    spans.iter().map(|s| &s.name).collect::<Vec<_>>()
                )
            })
    }
}

/// Uninstalls a scoped subscriber before releasing the lock.
pub struct ScopedSubscriber {
    _default: tracing::dispatcher::DefaultGuard,
    _lock: MutexGuard<'static, ()>,
}

impl ScopedSubscriber {
    /// Installs `subscriber` for the current thread until dropped, for tests
    /// that assert on log output rather than exported spans.
    #[must_use]
    pub fn install(subscriber: impl Into<Dispatch>) -> Self {
        let lock = blocking_tracing_test_lock();
        Self {
            _default: tracing::dispatcher::set_default(&subscriber.into()),
            _lock: lock,
        }
    }
}

pub fn assert_is_root(span: &SpanData) {
    assert_eq!(
        span.parent_span_id,
        opentelemetry::trace::SpanId::INVALID,
        "{:?} should be a trace root",
        span.name
    );
}

pub fn assert_has_parent(span: &SpanData) {
    assert_ne!(
        span.parent_span_id,
        opentelemetry::trace::SpanId::INVALID,
        "{:?} should have a parent",
        span.name
    );
}
