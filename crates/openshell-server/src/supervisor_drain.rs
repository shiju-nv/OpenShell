// SPDX-License-Identifier: Apache-2.0

//! Planned gateway session transfers and relay lifetime tracking.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

/// Keep a relay admitted until its consumer and buffered transport are dropped.
#[derive(Debug)]
pub struct TrackedRelay<T> {
    inner: T,
    lease: Arc<RelayLease>,
}

impl<T> TrackedRelay<T> {
    pub(crate) fn new(inner: T, lease: Arc<RelayLease>) -> Self {
        Self { inner, lease }
    }

    pub(crate) fn lease(&self) -> Arc<RelayLease> {
        self.lease.clone()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TrackedRelay<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TrackedRelay<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<T: tokio_stream::Stream + Unpin> tokio_stream::Stream for TrackedRelay<T> {
    type Item = T::Item;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

pub type RelayStream = TrackedRelay<tokio::io::DuplexStream>;

/// HTTP connections must finish flushing after the relay producers stop.
#[derive(Debug, Default)]
pub struct GatewayConnections {
    activity: Arc<RelayActivity>,
    draining: tokio::sync::watch::Sender<bool>,
}

impl GatewayConnections {
    pub(crate) fn track(&self) -> Arc<RelayLease> {
        self.activity.track("connection")
    }

    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.draining.subscribe()
    }

    pub(crate) async fn drain(&self, timeout: Duration) -> bool {
        self.draining.send_replace(true);
        self.activity.drain(timeout).await
    }
}

/// `[openshell.gateway.supervisor_sessions]`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SupervisorSessionsConfig {
    /// Move idle established sessions after gateway membership changes.
    pub rebalance_enabled: bool,
    /// Minimum interval between transfers and membership stabilization window.
    pub rebalance_interval_secs: u32,
    /// Maximum time shutdown waits for existing relays after control handoff.
    pub drain_timeout_secs: u32,
}

impl Default for SupervisorSessionsConfig {
    fn default() -> Self {
        Self {
            rebalance_enabled: true,
            rebalance_interval_secs: 10,
            drain_timeout_secs: 30,
        }
    }
}

impl SupervisorSessionsConfig {
    pub(crate) fn interval(self) -> Duration {
        Duration::from_secs(u64::from(self.rebalance_interval_secs))
    }
}

#[derive(Debug, Default)]
pub struct RelayActivity {
    counts: Mutex<HashMap<String, usize>>,
    changed: Notify,
}

impl RelayActivity {
    pub(crate) fn track(self: &Arc<Self>, sandbox_id: &str) -> Arc<RelayLease> {
        *self
            .counts
            .lock()
            .unwrap()
            .entry(sandbox_id.to_string())
            .or_default() += 1;
        Arc::new(RelayLease {
            activity: self.clone(),
            sandbox_id: sandbox_id.to_string(),
        })
    }

    pub(crate) fn idle(&self, sandbox_id: &str) -> bool {
        !self.counts.lock().unwrap().contains_key(sandbox_id)
    }

    pub(crate) async fn drain(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let changed = self.changed.notified();
                if self.counts.lock().unwrap().is_empty() {
                    return;
                }
                changed.await;
            }
        })
        .await
        .is_ok()
    }
}

/// Shared by pending setup and both halves of an established relay.
#[derive(Debug)]
pub struct RelayLease {
    activity: Arc<RelayActivity>,
    sandbox_id: String,
}

impl Drop for RelayLease {
    fn drop(&mut self) {
        let mut counts = self.activity.counts.lock().unwrap();
        let count = counts.get_mut(&self.sandbox_id).expect("tracked relay");
        *count -= 1;
        if *count == 0 {
            counts.remove(&self.sandbox_id);
        }
        self.activity.changed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_waits_for_buffered_duplex_data_and_the_consumer() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let activity = Arc::new(RelayActivity::default());
        let (mut producer, consumer) = tokio::io::duplex(64);
        let mut consumer = TrackedRelay::new(consumer, activity.track("sandbox"));
        producer.write_all(b"final bytes").await.unwrap();
        producer.shutdown().await.unwrap();
        drop(producer);
        assert!(!activity.drain(Duration::from_millis(1)).await);
        let mut bytes = Vec::new();
        consumer.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"final bytes");
        drop(consumer);
        assert!(activity.drain(Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn drain_waits_for_the_response_queue_after_producers_exit() {
        use tokio_stream::StreamExt as _;
        let activity = Arc::new(RelayActivity::default());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let mut response = TrackedRelay::new(
            tokio_stream::wrappers::ReceiverStream::new(rx),
            activity.track("sandbox"),
        );
        tx.send(b"final frame").await.unwrap();
        drop(tx);
        assert!(!activity.drain(Duration::from_millis(1)).await);
        assert_eq!(response.next().await, Some(b"final frame"));
        assert!(response.next().await.is_none());
        drop(response);
        assert!(activity.drain(Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn drain_waits_for_both_relay_halves_and_has_a_deadline() {
        let activity = Arc::new(RelayActivity::default());
        let inbound = activity.track("sandbox");
        let outbound = inbound.clone();
        drop(inbound);
        assert!(!activity.idle("sandbox"));
        assert!(!activity.drain(Duration::from_millis(1)).await);
        drop(outbound);
        assert!(activity.drain(Duration::from_secs(1)).await);
        assert!(activity.idle("sandbox"));
    }
}
