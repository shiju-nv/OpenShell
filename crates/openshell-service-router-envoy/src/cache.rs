// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::ProxyConfig;
use envoy_proxy_dynamic_modules_rust_sdk::EnvoyNetworkFilterScheduler;
use openshell_core::app_listener::valid_dns_label;
use openshell_core::proto::ServiceRouteSnapshot;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;

/// Event ID committed to an Envoy worker thread to immediately sever a live connection.
pub const REVOKE_EVENT_ID: u64 = 1;

#[derive(Clone)]
pub struct Route {
    pub workspace: String,
    metadata_bytes: usize,
    pub endpoint: SocketAddr,
    pub version: String,
    pub deadline: Instant,
    /// Identity changes after a lapse, withdrawal, or installation replacement.
    pub lease_epoch: Arc<()>,
    pub connections: Arc<Semaphore>,
}

pub struct ActiveConnection {
    pub hostname: String,
    pub endpoint: SocketAddr,
    pub version: String,
    pub lease_epoch: Arc<()>,
    pub scheduler: Box<dyn EnvoyNetworkFilterScheduler>,
}

pub struct Checkout {
    pub route: Route,
    pub permit: OwnedSemaphorePermit,
}

struct State {
    routes: BTreeMap<String, Route>,
    active: HashMap<u64, ActiveConnection>,
    ready_scopes: HashSet<String>,
    seen_scopes: HashSet<String>,
}

pub struct RouteRegistry {
    state: Mutex<State>,
    expected_scopes: usize,
    max_routes: usize,
    max_connections_per_host: usize,
    max_lease: Duration,
    retain_stale_routes: bool,
    wall_epoch_ms: i64,
    epoch: Instant,
}

impl RouteRegistry {
    pub fn new(
        max_routes: usize,
        max_connections_per_host: usize,
        max_lease: Duration,
        retain_stale_routes: bool,
        expected_scopes: usize,
    ) -> Self {
        Self {
            state: Mutex::new(State {
                routes: BTreeMap::new(),
                active: HashMap::new(),
                ready_scopes: HashSet::new(),
                seen_scopes: HashSet::new(),
            }),
            expected_scopes,
            max_routes,
            max_connections_per_host,
            max_lease,
            retain_stale_routes,
            wall_epoch_ms: wall_time_ms().expect("valid system clock"),
            epoch: Instant::now(),
        }
    }

    fn deadline(
        &self,
        expiry_ms: i64,
        wall_now_ms: i64,
        now: Instant,
    ) -> Result<Option<Instant>, &'static str> {
        let elapsed = expiry_ms.saturating_sub(self.wall_epoch_ms);
        let remaining = expiry_ms.saturating_sub(wall_now_ms);
        if elapsed <= 0 || remaining <= 0 {
            return Ok(None);
        }
        let anchored = self
            .epoch
            .checked_add(Duration::from_millis(elapsed.unsigned_abs()))
            .ok_or("invalid installation expiry")?;
        let wall = now
            .checked_add(Duration::from_millis(remaining.unsigned_abs()).min(self.max_lease))
            .ok_or("invalid installation expiry")?;
        let deadline = anchored.min(wall);
        Ok((deadline > now).then_some(deadline))
    }

    pub fn is_ready(&self) -> bool {
        let state = self.state.lock().expect("registry lock");
        state.seen_scopes.len() == self.expected_scopes && !state.ready_scopes.is_empty()
    }

    /// Look up an unexpired route, acquire a per-hostname permit, and register
    /// the connection for active revocation.
    pub fn checkout_and_register(
        &self,
        conn_id: u64,
        hostname: &str,
        scheduler: impl FnOnce() -> Box<dyn EnvoyNetworkFilterScheduler>,
    ) -> Result<Checkout, &'static str> {
        if !valid_hostname(hostname) {
            return Err("invalid SNI hostname");
        }
        let now = Instant::now();
        let mut state = self.state.lock().expect("registry lock");
        let route = state
            .routes
            .get(hostname)
            .filter(|r| self.retain_stale_routes || r.deadline > now)
            .cloned()
            .ok_or("unknown or expired service")?;
        let permit = route
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(|_| "service connection limit")?;
        state.active.insert(
            conn_id,
            ActiveConnection {
                hostname: hostname.to_string(),
                endpoint: route.endpoint,
                version: route.version.clone(),
                lease_epoch: route.lease_epoch.clone(),
                scheduler: scheduler(),
            },
        );
        Ok(Checkout { route, permit })
    }

    pub fn unregister(&self, conn_id: u64) {
        let mut state = self.state.lock().expect("registry lock");
        state.active.remove(&conn_id);
    }

    /// Clear the failed subscription and revoke only its affected connections.
    pub fn clear_and_revoke(&self, cfg: &ProxyConfig) -> usize {
        let to_revoke: Vec<Box<dyn EnvoyNetworkFilterScheduler>> = {
            let mut state = self.state.lock().expect("registry lock");
            state.ready_scopes.remove(cfg.scope_key());
            state.seen_scopes.insert(cfg.scope_key().to_string());
            state
                .routes
                .retain(|_, route| !cfg.allows_workspace(&route.workspace));
            collect_revoked(&mut state, Instant::now(), self.retain_stale_routes)
        };
        let count = to_revoke.len();
        for scheduler in to_revoke {
            scheduler.commit(REVOKE_EVENT_ID);
        }
        count
    }

    /// Atomically replace this subscription's view and immediately revoke any active
    /// connection whose route was withdrawn, expired, or replaced.
    pub fn replace_snapshot(
        &self,
        snapshot: ServiceRouteSnapshot,
        cfg: &ProxyConfig,
    ) -> Result<usize, &'static str> {
        if snapshot.routes.len() > self.max_routes || snapshot.revision.is_empty() {
            return Err("invalid snapshot bounds or revision");
        }
        let now_ms = wall_time_ms()?;
        let now = Instant::now();

        let to_revoke: Vec<Box<dyn EnvoyNetworkFilterScheduler>> = {
            let mut state = self.state.lock().expect("registry lock");
            let (retained_count, mut metadata_bytes) = state
                .routes
                .values()
                .filter(|route| !cfg.allows_workspace(&route.workspace))
                .fold(
                    (0usize, snapshot.revision.len()),
                    |(count, bytes), route| (count + 1, bytes.saturating_add(route.metadata_bytes)),
                );
            if metadata_bytes > MAX_METADATA_BYTES {
                return Err("combined snapshot metadata limit exceeded");
            }
            let mut next = BTreeMap::new();

            for route in snapshot.routes {
                let route_bytes = route
                    .hostname
                    .len()
                    .saturating_add(route.installation_version.len())
                    .saturating_add(route.workspace.len())
                    .saturating_add(route.sandbox.len())
                    .saturating_add(route.name.len());
                metadata_bytes = metadata_bytes.saturating_add(route_bytes);
                if metadata_bytes > MAX_METADATA_BYTES
                    || !valid_dns_label(&route.workspace)
                    || !cfg.allows_workspace(&route.workspace)
                    || !valid_hostname(&route.hostname)
                    || route.installation_version.is_empty()
                    || state
                        .routes
                        .get(&route.hostname)
                        .is_some_and(|previous| !cfg.allows_workspace(&previous.workspace))
                {
                    return Err("invalid discovered route identity");
                }
                let endpoint = route.endpoint.ok_or("missing supervisor endpoint")?;
                let host: IpAddr = endpoint.host.parse().map_err(|_| "invalid supervisor IP")?;
                if openshell_core::net::is_always_blocked_ip(host)
                    || host.to_canonical().is_multicast()
                {
                    return Err("disallowed supervisor IP");
                }
                let port = u16::try_from(endpoint.port)
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or("invalid supervisor port")?;
                let expiry = route
                    .expires_at
                    .as_ref()
                    .and_then(|v| openshell_core::time::timestamp_to_millis(v).ok())
                    .ok_or("invalid installation expiry")?;
                let socket_addr = SocketAddr::new(host, port);
                let deadline = if let Some(deadline) = self.deadline(expiry, now_ms, now)? {
                    deadline
                } else {
                    let Some(previous) = state.routes.get(&route.hostname).filter(|prev| {
                        self.retain_stale_routes
                            && prev.version == route.installation_version
                            && prev.endpoint == socket_addr
                    }) else {
                        continue;
                    };
                    previous.deadline
                };
                let lease_epoch = state
                    .routes
                    .get(&route.hostname)
                    .filter(|prev| {
                        (self.retain_stale_routes || prev.deadline > now)
                            && prev.version == route.installation_version
                            && prev.endpoint == socket_addr
                    })
                    .map_or_else(|| Arc::new(()), |prev| prev.lease_epoch.clone());
                let connections = state.routes.get(&route.hostname).map_or_else(
                    || Arc::new(Semaphore::new(self.max_connections_per_host)),
                    |prev| prev.connections.clone(),
                );
                if next
                    .insert(
                        route.hostname,
                        Route {
                            workspace: route.workspace,
                            metadata_bytes: route_bytes,
                            endpoint: socket_addr,
                            version: route.installation_version,
                            deadline,
                            lease_epoch,
                            connections,
                        },
                    )
                    .is_some()
                {
                    return Err("duplicate discovered hostname");
                }
                if retained_count + next.len() > self.max_routes {
                    return Err("combined snapshot route limit exceeded");
                }
            }

            state
                .routes
                .retain(|_, route| !cfg.allows_workspace(&route.workspace));
            state.routes.extend(next);
            state.ready_scopes.insert(cfg.scope_key().to_string());
            state.seen_scopes.insert(cfg.scope_key().to_string());
            collect_revoked(&mut state, now, self.retain_stale_routes)
        };

        let count = to_revoke.len();
        for scheduler in to_revoke {
            scheduler.commit(REVOKE_EVENT_ID);
        }
        Ok(count)
    }

    /// Sweep expired routes and revoke any active connections whose lease lapsed.
    pub fn sweep_expired(&self) -> usize {
        let now = Instant::now();
        let to_revoke: Vec<Box<dyn EnvoyNetworkFilterScheduler>> = {
            let mut state = self.state.lock().expect("registry lock");
            collect_revoked(&mut state, now, self.retain_stale_routes)
        };
        let count = to_revoke.len();
        for scheduler in to_revoke {
            scheduler.commit(REVOKE_EVENT_ID);
        }
        count
    }
}

fn collect_revoked(
    state: &mut State,
    now: Instant,
    retain_stale_routes: bool,
) -> Vec<Box<dyn EnvoyNetworkFilterScheduler>> {
    let mut expired_ids = Vec::new();
    for (&conn_id, conn) in &state.active {
        let still_valid = state.routes.get(&conn.hostname).is_some_and(|r| {
            (retain_stale_routes || r.deadline > now)
                && r.version == conn.version
                && r.endpoint == conn.endpoint
                && Arc::ptr_eq(&r.lease_epoch, &conn.lease_epoch)
        });
        if !still_valid {
            expired_ids.push(conn_id);
        }
    }
    expired_ids
        .into_iter()
        .filter_map(|id| state.active.remove(&id).map(|c| c.scheduler))
        .collect()
}

fn wall_time_ms() -> Result<i64, &'static str> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid system clock")?
            .as_millis(),
    )
    .map_err(|_| "invalid system clock")
}

pub fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::{DiscoveredServiceRoute, ServiceRouteEndpoint};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestScheduler(Arc<AtomicU64>);
    impl EnvoyNetworkFilterScheduler for TestScheduler {
        fn commit(&self, event_id: u64) {
            self.0.fetch_add(event_id, Ordering::SeqCst);
        }
    }

    fn test_config() -> ProxyConfig {
        ProxyConfig::parse_and_validate(
            br#"{"gateway_endpoint":"https://gateway.example.com","discovery_client_cert":"/client/tls.crt","discovery_client_key":"/client/tls.key","workspaces":["default"]}"#,
        )
        .unwrap()
    }

    fn now_ms() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }

    fn make_snapshot(version: &str, ttl_ms: i64) -> ServiceRouteSnapshot {
        ServiceRouteSnapshot {
            revision: format!("rev-{version}"),
            routes: vec![DiscoveredServiceRoute {
                workspace: "default".into(),
                sandbox: "demo".into(),
                name: "web".into(),
                hostname: "demo.example.com".into(),
                installation_version: version.into(),
                endpoint: Some(ServiceRouteEndpoint {
                    host: "10.0.0.1".into(),
                    port: 9443,
                }),
                expires_at: openshell_core::time::timestamp_from_millis(now_ms() + ttl_ms).ok(),
                ..Default::default()
            }],
        }
    }

    #[test]
    fn all_workspaces_snapshot_accepts_a_63_character_workspace() {
        let mut cfg = test_config();
        cfg.workspaces.clear();
        cfg.all_workspaces = true;

        let mut snapshot = make_snapshot("accepted", 10_000);
        let mut long_workspace_route = snapshot.routes[0].clone();
        long_workspace_route.workspace = "w".repeat(63);
        long_workspace_route.hostname = "long.example.com".into();
        snapshot.routes.push(long_workspace_route);

        let registry = RouteRegistry::new(64, 8, Duration::from_secs(15), true, 1);
        registry.replace_snapshot(snapshot, &cfg).unwrap();

        let state = registry.state.lock().unwrap();
        assert!(state.routes.contains_key("demo.example.com"));
        assert_eq!(state.routes["long.example.com"].workspace, "w".repeat(63));
    }

    #[test]
    fn unsafe_supervisor_endpoints_do_not_replace_an_accepted_view() {
        let cfg = test_config();
        let registry = RouteRegistry::new(64, 8, Duration::from_secs(15), true, 1);
        registry
            .replace_snapshot(make_snapshot("accepted", 10_000), &cfg)
            .unwrap();
        for host in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "169.254.169.254",
            "fe80::1",
            "224.0.0.1",
            "ff02::1",
        ] {
            let mut snapshot = make_snapshot("bad", 10_000);
            snapshot.routes[0].endpoint.as_mut().unwrap().host = host.into();
            assert!(registry.replace_snapshot(snapshot, &cfg).is_err(), "{host}");
            assert_eq!(
                registry.state.lock().unwrap().routes["demo.example.com"].version,
                "accepted"
            );
        }
        for host in [
            "10.0.0.2",
            "172.16.0.2",
            "192.168.1.2",
            "fd00::2",
            "2001:db8::1",
        ] {
            let mut snapshot = make_snapshot("allowed", 10_000);
            snapshot.routes[0].endpoint.as_mut().unwrap().host = host.into();
            registry.replace_snapshot(snapshot, &cfg).unwrap();
        }
    }

    #[test]
    fn renewal_keeps_connection_alive_and_version_change_revokes_it() {
        let reg = RouteRegistry::new(64, 8, Duration::from_secs(15), false, 1);
        reg.replace_snapshot(make_snapshot("owner-1", 10_000), &test_config())
            .unwrap();

        let revoked = Arc::new(AtomicU64::new(0));
        let revoked_clone = revoked.clone();
        let _checkout = reg
            .checkout_and_register(42, "demo.example.com", || {
                Box::new(TestScheduler(revoked_clone))
            })
            .unwrap();

        assert_eq!(
            reg.replace_snapshot(make_snapshot("owner-1", 14_000), &test_config())
                .unwrap(),
            0
        );
        assert_eq!(revoked.load(Ordering::SeqCst), 0);

        assert_eq!(
            reg.replace_snapshot(make_snapshot("owner-2", 14_000), &test_config())
                .unwrap(),
            1
        );
        assert_eq!(revoked.load(Ordering::SeqCst), REVOKE_EVENT_ID);
    }

    #[test]
    fn lease_expiry_revokes_connection_during_outage() {
        let reg = RouteRegistry::new(64, 8, Duration::from_secs(15), false, 1);
        reg.replace_snapshot(make_snapshot("owner-1", 50), &test_config())
            .unwrap();

        let revoked = Arc::new(AtomicU64::new(0));
        let revoked_clone = revoked.clone();
        let _checkout = reg
            .checkout_and_register(7, "demo.example.com", || {
                Box::new(TestScheduler(revoked_clone))
            })
            .unwrap();

        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(reg.sweep_expired(), 1);
        assert_eq!(revoked.load(Ordering::SeqCst), REVOKE_EVENT_ID);
    }

    #[test]
    fn clock_rollback_cannot_extend_an_absolute_lease() {
        let reg = RouteRegistry::new(64, 8, Duration::from_secs(15), false, 1);
        let expiry = reg.wall_epoch_ms + 15_000;
        let deadline = reg
            .deadline(expiry, reg.wall_epoch_ms, reg.epoch)
            .unwrap()
            .unwrap();
        assert_eq!(
            reg.deadline(
                expiry,
                reg.wall_epoch_ms - 60_000,
                reg.epoch + Duration::from_secs(10)
            )
            .unwrap(),
            Some(deadline)
        );
        assert_eq!(
            reg.deadline(expiry, reg.wall_epoch_ms - 60_000, deadline)
                .unwrap(),
            None
        );
    }

    #[test]
    fn retained_routes_survive_expiry_but_not_withdrawal() {
        let reg = RouteRegistry::new(64, 8, Duration::from_secs(15), true, 1);
        reg.replace_snapshot(make_snapshot("owner-1", 50), &test_config())
            .unwrap();
        let revoked = Arc::new(AtomicU64::new(0));
        let counter = revoked.clone();
        let _checkout = reg
            .checkout_and_register(1, "demo.example.com", || Box::new(TestScheduler(counter)))
            .unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(reg.sweep_expired(), 0);
        // A stale refresh may retain the same accepted installation.
        reg.replace_snapshot(make_snapshot("owner-1", -1), &test_config())
            .unwrap();
        assert_eq!(revoked.load(Ordering::SeqCst), 0);
        // It cannot introduce a different stale destination.
        reg.replace_snapshot(make_snapshot("owner-2", -1), &test_config())
            .unwrap();
        assert_eq!(revoked.load(Ordering::SeqCst), REVOKE_EVENT_ID);
        assert!(reg.state.lock().unwrap().routes.is_empty());
        reg.replace_snapshot(make_snapshot("owner-1", 10_000), &test_config())
            .unwrap();
        reg.replace_snapshot(
            ServiceRouteSnapshot {
                revision: "withdrawn".into(),
                routes: vec![],
            },
            &test_config(),
        )
        .unwrap();
        assert!(reg.state.lock().unwrap().routes.is_empty());
    }

    #[test]
    fn missing_workspace_withdraws_its_view_even_when_retaining_stale_routes() {
        use crate::discovery::handle_discovery_error;
        use tonic::Code;

        let reg = RouteRegistry::new(2, 8, Duration::from_secs(15), true, 2);
        let cfg = ProxyConfig::parse_and_validate(br#"{"gateway_endpoint":"https://gateway.example.com","discovery_client_cert":"/client/tls.crt","discovery_client_key":"/client/tls.key","workspaces":["default","team-b"]}"#).unwrap();
        let scopes = cfg.subscriptions();
        reg.replace_snapshot(make_snapshot("owner-1", 10_000), &scopes[0])
            .unwrap();
        assert!(!reg.is_ready());
        assert_eq!(
            handle_discovery_error(&scopes[1], &reg, Code::NotFound),
            Some(0)
        );
        assert!(reg.is_ready());

        // A missing workspace may recover on the next watch attempt.
        let mut second = make_snapshot("owner-2", 10_000);
        second.routes[0].workspace = "team-b".into();
        second.routes[0].hostname = "other.example.com".into();
        reg.replace_snapshot(second.clone(), &scopes[1]).unwrap();
        let a = Arc::new(AtomicU64::new(0));
        let b = Arc::new(AtomicU64::new(0));
        let _a = reg
            .checkout_and_register(1, "demo.example.com", || Box::new(TestScheduler(a.clone())))
            .unwrap();
        let _b = reg
            .checkout_and_register(2, "other.example.com", || {
                Box::new(TestScheduler(b.clone()))
            })
            .unwrap();
        assert_eq!(
            handle_discovery_error(&scopes[1], &reg, Code::Unavailable),
            None
        );
        assert_eq!(b.load(Ordering::SeqCst), 0);
        assert_eq!(
            handle_discovery_error(&scopes[1], &reg, Code::NotFound),
            Some(1)
        );
        assert_eq!(b.load(Ordering::SeqCst), REVOKE_EVENT_ID);
        assert_eq!(a.load(Ordering::SeqCst), 0);
        assert!(reg.is_ready());
        assert!(
            reg.checkout_and_register(3, "other.example.com", || {
                panic!("withdrawn route must not register a connection")
            })
            .is_err()
        );
        reg.replace_snapshot(second, &scopes[1]).unwrap();
        assert!(
            reg.checkout_and_register(4, "other.example.com", || {
                Box::new(TestScheduler(b.clone()))
            })
            .is_ok()
        );
    }

    #[test]
    fn workspace_watches_replace_and_revoke_only_their_own_routes() {
        let reg = RouteRegistry::new(2, 8, Duration::from_secs(15), false, 2);
        let cfg = ProxyConfig::parse_and_validate(br#"{"gateway_endpoint":"https://gateway.example.com","discovery_client_cert":"/client/tls.crt","discovery_client_key":"/client/tls.key","workspaces":["default","team-b"]}"#).unwrap();
        let scopes = cfg.subscriptions();
        let first = make_snapshot("owner-1", 10_000);
        let mut second = first.clone();
        second.routes[0].workspace = "team-b".into();
        second.routes[0].hostname = "other.example.com".into();
        reg.replace_snapshot(first.clone(), &scopes[0]).unwrap();
        assert!(!reg.is_ready());
        reg.replace_snapshot(second.clone(), &scopes[1]).unwrap();
        assert!(reg.is_ready());
        let a = Arc::new(AtomicU64::new(0));
        let b = Arc::new(AtomicU64::new(0));
        let counter = a.clone();
        let _a = reg
            .checkout_and_register(1, "demo.example.com", || Box::new(TestScheduler(counter)))
            .unwrap();
        let counter = b.clone();
        let _b = reg
            .checkout_and_register(2, "other.example.com", || Box::new(TestScheduler(counter)))
            .unwrap();

        let mut oversized = second.clone();
        let mut extra = oversized.routes[0].clone();
        extra.hostname = "third.example.com".into();
        oversized.routes.push(extra);
        assert!(reg.replace_snapshot(oversized, &scopes[1]).is_err());
        assert_eq!(reg.state.lock().unwrap().routes.len(), 2);
        let mut wrong_scope = first.clone();
        wrong_scope.routes[0].workspace = "team-b".into();
        assert!(reg.replace_snapshot(wrong_scope, &scopes[0]).is_err());
        assert_eq!(reg.clear_and_revoke(&scopes[0]), 1);
        assert!(reg.is_ready());
        assert_eq!(a.load(Ordering::SeqCst), REVOKE_EVENT_ID);
        assert_eq!(b.load(Ordering::SeqCst), 0);
        assert!(
            reg.state
                .lock()
                .unwrap()
                .routes
                .contains_key("other.example.com")
        );
        reg.replace_snapshot(first, &scopes[0]).unwrap();
        assert!(reg.is_ready());
        assert_eq!(
            reg.replace_snapshot(
                ServiceRouteSnapshot {
                    revision: "withdrawn".into(),
                    routes: vec![]
                },
                &scopes[1]
            )
            .unwrap(),
            1
        );
        assert_eq!(b.load(Ordering::SeqCst), REVOKE_EVENT_ID);
        assert!(
            reg.state
                .lock()
                .unwrap()
                .routes
                .contains_key("demo.example.com")
        );
        reg.clear_and_revoke(&scopes[0]);
        reg.clear_and_revoke(&scopes[1]);
        assert!(!reg.is_ready());
    }
}
