// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Spreads shared supervisors evenly across gateway replicas.
//!
//! A supervisor goes to the first replica clockwise from it on the gateway
//! ring that serves less than an even share of sandbox load. Counts come from
//! the pool's member records plus the placements this replica made that the
//! records do not show yet, so a burst of arrivals or a replica handing off
//! its supervisors does not pile onto one replica.
//!
//! Replicas do not coordinate, so the spread is best effort: concurrent
//! arrivals at different replicas can leave one above its share. Idle hosts
//! move gradually once membership stabilizes, weighted by their sandbox load.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use openshell_supervisor_control::pool_timing::MEMBER_TTL;

use crate::gateway_ring::GatewayRing;
use crate::supervisor_pool::LiveMember;

/// A placement counts until the member records show it, or this long.
const PLACEMENT_TTL: Duration = MEMBER_TTL;

#[derive(Debug, Default)]
pub struct SupervisorSpread {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    weights: HashMap<String, usize>,
    ring: Option<(GatewayRing, Instant)>,
    last_move: Option<Instant>,
    /// Replica serving each live member that is not leaving, by its record.
    homes: HashMap<String, String>,
    /// Replica each member was placed on here, and when.
    placed: HashMap<String, (String, Instant)>,
}

impl SupervisorSpread {
    pub(crate) fn observe_load(&self, weights: HashMap<String, usize>) {
        self.inner.lock().unwrap().weights = weights;
    }

    /// At most one locally initiated move per interval. In-flight placements
    /// must settle before another move can use the observed load.
    pub(crate) fn rebalance(
        &self,
        ring: &GatewayRing,
        here: &str,
        member: &str,
        interval: Duration,
        ready: impl FnOnce(&str) -> bool,
    ) -> Option<String> {
        let mut inner = self.inner.lock().unwrap();
        if inner
            .ring
            .as_ref()
            .is_none_or(|(previous, _)| previous != ring)
        {
            inner.ring = Some((ring.clone(), Instant::now()));
            return None;
        }
        if inner.ring.as_ref()?.1.elapsed() < interval
            || inner.last_move.is_some_and(|at| at.elapsed() < interval)
            || !inner.placed.is_empty()
        {
            return None;
        }
        let mut loads: HashMap<&str, usize> =
            ring.replicas().into_iter().map(|id| (id, 0)).collect();
        for (id, home) in &inner.homes {
            *loads.entry(home).or_default() += inner.weight(id);
        }
        if inner.homes.get(member)?.as_str() != here {
            return None;
        }
        let weight = inner.weight(member);
        let to = ring
            .replicas()
            .into_iter()
            // Moving this indivisible host must reduce squared fleet load.
            .filter(|to| loads[here].saturating_sub(loads[to]) > weight)
            .min_by_key(|to| (loads[to], *to))?;
        if !ready(to) {
            return None;
        }
        let to = to.to_string();
        inner
            .placed
            .insert(member.to_string(), (to.clone(), Instant::now()));
        inner.last_move = Some(Instant::now());
        Some(to)
    }

    /// Take the pool's live member records.
    pub fn observe(&self, members: &[LiveMember]) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Inner { homes, placed, .. } = &mut *inner;
        *homes = members
            .iter()
            .filter(|member| !member.leaving)
            .map(|member| (member.member_id.clone(), member.gateway_replica.clone()))
            .collect();
        placed.retain(|member, (replica, at)| {
            at.elapsed() < PLACEMENT_TTL && homes.get(member) != Some(replica)
        });
    }

    /// The replica on `ring` that `member_id` should move to from `here`, or
    /// `None` when `here` keeps it. The member counts on its replica from now
    /// on either way. A host that does not accept a redirect stays `here`.
    pub fn route(
        &self,
        ring: &GatewayRing,
        here: &str,
        member_id: &str,
        accepts_redirect: bool,
    ) -> Option<String> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = accepts_redirect
            .then(|| inner.place(ring, member_id))
            .flatten()
            .unwrap_or_else(|| here.to_string());
        inner
            .placed
            .insert(member_id.to_string(), (home.clone(), Instant::now()));
        (home != here).then_some(home)
    }
}

impl Inner {
    fn weight(&self, member: &str) -> usize {
        self.weights.get(member).copied().unwrap_or(0).max(1)
    }
    /// The first replica on `ring` below an even share, counting from
    /// `member_id`.
    fn place(&self, ring: &GatewayRing, member_id: &str) -> Option<String> {
        let mut load = HashMap::<&str, usize>::new();
        let mut supervisors = self.weight(member_id);
        let recorded = self
            .homes
            .iter()
            .filter(|(member, _)| !self.placed.contains_key(*member));
        let pending = self
            .placed
            .iter()
            .map(|(member, (replica, _))| (member, replica));
        for (member, replica) in recorded
            .chain(pending)
            .filter(|(member, _)| *member != member_id)
        {
            supervisors += self.weight(member);
            *load.entry(replica.as_str()).or_default() += self.weight(member);
        }
        let cap = supervisors.div_ceil(ring.replica_count().max(1));
        ring.first_below(member_id, cap, |replica| {
            load.get(replica).copied().unwrap_or(0)
        })
        .map(str::to_string)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_idle_host_moves_to_a_new_gateway_after_membership_stabilizes() {
        let spread = SupervisorSpread::default();
        spread.observe(&[member("sup-1", "gw-a"), member("sup-2", "gw-a")]);
        spread.observe_load(HashMap::from([("sup-1".into(), 100), ("sup-2".into(), 20)]));
        let ring = GatewayRing::new(["gw-a", "gw-b"]);
        let interval = Duration::from_secs(10);
        assert!(
            spread
                .rebalance(&ring, "gw-a", "sup-2", interval, |_| true)
                .is_none()
        );
        spread.inner.lock().unwrap().ring.as_mut().unwrap().1 =
            Instant::now().checked_sub(interval).unwrap();
        assert_eq!(
            spread
                .rebalance(&ring, "gw-a", "sup-2", interval, |_| true)
                .as_deref(),
            Some("gw-b")
        );
        assert!(
            spread
                .rebalance(&ring, "gw-a", "sup-1", interval, |_| true)
                .is_none()
        );
    }

    #[test]
    fn a_busy_host_does_not_reserve_a_placement_or_block_an_idle_host() {
        let spread = SupervisorSpread::default();
        spread.observe(&[member("busy", "gw-a"), member("idle", "gw-a")]);
        let ring = GatewayRing::new(["gw-a", "gw-b"]);
        spread.inner.lock().unwrap().ring = Some((ring.clone(), Instant::now()));
        assert!(
            spread
                .rebalance(&ring, "gw-a", "busy", Duration::ZERO, |_| false)
                .is_none()
        );
        assert_eq!(
            spread
                .rebalance(&ring, "gw-a", "idle", Duration::ZERO, |_| true)
                .as_deref(),
            Some("gw-b")
        );
    }

    #[test]
    fn weighted_rebalancing_does_not_move_a_host_that_would_worsen_skew() {
        let spread = SupervisorSpread::default();
        spread.observe(&[member("large", "gw-a"), member("small", "gw-b")]);
        spread.observe_load(HashMap::from([("large".into(), 100), ("small".into(), 1)]));
        let ring = GatewayRing::new(["gw-a", "gw-b"]);
        spread.inner.lock().unwrap().ring = Some((ring.clone(), Instant::now()));
        assert!(
            spread
                .rebalance(&ring, "gw-a", "large", Duration::ZERO, |_| true)
                .is_none()
        );
        assert!(
            spread
                .rebalance(&ring, "gw-b", "small", Duration::ZERO, |_| true)
                .is_none()
        );
    }

    fn member(member_id: &str, gateway_replica: &str) -> LiveMember {
        LiveMember {
            member_id: member_id.to_string(),
            process_id: String::new(),
            runtime_address: String::new(),
            leaving: false,
            gateway_replica: gateway_replica.to_string(),
            node: None,
        }
    }

    /// Where a host that accepts a redirect is placed by a replica not on
    /// `ring`.
    fn place(spread: &SupervisorSpread, ring: &GatewayRing, member_id: &str) -> String {
        spread.route(ring, "", member_id, true).unwrap()
    }

    fn counts(placements: &[String]) -> HashMap<&str, usize> {
        let mut counts = HashMap::new();
        for replica in placements {
            *counts.entry(replica.as_str()).or_default() += 1;
        }
        counts
    }

    #[test]
    fn simultaneous_arrivals_split_before_the_records_show_them() {
        let spread = SupervisorSpread::default();
        let ring = GatewayRing::new(["gw-a", "gw-b"]);
        let placed = ["sup-1", "sup-2"].map(|member| place(&spread, &ring, member));
        assert_ne!(placed[0], placed[1]);
    }

    #[test]
    fn a_stopping_replica_hands_off_to_the_emptiest_replicas() {
        let spread = SupervisorSpread::default();
        spread.observe(&[
            member("sup-1", "gw-a"),
            member("sup-2", "gw-a"),
            member("sup-3", "gw-b"),
            member("sup-4", "gw-c"),
        ]);
        let ring = GatewayRing::new(["gw-a", "gw-b", "gw-c"]).without("gw-a");
        let placed = ["sup-1", "sup-2"].map(|member| place(&spread, &ring, member));
        assert_eq!(counts(&placed), HashMap::from([("gw-b", 1), ("gw-c", 1)]));
    }

    /// In a surge rollout the replacement replica starts empty, and the
    /// stopping replica's whole batch fills it.
    #[test]
    fn a_handoff_batch_fills_the_new_replica() {
        let spread = SupervisorSpread::default();
        let members: Vec<LiveMember> = (0..100)
            .map(|i| member(&format!("sup-{i}"), if i < 50 { "gw-a" } else { "gw-b" }))
            .collect();
        spread.observe(&members);
        let ring = GatewayRing::new(["gw-b", "gw-c"]);
        let placed: Vec<String> = (0..50)
            .map(|i| place(&spread, &ring, &format!("sup-{i}")))
            .collect();
        assert_eq!(counts(&placed), HashMap::from([("gw-c", 50)]));
    }

    #[test]
    fn a_placement_stops_counting_once_the_records_show_it() {
        let spread = SupervisorSpread::default();
        let ring = GatewayRing::new(["gw-a", "gw-b"]);
        let home = place(&spread, &ring, "sup-1");
        spread.observe(&[member("sup-1", &home)]);
        assert!(spread.inner.lock().unwrap().placed.is_empty());
        assert_ne!(place(&spread, &ring, "sup-2"), home);
    }

    /// Each replica has its own placement state. Hosts say hello in this
    /// order, follow at most two redirects, then stay where they land.
    #[test]
    fn replicas_count_every_host_they_keep() {
        let replicas = ["gw-0", "gw-1", "gw-2"];
        let ring = GatewayRing::new(replicas);
        let spreads: HashMap<&str, SupervisorSpread> = replicas
            .into_iter()
            .map(|replica| (replica, SupervisorSpread::default()))
            .collect();
        let mut hosts = HashMap::from([
            ("sup-0", ("gw-0".to_string(), 0, false)),
            ("sup-1", ("gw-1".to_string(), 0, false)),
            ("sup-2", ("gw-2".to_string(), 0, false)),
        ]);
        let order = ["sup-2", "sup-1", "sup-2", "sup-2", "sup-0"];
        for member in order.into_iter().chain(order).chain(order) {
            let (at, hops, kept) = hosts.get_mut(member).unwrap();
            if *kept {
                continue;
            }
            match spreads[at.as_str()].route(&ring, at, member, *hops < 2) {
                Some(next) => {
                    *at = next;
                    *hops += 1;
                }
                None => *kept = true,
            }
        }
        assert!(hosts.values().all(|(_, _, kept)| *kept));
        let homes: Vec<String> = hosts.into_values().map(|(at, _, _)| at).collect();
        assert_eq!(
            counts(&homes),
            HashMap::from([("gw-0", 1), ("gw-1", 1), ("gw-2", 1)])
        );
    }

    /// Replicas place hosts without coordinating, so this interleaving
    /// leaves one replica a host above its share.
    #[test]
    fn interleaved_arrivals_can_leave_a_replica_one_above_its_share() {
        let replicas = ["gw-0", "gw-1", "gw-2"];
        let ring = GatewayRing::new(replicas);
        let spreads: Vec<_> = replicas
            .iter()
            .map(|_| SupervisorSpread::default())
            .collect();
        let mut hosts: Vec<_> = (0..3).map(|i| (i, 0, false)).collect();

        for member in [2, 2, 1, 1, 0, 1] {
            let (at, hops, accepted) = &mut hosts[member];
            assert!(!*accepted);
            match spreads[*at].route(&ring, replicas[*at], &format!("sup-{member}"), *hops < 2) {
                Some(next) => {
                    *at = replicas.iter().position(|id| *id == next).unwrap();
                    *hops += 1;
                }
                None => *accepted = true,
            }
        }
        assert!(hosts.iter().all(|(_, _, accepted)| *accepted));
        let mut counts = [0; 3];
        for (at, _, _) in hosts {
            counts[at] += 1;
        }
        assert_eq!(counts, [1, 2, 0]);
    }
}
