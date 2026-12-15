// SPDX-License-Identifier: Apache-2.0

//! Policy DNS IPv6 egress: the supervisor reads its namespace's routing tables
//! and reports, in an OCSF configuration event, whether policy DNS answers
//! AAAA queries.
//!
//! Ported from the `policy_dns_ipv6_egress` e2e test. The
//! `features/policy-dns-ipv6` suite checks the answers on an IPv6-only network.

use testkit::{Context, Logs};

const DECISION_PREFIX: &str = "Policy DNS IPv6 egress ";
const NAT64_MESSAGE: &str = "NAT64 prefixes for SSRF classification";

#[derive(Debug)]
struct Decision {
    enabled: bool,
    requested: String,
    route_state: String,
}

/// Parse `Policy DNS IPv6 egress <enabled|disabled> (requested <mode>, route
/// state <state>)` from the first line that reports it.
fn decision(logs: &Logs) -> Option<Decision> {
    let message = logs
        .lines()
        .iter()
        .find_map(|line| line.message.split_once(DECISION_PREFIX))?
        .1;
    let (state, rest) = message.split_once(" (requested ")?;
    let (requested, rest) = rest.split_once(", route state ")?;
    Some(Decision {
        enabled: match state {
            "enabled" => true,
            "disabled" => false,
            _ => return None,
        },
        requested: requested.to_string(),
        route_state: rest.split(')').next()?.to_string(),
    })
}

/// The supervisor reads its routing tables, and the default `auto` mode turns
/// IPv6 answers on exactly when the namespace is IPv6-only. It also reports
/// the NAT64 prefixes it classifies for SSRF checks.
#[testkit::test]
async fn supervisor_reports_ipv6_egress_decision(cx: &mut Context) -> testkit::Result {
    let sandbox = cx
        .sandbox("dns6e")
        .command(["sleep", "infinity"])
        .create_ready()
        .await?;
    let logs = sandbox
        .logs_until("the IPv6 egress and NAT64 events", |logs| {
            decision(logs).is_some() && logs.contains(NAT64_MESSAGE)
        })
        .await?;
    let decision = decision(&logs)
        .ok_or_else(|| testkit::Error::msg(format!("no IPv6 egress decision:\n{logs}")))?;

    testkit::ensure!(
        decision.route_state != "route_table_unavailable",
        "the supervisor couldn't read its routing tables:\n{logs}"
    );
    testkit::ensure!(
        decision.requested == "auto",
        "the supervisor should run the default auto mode: {decision:?}\n{logs}"
    );
    let expected = decision.route_state == "ipv6_only";
    testkit::ensure!(
        decision.enabled == expected,
        "IPv6 egress should be {} for {decision:?}:\n{logs}",
        if expected { "enabled" } else { "disabled" },
    );
    Ok(())
}
