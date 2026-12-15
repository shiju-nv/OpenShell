// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Policy DNS answers a sandbox's lookup of an allowed name with a synthetic
//! address. Clients keep resolved addresses in their own DNS caches (libcurl
//! for 60 s, the JDK for 30 s). The network rules docs promise that a new
//! connection to a cached address still works after its DNS mapping expires:
//! OpenShell refreshes the destination, and the address stays the same while
//! the endpoint policy is unchanged.
//!
//! The upstream server runs on the test host ([`host_server_support`]) and
//! the sandbox reaches it as `host.openshell.internal`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use host_server_support::{HttpRecorder, TEST_HOST, allow_host};
use sandbox_clients_support::{Request, connect, http, resolve};
use testkit::{Context, Result, ResultExt as _, Sandbox, policy};

/// How long the client keeps the address before connecting again.
///
/// Policy DNS gives a host alias such as `TEST_HOST` a mapping that expires
/// exactly 30 s after the lookup (`MAX_MAPPING_TTL` in
/// `openshell-supervisor-network`), with no grace period. Waiting 33 s
/// outlasts that mapping by a few seconds whatever the timing of the exec
/// calls, so the second connection has to go through the refresh. The wait
/// starts after the first connection returns, so the address is older still
/// when the test reuses it.
///
/// A shorter wait would need a mapping with a shorter lifetime. Other names
/// take their upstream DNS TTL, but a conformance test can't control the
/// sandbox's upstream resolver, and the host server is reachable only through
/// the host alias.
///
/// A longer wait adds nothing: the docs set no limit on how long a cached
/// address works, and once the mapping has expired every connection takes the
/// same refresh path.
const CACHED_ADDRESS_AGE: Duration = Duration::from_secs(33);

/// A new connection to a policy DNS address, made after the client has kept
/// the address for [`CACHED_ADDRESS_AGE`], reaches the allowed server while
/// the policy still allows the name. An unused address in the same synthetic
/// pool is denied at TCP connect. Regression test for NVIDIA/OpenShell#4674.
#[testkit::test]
async fn cached_address_takes_new_connections(cx: &mut Context) -> testkit::Result {
    let marker = format!("policy-dns-{}", cx.run_id());
    let server = HttpRecorder::start(marker.clone()).await?;
    let mut allowed = policy::base();
    allow_host(&mut allowed, "host_server", server.port);
    let sandbox = cx.python_sandbox("pdns", allowed).create_ready().await?;

    let resolved = resolve(&sandbox, TEST_HOST, server.port)
        .await
        .context("resolve the host through policy DNS")?;
    let address = resolved
        .addresses()
        .iter()
        .copied()
        .find(|address| is_synthetic(*address))
        .ok_or_else(|| {
            testkit::Error::msg(format!(
                "no policy DNS synthetic address for {TEST_HOST}: {resolved:?}"
            ))
        })?;

    expect_response(&sandbox, address, server.port, &marker)
        .await
        .context(format!("connect to {address} right after the lookup"))?;

    tokio::time::sleep(CACHED_ADDRESS_AGE).await;
    expect_response(&sandbox, address, server.port, &marker)
        .await
        .context(format!(
            "connect to {address} {}s after the lookup, without a new lookup",
            CACHED_ADDRESS_AGE.as_secs()
        ))?;

    let unused = unused_in_pool(address);
    let attempt = connect(&sandbox, &unused.to_string(), server.port).await?;
    testkit::ensure!(
        attempt.outcome.is_permission_denied(),
        "expected TCP connect to unmapped synthetic address {unused}:{} to be denied; got {attempt:?}",
        server.port,
    );
    Ok(())
}

/// Whether `address` falls in one of policy DNS's synthetic ranges:
/// `198.18.0.0/15` for IPv4 or `fd23:6f70:656e::/48` for IPv6.
fn is_synthetic(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 198 && matches!(b, 18 | 19)
        }
        IpAddr::V6(v6) => matches!(v6.segments(), [0xfd23, 0x6f70, 0x656e, ..]),
    }
}

/// An address inside the same per-sandbox synthetic pool as `address` (`/23`
/// for IPv4, `/119` for IPv6) that policy DNS has not handed out in a sandbox
/// with a single allowed name.
fn unused_in_pool(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let candidate = (bits & !0x1ff) | 0x1fe;
            IpAddr::V4(Ipv4Addr::from(if candidate != bits {
                candidate
            } else {
                bits ^ 1
            }))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let candidate = (bits & !0x1ff) | 0x1fe;
            IpAddr::V6(Ipv6Addr::from(if candidate != bits {
                candidate
            } else {
                bits ^ 1
            }))
        }
    }
}

/// Fail unless a new connection to `address` gets a 200 response containing
/// `marker` from the host server.
async fn expect_response(sandbox: &Sandbox, address: IpAddr, port: u16, marker: &str) -> Result {
    let host_header = format!("{TEST_HOST}:{port}");
    let request = Request::get("/").header("Host", host_header);
    let reply = http(sandbox, &address.to_string(), port, &request).await?;
    testkit::ensure!(
        reply
            .response
            .as_ref()
            .is_some_and(|response| response.status == 200 && response.body_text().contains(marker)),
        "expected a 200 response containing {marker:?} from {address}:{port}; got {reply:?}",
    );
    Ok(())
}
