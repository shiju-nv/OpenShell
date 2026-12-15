// SPDX-License-Identifier: Apache-2.0

//! What a sandbox sees: the protected target, and its own SPIFFE material.

use std::time::Duration;

use host_server_support::TEST_HOST;
use sandbox_clients_support::{Request, http};
use testkit::{Error, Poll, Result, Sandbox, poll_until, with_deadline};

use crate::{CALL_TIMEOUT, TRUST_DOMAIN};

/// Reports the SPIFFE material a sandbox holds, as one JSON line.
const SPIFFE_MATERIAL: &str = include_str!("../scripts/spiffe_material.py");
/// Bound on one call from a sandbox to the target.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// Answer of the target to a request without a final token.
pub const DENIED: &str = "DENIED";

/// Call the protected target on `port` from `sandbox`: what it answered,
/// `SAW:<sandbox-id>` for the final token of that sandbox, [`DENIED`] when
/// the gateway refused the grant, or a description of anything else.
pub async fn call(sandbox: &Sandbox, port: u16) -> Result<String> {
    let reply = with_deadline(
        &format!("call the target from {}", sandbox.name()),
        PROBE_TIMEOUT,
        http(sandbox, TEST_HOST, port, &Request::get("/resource")),
    )
    .await?;
    Ok(match &reply.response {
        Some(response) if response.status < 400 => response.body_text(),
        Some(response)
            if response.status == 502
                && response
                    .header("x-openshell-request-id")
                    .is_some_and(is_canonical_uuid) =>
        {
            DENIED.to_string()
        }
        Some(response) => format!("HTTP-{}", response.status),
        None => format!("UNREACHABLE {reply:?}"),
    })
}

/// Call until the sandbox sees `expected`, as SPIRE propagates a new entry to
/// its agent and a restarted sandbox instance becomes ready.
pub async fn call_until(sandbox: &Sandbox, port: u16, expected: &str) -> Result {
    poll_until(
        &format!("{} to see {expected}", sandbox.name()),
        CALL_TIMEOUT,
        Duration::from_secs(2),
        async || {
            Ok(match call(sandbox, port).await {
                Ok(seen) if seen == expected => Poll::Ready(()),
                Ok(seen) => Poll::Pending(format!("saw {seen}")),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await
}

/// Fail unless `sandbox` holds no SPIFFE socket, environment, or SVID.
pub async fn assert_sandbox_holds_no_spiffe_material(sandbox: &Sandbox) -> Result {
    let prefix = format!("spiffe://{TRUST_DOMAIN}/");
    let material = sandbox
        .run_python(SPIFFE_MATERIAL, &[&prefix])
        .await?
        .last_json()?;
    let held = ["environment", "paths", "svids_in_environment"]
        .into_iter()
        .filter(|field| {
            material[*field]
                .as_array()
                .is_none_or(|values| !values.is_empty())
        })
        .collect::<Vec<_>>();
    if held.is_empty() {
        return Ok(());
    }
    Err(Error::msg(format!(
        "{} holds SPIFFE material ({held:?}): {material}",
        sandbox.name()
    )))
}

/// Whether `value` is a UUID in canonical form: lowercase, hyphenated.
fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(index, c)| match index {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        })
}

#[cfg(test)]
mod tests {
    use super::is_canonical_uuid;

    #[test]
    fn only_a_canonical_uuid_identifies_a_gateway_denial() {
        assert!(is_canonical_uuid("0f8fad5b-d9cb-469f-a165-70867728950e"));
        assert!(!is_canonical_uuid("0F8FAD5B-D9CB-469F-A165-70867728950E"));
        assert!(!is_canonical_uuid("0f8fad5bd9cb469fa16570867728950e"));
        assert!(!is_canonical_uuid("{0f8fad5b-d9cb-469f-a165-70867728950e}"));
        assert!(!is_canonical_uuid(""));
    }
}
