// SPDX-License-Identifier: Apache-2.0

use openshell_supervisor_control::{AppListenerEndpoint, proto::HostHello};
use tonic::Status;

use super::{
    MEMBER_OBJECT_TYPE, MemberPayload, OWNER_OBJECT_TYPE, OwnerPayload, member_object_id,
    owner_object_id,
};
use crate::{ServerState, persistence::Store};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationAttachment {
    pub host: String,
    pub port: u32,
    pub pool_route: String,
    pub ownership_epoch: u64,
}

fn listener_confirmed(state: &ServerState, hello: &HostHello) -> bool {
    state.config.supervisor_app_listener.enabled
        && hello.app_listener_port != 0
        && hello.app_listener_port == u32::from(state.config.supervisor_app_listener.port)
}

pub(super) fn application_ip_allowed(ip: std::net::IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && match ip {
            std::net::IpAddr::V4(ip) => !ip.is_link_local(),
            std::net::IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

pub async fn register(
    state: &ServerState,
    hello: &HostHello,
) -> Result<Option<AppListenerEndpoint>, Status> {
    if let Some(endpoint) = cached(state, hello).await? {
        return Ok(Some(endpoint));
    }
    if !listener_confirmed(state, hello) {
        return Ok(None);
    }
    let member = hello
        .member
        .as_ref()
        .ok_or_else(|| Status::failed_precondition("pool member missing"))?;
    // The authenticated host advertises its own address; application endpoint
    // registration is independent of the workload compute driver.
    let address: std::net::SocketAddr = member
        .runtime_address
        .parse()
        .map_err(|_| Status::failed_precondition("invalid supervisor runtime address"))?;
    if !application_ip_allowed(address.ip())
        || address.port() == 0
        || state.config.supervisor_app_listener.port == 0
    {
        return Err(Status::failed_precondition(
            "invalid supervisor listener registration",
        ));
    }
    Ok(Some(AppListenerEndpoint {
        host: address.ip().to_string(),
        port: u32::from(state.config.supervisor_app_listener.port),
    }))
}

pub async fn cached(
    state: &ServerState,
    hello: &HostHello,
) -> Result<Option<AppListenerEndpoint>, Status> {
    if !state.config.supervisor_app_listener.enabled {
        return Ok(None);
    }
    let member = hello
        .member
        .as_ref()
        .ok_or_else(|| Status::failed_precondition("pool member missing"))?;
    let cached = state
        .store
        .get(MEMBER_OBJECT_TYPE, &member_object_id(&member.member_id))
        .await
        .map_err(|_| Status::unavailable("supervisor registration storage unavailable"))?;
    if let Some(record) = cached {
        let cached: MemberPayload = serde_json::from_slice(&record.payload)
            .map_err(|_| Status::internal("invalid supervisor member record"))?;
        if (&cached.member_id, &cached.process_id) == (&member.member_id, &hello.instance_id) {
            if cached.runtime_address != member.runtime_address {
                return Err(Status::failed_precondition(
                    "supervisor process changed runtime address",
                ));
            }
            if let Some(endpoint) = cached.app_endpoint
                && endpoint.port != 0
                && (hello.app_listener_port == 0 || hello.app_listener_port == endpoint.port)
                && endpoint.port == u32::from(state.config.supervisor_app_listener.port)
                && endpoint.host.parse().is_ok_and(application_ip_allowed)
            {
                return Ok(Some(endpoint));
            }
        }
    }
    Ok(None)
}

pub async fn endpoint(
    store: &Store,
    sandbox: &openshell_core::proto::Sandbox,
) -> Result<Option<ApplicationAttachment>, Status> {
    use openshell_core::ObjectId as _;
    let identity = sandbox
        .metadata
        .as_ref()
        .and_then(|metadata| {
            crate::auth::sandbox_session::PersistedSandboxIdentity::read(&metadata.annotations).ok()
        })
        .ok_or_else(|| Status::failed_precondition("sandbox attachment identity unavailable"))?;
    let Some(route) = super::app_assignment::route(
        store,
        sandbox.object_id(),
        identity.runtime_generation.as_str(),
    )
    .await
    .map_err(|_| Status::unavailable("application assignment lookup unavailable"))?
    else {
        return Ok(None);
    };
    let Some(owner) = store
        .get(OWNER_OBJECT_TYPE, &owner_object_id(&route))
        .await
        .map_err(|_| Status::unavailable("supervisor assignment storage unavailable"))?
    else {
        return Ok(None);
    };
    let owner: OwnerPayload = serde_json::from_slice(&owner.payload)
        .map_err(|_| Status::internal("invalid supervisor owner record"))?;
    let Some(member) = store
        .get(MEMBER_OBJECT_TYPE, &member_object_id(&owner.member_id))
        .await
        .map_err(|_| Status::unavailable("supervisor registration storage unavailable"))?
    else {
        return Ok(None);
    };
    let member: MemberPayload = serde_json::from_slice(&member.payload)
        .map_err(|_| Status::internal("invalid supervisor member record"))?;
    if member.process_id != owner.process_id {
        return Ok(None);
    }
    Ok(member.app_endpoint.map(|endpoint| ApplicationAttachment {
        host: endpoint.host,
        port: endpoint.port,
        pool_route: route,
        ownership_epoch: owner.auth_epoch,
    }))
}
