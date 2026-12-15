// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use kube_support::k8s_openapi::api::core::v1::{Node, Service, ServicePort, ServiceSpec};
use kube_support::k8s_openapi::api::discovery::v1::{Endpoint, EndpointPort, EndpointSlice};
use kube_support::k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube_support::k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube_support::kube::api::{ListParams, PostParams};
use kube_support::{Cluster, KubeResultExt as _, delete_ignoring_missing};
use testkit::{Context, Error, Result};

/// Put a selectorless Service named `cx.name("sts")` in front of the token
/// service on the node at `port`, deleted when the test ends, and return its
/// token endpoint: an in-cluster `http://<service>.<namespace>.svc` URL,
/// which gateways and supervisors accept without TLS.
pub async fn expose_token_service(cx: &Context, cluster: &Cluster, port: u16) -> Result<String> {
    let name = cx.name("sts");
    let namespace = cluster.namespace().to_string();
    let address = node_address(cluster).await?;
    let services = cluster.api::<Service>();
    let slices = cluster.api::<EndpointSlice>();
    let (cleanup_services, cleanup_slices, owned) =
        (services.clone(), slices.clone(), name.clone());
    cx.on_cleanup(format!("delete token Service {name}"), async move || {
        delete_ignoring_missing(&cleanup_services, &owned).await?;
        delete_ignoring_missing(&cleanup_slices, &owned).await
    });
    let service = Service {
        metadata: ObjectMeta {
            name: Some(name.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            ports: Some(vec![ServicePort {
                name: Some("http".into()),
                port: 80,
                target_port: Some(IntOrString::Int(port.into())),
                ..ServicePort::default()
            }]),
            ..Default::default()
        }),
        ..Service::default()
    };
    services
        .create(&PostParams::default(), &service)
        .await
        .kube_context(format!("create Service {name}"))?;
    let slice = EndpointSlice {
        metadata: ObjectMeta {
            name: Some(name.clone()),
            labels: Some(BTreeMap::from([(
                "kubernetes.io/service-name".to_string(),
                name.clone(),
            )])),
            ..ObjectMeta::default()
        },
        address_type: if address.contains(':') {
            "IPv6"
        } else {
            "IPv4"
        }
        .into(),
        ports: Some(vec![EndpointPort {
            name: Some("http".into()),
            port: Some(port.into()),
            ..EndpointPort::default()
        }]),
        endpoints: vec![Endpoint {
            addresses: vec![address],
            ..Endpoint::default()
        }],
    };
    slices
        .create(&PostParams::default(), &slice)
        .await
        .kube_context(format!("create EndpointSlice {name}"))?;
    Ok(format!("http://{name}.{namespace}.svc.cluster.local/token"))
}

/// The address of the node the tests and their host servers run on: the
/// cluster's only node.
async fn node_address(cluster: &Cluster) -> Result<String> {
    let nodes = cluster
        .cluster_api::<Node>()
        .list(&ListParams::default())
        .await
        .kube_context("list nodes")?
        .items;
    let [node] = nodes.as_slice() else {
        return Err(Error::msg(format!(
            "the token service runs on the test host, which must be the cluster's only node; found {} nodes",
            nodes.len()
        )));
    };
    node.status
        .as_ref()
        .and_then(|status| status.addresses.as_ref())
        .into_iter()
        .flatten()
        .find(|address| address.type_ == "InternalIP")
        .map(|address| address.address.clone())
        .ok_or_else(|| Error::msg("the node has no InternalIP"))
}
