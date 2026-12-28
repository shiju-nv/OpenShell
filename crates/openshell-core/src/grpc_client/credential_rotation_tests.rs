// SPDX-License-Identifier: Apache-2.0

//! Exercise real gRPC request establishment with authentication and refresh
//! response delivery paused independently. No token overlap is accepted.

use super::*;
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt;
use tonic::body::Body;
use tonic::codegen::{Service, http};

struct Authentication {
    path: String,
    bearer: String,
    authenticate: oneshot::Sender<()>,
    authenticated: oneshot::Receiver<bool>,
    respond: oneshot::Sender<()>,
}

#[derive(Clone)]
struct Gateway {
    active: Arc<RwLock<String>>,
    replay: Arc<std::sync::Mutex<Option<(String, tokio::time::Instant)>>>,
    requests: mpsc::UnboundedSender<Authentication>,
    shapes: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
}

impl tonic::server::NamedService for Gateway {
    const NAME: &'static str = "openshell.v1.OpenShell";
}

impl Service<http::Request<Body>> for Gateway {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let gateway = self.clone();
        Box::pin(async move {
            let path = request.uri().path().to_owned();
            let bearer = request
                .headers()
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let (authenticate, ready) = oneshot::channel();
            let (checked, authenticated) = oneshot::channel();
            let (respond, response_ready) = oneshot::channel();
            gateway
                .requests
                .send(Authentication {
                    path: path.clone(),
                    bearer: bearer.clone(),
                    authenticate,
                    authenticated,
                    respond,
                })
                .unwrap();
            if ready.await.is_err() {
                return Ok(Status::cancelled("test request cancelled").into_http());
            }
            let replay = path.ends_with("/RefreshSandboxToken")
                && gateway.replay.lock().unwrap().as_ref().is_some_and(
                    |(predecessor, deadline)| {
                        bearer == *predecessor && tokio::time::Instant::now() < *deadline
                    },
                );
            let valid = bearer == *gateway.active.read().unwrap() || replay;
            let _ = checked.send(valid);
            if !valid {
                return Ok(Status::unauthenticated("inactive sandbox identity").into_http());
            }
            if path.ends_with("/RefreshSandboxToken") && !replay {
                *gateway.replay.lock().unwrap() = Some((
                    bearer,
                    tokio::time::Instant::now() + Duration::from_secs(30),
                ));
                *gateway.active.write().unwrap() = "Bearer next".to_owned();
            }
            if path.ends_with("/RefreshSandboxToken") {
                Ok(tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                    .unary(
                        Refresh {
                            response_ready,
                            shapes: gateway.shapes,
                            replay,
                        },
                        request,
                    )
                    .await)
            } else {
                if response_ready.await.is_err() {
                    return Ok(Status::cancelled("test response cancelled").into_http());
                }
                assert!(path.ends_with("/RelayStream"));
                Ok(tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                    .streaming(Relay, request)
                    .await)
            }
        })
    }
}

struct Refresh {
    response_ready: oneshot::Receiver<()>,
    shapes: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
    replay: bool,
}

impl tonic::server::UnaryService<RefreshSandboxTokenRequest> for Refresh {
    type Response = crate::proto::RefreshSandboxTokenResponse;
    type Future = Pin<
        Box<
            dyn Future<Output = std::result::Result<tonic::Response<Self::Response>, Status>>
                + Send,
        >,
    >;

    fn call(&mut self, request: tonic::Request<RefreshSandboxTokenRequest>) -> Self::Future {
        let names = request.into_inner().extension_service_names;
        let mut shapes = self.shapes.lock().unwrap();
        let valid = !self.replay || shapes.first() == Some(&names);
        shapes.push(names.clone());
        drop(shapes);
        let (_, replacement) = oneshot::channel();
        let ready = std::mem::replace(&mut self.response_ready, replacement);
        Box::pin(async move {
            if !valid {
                return Err(Status::unauthenticated(
                    "refresh replay changed request shape",
                ));
            }
            ready
                .await
                .map_err(|_| Status::cancelled("test response cancelled"))?;
            Ok(tonic::Response::new(
                crate::proto::RefreshSandboxTokenResponse {
                    token: "next".into(),
                    sandbox_token: "sandbox-next".into(),
                    credential_epoch: 2,
                    extension_credentials: names
                        .into_iter()
                        .map(|name| crate::proto::ExtensionServiceCredential {
                            service_name: name,
                            token: "extension-next".into(),
                            expiration_time: Some(prost_types::Timestamp {
                                seconds: now_ms() / 1000 + 3600,
                                nanos: 0,
                            }),
                        })
                        .collect(),
                    ..Default::default()
                },
            ))
        })
    }
}

struct Relay;

impl tonic::server::StreamingService<crate::proto::RelayFrame> for Relay {
    type Response = crate::proto::RelayFrame;
    type ResponseStream = tokio_stream::Pending<std::result::Result<Self::Response, Status>>;
    type Future =
        std::future::Ready<std::result::Result<tonic::Response<Self::ResponseStream>, Status>>;

    fn call(
        &mut self,
        _: tonic::Request<tonic::Streaming<crate::proto::RelayFrame>>,
    ) -> Self::Future {
        std::future::ready(Ok(tonic::Response::new(tokio_stream::pending())))
    }
}

struct Fixture {
    credentials: GatewayCredentials,
    client: CachedOpenShellClient,
    requests: mpsc::UnboundedReceiver<Authentication>,
    server: tokio::task::JoinHandle<()>,
    endpoint: String,
    shapes: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Fixture {
    async fn new() -> Self {
        Self::with_token("old").await
    }

    async fn with_token(token: &str) -> Self {
        let (requests, received) = mpsc::unbounded_channel();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let active = Arc::new(RwLock::new(format!("Bearer {token}")));
        let shapes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = shapes.clone();
        let server = tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener).map(|stream| {
                if let Ok(stream) = &stream {
                    crate::net::set_tcp_nodelay_best_effort(stream);
                }
                stream
            });
            tonic::transport::Server::builder()
                .add_service(Gateway {
                    active,
                    replay: Arc::default(),
                    requests,
                    shapes: observed,
                })
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });
        let credentials = GatewayCredentials::from_gateway_token(token).unwrap();
        let gateway = GatewayEndpoint::new(endpoint.clone(), credentials.clone());
        let client = CachedOpenShellClient::connect(&gateway).await.unwrap();
        Self {
            credentials,
            client,
            requests: received,
            server,
            endpoint,
            shapes,
        }
    }

    async fn request(&mut self) -> Authentication {
        within(self.requests.recv()).await.unwrap()
    }
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("test timed out")
}

async fn pending(mut future: Pin<&mut impl Future>) {
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

async fn refresh(client: &CachedOpenShellClient) -> Result<HashMap<String, BearerTokenSlot>> {
    client
        .refresh_extension_credentials(&[crate::proto::SupervisorMiddlewareService {
            name: "extension".into(),
            ..Default::default()
        }])
        .await
}

async fn authenticate(request: Authentication) {
    request.authenticate.send(()).unwrap();
    assert!(within(request.authenticated).await.unwrap());
    request.respond.send(()).unwrap();
}

#[tokio::test]
async fn renewal_waits_for_relay_authentication_but_not_stream_lifetime() {
    let mut fixture = Fixture::new().await;
    let mut client = fixture.client.raw_client();
    let relay = tokio::spawn(async move {
        client
            .relay_stream(tokio_stream::iter([crate::proto::RelayFrame::default()]))
            .await
    });
    let request = fixture.request().await;
    assert!(request.path.ends_with("/RelayStream"));
    assert_eq!(request.bearer, "Bearer old");
    assert!(
        fixture.credentials.inner.rotation.gate.try_write().is_err(),
        "relay must hold off rotation until authentication completes"
    );

    let cached = fixture.client.clone();
    let mut renewal = std::pin::pin!(refresh(&cached));
    pending(renewal.as_mut()).await;
    assert!(
        fixture.credentials.inner.rotation.gate.try_read().is_err(),
        "refresh must queue exclusively"
    );
    assert!(
        fixture.requests.try_recv().is_err(),
        "rotation passed an authenticating relay"
    );

    authenticate(request).await;
    let mut stream = within(relay).await.unwrap().unwrap().into_inner();
    let request = within(async {
        tokio::select! {
            request = fixture.requests.recv() => request.unwrap(),
            result = &mut renewal => panic!("refresh completed before authentication: {result:?}"),
        }
    })
    .await;
    assert!(request.path.ends_with("/RefreshSandboxToken"));
    authenticate(request).await;
    within(renewal).await.unwrap();
    // The established stream remains open across renewal.
    pending(std::pin::pin!(stream.message())).await;
}

#[tokio::test]
async fn relay_waits_until_rotated_credentials_are_installed() {
    let mut fixture = Fixture::new().await;
    let cached = fixture.client.clone();
    let renewal = tokio::spawn(async move { refresh(&cached).await });
    let request = fixture.request().await;
    request.authenticate.send(()).unwrap();
    assert!(within(request.authenticated).await.unwrap());

    let mut client = fixture.client.raw_client();
    let mut relay = std::pin::pin!(
        client.relay_stream(tokio_stream::iter([crate::proto::RelayFrame::default()]))
    );
    pending(relay.as_mut()).await;
    assert!(
        fixture.requests.try_recv().is_err(),
        "relay used a token before refresh installation"
    );

    request.respond.send(()).unwrap();
    within(renewal).await.unwrap().unwrap();
    let request = within(async {
        tokio::select! {
            request = fixture.requests.recv() => request.unwrap(),
            result = &mut relay => panic!("relay completed before authentication: {result:?}"),
        }
    })
    .await;
    assert_eq!(request.bearer, "Bearer next");
    authenticate(request).await;
    within(relay).await.unwrap();
}

#[tokio::test]
async fn periodic_renewal_also_holds_requests_until_installation() {
    use base64::Engine as _;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"exp":1}"#);
    let mut fixture = Fixture::with_token(&format!("h.{payload}.sig")).await;
    let request = fixture.request().await;
    assert!(request.path.ends_with("/RefreshSandboxToken"));
    request.authenticate.send(()).unwrap();
    assert!(within(request.authenticated).await.unwrap());

    let mut client = fixture.client.raw_client();
    let mut relay = std::pin::pin!(
        client.relay_stream(tokio_stream::iter([crate::proto::RelayFrame::default()]))
    );
    pending(relay.as_mut()).await;
    assert!(fixture.requests.try_recv().is_err());
    request.respond.send(()).unwrap();
    let request = within(async {
        tokio::select! {
            request = fixture.requests.recv() => request.unwrap(),
            result = &mut relay => panic!("relay completed before authentication: {result:?}"),
        }
    })
    .await;
    assert_eq!(request.bearer, "Bearer next");
    authenticate(request).await;
    within(relay).await.unwrap();
}

#[tokio::test]
async fn failed_refresh_releases_waiting_requests() {
    let mut fixture = Fixture::new().await;
    let cached = fixture.client.clone();
    let renewal = tokio::spawn(async move { refresh(&cached).await });
    // Reject before token rotation, as for a failed refresh authentication.
    drop(fixture.request().await);
    // Ambiguous transport errors get one bounded immediate replay.
    drop(fixture.request().await);
    assert!(within(renewal).await.unwrap().is_err());
    let mut client = fixture.client.raw_client();
    let relay = tokio::spawn(async move {
        client
            .relay_stream(tokio_stream::iter([crate::proto::RelayFrame::default()]))
            .await
    });
    let request = fixture.request().await;
    assert_eq!(request.bearer, "Bearer old");
    authenticate(request).await;
    within(relay).await.unwrap().unwrap();
}

#[tokio::test]
async fn revoked_credentials_cannot_be_restored_by_refresh_response() {
    let mut fixture = Fixture::new().await;
    let cached = fixture.client.clone();
    let renewal = tokio::spawn(async move { refresh(&cached).await });
    let request = fixture.request().await;
    request.authenticate.send(()).unwrap();
    assert!(within(request.authenticated).await.unwrap());
    fixture.credentials.revoke();
    let _ = request.respond.send(());
    assert!(within(renewal).await.unwrap().is_err());

    let status = within(
        fixture
            .client
            .raw_client()
            .relay_stream(tokio_stream::iter([crate::proto::RelayFrame::default()])),
    )
    .await
    .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
    assert!(
        fixture.requests.try_recv().is_err(),
        "revoked request reached gateway"
    );
    assert!(fixture.credentials.inner.bearer.read().unwrap().is_none());
}

#[tokio::test]
async fn cancelled_relay_setup_does_not_block_renewal() {
    let mut fixture = Fixture::new().await;
    let mut client = fixture.client.raw_client();
    let relay = tokio::spawn(async move {
        client
            .relay_stream(tokio_stream::iter([crate::proto::RelayFrame::default()]))
            .await
    });
    let _cancelled_request = fixture.request().await;
    relay.abort();
    assert!(relay.await.unwrap_err().is_cancelled());

    let cached = fixture.client.clone();
    let renewal = tokio::spawn(async move { refresh(&cached).await });
    let request = fixture.request().await;
    assert!(request.path.ends_with("/RefreshSandboxToken"));
    authenticate(request).await;
    within(renewal).await.unwrap().unwrap();
}

async fn expire_refresh_deadline() {
    tokio::time::pause();
    tokio::time::advance(CREDENTIAL_REFRESH_TIMEOUT + Duration::from_secs(1)).await;
    tokio::time::resume();
}

async fn expire_first_refresh_attempt() {
    tokio::time::pause();
    tokio::time::advance(CREDENTIAL_REFRESH_ATTEMPT_TIMEOUT + Duration::from_secs(1)).await;
    tokio::time::resume();
}

async fn assert_committed_refresh_replays_before_gateway_cutoff(periodic: bool) {
    use base64::Engine as _;
    let mut fixture = if periodic {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"exp":1}"#);
        Fixture::with_token(&format!("h.{payload}.sig")).await
    } else {
        Fixture::new().await
    };
    let renewal = if periodic {
        None
    } else {
        let cached = fixture.client.clone();
        Some(tokio::spawn(async move { refresh(&cached).await }))
    };
    let first = fixture.request().await;
    let predecessor = first.bearer.clone();
    first.authenticate.send(()).unwrap();
    assert!(within(first.authenticated).await.unwrap());
    within(async {
        while fixture.shapes.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;

    // Rotation committed, but response headers never arrive. The server accepts
    // a predecessor only within 30 seconds of that first commit, not each retry.
    expire_first_refresh_attempt().await;
    let recovery = fixture.request().await;
    assert!(recovery.path.ends_with("/RefreshSandboxToken"));
    assert_eq!(recovery.bearer, predecessor);
    authenticate(recovery).await;
    if let Some(renewal) = renewal {
        within(renewal).await.unwrap().unwrap();
    }
    drop(first.respond);

    let mut client = fixture.client.raw_client();
    let relay = tokio::spawn(async move {
        client
            .relay_stream(tokio_stream::pending::<crate::proto::RelayFrame>())
            .await
    });
    let ordinary = fixture.request().await;
    assert!(ordinary.path.ends_with("/RelayStream"));
    assert_eq!(ordinary.bearer, "Bearer next");
    authenticate(ordinary).await;
    within(relay).await.unwrap().unwrap();
    let expected = if periodic {
        vec![]
    } else {
        vec!["extension".to_owned()]
    };
    assert_eq!(
        *fixture.shapes.lock().unwrap(),
        vec![expected.clone(), expected]
    );
}

#[tokio::test]
async fn extension_refresh_replays_a_committed_rotation_before_the_gateway_cutoff() {
    assert_committed_refresh_replays_before_gateway_cutoff(false).await;
}

#[tokio::test]
async fn periodic_refresh_replays_a_committed_rotation_before_the_gateway_cutoff() {
    assert_committed_refresh_replays_before_gateway_cutoff(true).await;
}

#[tokio::test]
async fn revocation_wakes_existing_and_new_callers_behind_a_stalled_refresh() {
    let mut fixture = Fixture::new().await;
    let cached = fixture.client.clone();
    let renewal = tokio::spawn(async move { refresh(&cached).await });
    let _stalled = fixture.request().await;
    let mut first_client = fixture.client.raw_client();
    let mut first = std::pin::pin!(
        first_client.relay_stream(tokio_stream::pending::<crate::proto::RelayFrame>())
    );
    pending(first.as_mut()).await;
    fixture.credentials.revoke();
    let second = fixture
        .client
        .raw_client()
        .relay_stream(tokio_stream::pending::<crate::proto::RelayFrame>())
        .await
        .unwrap_err();
    assert_eq!(second.code(), tonic::Code::Unauthenticated);
    assert_eq!(
        within(first).await.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );
    assert!(within(renewal).await.unwrap().is_err());
    assert!(
        fixture.requests.try_recv().is_err(),
        "revoked callers reached the gateway"
    );
}

#[tokio::test]
async fn extension_refresh_deadline_releases_waiters_with_the_unchanged_bearer() {
    let mut fixture = Fixture::new().await;
    let cached = fixture.client.clone();
    let renewal = tokio::spawn(async move { refresh(&cached).await });
    let stalled = fixture.request().await;
    let mut client = fixture.client.raw_client();
    let mut relay =
        std::pin::pin!(client.relay_stream(tokio_stream::pending::<crate::proto::RelayFrame>()));
    pending(relay.as_mut()).await;
    expire_first_refresh_attempt().await;
    let retry = fixture.request().await;
    expire_first_refresh_attempt().await;
    assert!(within(renewal).await.unwrap().is_err());
    drop(stalled);
    drop(retry);
    let request = within(async {
        tokio::select! {
            request = fixture.requests.recv() => request.unwrap(),
            result = &mut relay => panic!("relay completed before authentication: {result:?}"),
        }
    })
    .await;
    assert_eq!(request.bearer, "Bearer old");
    authenticate(request).await;
    within(relay).await.unwrap();
}

#[tokio::test]
async fn periodic_refresh_deadline_releases_waiters() {
    use base64::Engine as _;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"exp":1}"#);
    let mut fixture = Fixture::with_token(&format!("h.{payload}.sig")).await;
    let stalled = fixture.request().await;
    let original_bearer = stalled.bearer.clone();
    let mut client = fixture.client.raw_client();
    let mut relay =
        std::pin::pin!(client.relay_stream(tokio_stream::pending::<crate::proto::RelayFrame>()));
    pending(relay.as_mut()).await;
    expire_first_refresh_attempt().await;
    let retry = fixture.request().await;
    expire_first_refresh_attempt().await;
    drop(stalled);
    drop(retry);
    let request = within(async {
        tokio::select! {
            request = fixture.requests.recv() => request.unwrap(),
            result = &mut relay => panic!("relay completed before authentication: {result:?}"),
        }
    })
    .await;
    assert!(request.path.ends_with("/RelayStream"));
    assert_eq!(request.bearer, original_bearer);
    authenticate(request).await;
    within(relay).await.unwrap();
}

#[tokio::test]
async fn bootstrap_deadline_releases_the_refresh_guard() {
    let mut fixture = Fixture::new().await;
    let token_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token_file.path(), "old").unwrap();
    let channel = build_plain_channel(&fixture.endpoint).await.unwrap();
    let endpoint = fixture.endpoint.clone();
    let path = token_file.path().to_str().unwrap().to_owned();
    let guard = fixture
        .credentials
        .inner
        .rotation
        .gate
        .clone()
        .write_owned()
        .await;
    let bootstrap = tokio::spawn(async move {
        let _guard = guard;
        acquire_k8s_sandbox_token(&endpoint, &channel, &path).await
    });
    let stalled = fixture.request().await;
    assert!(stalled.path.ends_with("/IssueSandboxToken"));
    let mut client = fixture.client.raw_client();
    let mut relay =
        std::pin::pin!(client.relay_stream(tokio_stream::pending::<crate::proto::RelayFrame>()));
    pending(relay.as_mut()).await;
    expire_refresh_deadline().await;
    assert!(within(bootstrap).await.unwrap().is_err());
    drop(stalled);
    let request = within(async {
        tokio::select! {
            request = fixture.requests.recv() => request.unwrap(),
            result = &mut relay => panic!("relay completed before authentication: {result:?}"),
        }
    })
    .await;
    assert_eq!(request.bearer, "Bearer old");
    authenticate(request).await;
    within(relay).await.unwrap();
}

#[tokio::test]
async fn ambiguous_refresh_replays_original_shape_before_a_changed_selection() {
    let mut fixture = Fixture::new().await;
    let cached = fixture.client.clone();
    let renewal = tokio::spawn(async move { refresh(&cached).await });
    let first = fixture.request().await;
    first.authenticate.send(()).unwrap();
    assert!(within(first.authenticated).await.unwrap());
    within(async {
        while fixture.shapes.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    // The server rotated the token but has not delivered response headers.
    renewal.abort();
    assert!(within(renewal).await.unwrap_err().is_cancelled());
    drop(first.respond);
    let cached = fixture.client.clone();
    let changed = tokio::spawn(async move {
        cached
            .refresh_extension_credentials(&[crate::proto::SupervisorMiddlewareService {
                name: "other".into(),
                ..Default::default()
            }])
            .await
    });
    let replay = fixture.request().await;
    assert_eq!(replay.bearer, "Bearer old");
    authenticate(replay).await;
    let next = fixture.request().await;
    assert_eq!(next.bearer, "Bearer next");
    authenticate(next).await;
    let slots = within(changed).await.unwrap().unwrap();
    assert!(slots.contains_key("other"));
    assert_eq!(
        *fixture.shapes.lock().unwrap(),
        vec![vec!["extension"], vec!["extension"], vec!["other"]]
    );
    assert!(
        fixture
            .credentials
            .inner
            .rotation
            .pending
            .lock()
            .unwrap()
            .is_none()
    );
}
