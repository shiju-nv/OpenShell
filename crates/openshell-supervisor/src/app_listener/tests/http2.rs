// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;
use http_body_util::BodyExt as _;
use hyper_util::rt::TokioExecutor;
use openshell_core::app_listener::DEFAULT_APP_MAX_CONNECTIONS_PER_SANDBOX;
use tonic::codegen::{BoxFuture, BoxStream};

async fn http2_tls(f: &Fixture) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let stream = openshell_core::net::connect_tcp_nodelay_best_effort(f.address)
        .await
        .unwrap();
    let mut config = (*f.tls).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls::pki_types::ServerName::try_from(HOST).unwrap(),
            stream,
        )
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    tls
}

async fn http2_client(f: &Fixture) -> hyper::client::conn::http2::SendRequest<Body> {
    let tls = http2_tls(f).await;
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(connection);
    sender
}

#[tokio::test]
async fn http2_frontend_closes_if_no_request_arrives() {
    let f = fixture();
    let mut tls = http2_tls(&f).await;
    let mut frames = Vec::new();
    let result = tokio::time::timeout(
        HANDSHAKE_TIMEOUT + Duration::from_secs(3),
        tls.read_to_end(&mut frames),
    )
    .await
    .expect("listener closed the idle HTTP/2 connection");
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }
    assert_eq!(f.connector.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn http2_frontend_limits_concurrent_relays_across_connections() {
    let f = fixture();
    let request = || {
        Request::get(format!("https://{HOST}/stream"))
            .body(Body::empty())
            .unwrap()
    };
    let mut clients = Vec::new();
    let mut responses = Vec::new();
    let max_streams = MAX_HTTP2_STREAMS as usize;
    for _ in 0..DEFAULT_APP_MAX_CONNECTIONS_PER_SANDBOX.div_ceil(max_streams) {
        let mut client = http2_client(&f).await;
        for _ in 0..max_streams.min(DEFAULT_APP_MAX_CONNECTIONS_PER_SANDBOX - responses.len()) {
            let response = client.send_request(request()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            responses.push(response);
        }
        clients.push(client);
    }

    let response = http2_client(&f)
        .await
        .send_request(request())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(clients.iter().all(|client| !client.is_closed()));
    assert_eq!(
        f.connector.calls.load(Ordering::SeqCst),
        DEFAULT_APP_MAX_CONNECTIONS_PER_SANDBOX
    );
}

#[tokio::test]
async fn http2_frontend_preserves_http1_routes_and_checks_authority_before_dialing() {
    let f = fixture();
    let mut client = http2_client(&f).await;
    let request = |host: &str| {
        Request::get(format!("https://{host}/hello?x=1"))
            .header(header::AUTHORIZATION, "Bearer app-token")
            .body(Body::empty())
            .unwrap()
    };
    let mismatch = client
        .send_request(request("default--sandbox-b--web.svc.openshell.internal"))
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(f.connector.calls.load(Ordering::SeqCst), 0);

    let response = client.send_request(request(HOST)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        format!("/hello?x=1 {HOST} stripped absent")
    );
    assert_eq!(f.connector.calls.load(Ordering::SeqCst), 1);

    f.routes.install(&installed(vec![SandboxServiceRoute {
        backend_http_version: 2,
        ..f.route.clone()
    }]));
    let response = http2_client(&f)
        .await
        .send_request(request(HOST))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(f.connector.calls.load(Ordering::SeqCst), 2);
}

#[derive(Clone, PartialEq, prost::Message)]
struct Message {
    #[prost(string, tag = "1")]
    text: String,
}

#[tokio::test]
async fn http2_frontend_filters_reserved_cookies_from_http1_backend() {
    let f = fixture();
    let mut client = http2_client(&f).await;
    let response = client
        .send_request(
            Request::get(format!("https://{HOST}/close"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookies: Vec<_> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(cookies, vec!["app=session; HttpOnly"]);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "upstream closed"
    );
}

struct Echo(Arc<Notify>);

struct NotifyOnDrop(Arc<Notify>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl tonic::server::StreamingService<Message> for Echo {
    type Response = Message;
    type ResponseStream = BoxStream<Message>;
    type Future = BoxFuture<tonic::Response<Self::ResponseStream>, tonic::Status>;

    fn call(&mut self, request: tonic::Request<tonic::Streaming<Message>>) -> Self::Future {
        let probe = NotifyOnDrop(self.0.clone());
        Box::pin(async move {
            let output = request.into_inner().map(|message| {
                let message = message?;
                if message.text == "finish" {
                    return Err(tonic::Status::failed_precondition("echo finished"));
                }
                Ok(message)
            });
            // A half-close alone leaves the response open. Only a reset drops it.
            let output = output
                .chain(futures::stream::pending())
                .map(move |message| {
                    let _probe = &probe;
                    message
                });
            let output: Self::ResponseStream = Box::pin(output);
            Ok(tonic::Response::new(output))
        })
    }
}

struct GrpcBackend(Arc<Notify>);

#[tonic::async_trait]
impl rpc_test::BoundaryLoopbackConnector for GrpcBackend {
    async fn connect(&self, target: LoopbackTarget) -> Result<BoundaryDuplexStream, BackendError> {
        assert_eq!(target.port(), 50051);
        let (client, server) = tokio::io::duplex(8192);
        let cancelled = self.0.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let cancelled = cancelled.clone();
                async move {
                    assert_eq!(request.version(), Version::HTTP_2);
                    assert_eq!(request.headers()[header::TE], "trailers");
                    assert_eq!(request.headers()["grpc-timeout"], "30000000u");
                    let mut response = tonic::server::Grpc::new(tonic_prost::ProstCodec::default())
                        .streaming(Echo(cancelled), request)
                        .await;
                    for cookie in [
                        "__Host-openshell-service-login=untrusted; Secure; Path=/",
                        "__Host-openshell-service-session=untrusted; Secure; Path=/",
                        "app=session; HttpOnly",
                    ] {
                        response
                            .headers_mut()
                            .append(header::SET_COOKIE, cookie.parse().unwrap());
                    }
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service)
                .await;
        });
        Ok(Box::new(client))
    }
}

#[tokio::test]
async fn native_grpc_streams_preserve_deadlines_status_and_per_stream_cancellation() {
    use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};

    const GRPC_HOST: &str = "default--sandbox-b--web.svc.openshell.internal";
    let f = fixture();
    let instance = f.host.router().instance("sandbox-b").unwrap();
    let routes = instance.routes.clone();
    let cancelled = Arc::new(Notify::new());
    let _handle = instance.start(rpc_test::loopback(Arc::new(GrpcBackend(cancelled.clone()))));
    routes.install(&installed(vec![SandboxServiceRoute {
        endpoint_id: "endpoint-b".into(),
        target_port: 50051,
        backend_http_version: 2,
        ..f.route.clone()
    }]));

    let ca = Certificate::from_pem(std::fs::read(f.directory.path().join("cert.pem")).unwrap());
    let channel = Endpoint::from_shared(format!("https://{}", f.address))
        .unwrap()
        .origin(format!("https://{GRPC_HOST}").parse().unwrap())
        .tls_config(
            ClientTlsConfig::new()
                .domain_name(GRPC_HOST)
                .ca_certificate(ca),
        )
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut grpc = tonic::client::Grpc::new(channel);
    let mut calls = Vec::new();
    for _ in 0..2 {
        let (tx, rx) = mpsc::channel(1);
        tx.send(Message {
            text: "hello".into(),
        })
        .await
        .unwrap();
        let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(rx));
        request.set_timeout(Duration::from_secs(30));
        grpc.ready().await.unwrap();
        let response = grpc
            .streaming(
                request,
                http::uri::PathAndQuery::from_static("/test.Echo/Stream"),
                tonic_prost::ProstCodec::<Message, Message>::default(),
            )
            .await
            .unwrap();
        let cookies: Vec<_> = response
            .metadata()
            .get_all("set-cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(cookies, vec!["app=session; HttpOnly"]);
        let mut response = response.into_inner();
        assert_eq!(response.message().await.unwrap().unwrap().text, "hello");
        calls.push((tx, response));
    }

    let (cancel_tx, cancel_response) = calls.pop().unwrap();
    drop(cancel_tx);
    drop(cancel_response);
    tokio::time::timeout(Duration::from_secs(3), cancelled.notified())
        .await
        .expect("the cancelled stream was released at the backend");
    let (tx, mut response) = calls.pop().unwrap();
    tx.send(Message {
        text: "finish".into(),
    })
    .await
    .unwrap();
    let status = response.message().await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert_eq!(status.message(), "echo finished");
}
