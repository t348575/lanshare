use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    extract::State,
    http::HeaderMap as AxumHeaders,
    response::{AppendHeaders, IntoResponse},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response,
    body::Bytes,
    client::conn::http1 as client,
    header::{CONNECTION, CONTENT_SECURITY_POLICY, IF_NONE_MATCH, SET_COOKIE, UPGRADE},
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

mod oidc;

use super::*;
use crate::{
    authz::Share,
    config::{OAuthConfig, OAuthProviderConfig, OAuthProviderKind, Service},
    session::{Claims, SessionKey},
    store::{AuditDecision, AuditEntry},
    transport::DirectTransport,
};

type Shared = Arc<Mutex<GatewayConfig>>;
type Audited = Arc<Mutex<Vec<AuditEntry>>>;

struct Harness {
    gateway: Arc<Gateway>,
    addr: SocketAddr,
    config: Shared,
    ca: String,
    cookie: String,
    oidc: Arc<oidc::Mock>,
    audited: Audited,
}

fn certificate() -> TlsConfig {
    let cert = rcgen::generate_simple_self_signed(vec!["*.share.test".to_owned()]).unwrap();
    TlsConfig {
        cert_pem: cert.cert.pem(),
        key_pem: cert.signing_key.serialize_pem(),
    }
}

fn service(port: u16, host_override: Option<&str>) -> Service {
    Service {
        backend_host: "127.0.0.1".to_owned(),
        backend_port: port,
        tls: false,
        host_override: host_override.map(str::to_owned),
    }
}

async fn spawn(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    addr
}

async fn echo(request: axum::extract::Request) -> impl IntoResponse {
    let headers: BTreeMap<String, String> = request
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    (
        AppendHeaders([
            (SET_COOKIE, "app=1; Path=/"),
            (SET_COOKIE, "lanshare_session=forged"),
            (SET_COOKIE, "lanshare_session=forged; Domain=share.test"),
            (SET_COOKIE, "wide=1; domain=share.test; Path=/; Secure"),
        ]),
        Json(json!({ "uri": request.uri().to_string(), "headers": headers })),
    )
}

async fn upgrade(mut request: axum::extract::Request) -> axum::response::Response {
    let upgraded = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let mut io = TokioIo::new(upgraded.await.unwrap());
        let mut buffer = [0; 4];
        io.read_exact(&mut buffer).await.unwrap();
        io.write_all(&buffer).await.unwrap();
    });
    axum::response::Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "upgrade")
        .header(UPGRADE, "echo")
        .body(axum::body::Body::empty())
        .unwrap()
}

async fn serve_config(
    State(config): State<Shared>,
    headers: AxumHeaders,
) -> axum::response::Response {
    let config = config.lock().unwrap();
    let etag = format!("\"{}\"", config.version);
    if headers
        .get(IF_NONE_MATCH)
        .is_some_and(|value| value == etag.as_str())
    {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    Json(serde_json::to_value(&*config).unwrap()).into_response()
}

async fn harness() -> Harness {
    let backend = spawn(
        Router::new()
            .route("/echo", get(echo))
            .route("/ws", get(upgrade)),
    )
    .await;
    let tls = certificate();
    let oidc = oidc::Mock::spawn().await;
    let key = SessionKey {
        key: [7; 32],
        version: 1,
    };
    let now = Utc::now().timestamp();
    let cookie = session::sign(
        &key,
        &Claims {
            e: "A@example.com".to_owned(),
            p: "google".to_owned(),
            iat: now,
            exp: now + 3600,
        },
    );
    let config: Shared = Arc::new(Mutex::new(GatewayConfig {
        version: 1,
        share_domain: "share.test".to_owned(),
        auth_subdomain: "auth".to_owned(),
        services: BTreeMap::from([
            (
                "docs".to_owned(),
                service(backend.port(), Some("docs.internal")),
            ),
            ("photos".to_owned(), service(backend.port(), None)),
        ]),
        shares: vec![
            Share {
                id: "s1".to_owned(),
                emails: vec!["a@example.com".to_owned()],
                services: vec!["docs".to_owned()],
                providers: None,
                valid_from: DateTime::<Utc>::MIN_UTC,
                valid_until: DateTime::<Utc>::MAX_UTC,
            },
            Share {
                id: "s2".to_owned(),
                emails: vec!["b@example.com".to_owned()],
                services: vec!["photos".to_owned()],
                providers: None,
                valid_from: DateTime::<Utc>::MIN_UTC,
                valid_until: DateTime::<Utc>::MAX_UTC,
            },
        ],
        session: key,
        oauth: OAuthConfig::from([
            (
                "mock".to_owned(),
                OAuthProviderConfig {
                    display_name: "Mock".to_owned(),
                    client_id: "client".to_owned(),
                    client_secret: "secret".to_owned(),
                    kind: OAuthProviderKind::Oidc {
                        issuer: oidc.issuer.clone(),
                    },
                },
            ),
            (
                "other".to_owned(),
                OAuthProviderConfig {
                    display_name: "Other <Co>".to_owned(),
                    client_id: "client".to_owned(),
                    client_secret: "secret".to_owned(),
                    kind: OAuthProviderKind::Github,
                },
            ),
        ]),
        tls: tls.clone(),
    }));
    let audited = Audited::default();
    let record = |State(audited): State<Audited>, Json(batch): Json<Vec<AuditEntry>>| async move {
        audited.lock().unwrap().extend(batch);
        StatusCode::ACCEPTED
    };
    let audit = spawn(
        Router::new()
            .route("/audit", post(record))
            .with_state(audited.clone()),
    )
    .await;
    let control = spawn(
        Router::new()
            .route("/config", get(serve_config))
            .with_state(config.clone()),
    )
    .await;

    let gateway = Gateway::start(
        format!("http://{control}/config").parse().unwrap(),
        format!("http://{audit}/audit").parse().unwrap(),
        "token".to_owned(),
        Arc::new(DirectTransport),
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(gateway.clone().serve(listener));
    Harness {
        gateway,
        addr,
        config,
        ca: tls.cert_pem,
        cookie: format!("app=1; {SESSION_COOKIE}={cookie}"),
        oidc,
        audited,
    }
}

impl Harness {
    async fn connect(
        &self,
        ca: &str,
        host: &str,
    ) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
            .unwrap();
        let mut config = ClientConfig::builder_with_provider(crypto())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(self.addr).await?;
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(host.to_owned()).unwrap(), tcp)
            .await
    }

    fn request(&self, host: &str, path: &str, signed_in: bool) -> Request<Empty<Bytes>> {
        let mut request = Request::get(path).header(HOST, host);
        if signed_in {
            request = request.header(COOKIE, &self.cookie);
        }
        request.body(Empty::new()).unwrap()
    }

    async fn send(&self, request: Request<Empty<Bytes>>) -> Response<Incoming> {
        let stream = self.connect(&self.ca, "docs.share.test").await.unwrap();
        let (mut sender, connection) = client::handshake(TokioIo::new(stream)).await.unwrap();
        tokio::spawn(connection.with_upgrades());
        sender.send_request(request).await.unwrap()
    }
}

async fn body(response: Response<Incoming>) -> Bytes {
    response.into_body().collect().await.unwrap().to_bytes()
}

#[tokio::test]
async fn a_confined_cookie_replaces_one_the_browser_already_had() {
    let h = harness().await;
    for (sent, received) in [
        ("wide=home", "app=1; wide=home"),
        ("wide=home; lanshare_app_wide=1", "app=1; wide=1"),
        ("lanshare_app_wide=1; wide=home", "app=1; wide=1"),
        ("lanshare_app_lanshare_session=1", "app=1"),
    ] {
        let mut request = h.request("docs.share.test", "/echo", true);
        let cookies = format!("{}; {sent}", h.cookie);
        request
            .headers_mut()
            .insert(COOKIE, cookies.parse().unwrap());
        let echoed: Value = serde_json::from_slice(&body(h.send(request).await).await).unwrap();
        assert_eq!(echoed["headers"]["cookie"], received, "{sent}");
    }
}

#[tokio::test]
async fn guests_without_a_session_are_sent_to_login() {
    let h = harness().await;
    let response = h
        .send(h.request("docs.share.test", "/a/b?c=d", false))
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers()[LOCATION],
        "https://auth.share.test/login?rd=https%3A%2F%2Fdocs.share.test%2Fa%2Fb%3Fc%3Dd"
    );
}

#[tokio::test]
async fn granted_requests_reach_the_backend_scrubbed() {
    let h = harness().await;
    let stream = h.connect(&h.ca, "docs.share.test").await.unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    let mut request = h.request("docs.share.test:443", "/echo?q=1", true);
    for (name, value) in [
        ("x-forwarded-for", "6.6.6.6"),
        ("x-forwarded-host", "evil.example"),
        ("forwarded", "for=6.6.6.6"),
        ("connection", "x-secret"),
        ("x-secret", "1"),
    ] {
        request.headers_mut().insert(name, value.parse().unwrap());
    }
    let response = h.send(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies: Vec<_> = response.headers().get_all(SET_COOKIE).iter().collect();
    assert_eq!(
        cookies,
        ["app=1; Path=/", "lanshare_app_wide=1; Path=/; Secure"]
    );

    let echoed: Value = serde_json::from_slice(&body(response).await).unwrap();
    assert_eq!(echoed["uri"], "/echo?q=1");
    let headers = &echoed["headers"];
    assert_eq!(headers["host"], "docs.internal");
    assert_eq!(headers["cookie"], "app=1");
    assert_eq!(headers["x-forwarded-for"], "127.0.0.1");
    assert_eq!(headers["x-forwarded-host"], "docs.share.test:443");
    assert_eq!(headers["x-forwarded-proto"], "https");
    assert_eq!(headers.get("forwarded"), None);
    assert_eq!(headers.get("x-secret"), None);
    assert_eq!(headers.get("connection"), None);
}

#[tokio::test]
async fn every_denial_is_the_same_404() {
    let h = harness().await;
    let mut denials = Vec::new();
    for host in ["made-up.share.test", "photos.share.test"] {
        let response = h.send(h.request(host, "/", true)).await;
        let (mut parts, body) = response.into_parts();
        parts.headers.remove(hyper::header::DATE);
        let body = body.collect().await.unwrap().to_bytes();
        denials.push((parts.status, parts.headers, body));
    }
    assert_eq!(denials[0].0, StatusCode::NOT_FOUND);
    assert!(denials.iter().all(|denial| *denial == denials[0]));
}

#[tokio::test]
async fn decisions_reach_the_audit_listener() {
    let h = harness().await;
    h.send(h.request("docs.share.test", "/echo", true)).await;
    h.send(h.request("photos.share.test", "/", true)).await;
    h.send(h.request("docs.share.test", "/", false)).await;
    let seen = |h: &Harness| {
        h.audited
            .lock()
            .unwrap()
            .iter()
            .map(|entry| (entry.decision, entry.share_id.clone(), entry.email.clone()))
            .collect::<Vec<_>>()
    };
    for _ in 0..50 {
        if seen(&h).len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let signed_in = Some("A@example.com".to_owned());
    assert_eq!(
        seen(&h),
        [
            (
                AuditDecision::Serve,
                Some("s1".to_owned()),
                signed_in.clone()
            ),
            (AuditDecision::NotFound, None, signed_in),
            (AuditDecision::Login, None, None),
        ]
    );
}

#[tokio::test]
async fn only_gateway_pages_carry_security_headers() {
    let h = harness().await;
    let page = h.send(h.request("auth.share.test", "/login", false)).await;
    assert_eq!(page.headers()[CONTENT_SECURITY_POLICY], PAGE_CSP);
    assert_eq!(page.headers()[X_FRAME_OPTIONS], "DENY");
    let proxied = h.send(h.request("docs.share.test", "/echo", true)).await;
    assert_eq!(proxied.status(), StatusCode::OK);
    assert_eq!(proxied.headers().get(CONTENT_SECURITY_POLICY), None);
}

#[tokio::test]
async fn the_auth_host_is_rate_limited_per_source_address() {
    let h = harness().await;
    for _ in 0..AUTH_REQUESTS_PER_MINUTE.get() {
        let page = h.send(h.request("auth.share.test", "/login", false)).await;
        assert_eq!(page.status(), StatusCode::OK);
    }
    let limited = h.send(h.request("auth.share.test", "/login", false)).await;
    assert_eq!(limited.status(), StatusCode::NOT_FOUND);
    let proxied = h.send(h.request("docs.share.test", "/echo", true)).await;
    assert_eq!(proxied.status(), StatusCode::OK);
}

#[tokio::test]
async fn upgrades_are_relayed_both_ways() {
    let h = harness().await;
    let mut request = h.request("docs.share.test", "/ws", true);
    request
        .headers_mut()
        .insert(CONNECTION, "upgrade".parse().unwrap());
    request
        .headers_mut()
        .insert(UPGRADE, "echo".parse().unwrap());
    let response = h.send(request).await;
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

    let mut io = TokioIo::new(hyper::upgrade::on(response).await.unwrap());
    io.write_all(b"ping").await.unwrap();
    let mut echoed = [0; 4];
    io.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
}

#[tokio::test]
async fn refresh_swaps_the_certificate_and_skips_a_broken_config() {
    let h = harness().await;
    let renewed = certificate();
    {
        let mut config = h.config.lock().unwrap();
        config.version = 2;
        config.tls = renewed.clone();
    }
    h.gateway.refresh().await;
    assert!(h.connect(&h.ca, "docs.share.test").await.is_err());
    assert!(
        h.connect(&renewed.cert_pem, "docs.share.test")
            .await
            .is_ok()
    );

    {
        let mut config = h.config.lock().unwrap();
        config.version = 3;
        config.tls.key_pem = "not a key".to_owned();
    }
    h.gateway.refresh().await;
    assert_eq!(h.gateway.state.load().config.version, 2);
    assert!(
        h.connect(&renewed.cert_pem, "docs.share.test")
            .await
            .is_ok()
    );
}

async fn internal(h: &Harness) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(h.gateway.clone().serve_internal(listener));
    format!("http://{addr}/internal")
}

async fn plain(method: hyper::Method, url: &str) -> (StatusCode, Bytes) {
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Empty<Bytes>>();
    let mut request = Request::new(Empty::new());
    *request.method_mut() = method;
    *request.uri_mut() = url.parse().unwrap();
    let response = client.request(request).await.unwrap();
    let status = response.status();
    (
        status,
        response.into_body().collect().await.unwrap().to_bytes(),
    )
}

async fn status(url: &str) -> Value {
    let (_, body) = plain(hyper::Method::GET, &format!("{url}/status")).await;
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn internal_status_counts_open_upgrades_and_reload_fetches_now() {
    let h = harness().await;
    let url = internal(&h).await;
    assert_eq!(status(&url).await["config_version"], 1);
    assert_eq!(status(&url).await["last_request_at"], Value::Null);

    let mut request = h.request("docs.share.test", "/ws", true);
    request
        .headers_mut()
        .insert(CONNECTION, "upgrade".parse().unwrap());
    request
        .headers_mut()
        .insert(UPGRADE, "echo".parse().unwrap());
    let upgraded = hyper::upgrade::on(h.send(request).await).await.unwrap();
    let during = status(&url).await;
    assert!(during["active_connections"].as_u64().unwrap() >= 1);
    assert!(during["last_request_at"].is_string());
    drop(upgraded);

    h.config.lock().unwrap().version = 2;
    let (reloaded, _) = plain(hyper::Method::POST, &format!("{url}/reload")).await;
    assert_eq!(reloaded, StatusCode::NO_CONTENT);
    assert_eq!(status(&url).await["config_version"], 2);
}

#[tokio::test]
async fn the_internal_listener_refuses_a_public_address() {
    let h = harness().await;
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    assert!(h.gateway.clone().serve_internal(listener).await.is_err());
}

#[tokio::test]
async fn only_guests_keep_the_gateway_from_going_idle() {
    const LIMIT: Duration = Duration::from_millis(400);
    let h = harness().await;

    let mut request = h.request("docs.share.test", "/ws", true);
    request
        .headers_mut()
        .insert(CONNECTION, "upgrade".parse().unwrap());
    request
        .headers_mut()
        .insert(UPGRADE, "echo".parse().unwrap());
    let upgraded = hyper::upgrade::on(h.send(request).await).await.unwrap();
    let while_open = tokio::time::timeout(LIMIT * 3, h.gateway.until_idle(LIMIT)).await;
    assert!(while_open.is_err(), "an open connection is activity");
    drop(upgraded);

    h.gateway.last_request.store(0, Ordering::Relaxed);
    let strangers = async {
        loop {
            for (host, signed_in) in [
                ("docs.share.test", false),
                ("nosuch.share.test", false),
                ("photos.share.test", true),
                ("auth.share.test", false),
            ] {
                h.send(h.request(host, "/", signed_in)).await;
            }
        }
    };
    tokio::select! {
        () = h.gateway.until_idle(LIMIT) => {}
        () = strangers => {}
        () = tokio::time::sleep(LIMIT * 10) => panic!("strangers kept the gateway awake"),
    }
    assert_eq!(h.gateway.last_request.load(Ordering::Relaxed), 0);

    h.send(h.request("docs.share.test", "/echo", true)).await;
    assert_ne!(h.gateway.last_request.load(Ordering::Relaxed), 0);
}
