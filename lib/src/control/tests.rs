use std::{path::Path, time::Duration};

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::store::{AuditFilter, NewShare, SharePatch};

const CONFIG: &str = r#"
share_domain = "share.example.net"

[control_plane]
url = "http://control.example.net:8080"

[services.docs]
backend_host = "10.0.0.1"
backend_port = 443

[oauth.google]
type = "oidc"
display_name = "Google"
issuer = "https://accounts.google.com"
client_id = "client"
client_secret = "secret"
"#;

fn control() -> Arc<ControlPlane> {
    let tls = TlsConfig {
        cert_pem: "cert".to_owned(),
        key_pem: "key".to_owned(),
    };
    let store = Store::open(Path::new(":memory:")).unwrap();
    Arc::new(ControlPlane::new(toml::from_str(CONFIG).unwrap(), store, tls).unwrap())
}

fn new_share(services: &[&str], valid_until: i64) -> NewShare {
    NewShare {
        emails: vec!["a@example.com".to_owned()],
        services: services.iter().map(|s| s.to_string()).collect(),
        providers: None,
        valid_from: 0,
        valid_until,
        note: None,
        landing_url: None,
        created_by: None,
    }
}

async fn call(
    router: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let body = match body {
        Some(json) => {
            request = request.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let response = router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (parts.status, parts.headers, json)
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn gateway_port_offers_only_config_reads_and_audit_appends() {
    let control = control();
    let router = gateway::router(control.clone());
    let gw = bearer(&control.gateway_token.load());
    let auth = [("authorization", gw.as_str())];

    for path in [
        "/api/shares",
        "/api/services",
        "/api/audit",
        "/api/gateway",
        "/api/gateway/token",
    ] {
        for method in [Method::GET, Method::POST] {
            let status = call(&router, method, path, &auth, None).await.0;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
    }
    for method in [Method::POST, Method::PATCH, Method::PUT, Method::DELETE] {
        let status = call(&router, method, "/api/gateway/config", &auth, None)
            .await
            .0;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }
    let admin = bearer(&control.admin_token.load());
    let status = call(
        &router,
        Method::GET,
        "/api/gateway/config",
        &[("authorization", &admin)],
        None,
    )
    .await
    .0;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn config_is_versioned_by_etag() {
    let control = control();
    let gateway = gateway::router(control.clone());
    let admin = admin::router(control.clone());
    let gw = bearer(&control.gateway_token.load());
    let ad = bearer(&control.admin_token.load());

    let (status, headers, body) = call(
        &gateway,
        Method::GET,
        "/api/gateway/config",
        &[("authorization", &gw)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["etag"], "\"0\"");
    assert_eq!(body["session"]["key_version"], 1);

    let unchanged = [("authorization", gw.as_str()), ("if-none-match", "\"0\"")];
    let status = call(
        &gateway,
        Method::GET,
        "/api/gateway/config",
        &unchanged,
        None,
    )
    .await
    .0;
    assert_eq!(status, StatusCode::NOT_MODIFIED);

    let share = json!({
        "emails": ["a@example.com"], "services": ["docs"], "providers": null,
        "valid_from": 0, "valid_until": 4_102_444_800_i64, "note": null, "created_by": null
    });
    let status = call(
        &admin,
        Method::POST,
        "/api/shares",
        &[("authorization", &ad)],
        Some(share),
    )
    .await
    .0;
    assert_eq!(status, StatusCode::OK);

    let (status, headers, body) = call(
        &gateway,
        Method::GET,
        "/api/gateway/config",
        &unchanged,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(body["shares"][0]["emails"], json!(["a@example.com"]));
}

#[tokio::test]
async fn admin_rejects_unknown_references_and_non_members() {
    let control = control();
    let router = admin::router(control.clone());
    let ad = bearer(&control.admin_token.load());
    let auth = [("authorization", ad.as_str())];

    let mut share = json!({
        "emails": ["a@example.com"], "services": ["photos"], "providers": null,
        "valid_from": 0, "valid_until": 10, "note": null, "created_by": null
    });
    let (status, _, body) = call(
        &router,
        Method::POST,
        "/api/shares",
        &auth,
        Some(share.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "unknown service photos; configured: docs");

    share["services"] = json!(["docs"]);
    share["providers"] = json!(["github"]);
    let (status, _, body) = call(&router, Method::POST, "/api/shares", &auth, Some(share)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "unknown provider github; configured: google");

    let id = control
        .store
        .create(new_share(&["docs"], 10), 0)
        .unwrap()
        .id;
    let (status, _, body) = call(
        &router,
        Method::PATCH,
        &format!("/api/shares/{id}"),
        &auth,
        Some(json!({ "remove_members": ["typo@example.com"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"],
        format!("typo@example.com is not a live member of {id}")
    );

    let uri = format!("/api/shares/{id}");
    for (patch, error) in [
        (
            json!({ "add_services": ["photos"] }),
            "unknown service photos; configured: docs".to_owned(),
        ),
        (
            json!({ "remove_services": ["photos"] }),
            format!("photos is not in {id}"),
        ),
    ] {
        let (status, _, body) = call(&router, Method::PATCH, &uri, &auth, Some(patch)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], error);
    }
    let (_, _, body) = call(&router, Method::GET, &uri, &auth, None).await;
    assert_eq!(body["urls"], json!(["https://docs.share.example.net"]));
    assert_eq!(body.get("link"), None);

    let mut cfg = Config::clone(&control.config.load());
    cfg.wake_url = Some("https://go.example.net/".to_owned());
    control.config.store(Arc::new(cfg));
    let (_, _, body) = call(&router, Method::GET, &uri, &auth, None).await;
    assert_eq!(body["link"], format!("https://go.example.net/{id}"));
}

#[tokio::test]
async fn a_landing_page_must_be_at_one_of_the_shares_services() {
    let control = control();
    let router = admin::router(control.clone());
    let auth = bearer(&control.admin_token.load());
    let headers = [("authorization", auth.as_str())];
    let origin = "https://docs.share.example.net";
    let create = async |url: String| {
        let body = json!({
            "emails": ["a@example.com"], "services": ["docs"],
            "valid_from": 0, "valid_until": 9_999_999_999_i64, "landing_url": url,
        });
        call(&router, Method::POST, "/api/shares", &headers, Some(body)).await
    };
    for url in [
        "http://docs.share.example.net/s/1".to_owned(),
        format!("{origin}.evil.example/"),
        format!("{origin}:8443/"),
        "https://docs.share.example.net@evil.example/".to_owned(),
        "https://me:pw@docs.share.example.net/".to_owned(),
        "https://photos.share.example.net/".to_owned(),
        "javascript:alert(1)".to_owned(),
        "/s/1".to_owned(),
    ] {
        assert_eq!(
            create(url.clone()).await.0,
            StatusCode::BAD_REQUEST,
            "{url}"
        );
    }

    let (status, _, share) = create(format!(" {origin}/s/1?x=2 ")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(share["landing_url"], format!("{origin}/s/1?x=2"));
    assert_eq!(create(" ".to_owned()).await.2["landing_url"], Value::Null);

    let path = format!("/api/shares/{}", share["id"].as_str().unwrap());
    let patch = async |body| call(&router, Method::PATCH, &path, &headers, Some(body)).await;
    let (status, ..) = patch(json!({ "remove_services": ["docs"] })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, _, share) = patch(json!({ "note": "x" })).await;
    assert_eq!(share["landing_url"], format!("{origin}/s/1?x=2"));
    let (_, _, share) = patch(json!({ "landing_url": "", "remove_services": ["docs"] })).await;
    assert_eq!(share["landing_url"], Value::Null);
}

#[tokio::test]
async fn audit_only_appends() {
    let control = control();
    let router = gateway::router(control.clone());
    let gw = bearer(&control.gateway_token.load());
    let auth = [("authorization", gw.as_str())];

    for method in [Method::GET, Method::PATCH, Method::DELETE] {
        let status = call(&router, method, "/api/gateway/audit", &auth, None)
            .await
            .0;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    }

    let admin = bearer(&control.admin_token.load());
    let status = call(
        &router,
        Method::POST,
        "/api/gateway/audit",
        &[("authorization", &admin)],
        Some(json!([])),
    )
    .await
    .0;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let entry = json!([{
        "at": 5, "email": "a@example.com", "provider": "google", "host": "docs.share.example.net",
        "decision": "notfound", "source_ip": null, "share_id": null
    }]);
    let status = call(
        &router,
        Method::POST,
        "/api/gateway/audit",
        &auth,
        Some(entry),
    )
    .await
    .0;
    assert_eq!(status, StatusCode::ACCEPTED);

    for _ in 0..100 {
        if !control
            .store
            .query(AuditFilter::default())
            .unwrap()
            .is_empty()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("audit entry never reached the store");
}

#[test]
fn assembly_keeps_future_and_live_shares_only() {
    let control = control();
    let store = &control.store;
    let future = store.create(new_share(&["docs"], 300), 0).unwrap();
    store
        .patch(
            &future.id,
            SharePatch {
                valid_from: Some(200),
                add_members: vec!["b@example.com".to_owned()],
                remove_members: vec!["a@example.com".to_owned()],
                ..SharePatch::default()
            },
            0,
        )
        .unwrap();
    store.create(new_share(&["docs"], 100), 0).unwrap();
    let revoked = store.create(new_share(&["docs"], 300), 0).unwrap();
    store.revoke(&revoked.id, 0).unwrap();

    let payload = assemble(
        &control.config.load(),
        &control.addresses.load(),
        store,
        &control.tls.load(),
        100,
    )
    .unwrap();
    let ids: Vec<_> = payload.shares.iter().map(|share| &share.id).collect();
    assert_eq!(ids, [&future.id]);
    assert_eq!(payload.shares[0].emails, ["b@example.com"]);
    assert_eq!(payload.auth_subdomain, "auth");
}

#[tokio::test]
async fn http_source_fetches_then_honours_the_etag() {
    let control = control();
    let token = control.gateway_token.load().to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/api/gateway/config",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move { axum::serve(listener, gateway::router(control)).await });

    let source = crate::config::source::HttpSource::new(
        url.parse().unwrap(),
        token,
        Arc::new(crate::transport::DirectTransport),
    )
    .unwrap();
    let config = source.fetch(None).await.unwrap().unwrap();
    assert!(source.fetch(Some(config.version)).await.unwrap().is_none());
}

#[test]
fn reload_swaps_valid_changes_and_keeps_the_rest() {
    let path = std::env::temp_dir().join(format!("lanshare-reload-{}.toml", std::process::id()));
    std::fs::write(&path, CONFIG).unwrap();
    let control = control();
    let version = || control.store.config_version().unwrap();

    control.reload(&path);
    assert_eq!(version(), 0, "an identical file is a no-op");

    let photos =
        format!("{CONFIG}\n[services.photos]\nbackend_host = \"10.0.0.2\"\nbackend_port = 80\n");
    std::fs::write(&path, &photos).unwrap();
    control.reload(&path);
    assert_eq!(version(), 1);
    assert!(control.config.load().services.contains_key("photos"));

    for broken in [
        "share_domain = ".to_owned(),
        photos.replace("share.example.net", "elsewhere.example.net"),
        photos.replace("backend_port = 80", "backend_port = 0"),
    ] {
        std::fs::write(&path, broken).unwrap();
        control.reload(&path);
        assert_eq!(version(), 1);
        assert!(control.config.load().services.contains_key("photos"));
    }

    std::fs::write(&path, CONFIG).unwrap();
    control.reload(&path);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(version(), 2);
    assert!(!control.config.load().services.contains_key("photos"));
}

#[tokio::test]
async fn admin_mutations_push_a_reload_to_the_gateway() {
    let pushes = Arc::new(tokio::sync::Notify::new());
    let fixture = axum::Router::new().route(
        "/internal/reload",
        axum::routing::post({
            let pushes = pushes.clone();
            move || async move { pushes.notify_one() }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/internal/reload", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, fixture).await });

    let control = control();
    tokio::spawn(control.clone().push_reloads(url.parse().unwrap()));
    let token = format!("Bearer {}", control.admin_token.load());
    let router = admin::router(control.clone());
    let (status, _, _) = call(
        &router,
        Method::POST,
        "/api/shares",
        &[("authorization", &token)],
        Some(serde_json::to_value(new_share(&["docs"], 300)).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::timeout(Duration::from_secs(5), pushes.notified())
        .await
        .unwrap();
}

#[tokio::test]
async fn rotating_the_gateway_token_retires_the_old_one() {
    let control = control();
    let gateway = gateway::router(control.clone());
    let admin = admin::router(control.clone());
    let old = bearer(&control.gateway_token.load());
    let ad = bearer(&control.admin_token.load());

    let (status, _, body) = call(
        &admin,
        Method::POST,
        "/api/gateway/token",
        &[("authorization", &ad)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let new = bearer(body["token"].as_str().unwrap());
    assert_ne!(new, old);

    let fetch = |token: String| {
        let gateway = gateway.clone();
        async move {
            let headers = [("authorization", token.as_str())];
            call(&gateway, Method::GET, "/api/gateway/config", &headers, None)
                .await
                .0
        }
    };
    assert_eq!(fetch(old).await, StatusCode::UNAUTHORIZED);
    assert_eq!(fetch(new).await, StatusCode::OK);
    assert_eq!(
        control.store.api_tokens().unwrap().1.to_vec(),
        URL_SAFE_NO_PAD
            .decode(control.gateway_token.load().as_str())
            .unwrap()
    );
}

#[tokio::test]
async fn backend_names_reach_the_gateway_as_checked_addresses() {
    let control = control();
    let mut cfg = Config::clone(&control.config.load());
    cfg.allowed_backends = vec!["100.64.0.0/10".parse().unwrap()];
    let service = cfg.services.get_mut("docs").unwrap();
    service.backend_host = "docs.home.test".to_owned();
    control.config.store(Arc::new(cfg));
    let served = || {
        assemble(
            &control.config.load(),
            &control.addresses.load(),
            &control.store,
            &control.tls.load(),
            0,
        )
        .unwrap()
    };
    let docs = |host: &str| {
        assert_eq!(host, "docs.home.test");
        ["192.168.1.2", "100.64.0.7"].map(|ip| ip.parse().unwrap())
    };

    assert!(served().services.is_empty(), "nothing is served unresolved");

    control
        .look_up_backends(async |host| Ok(docs(host).to_vec()))
        .await;
    let first = served();
    assert_eq!(first.services["docs"].backend_host, "100.64.0.7");
    assert_eq!(
        first.services["docs"].host_override.as_deref(),
        Some("docs.home.test")
    );

    let reversed = async |host: &str| Ok(docs(host).into_iter().rev().collect());
    control.look_up_backends(reversed).await;
    control
        .look_up_backends(async |_| Err(std::io::Error::other("dns is down")))
        .await;
    let unchanged = served();
    assert_eq!(unchanged.version, first.version);
    assert_eq!(unchanged.services, first.services);

    control
        .look_up_backends(async |_| Ok(vec!["203.0.113.9".parse().unwrap()]))
        .await;
    let outside = served();
    assert!(outside.version > first.version);
    assert!(outside.services.is_empty(), "an address outside is refused");
}
