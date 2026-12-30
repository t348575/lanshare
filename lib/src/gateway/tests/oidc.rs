use axum::{Form, routing::post};
use openidconnect::{
    Audience, EmptyAdditionalClaims, EndUserEmail, IssuerUrl, Nonce, PrivateSigningKey,
    StandardClaims, SubjectIdentifier,
    core::{
        CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
        CoreRsaPrivateSigningKey,
    },
};
use url::Url;

use super::*;

#[derive(Default)]
struct Login {
    requests: usize,
    nonce: String,
    email: String,
    verified: Option<bool>,
    verifier: Option<String>,
}

pub(super) struct Mock {
    pub(super) issuer: String,
    key: CoreRsaPrivateSigningKey,
    login: Mutex<Login>,
}

impl Mock {
    pub(super) async fn spawn() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = Arc::new(Self {
            issuer: format!("http://{}", listener.local_addr().unwrap()),
            key: CoreRsaPrivateSigningKey::from_pem(include_str!("oidc-key.pem"), None).unwrap(),
            login: Mutex::default(),
        });
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        mock
    }

    fn expect(&self, email: &str, verified: Option<bool>) {
        let mut login = self.login.lock().unwrap();
        login.email = email.to_owned();
        login.verified = verified;
    }

    fn seen(&self) {
        self.login.lock().unwrap().requests += 1;
    }
}

async fn discovery(State(mock): State<Arc<Mock>>) -> Json<Value> {
    mock.seen();
    let issuer = &mock.issuer;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

async fn jwks(State(mock): State<Arc<Mock>>) -> Json<CoreJsonWebKeySet> {
    mock.seen();
    Json(CoreJsonWebKeySet::new(vec![mock.key.as_verification_key()]))
}

async fn token(
    State(mock): State<Arc<Mock>>,
    Form(form): Form<BTreeMap<String, String>>,
) -> Json<Value> {
    mock.seen();
    let mut login = mock.login.lock().unwrap();
    login.verifier = form.get("code_verifier").cloned();
    let now = Utc::now();
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(mock.issuer.clone()).unwrap(),
        vec![Audience::new("client".to_owned())],
        now + chrono::TimeDelta::minutes(5),
        now,
        StandardClaims::new(SubjectIdentifier::new("subject".to_owned()))
            .set_email(Some(EndUserEmail::new(login.email.clone())))
            .set_email_verified(login.verified),
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(login.nonce.clone())));
    let id_token = CoreIdToken::new(
        claims,
        &mock.key,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    )
    .unwrap();
    Json(json!({ "access_token": "access", "token_type": "bearer", "id_token": id_token }))
}

fn encode(text: &str) -> String {
    form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

impl Harness {
    async fn start_login(&self, rd: &str) -> (String, String) {
        let path = format!("/login/mock?rd={}", encode(rd));
        let response = self
            .send(self.request("auth.share.test", &path, false))
            .await;
        assert_eq!(response.status(), StatusCode::FOUND);
        let location = Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap();
        let param = |name: &str| {
            location
                .query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
                .unwrap()
        };
        self.oidc.login.lock().unwrap().nonce = param("nonce");
        let cookie = response.headers()[SET_COOKIE].to_str().unwrap();
        let verifier = cookie
            .strip_prefix("__Host-lanshare_pkce=")
            .and_then(|rest| rest.split(';').next())
            .unwrap();
        (param("state"), verifier.to_owned())
    }

    async fn finish_login(&self, state: &str, verifier: &str) -> Response<Incoming> {
        let path = format!("/oauth/callback?code=code&state={}", encode(state));
        let mut request = self.request("auth.share.test", &path, false);
        let cookie = format!("__Host-lanshare_pkce={verifier}").parse().unwrap();
        request.headers_mut().insert(COOKIE, cookie);
        self.send(request).await
    }
}

#[tokio::test]
async fn a_verified_login_sets_the_session_and_returns_to_rd() {
    let h = harness().await;
    h.oidc.expect("A@Example.com", Some(true));
    let (state, verifier) = h.start_login("https://docs.share.test/x?y=1").await;
    let response = h.finish_login(&state, &verifier).await;

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers()[LOCATION],
        "https://docs.share.test/x?y=1"
    );
    assert_eq!(
        h.oidc.login.lock().unwrap().verifier.as_deref(),
        Some(verifier.as_str())
    );
    let cookies: Vec<_> = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    let (session, attributes) = cookies[0]
        .strip_prefix("lanshare_session=")
        .and_then(|cookie| cookie.split_once(';'))
        .unwrap();
    assert_eq!(
        attributes,
        " Domain=share.test; Max-Age=43200; Path=/; HttpOnly; Secure; SameSite=Lax"
    );
    let claims = session::verify(&h.config.lock().unwrap().session, session, Utc::now()).unwrap();
    assert_eq!(
        (claims.e.as_str(), claims.p.as_str()),
        ("a@example.com", "mock")
    );
    assert!(cookies[1].starts_with("__Host-lanshare_pkce=; Max-Age=0;"));
}

#[tokio::test]
async fn missing_evidence_and_addresses_without_a_share_get_the_404() {
    let h = harness().await;
    for (email, verified) in [
        ("a@example.com", Some(false)),
        ("a@example.com", None),
        ("stranger@example.com", Some(true)),
    ] {
        h.oidc.expect(email, verified);
        let (state, verifier) = h.start_login("https://docs.share.test/").await;
        let response = h.finish_login(&state, &verifier).await;
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "{email} {verified:?}"
        );
        assert_eq!(body(response).await, "not found\n");
    }
}

#[tokio::test]
async fn bad_state_and_unknown_providers_never_reach_the_provider() {
    let h = harness().await;
    h.oidc.expect("a@example.com", Some(true));
    let (state, verifier) = h.start_login("https://docs.share.test/").await;
    h.oidc.login.lock().unwrap().requests = 0;

    let mut tampered = state.into_bytes();
    let middle = tampered.len() / 2;
    tampered[middle] = if tampered[middle] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).unwrap();
    let response = h.finish_login(&tampered, &verifier).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    for path in ["/login/nope?rd=x", "/", "/oauth/callback"] {
        let response = h.send(h.request("auth.share.test", path, false)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(h.oidc.login.lock().unwrap().requests, 0);
}

#[tokio::test]
async fn the_chooser_lists_providers_by_id_with_escaped_names() {
    let h = harness().await;
    let response = h
        .send(h.request(
            "auth.share.test",
            "/login?rd=https://docs.share.test/",
            false,
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let page = String::from_utf8(body(response).await.to_vec()).unwrap();
    let mock = page
        .find("<a href=\"/login/mock?rd=https%3A%2F%2Fdocs.share.test%2F\">Mock</a>")
        .unwrap();
    let other = page.find(">Other &lt;Co&gt;</a>").unwrap();
    assert!(mock < other);
}
