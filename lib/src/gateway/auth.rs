use chrono::{DateTime, Utc};
use hyper::{
    Method, Request, StatusCode,
    body::Incoming,
    header::{HeaderMap, HeaderValue, SET_COOKIE},
};
use openidconnect::{Nonce, PkceCodeChallenge};
use url::form_urlencoded;

use super::{Body, RuntimeState, SESSION_COOKIE, cookie, not_found, redirect, respond};
use crate::{
    authz::{self, Identity},
    session::{self, Claims, SESSION_TTL_SECS, STATE_TTL_SECS, StateClaims},
};

const PKCE_COOKIE: &str = "__Host-lanshare_pkce";
const COOKIE_FLAGS: &str = "Path=/; HttpOnly; Secure; SameSite=Lax";
const CHOOSER: &str = include_str!("login.html");

pub(super) async fn handle(
    state: &RuntimeState,
    request: &Request<Incoming>,
    now: DateTime<Utc>,
) -> hyper::Response<Body> {
    if request.method() != Method::GET {
        return not_found();
    }
    let query: Vec<(String, String)> = request
        .uri()
        .query()
        .map(|query| {
            form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default();
    let param = |name: &str| {
        query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let rd = param("rd").unwrap_or_default();

    match request.uri().path() {
        "/login" => match state.providers.keys().collect::<Vec<_>>()[..] {
            [only] => start(state, only, rd, now).await,
            _ => chooser(state, rd),
        },
        "/oauth/callback" => match (param("code"), param("state")) {
            (Some(code), Some(token)) => callback(state, request.headers(), code, token, now).await,
            _ => not_found(),
        },
        path => match path.strip_prefix("/login/") {
            Some(id) => start(state, id, rd, now).await,
            None => not_found(),
        },
    }
}

fn chooser(state: &RuntimeState, rd: &str) -> hyper::Response<Body> {
    let rd: String = form_urlencoded::byte_serialize(rd.as_bytes()).collect();
    let links: String = state
        .config
        .oauth
        .iter()
        .map(|(id, provider)| {
            format!(
                "<a href=\"/login/{}?rd={rd}\">{}</a>\n",
                escape(id),
                escape(&provider.display_name)
            )
        })
        .collect();
    respond(
        StatusCode::OK,
        "text/html; charset=utf-8",
        CHOOSER.replace("{providers}", &links),
    )
}

async fn start(
    state: &RuntimeState,
    id: &str,
    rd: &str,
    now: DateTime<Utc>,
) -> hyper::Response<Body> {
    let config = &state.config;
    let Some(provider) = state.providers.get(id) else {
        return not_found();
    };
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let nonce = Nonce::new_random();
    let token = session::sign_state(
        &config.session,
        &StateClaims {
            rd: rd.to_owned(),
            p: id.to_owned(),
            n: nonce.secret().clone(),
            iat: now.timestamp(),
            exp: now.timestamp() + STATE_TTL_SECS,
        },
    );
    match provider
        .authorize_url(&token, nonce.secret(), &challenge)
        .await
    {
        Ok(url) => with_cookie(
            redirect(url),
            format!(
                "{PKCE_COOKIE}={}; Max-Age={STATE_TTL_SECS}; {COOKIE_FLAGS}",
                verifier.secret()
            ),
        ),
        Err(error) => {
            tracing::warn!(provider = id, %error, "login could not start");
            not_found()
        }
    }
}

async fn callback(
    state: &RuntimeState,
    headers: &HeaderMap,
    code: &str,
    token: &str,
    now: DateTime<Utc>,
) -> hyper::Response<Body> {
    let config = &state.config;
    let Ok(claims) = session::verify_state(&config.session, token, now) else {
        return not_found();
    };
    let (Some(provider), Some(verifier)) =
        (state.providers.get(&claims.p), cookie(headers, PKCE_COOKIE))
    else {
        return not_found();
    };
    let email = match provider.verified_email(code, &claims.n, verifier).await {
        Ok(email) => email,
        Err(error) => {
            tracing::warn!(provider = claims.p, %error, "login refused");
            return not_found();
        }
    };
    let identity = Identity {
        email,
        provider_id: claims.p,
    };
    let Some(target) = authz::landing(config, &claims.rd, &identity, now) else {
        tracing::info!(
            provider = identity.provider_id,
            "login without a live share"
        );
        return not_found();
    };
    let session = session::sign(
        &config.session,
        &Claims {
            e: identity.email,
            p: identity.provider_id,
            iat: now.timestamp(),
            exp: now.timestamp() + SESSION_TTL_SECS,
        },
    );
    let response = with_cookie(
        redirect(target),
        format!(
            "{SESSION_COOKIE}={session}; Domain={}; Max-Age={SESSION_TTL_SECS}; {COOKIE_FLAGS}",
            config.share_domain
        ),
    );
    with_cookie(
        response,
        format!("{PKCE_COOKIE}=; Max-Age=0; {COOKIE_FLAGS}"),
    )
}

fn with_cookie(mut response: hyper::Response<Body>, cookie: String) -> hyper::Response<Body> {
    if let Ok(value) = HeaderValue::try_from(cookie) {
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
