//! `GET/POST /api/oauth2-redirect` and `POST /api/oauth2-redirect/confirm`.
//!
//! Mirrors `.upstream/apis/record_auth_with_oauth2_redirect.go` (v0.43.1):
//! validates the realtime client identified by `state`, pushes the redirect
//! payload over the `@oauth2` subscription, and renders the server-side
//! success/failure/confirmation pages.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::rate_limit;
use crate::systemui;
use crate::{realtime, Db};

#[derive(Deserialize, Serialize, Default, Clone)]
struct RedirectData {
    #[serde(default, rename = "state")]
    state: String,
    #[serde(default, rename = "code")]
    code: String,
    #[serde(default, rename = "error")]
    error: String,
    #[serde(default, rename = "user")]
    apple_user: String,
    #[serde(default, rename = "key", skip_serializing)]
    key: String,
}

#[derive(Serialize)]
struct OutData {
    state: String,
    code: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

#[derive(Deserialize, Default)]
struct AppleUser {
    #[serde(default)]
    name: AppleUserName,
}

#[derive(Deserialize, Default)]
struct AppleUserName {
    #[serde(default, rename = "firstName")]
    first_name: String,
    #[serde(default, rename = "lastName")]
    last_name: String,
}

// ---------------------------------------------------------------------------
// Tiny in-memory app store (mirrors core.App.Store for the Apple name hack).
// ---------------------------------------------------------------------------

static STORE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn store() -> &'static Mutex<HashMap<String, String>> {
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn store_get(key: &str) -> Option<String> {
    store().lock().ok()?.get(key).cloned()
}

pub fn store_set(key: String, value: String) {
    if let Ok(mut m) = store().lock() {
        m.insert(key, value);
    }
}

pub fn store_remove(key: &str) {
    if let Ok(mut m) = store().lock() {
        m.remove(key);
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn oauth2_redirect(
    State(db): State<Db>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let headers = req.headers().clone();
    let real_ip = real_ip_for(&db, &headers, connect_info.map(|c| c.0));

    let Some(data) = parse_redirect_request(method, &headers, req).await else {
        return failure_response();
    };

    if data.state.is_empty() {
        tracing::warn!(user_ip = %real_ip, "Missing OAuth2 state parameter");
        return failure_response();
    }

    let broker = realtime::broker();
    let Some((connection_ip, _)) = broker.client_state(&data.state) else {
        tracing::warn!(
            client_id = %data.state,
            user_ip = %real_ip,
            "Missing or invalid OAuth2 subscription client"
        );
        return failure_response();
    };
    if !broker.has_subscription(&data.state, realtime::OAUTH2_SUBSCRIPTION_TOPIC) {
        tracing::warn!(
            client_id = %data.state,
            user_ip = %real_ip,
            "Missing or invalid OAuth2 subscription client"
        );
        return failure_response();
    }

    if !data.code.is_empty() && data.error.is_empty() {
        // temporary store the Apple user's name so that it can be later
        // retrieved with the authWithOAuth2 call.
        if !data.apple_user.is_empty() {
            let name_key = format!("@redirect_name_{}", data.code);
            if let Err(err) = parse_and_store_apple_redirect_name(&name_key, &data.apple_user) {
                tracing::warn!(
                    error = %err,
                    user_ip = %real_ip,
                    "Failed to parse and load Apple Redirect name data"
                );
            }
        }

        // Ask for manual confirmation to minimize the risk of XSRF attack
        // vectors. Custom clients without a connection IP are excluded from
        // the IP check for backward compatibility, but an explicit
        // `@oauth2RequireConfirmation` client flag still forces confirmation.
        let require_confirmation = broker
            .get_client_value(&data.state, realtime::OAUTH2_REQUIRE_CONFIRMATION_KEY)
            .as_deref()
            == Some("true");
        if require_confirmation || (!connection_ip.is_empty() && real_ip != connection_ip) {
            let key = pb_core::ids::random_string(50);
            let encoded = serde_json::to_string(&data).unwrap_or_default();
            broker.set_client_value(&data.state, &key, encoded);
            return confirm_response(&data.state, &key, &real_ip, &connection_ip);
        }
    }

    end_oauth2_client(
        &data.state,
        OutData {
            state: data.state.clone(),
            code: data.code.clone(),
            error: data.error.clone(),
        },
    )
}

pub async fn oauth2_redirect_confirm(
    State(db): State<Db>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let headers = req.headers().clone();
    let real_ip = real_ip_for(&db, &headers, connect_info.map(|c| c.0));

    let Some(req_data) = parse_redirect_request(method, &headers, req).await else {
        return failure_response();
    };

    if req_data.state.is_empty() {
        return failure_response();
    }

    let broker = realtime::broker();
    let Some((_connection_ip, _)) = broker.client_state(&req_data.state) else {
        tracing::warn!(
            client_id = %req_data.state,
            "Missing or invalid OAuth2 subscription client"
        );
        return failure_response();
    };
    if !broker.has_subscription(&req_data.state, realtime::OAUTH2_SUBSCRIPTION_TOPIC) {
        tracing::warn!(
            client_id = %req_data.state,
            "Missing or invalid OAuth2 subscription client"
        );
        return failure_response();
    }

    // Internal limiter: 3 attempts / 180s, independent of the global
    // rate-limit settings and excluded IPs.
    if !rate_limit::internal_allowed(
        &format!("@pb_oauth2_confirm_{}", req_data.state),
        3,
        180,
        &real_ip,
    ) {
        tracing::warn!(
            client_id = %req_data.state,
            user_ip = %real_ip,
            "OAuth2 redirect confirm - internal rate limit reached"
        );
        return end_oauth2_client(
            &req_data.state,
            OutData {
                state: req_data.state.clone(),
                code: String::new(),
                error: "Too many attempts, please try again later.".to_string(),
            },
        );
    }

    let client_data = if req_data.key.is_empty() {
        // cancelled
        OutData {
            state: req_data.state.clone(),
            code: String::new(),
            error: "Cancelled authentication.".to_string(),
        }
    } else {
        match broker
            .get_client_value(&req_data.state, &req_data.key)
            .and_then(|raw| serde_json::from_str::<RedirectData>(&raw).ok())
        {
            Some(data) => OutData {
                state: data.state,
                code: data.code,
                error: data.error,
            },
            None => OutData {
                state: req_data.state.clone(),
                code: String::new(),
                error: "Missing or invalid OAuth2 client data.".to_string(),
            },
        }
    };

    end_oauth2_client(&req_data.state, client_data)
}

fn end_oauth2_client(state: &str, data: OutData) -> Response {
    let success = data.error.is_empty() && !data.code.is_empty();
    let encoded = serde_json::to_string(&data).unwrap_or_default();
    let broker = realtime::broker();
    broker.send(
        state,
        realtime::Event {
            name: realtime::OAUTH2_SUBSCRIPTION_TOPIC.to_string(),
            data: encoded,
        },
    );
    broker.unsubscribe(state, realtime::OAUTH2_SUBSCRIPTION_TOPIC);

    if !success {
        tracing::warn!(
            client_id = %state,
            error = %data.error,
            "Failed OAuth2 redirect due to an error or missing code parameter"
        );
        return failure_response();
    }

    success_response()
}

fn failure_response() -> Response {
    html_response(
        StatusCode::BAD_REQUEST,
        systemui::render_oauth2_redirect_failure(),
    )
}

fn success_response() -> Response {
    html_response(StatusCode::OK, systemui::render_oauth2_redirect_success())
}

fn confirm_response(state: &str, key: &str, redirect_ip: &str, connection_ip: &str) -> Response {
    html_response(
        StatusCode::OK,
        systemui::render_oauth2_redirect_confirm(state, key, redirect_ip, connection_ip),
    )
}

fn html_response(status: StatusCode, html: String) -> Response {
    let mut response = (status, html).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

fn real_ip_for(db: &Db, headers: &HeaderMap, addr: Option<SocketAddr>) -> String {
    let settings = db
        .lock()
        .ok()
        .and_then(|conn| pb_core::settings::load(&conn).ok())
        .unwrap_or_default();
    rate_limit::real_ip(headers, &settings, addr)
}

fn parse_and_store_apple_redirect_name(name_key: &str, serialized: &str) -> Result<(), String> {
    if serialized.is_empty() {
        return Ok(());
    }
    if name_key.len() > 1000 {
        return Err("nameKey is too large".to_string());
    }
    let parsed: AppleUser = serde_json::from_str(serialized).map_err(|e| e.to_string())?;
    let full = format!("{} {}", parsed.name.first_name, parsed.name.last_name);
    let truncated: String = full.chars().take(150).collect();
    let trimmed = truncated.trim().to_string();
    if trimmed.is_empty() {
        return Ok(());
    }
    let key = name_key.to_string();
    store_set(key.clone(), trimmed);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        store_remove(&key);
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

async fn parse_redirect_request(
    method: Method,
    headers: &HeaderMap,
    req: Request,
) -> Option<RedirectData> {
    if method == Method::GET {
        return Some(parse_query(req.uri().query().unwrap_or("")));
    }

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let (_parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .unwrap_or_default();
    if bytes.is_empty() {
        Some(RedirectData::default())
    } else {
        parse_body(&content_type, &bytes)
    }
}

fn parse_query(q: &str) -> RedirectData {
    let mut data = RedirectData::default();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut parts = pair.splitn(2, '=');
        let key = parts.next().unwrap_or("");
        let val = parts.next().unwrap_or("");
        let key = urlencoding::decode(key).unwrap_or_default();
        let val = urlencoding::decode(val).unwrap_or_default();
        match key.as_ref() {
            "state" => data.state = val.into_owned(),
            "code" => data.code = val.into_owned(),
            "error" => data.error = val.into_owned(),
            "user" => data.apple_user = val.into_owned(),
            "key" => data.key = val.into_owned(),
            _ => {}
        }
    }
    data
}

fn parse_body(content_type: &str, bytes: &[u8]) -> Option<RedirectData> {
    let ct = content_type.to_lowercase();
    if ct.starts_with("application/json") {
        serde_json::from_slice(bytes).ok()
    } else if ct.starts_with("application/x-www-form-urlencoded") {
        let text = std::str::from_utf8(bytes).ok()?;
        Some(parse_query(text))
    } else if ct.starts_with("multipart/form-data") {
        parse_multipart(content_type, bytes)
    } else {
        None
    }
}

fn parse_multipart(content_type: &str, bytes: &[u8]) -> Option<RedirectData> {
    let boundary = content_type
        .split("boundary=")
        .nth(1)?
        .trim()
        .trim_matches('"')
        .to_string();
    let body = std::str::from_utf8(bytes).ok()?;
    let delim = format!("--{}", boundary);
    let mut data = RedirectData::default();
    for part in body.split(&delim) {
        let Some((headers, value)) = part.split_once("\r\n\r\n") else {
            continue;
        };
        let value = value
            .trim_end_matches("\r\n")
            .trim_end_matches("--")
            .trim_end_matches("\r\n");
        let mut name: Option<String> = None;
        for line in headers.lines() {
            if line.to_lowercase().starts_with("content-disposition") {
                for seg in line.split(';') {
                    let seg = seg.trim();
                    if let Some(rest) = seg.strip_prefix("name=") {
                        name = Some(rest.trim_matches('"').to_string());
                    }
                }
            }
        }
        let Some(name) = name else { continue };
        match name.as_str() {
            "state" => data.state = value.to_string(),
            "code" => data.code = value.to_string(),
            "error" => data.error = value.to_string(),
            "user" => data.apple_user = value.to_string(),
            "key" => data.key = value.to_string(),
            _ => {}
        }
    }
    Some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_confirm_form_fields() {
        let data = parse_body("application/x-www-form-urlencoded", b"state=abc&key=def").unwrap();
        assert_eq!(data.state, "abc");
        assert_eq!(data.key, "def");
    }

    #[test]
    fn app_store_roundtrips_values() {
        let key = format!("@test_store_{}", std::process::id());
        store_set(key.clone(), "value".to_string());
        assert_eq!(store_get(&key).as_deref(), Some("value"));
        store_remove(&key);
        assert_eq!(store_get(&key), None);
    }

    #[test]
    fn confirm_store_roundtrips_redirect_data() {
        let data = RedirectData {
            state: "state".into(),
            code: "code".into(),
            error: String::new(),
            apple_user: String::new(),
            key: String::new(),
        };
        let encoded = serde_json::to_string(&data).unwrap();
        let decoded: RedirectData = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.state, "state");
        assert_eq!(decoded.code, "code");
    }
}
