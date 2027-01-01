//! OAuth2 v0.44.0 parity tests against a local mock provider.
//!
//! Kept in a separate integration-test binary because `records::DATA_DIR` and
//! `records::AUX_DB` are process-wide `OnceLock`s shared by other tests.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use pb_api::auth::Db;
use pb_core::collections::Collection;
use pb_core::record_upsert::RecordModel;
use serde_json::{json, Value};
use tower::ServiceExt;

struct MockState {
    user: Value,
    token_response: Value,
    token_body: String,
    user_auth: String,
    avatar_hits: usize,
}

struct MockProvider {
    base: String,
    state: Arc<Mutex<MockState>>,
}

impl MockProvider {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock provider");
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockState {
            user: json!({}),
            token_response: json!({
                "access_token": "access-1",
                "refresh_token": "refresh-1",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
            token_body: String::new(),
            user_auth: String::new(),
            avatar_hits: 0,
        }));
        let server_state = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                let mut lines = head.split("\r\n");
                let request_line = lines.next().unwrap_or("");
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let mut content_length = 0usize;
                let mut authorization = String::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        let name = name.trim().to_ascii_lowercase();
                        if name == "content-length" {
                            content_length = value.trim().parse().unwrap_or(0);
                        } else if name == "authorization" {
                            authorization = value.trim().to_string();
                        }
                    }
                }
                let body_start = pos + 4;
                while buf.len() < body_start + content_length {
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let body = String::from_utf8_lossy(
                    &buf[body_start..buf.len().min(body_start + content_length)],
                )
                .to_string();

                let (status, content_type, response_body): (&str, &str, Vec<u8>) = match path {
                    "/token" if method == "POST" => {
                        let mut guard = server_state.lock().unwrap();
                        guard.token_body = body.clone();
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_vec(&guard.token_response).unwrap(),
                        )
                    }
                    "/userinfo" if method == "GET" => {
                        let mut guard = server_state.lock().unwrap();
                        guard.user_auth = authorization.clone();
                        ("200 OK", "application/json", serde_json::to_vec(&guard.user).unwrap())
                    }
                    "/avatar.png" => {
                        let mut guard = server_state.lock().unwrap();
                        guard.avatar_hits += 1;
                        (
                            "200 OK",
                            "image/png",
                            b"\x89PNG\r\n\x1a\n".to_vec(),
                        )
                    }
                    _ => ("404 Not Found", "text/plain", b"missing".to_vec()),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response_body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&response_body);
                let _ = stream.flush();
            }
        });
        Self {
            base: format!("http://{addr}"),
            state,
        }
    }

    fn set_user(&self, user: Value) {
        self.state.lock().unwrap().user = user;
    }

    fn token_body(&self) -> String {
        self.state.lock().unwrap().token_body.clone()
    }

    fn user_auth(&self) -> String {
        self.state.lock().unwrap().user_auth.clone()
    }

    fn avatar_hits(&self) -> usize {
        self.state.lock().unwrap().avatar_hits
    }
}

fn test_dir() -> std::path::PathBuf {
    let suffix = pb_core::ids::random_string(10);
    std::env::temp_dir().join(format!("pb-rs-oauth2-{suffix}"))
}

async fn send_raw(
    app: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    connect_ip: &str,
) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .extension(ConnectInfo(
            format!("{connect_ip}:1234").parse::<SocketAddr>().unwrap(),
        ));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut all_headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
    all_headers.extend_from_slice(headers);
    let bytes = body
        .map(|value| serde_json::to_vec(&value).unwrap())
        .unwrap_or_default();
    let (status, text) = send_raw(app, method, uri, &all_headers, bytes, "127.0.0.1").await;
    let value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    (status, value)
}

fn create_collection(
    conn: &mut pb_core::rusqlite::Connection,
    body: Value,
) -> Collection {
    let (kind, name) = pb_core::collection_write::factory_extract(&body).unwrap();
    let mut draft = pb_core::collection_write::factory(&kind, &name);
    pb_core::collection_write::apply_request(&mut draft, &body).unwrap();
    let all = Collection::load_all(conn).unwrap();
    pb_core::collection_write::save(conn, &mut draft, &all).unwrap();
    draft.collection
}

fn provider_oauth2(mock: &MockProvider, mapped: Value) -> Value {
    json!({
        "enabled": true,
        "mappedFields": mapped,
        "providers": [{
            "name": "google",
            "clientId": "client-id",
            "clientSecret": "client-secret",
            "tokenURL": format!("{}/token", mock.base),
            "userInfoURL": format!("{}/userinfo", mock.base)
        }]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth2_v44_flows_match_upstream() {
    let dir = test_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join(pb_core::DATA_DB);
    let mock = MockProvider::start();

    let (db, collections) = {
        let mut conn = pb_core::db::open(&db_path).unwrap();
        pb_core::migrations::migrate_data(&conn).unwrap();
        pb_core::seed::seed(&conn).unwrap();

        let users = create_collection(
            &mut conn,
            json!({
                "type": "auth",
                "name": "oauth_users",
                "createRule": "",
                "listRule": "",
                "viewRule": "",
                "fields": [
                    {"name": "name", "type": "text"},
                    {"name": "username", "type": "text"},
                    {"name": "avatar", "type": "url"}
                ],
                "indexes": [
                    "CREATE UNIQUE INDEX `idx_oauth_users_username` ON `oauth_users` (`username`) WHERE `username` != ''"
                ],
                "oauth2": provider_oauth2(
                    &mock,
                    json!({"id": "", "name": "name", "username": "username", "avatarURL": "avatar"})
                )
            }),
        );

        let file_users = create_collection(
            &mut conn,
            json!({
                "type": "auth",
                "name": "oauth_files",
                "createRule": "",
                "listRule": "",
                "viewRule": "",
                "fields": [
                    {"name": "username", "type": "text"},
                    {"name": "avatar", "type": "file", "maxSelect": 1}
                ],
                "oauth2": provider_oauth2(
                    &mock,
                    json!({"id": "", "name": "", "username": "username", "avatarURL": "avatar"})
                )
            }),
        );

        let closed_users = create_collection(
            &mut conn,
            json!({
                "type": "auth",
                "name": "oauth_closed",
                "createRule": null,
                "fields": [
                    {"name": "name", "type": "text"}
                ],
                "oauth2": provider_oauth2(
                    &mock,
                    json!({"id": "", "name": "name", "username": "", "avatarURL": ""})
                )
            }),
        );

        let required_users = create_collection(
            &mut conn,
            json!({
                "type": "auth",
                "name": "oauth_required",
                "createRule": "",
                "fields": [
                    {"name": "must", "type": "text", "required": true}
                ],
                "oauth2": provider_oauth2(
                    &mock,
                    json!({"id": "", "name": "", "username": "", "avatarURL": ""})
                )
            }),
        );

        (
            Db::open(&db_path, 4).unwrap(),
            vec![users, file_users, closed_users, required_users],
        )
    };
    let users = &collections[0];
    let required_users = &collections[3];
    let app = pb_api::router(db, None, Some(dir.clone()), None, None, None);

    // ------------------------------------------------------------------
    // 1. New Google signup: slugified username, mapped fields, verified
    //    upgrade, meta shape and request payload.
    // ------------------------------------------------------------------
    mock.set_user(json!({
        "sub": "google-1",
        "name": "John Doe",
        "email": "john@example.com",
        "email_verified": true,
        "picture": "https://cdn.example.com/john.png"
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_users/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-1",
            "codeVerifier": "verifier-1",
            "redirectURL": "http://localhost/callback"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "signup failed: {body}");
    let record = &body["record"];
    assert_eq!(record["name"], "John Doe");
    assert_eq!(record["username"], "johndoe");
    assert_eq!(record["avatar"], "https://cdn.example.com/john.png");
    assert_eq!(record["email"], "john@example.com");
    assert_eq!(record["verified"], true);
    assert!(record.get("tokenKeyChanged").is_none());
    assert_eq!(body["meta"]["id"], "google-1");
    assert_eq!(body["meta"]["username"], "johndoe");
    assert_eq!(body["meta"]["name"], "John Doe");
    assert_eq!(body["meta"]["email"], "john@example.com");
    assert_eq!(body["meta"]["avatarURL"], "https://cdn.example.com/john.png");
    assert_eq!(body["meta"]["avatarUrl"], "https://cdn.example.com/john.png");
    assert_eq!(body["meta"]["accessToken"], "access-1");
    assert_eq!(body["meta"]["refreshToken"], "refresh-1");
    assert_eq!(body["meta"]["isNew"], true);
    let expiry = body["meta"]["expiry"].as_str().unwrap();
    assert!(expiry.ends_with('Z') && expiry.len() == 24, "expiry={expiry}");
    assert_eq!(mock.user_auth(), "Bearer access-1");
    let token_form = mock.token_body();
    assert!(token_form.contains("code=code-1"), "{token_form}");
    assert!(token_form.contains("client_id=client-id"), "{token_form}");
    assert!(token_form.contains("client_secret=client-secret"), "{token_form}");
    assert!(token_form.contains("redirect_uri=http%3A%2F%2Flocalhost%2Fcallback"));
    assert!(token_form.contains("code_verifier=verifier-1"), "{token_form}");

    // 2. Duplicate slugified username falls back to the empty/autogenerated
    //    value instead of failing the create.
    mock.set_user(json!({
        "sub": "google-2",
        "name": "John Doe",
        "email": "john2@example.com",
        "email_verified": true
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_users/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-2",
            "redirectURL": "http://localhost/callback"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "duplicate username failed: {body}");
    assert_eq!(body["record"]["username"], "");
    assert_eq!(body["record"]["verified"], true);

    // 3. createData precedence and explicit email: mapped fields are only
    //    filled when absent; differing email stays unverified.
    mock.set_user(json!({
        "sub": "google-3",
        "name": "Mapped Name",
        "email": "provider@example.com",
        "email_verified": true,
        "picture": "https://cdn.example.com/mapped.png"
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_users/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-3",
            "redirectURL": "http://localhost/callback",
            "createData": {
                "name": "Custom Name",
                "username": "customuser",
                "email": "custom@example.com"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "createData failed: {body}");
    assert_eq!(body["record"]["name"], "Custom Name");
    assert_eq!(body["record"]["username"], "customuser");
    assert_eq!(body["record"]["email"], "custom@example.com");
    assert_eq!(body["record"]["verified"], false);
    assert_eq!(
        body["record"]["avatar"],
        "https://cdn.example.com/mapped.png"
    );

    // 4. Create rule null -> internal create preserves the 403 message.
    mock.set_user(json!({
        "sub": "google-4",
        "name": "Closed",
        "email": "closed@example.com",
        "email_verified": true
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_closed/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-4",
            "redirectURL": "http://localhost/callback"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "closed create: {body}");
    assert_eq!(body["message"], "Only superusers can perform this action.");

    // 5. Internal create validation errors preserve 400 and the field data.
    mock.set_user(json!({
        "sub": "google-5",
        "name": "Required",
        "email": "required@example.com",
        "email_verified": true
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_required/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-5",
            "redirectURL": "http://localhost/callback"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "validation: {body}");
    assert_eq!(body["message"], "Failed to create record.");
    assert_eq!(body["data"]["must"]["code"], "validation_required");

    // 6. File-field avatar mapping is skipped (no download request).
    mock.set_user(json!({
        "sub": "google-6",
        "name": "Avatar File",
        "email": "avatarfile@example.com",
        "email_verified": true,
        "picture": format!("{}/avatar.png", mock.base)
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_files/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-6",
            "redirectURL": "http://localhost/callback"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "file avatar: {body}");
    assert_eq!(body["record"]["username"], "avatarfile");
    assert!(
        body["record"]
            .get("avatar")
            .map_or(true, |v| v.is_null() || v.as_str() == Some("")),
        "file avatar must stay empty: {body}"
    );
    assert_eq!(mock.avatar_hits(), 0);

    // 7. Existing unverified record: pre-hijack password reset, external auth
    //    cleanup, verified upgrade, email fill and `tokenKeyChanged`.
    let conn = pb_core::db::open(&db_path).unwrap();
    let old_user = {
        let mut rec = RecordModel::new(users);
        let data: serde_json::Map<String, Value> = json!({
            "email": "hijack@example.com",
            "password": "oldpassword12",
            "passwordConfirm": "oldpassword12"
        })
        .as_object()
        .unwrap()
        .clone();
        rec.load(&data);
        rec.submit(&conn).unwrap();
        rec
    };
    let old_id = old_user.id().to_string();
    let old_token_key = old_user.token_key();
    conn.execute(
        "INSERT INTO `_externalAuths` (`id`,`collectionRef`,`recordRef`,`provider`,`providerId`,`created`,`updated`)
         VALUES ('extauth00000001', ?1, ?2, 'github', 'old-provider-id', '2026-01-01 00:00:00.000Z', '2026-01-01 00:00:00.000Z')",
        pb_core::rusqlite::params![users.id, old_id],
    )
    .unwrap();
    drop(conn);

    mock.set_user(json!({
        "sub": "google-7",
        "name": "Hijack User",
        "email": "hijack@example.com",
        "email_verified": true
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_users/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-7",
            "redirectURL": "http://localhost/callback"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "hijack upgrade: {body}");
    assert_eq!(body["record"]["id"], old_id);
    assert_eq!(body["record"]["verified"], true);
    assert_eq!(body["record"]["tokenKeyChanged"], true);
    assert_eq!(body["meta"]["isNew"], false);

    let conn = pb_core::db::open(&db_path).unwrap();
    let updated = RecordModel::find_by_id(&conn, users, &old_id)
        .unwrap()
        .unwrap();
    assert_ne!(updated.token_key(), old_token_key);
    assert!(!updated.validate_password("oldpassword12"));
    let links: Vec<(String, String)> = conn
        .prepare("SELECT provider, providerId FROM `_externalAuths` WHERE recordRef = ?1")
        .unwrap()
        .query_map([&old_id], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        links,
        vec![("google".to_string(), "google-7".to_string())],
        "old provider link must be cleaned up"
    );
    drop(conn);

    // 8. Failed update transaction rolls back every change (required field).
    let conn = pb_core::db::open(&db_path).unwrap();
    let failing_id = "failoauth000001";
    let hash = bcrypt::hash("oldpassword12", 10).unwrap();
    conn.execute(
        "INSERT INTO `oauth_required` (`id`,`email`,`password`,`tokenKey`,`verified`)
         VALUES (?1, 'rollback@example.com', ?2, ?3, 0)",
        pb_core::rusqlite::params![failing_id, hash, "k".repeat(50)],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO `_externalAuths` (`id`,`collectionRef`,`recordRef`,`provider`,`providerId`,`created`,`updated`)
         VALUES ('extauth00000002', ?1, ?2, 'github', 'keep-me', '2026-01-01 00:00:00.000Z', '2026-01-01 00:00:00.000Z')",
        pb_core::rusqlite::params![required_users.id, failing_id],
    )
    .unwrap();
    let before = RecordModel::find_by_id(&conn, required_users, failing_id)
        .unwrap()
        .unwrap();
    let before_token_key = before.token_key();
    drop(conn);

    mock.set_user(json!({
        "sub": "google-8",
        "name": "Rollback",
        "email": "rollback@example.com",
        "email_verified": true
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_required/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-8",
            "redirectURL": "http://localhost/callback"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "rollback failed: {body}");
    assert_eq!(body["message"], "Failed to authenticate.");

    let conn = pb_core::db::open(&db_path).unwrap();
    let after = RecordModel::find_by_id(&conn, required_users, failing_id)
        .unwrap()
        .unwrap();
    assert_eq!(after.token_key(), before_token_key);
    assert_eq!(after.verified(), false);
    assert!(after.validate_password("oldpassword12"));
    let keep_link: i64 = conn
        .query_row(
            "SELECT count(*) FROM `_externalAuths` WHERE recordRef = ?1 AND provider = 'github' AND providerId = 'keep-me'",
            [failing_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(keep_link, 1, "rollback must restore deleted external auths");
    drop(conn);

    // 9. Realtime broadcast for new/updated OAuth2 records happens through the
    //    broker with the expected create + update actions.
    let broker = pb_api::realtime::broker();
    let client_id = format!("oauth-events-{}", pb_core::ids::random_string(8));
    let mut rx = broker.register(&client_id, "127.0.0.1");
    broker.set_subscriptions(
        &client_id,
        vec![format!("{}/{}", users.name, "*")],
        None,
    );
    mock.set_user(json!({
        "sub": "google-9",
        "name": "Event User",
        "email": "events@example.com",
        "email_verified": true
    }));
    let (status, body) = send_json(
        &app,
        "POST",
        "/api/collections/oauth_users/auth-with-oauth2",
        &[],
        Some(json!({
            "provider": "google",
            "code": "code-9",
            "redirectURL": "http://localhost/callback"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "event signup: {body}");
    let create_event = rx.try_recv().expect("create broadcast");
    let update_event = rx.try_recv().expect("update broadcast");
    assert!(create_event.data.contains("\"action\":\"create\""), "{}", create_event.data);
    assert!(update_event.data.contains("\"action\":\"update\""), "{}", update_event.data);
    broker.unregister(&client_id);

    // 10. realtime_subscribe sets/unsets the OAuth2 confirmation marker based
    //     on `Sec-Fetch-Site`.
    let marker_client = format!("marker-{}", pb_core::ids::random_string(8));
    let _marker_rx = broker.register(&marker_client, "127.0.0.1");
    let (status, _) = send_json(
        &app,
        "POST",
        "/api/realtime",
        &[("sec-fetch-site", "none")],
        Some(json!({"clientId": marker_client, "subscriptions": ["@oauth2"]})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        broker
            .get_client_value(&marker_client, pb_api::realtime::OAUTH2_REQUIRE_CONFIRMATION_KEY)
            .as_deref(),
        Some("true")
    );
    let (status, _) = send_json(
        &app,
        "POST",
        "/api/realtime",
        &[("sec-fetch-site", "same-origin")],
        Some(json!({"clientId": marker_client, "subscriptions": ["@oauth2"]})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        broker.get_client_value(&marker_client, pb_api::realtime::OAUTH2_REQUIRE_CONFIRMATION_KEY),
        None
    );
    broker.unregister(&marker_client);

    // 11. Redirect confirmation through the marker flag: host-branch page,
    //     key-based confirm, SSE @oauth2 payload, and subscription cleanup.
    let confirm_client = format!("confirm-{}", pb_core::ids::random_string(8));
    let mut confirm_rx = broker.register(&confirm_client, "127.0.0.1");
    let (status, _) = send_json(
        &app,
        "POST",
        "/api/realtime",
        &[("sec-fetch-site", "none")],
        Some(json!({"clientId": confirm_client, "subscriptions": ["@oauth2"]})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(broker.has_subscription(&confirm_client, "@oauth2"));

    let (status, html) = send_raw(
        &app,
        "GET",
        &format!("/api/oauth2-redirect?state={confirm_client}&code=redirect-code"),
        &[],
        Vec::new(),
        "127.0.0.1",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "confirm page: {html}");
    assert!(html.contains("The host that initiated the authentication differs from the redirect."));
    assert!(html.contains("name=\"state\" value=\""));
    assert!(html.contains("class=\"btn lg block outline danger\""));
    assert!(html.contains("</nav>") && !html.contains("</form>"));
    assert!(confirm_rx.try_recv().is_err(), "no payload before confirmation");
    let marker = "name=\"key\" value=\"";
    let key_start = html.find(marker).unwrap() + marker.len();
    let key_end = html[key_start..].find('"').unwrap() + key_start;
    let key = &html[key_start..key_end];

    let (status, html) = send_raw(
        &app,
        "POST",
        "/api/oauth2-redirect/confirm",
        &[("content-type", "application/json")],
        serde_json::to_vec(&json!({"state": confirm_client, "key": key})).unwrap(),
        "127.0.0.1",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "confirm submit: {html}");
    assert!(html.contains("Authentication completed"));
    assert!(!broker.has_subscription(&confirm_client, "@oauth2"));
    let event = confirm_rx.try_recv().expect("@oauth2 payload");
    assert_eq!(event.name, "@oauth2");
    assert!(event.data.contains("\"code\":\"redirect-code\""), "{}", event.data);
    broker.unregister(&confirm_client);

    // 12. Different connection IP forces confirmation using the IP-branch
    //     template even without the marker.
    let ip_client = format!("ip-{}", pb_core::ids::random_string(8));
    let _ip_rx = broker.register(&ip_client, "127.0.0.1");
    broker.set_subscriptions(&ip_client, vec!["@oauth2".to_string()], None);
    let (status, html) = send_raw(
        &app,
        "GET",
        &format!("/api/oauth2-redirect?state={ip_client}&code=ip-code"),
        &[],
        Vec::new(),
        "127.0.0.2",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "ip confirm page: {html}");
    assert!(html.contains(
        "The client IP (<strong>127.0.0.1</strong>) that started the authentication is different from the one that was just authorized (<strong>127.0.0.2</strong>)."
    ));
    broker.unregister(&ip_client);

    let _ = std::fs::remove_dir_all(&dir);
}
