//! Record auth endpoints.
//!
//! M2a covers what the admin UI needs to log in: `auth-with-password`,
//! `auth-refresh` and `auth-methods`. OTP, OAuth2, MFA and the email flows are
//! later milestones.

use axum::body::Bytes;
use axum::extract::{ConnectInfo, OriginalUri, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::Json;
use pb_core::collections::Collection;
use pb_core::records::Record;
use pb_core::search;
use pb_core::tokens::{self, RecordClaims};
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

use crate::auth::{load_auth, AuthContext, Db};
use crate::error::{validation_length, validation_required, ApiError};

pub static DATA_DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
pub static AUX_DB: OnceLock<crate::auth::Db> = OnceLock::new();

/// `findAuthCollection`: 404 when the collection is missing or not an auth one.
fn find_auth_collection(
    conn: &rusqlite::Connection,
    id_or_name: &str,
) -> Result<Collection, ApiError> {
    match Collection::find(conn, id_or_name)
        .map_err(|e| ApiError::internal(format!("failed to load collection: {e}")))?
    {
        Some(collection) if collection.is_auth() => Ok(collection),
        Some(_) => Err(ApiError::not_found(
            "Missing or invalid auth collection context.",
        )),
        None => Err(
            ApiError::not_found("Missing or invalid collection context.")
                .with_raw_data(json!("sql: no rows in result set")),
        ),
    }
}

/// Reject non-JSON bodies the way `e.BindBody` does.
pub(crate) fn require_json(headers: &HeaderMap) -> Result<(), ApiError> {
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if content_type.is_empty() {
        // An empty body is fine: validation reports the missing fields.
        return Ok(());
    }

    let lower = content_type.to_ascii_lowercase();
    if lower.starts_with("application/json") || lower.starts_with("text/plain") {
        return Ok(());
    }
    Err(ApiError::bad_request("Unsupported Content-Type."))
}

pub(crate) fn parse_json_body(body: &Bytes) -> Result<Map<String, Value>, ApiError> {
    if body.is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(ApiError::body_load()),
    }
}

/// `validation.Length(1, 255)` + `validation.Required` for a string field.
fn validate_required_string(value: Option<&Value>, errors: &mut Map<String, Value>, name: &str) {
    let text = value.and_then(Value::as_str).unwrap_or("");
    if text.is_empty() {
        errors.insert(name.into(), validation_required());
    } else if text.chars().count() > 255 {
        errors.insert(name.into(), validation_length(1, 255));
    }
}

/// `GET /api/collections/{collection}/auth-methods`
pub async fn methods(
    State(db): State<Db>,
    Path(id_or_name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    let password_auth = collection
        .options
        .get("passwordAuth")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let password_enabled = password_auth
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let identity_fields: Vec<Value> = if password_enabled {
        password_auth
            .get("identityFields")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    } else {
        vec![]
    };

    let otp = collection
        .options
        .get("otp")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mfa = collection
        .options
        .get("mfa")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let otp_enabled = otp.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let mfa_enabled = mfa.get("enabled").and_then(Value::as_bool).unwrap_or(false);

    let has_email = identity_fields.iter().any(|f| f.as_str() == Some("email"));
    let has_username = identity_fields
        .iter()
        .any(|f| f.as_str() == Some("username"));

    Ok(Json(json!({
        "password": {
            "identityFields": identity_fields,
            "enabled": password_enabled,
        },
        "oauth2": {"providers": [], "enabled": false},
        "mfa": {
            "enabled": mfa_enabled,
            "duration": if mfa_enabled {
                mfa.get("duration").and_then(Value::as_i64).unwrap_or(0)
            } else { 0 },
        },
        "otp": {
            "enabled": otp_enabled,
            "duration": if otp_enabled {
                otp.get("duration").and_then(Value::as_i64).unwrap_or(0)
            } else { 0 },
        },
        "authProviders": [],
        "usernamePassword": password_enabled && has_username,
        "emailPassword": password_enabled && has_email,
    })))
}

/// `POST /api/collections/{collection}/request-otp`
pub async fn file_token(State(db): State<Db>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    // `file.go` binds `RequireAuth()` on this route, so a missing/unknown token
    // uses the standard record-auth message (not the global one).
    let auth = crate::auth::load_auth(&db, &headers).ok_or_else(|| {
        ApiError::unauthorized("The request requires valid record authorization token.")
    })?;
    let file_token = pb_core::tokens::new_jwt(
        &pb_core::tokens::RecordClaims {
            kind: pb_core::tokens::TYPE_FILE.into(),
            id: auth.record.id().to_string(),
            collection_id: auth.collection.id.clone(),
            refreshable: None,
            email: None,
            new_email: None,
            exp: 0,
        },
        &pb_core::tokens::signing_key(
            auth.record.token_key(),
            auth.collection.token_secret("fileToken").unwrap_or(""),
        ),
        auth.collection.token_duration("fileToken"),
    )
    .map_err(|e| ApiError::internal(format!("Failed to generate file token: {e}")))?;
    Ok(Json(json!({"token": file_token})))
}

fn is_protected_file(collection: &Collection, record: &Record, filename: &str) -> bool {
    let api = record.to_api_json();
    for field in collection.field_list().items() {
        if pb_core::fields::field_type(field) != "file" {
            continue;
        }
        let protected = field
            .get("protected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !protected {
            continue;
        }
        let name = pb_core::fields::field_name(field);
        let Some(val) = api.get(name) else {
            continue;
        };
        let contains = match val {
            Value::String(s) => s == filename,
            Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(filename)),
            _ => false,
        };
        if contains {
            return true;
        }
    }
    false
}

/// `inlineServeContentTypes`: content types served with
/// `Content-Disposition: inline` (unless `?download=true` is used).
const INLINE_CONTENT_TYPES: &[&str] = &[
    "image/png",
    "image/jpg",
    "image/jpeg",
    "image/jxl",
    "image/gif",
    "image/webp",
    "image/x-icon",
    "image/bmp",
    "video/webm",
    "video/mp4",
    "video/3gpp",
    "video/quicktime",
    "video/x-ms-wmv",
    "audio/basic",
    "audio/aiff",
    "audio/mpeg",
    "audio/midi",
    "audio/mp3",
    "audio/wave",
    "audio/wav",
    "audio/x-wav",
    "audio/x-mpeg",
    "audio/x-m4a",
    "audio/aac",
    "application/pdf",
    "application/x-pdf",
];

/// `manualExtensionContentTypes`: extensions that force a specific content
/// type regardless of what the storage layer detected.
fn manual_extension_content_type(name: &str) -> Option<&'static str> {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "svg" => Some("image/svg+xml"),
        "css" => Some("text/css"),
        "js" | "mjs" => Some("text/javascript"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        _ => None,
    }
}

/// Best-effort content type lookup for locally stored files.
fn content_type_for(name: &str) -> &'static str {
    if let Some(manual) = manual_extension_content_type(name) {
        return manual;
    }
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "jxl" => "image/jxl",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "webm" => "video/webm",
        "mp4" => "video/mp4",
        "3gpp" | "3gp" => "video/3gpp",
        "mov" => "video/quicktime",
        "wmv" => "video/x-ms-wmv",
        "basic" => "audio/basic",
        "aiff" => "audio/aiff",
        "mp3" => "audio/mp3",
        "midi" => "audio/midi",
        "m4a" => "audio/x-m4a",
        "aac" => "audio/aac",
        "wav" => "audio/wav",
        "pdf" => "application/pdf",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        // Common text/data files that the oracle's mimetype detector maps
        // consistently from their bytes.
        "txt" | "log" | "md" | "ini" | "toml" | "yaml" | "yml" => "text/plain; charset=utf-8",
        "csv" => "text/csv",
        "json" => "application/json",
        "html" | "htm" => "text/html; charset=utf-8",
        "xml" => "text/xml; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Go's `strconv.ParseBool` (invalid values parse to `false`).
fn go_parse_bool_loose(value: &str) -> bool {
    matches!(value, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

/// Go's `strconv.Quote` for a header value (JSON string escaping is close
/// enough for the file names PocketBase accepts).
fn go_quote(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

/// `PB_THUMBS_MAX_SOURCE_PIXELS`, default `100 << 20`.
fn thumbs_max_source_pixels() -> i64 {
    let max = std::env::var("PB_THUMBS_MAX_SOURCE_PIXELS")
        .ok()
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .unwrap_or(0);
    if max <= 0 {
        100 << 20
    } else {
        max
    }
}

pub async fn file_download(
    State(db): State<Db>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Path((collection_name, record_id, filename)): Path<(String, String, String)>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<axum::response::Response, ApiError> {
    use axum::http::header;
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = Collection::find(&conn, &collection_name)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::not_found("The requested resource wasn't found.")
                .with_raw_data(json!("sql: no rows in result set"))
        })?;
    let record = Record::find_by_id(&conn, &collection, &record_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::not_found("The requested resource wasn't found.")
                .with_raw_data(json!("sql: no rows in result set"))
        })?;

    // Protected file access check (mirrors oracle).
    let protected = is_protected_file(&collection, &record, &filename);
    if protected {
        let settings = pb_core::settings::load(&conn).unwrap_or_default();
        let real_ip = crate::rate_limit::real_ip(&headers, &settings, Some(addr));
        let token = params.get("token").cloned().unwrap_or_default();
        let auth_record = if token.is_empty() {
            None
        } else {
            pb_core::records::Record::find_auth_record_by_token(
                &conn,
                &token,
                &[pb_core::tokens::TYPE_FILE],
            )
            .ok()
            .flatten()
        };
        // superuser IP whitelist
        let auth_record = if let Some(ar) = auth_record {
            if ar.collection.name == pb_core::superusers::COLLECTION_NAME_SUPERUSERS {
                let allowed_ips = settings.superuser_ips.clone();
                if !allowed_ips.is_empty()
                    && !crate::rate_limit::is_ip_in_list(&allowed_ips, &real_ip)
                {
                    None
                } else {
                    Some(ar)
                }
            } else {
                Some(ar)
            }
        } else {
            None
        };

        let auth_ctx = auth_record.map(|ar| crate::auth::AuthContext {
            record: ar.clone(),
            collection: ar.collection.clone(),
        });
        let mut request = RequestInfo::new(auth_ctx, Map::new(), params.clone(), &headers, "GET");
        request.context = "protectedFile".to_string();

        let allowed = if request.is_superuser() {
            true
        } else {
            match collection.view_rule.as_deref() {
                None => false,
                Some("") => true,
                Some(rule) => {
                    let ctx = filter_context(&conn, &collection, true);
                    record_rule_matches(&conn, &collection, rule, &record_id, &request, &ctx)
                        .unwrap_or(false)
                }
            }
        };
        if !allowed {
            drop(conn);
            return Err(ApiError::not_found("The requested resource wasn't found."));
        }
    }
    drop(conn);

    let storage_root = DATA_DIR
        .get()
        .cloned()
        .unwrap_or_else(|| std::path::PathBuf::from("pb_data"))
        .join("storage");
    let file_path = storage_root
        .join(&collection.id)
        .join(&record_id)
        .join(&filename);

    let thumb_size = params.get("thumb").cloned().unwrap_or_default();

    let mut served_path = file_path.clone();
    let mut served_name = filename.clone();

    if !thumb_size.is_empty() {
        // check if image content type
        let is_image = filename.ends_with(".png")
            || filename.ends_with(".jpg")
            || filename.ends_with(".jpeg")
            || filename.ends_with(".gif")
            || filename.ends_with(".webp");
        if is_image {
            let thumb_dir = storage_root
                .join(&collection.id)
                .join(&record_id)
                .join(format!("thumbs_{}", filename));
            let thumb_path = thumb_dir.join(format!("{}_{}", thumb_size, filename));
            if !thumb_path.exists() {
                // Refuse to decode images that exceed the configured pixel limit
                // (default 100 << 20) to reduce the OOM risk.
                let dimensions = image::image_dimensions(&file_path).ok();
                let max_pixels = thumbs_max_source_pixels();
                let exceeds_limit = dimensions
                    .map(|(w, h)| i64::from(w) * i64::from(h) > max_pixels)
                    .unwrap_or(false);
                if !exceeds_limit {
                    let img = image::open(&file_path).ok();
                    if let Some(img) = img {
                        // parse size
                        let size_str = thumb_size.trim_end_matches(['t', 'b', 'f']);
                        let parts: Vec<&str> = size_str.split('x').collect();
                        if parts.len() == 2 {
                            let w: u32 = parts[0].parse().unwrap_or(0);
                            let h: u32 = parts[1].parse().unwrap_or(0);
                            if w > 0 && h > 0 {
                                let thumb = img.thumbnail(w, h);
                                std::fs::create_dir_all(&thumb_dir).ok();
                                let _ = thumb.save(&thumb_path);
                            }
                        }
                    }
                }
            }
            if thumb_path.exists() {
                served_path = thumb_path;
                served_name = format!("{}_{}", thumb_size, filename);
            }
        }
    }

    let data = std::fs::read(&served_path)
        .map_err(|_| ApiError::not_found("The requested resource wasn't found."))?;

    // `filesystem.System.Serve`: inline known-safe types, force attachment for
    // `?download=<truthy>`, and always send a disposition header.
    let force_attachment = params
        .get("download")
        .map(|raw| go_parse_bool_loose(raw))
        .unwrap_or(false);
    let content_type = content_type_for(&served_name);
    let disposition = if !force_attachment && INLINE_CONTENT_TYPES.contains(&content_type) {
        "inline"
    } else {
        "attachment"
    };

    let resp = axum::response::Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, content_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("{disposition}; filename={}", go_quote(&served_name)),
        )
        .header(
            "Content-Security-Policy",
            "default-src 'none'; media-src 'self'; style-src 'unsafe-inline'; sandbox",
        )
        .header(
            header::CACHE_CONTROL,
            "max-age=2592000, stale-while-revalidate=86400",
        )
        .body(axum::body::Body::from(data))
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(resp)
}

pub async fn request_otp(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    let otp_config = collection
        .options
        .get("otp")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !otp_config
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(ApiError::forbidden(
            "The collection is not configured to allow OTP authentication.",
        ));
    }

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let email = form.get("email").and_then(Value::as_str).unwrap_or("");

    let mut errors = Map::new();
    validate_required_string(form.get("email"), &mut errors, "email");
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }

    // find the auth record by email (ignore not found)
    let record = Record::find_by_email(&conn, &collection, email)
        .map_err(|e| ApiError::internal(format!("failed to load record: {e}")))?;

    // enumeration protection: missing record still returns 200 with a dummy id
    let Some(record) = record else {
        return Ok(Json(json!({"otpId": pb_core::ids::default_random_id()})));
    };

    let length = otp_config
        .get("length")
        .and_then(Value::as_i64)
        .unwrap_or(6) as usize;
    let password = pb_core::ids::random_string_with_alphabet(length, "1234567890");

    // hash the password via the _otps collection's password field (cost 10)
    let otps_collection = Collection::find(&conn, "_otps")
        .map_err(|e| ApiError::internal(format!("failed to load otps collection: {e}")))?
        .ok_or_else(|| ApiError::internal("missing _otps collection"))?;

    let hash = pb_core::record_upsert::hash_password(&password, 10);

    // insert OTP row
    conn.execute(
        "INSERT INTO _otps (collectionRef, recordRef, password, sentTo, created, updated)
         VALUES (?1, ?2, ?3, ?4, strftime('%Y-%m-%d %H:%M:%fZ','now'), strftime('%Y-%m-%d %H:%M:%fZ','now'))",
        rusqlite::params![collection.id, record.id(), hash, ""],
    )
    .map_err(|e| ApiError::internal(format!("failed to create otp: {e}")))?;

    let otp_id: String = conn
        .query_row(
            "SELECT id FROM _otps WHERE rowid = last_insert_rowid()",
            [],
            |r| r.get(0),
        )
        .map_err(|e| ApiError::internal(format!("failed to read otp id: {e}")))?;

    // email sending stubbed (fire-and-forget no-op)
    let _ = (otps_collection, email, password);

    Ok(Json(json!({"otpId": otp_id})))
}

/// `POST /api/collections/{collection}/auth-with-otp`
pub async fn auth_with_otp(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    let otp_config = collection
        .options
        .get("otp")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !otp_config
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(ApiError::forbidden(
            "The collection is not configured to allow OTP authentication.",
        ));
    }

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let otp_id = form.get("otpId").and_then(Value::as_str).unwrap_or("");
    let password = form.get("password").and_then(Value::as_str).unwrap_or("");

    let mut errors = Map::new();
    validate_required_string(form.get("otpId"), &mut errors, "otpId");
    if let Some(p) = form.get("password").and_then(Value::as_str) {
        if p.is_empty() {
            errors.insert("password".into(), validation_required());
        } else if p.chars().count() > 71 {
            errors.insert("password".into(), validation_length(1, 71));
        }
    } else {
        errors.insert("password".into(), validation_required());
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }

    let otps_collection = Collection::find(&conn, "_otps")
        .map_err(|e| ApiError::internal(format!("failed to load otps collection: {e}")))?
        .ok_or_else(|| ApiError::internal("missing _otps collection"))?;

    let otp_record = Record::find_by_id(&conn, &otps_collection, otp_id)
        .map_err(|e| ApiError::internal(format!("failed to load otp: {e}")))?
        .ok_or_else(|| ApiError::bad_request("Invalid or expired OTP"))?;

    let otp_collection_ref = otp_record
        .to_api_json()
        .get("collectionRef")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if otp_collection_ref != collection.id {
        return Err(ApiError::bad_request("Invalid or expired OTP"));
    }

    // expiry check
    let duration = otp_config
        .get("duration")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let expired: i64 = conn
        .query_row(
            "SELECT CASE WHEN datetime(created, '+' || ?2 || ' seconds') < datetime('now') THEN 1 ELSE 0 END FROM _otps WHERE id = ?1",
            rusqlite::params![otp_id, duration],
            |r| r.get(0),
        )
        .unwrap_or(1);
    if expired == 1 {
        return Err(ApiError::bad_request("Invalid or expired OTP"));
    }

    let record_id = otp_record
        .to_api_json()
        .get("recordRef")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let record = Record::find_by_id(&conn, &collection, &record_id)
        .map_err(|e| ApiError::internal(format!("failed to load record: {e}")))?
        .ok_or_else(|| ApiError::bad_request("Invalid or expired OTP"))?;

    if !otp_record.validate_password(password) {
        return Err(ApiError::bad_request("Invalid or expired OTP"));
    }

    // delete the OTP
    conn.execute("DELETE FROM _otps WHERE id = ?1", [otp_id])
        .map_err(|e| ApiError::internal(format!("failed to delete otp: {e}")))?;

    // verified state update (only if sentTo matches email); sentTo is "" here so skip

    let mfa_id_req = query
        .get("mfaId")
        .cloned()
        .or_else(|| {
            form.get("mfaId")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    match check_mfa(&conn, &collection, &record, "otp", &mfa_id_req)? {
        Some(mfa_id) => {
            return Err(ApiError::raw(
                StatusCode::UNAUTHORIZED,
                json!({"mfaId": mfa_id}),
            ));
        }
        None => {}
    }

    let token = auth_token(&collection, &record, true)?;
    Ok(Json(json!({
        "record": record.to_api_json(),
        "token": token,
    })))
}

pub async fn request_password_reset(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    let password_auth = collection
        .options
        .get("passwordAuth")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !password_auth
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(ApiError::bad_request(
            "The collection is not configured to allow password authentication.",
        ));
    }

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let email = form.get("email").and_then(Value::as_str).unwrap_or("");

    let mut errors = Map::new();
    validate_required_string(form.get("email"), &mut errors, "email");
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }

    let record = Record::find_by_email(&conn, &collection, email)
        .map_err(|e| ApiError::internal(format!("failed to load record: {e}")))?;

    if record.is_none() {
        return Ok(StatusCode::NO_CONTENT);
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn confirm_password_reset(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let token = form.get("token").and_then(Value::as_str).unwrap_or("");
    let password = form.get("password").and_then(Value::as_str).unwrap_or("");
    let password_confirm = form
        .get("passwordConfirm")
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut errors = Map::new();
    if token.is_empty() {
        errors.insert("token".into(), validation_required());
    }
    if password.is_empty() {
        errors.insert("password".into(), validation_required());
    } else if password.chars().count() > 255 {
        errors.insert("password".into(), validation_length(1, 255));
    }
    if password_confirm.is_empty() {
        errors.insert("passwordConfirm".into(), validation_required());
    } else if password_confirm != password {
        errors.insert(
            "passwordConfirm".into(),
            json!({"code": "validation_values_mismatch", "message": "The values do not match."}),
        );
    }
    let mut token_record: Option<pb_core::records::Record> = None;
    if !token.is_empty() {
        match pb_core::records::Record::find_auth_record_by_token(&conn, token, &["passwordReset"])
        {
            Ok(Some(r)) => {
                if r.collection.id != collection.id {
                    errors.insert(
                        "token".into(),
                        json!({"code": "validation_token_collection_mismatch", "message": "The provided token is for different auth collection."}),
                    );
                } else {
                    token_record = Some(r);
                }
            }
            _ => {
                errors.insert(
                    "token".into(),
                    json!({"code": "validation_invalid_token", "message": "Invalid or expired token."}),
                );
            }
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }

    let record = token_record
        .ok_or_else(|| ApiError::bad_request("Invalid or expired password reset token."))?;
    let hash = pb_core::record_upsert::hash_password(password, 10);

    let mut new_verified = record
        .to_api_json()
        .get("verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !new_verified {
        if let Ok(claims) = pb_core::tokens::parse_unverified(token) {
            if let Some(email_claim) = claims.email {
                let rec_email = record.to_api_json();
                let rec_email = rec_email.get("email").and_then(Value::as_str).unwrap_or("");
                if rec_email == email_claim {
                    new_verified = true;
                }
            }
        }
    }

    conn.execute(
        &format!(
            "UPDATE {} SET password = ?1, verified = ?2 WHERE id = ?3",
            pb_core::records::quote_ident(&collection.name)
        ),
        rusqlite::params![hash, new_verified as i64, record.id()],
    )
    .map_err(|e| ApiError::internal(format!("failed to update password: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn request_verification(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    if collection.name == "_superusers" {
        return Err(ApiError::bad_request(
            "All superusers are verified by default.",
        ));
    }

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let email = form.get("email").and_then(Value::as_str).unwrap_or("");

    let mut errors = Map::new();
    validate_required_string(form.get("email"), &mut errors, "email");
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }

    let record = Record::find_by_email(&conn, &collection, email)
        .map_err(|e| ApiError::internal(format!("failed to load record: {e}")))?;

    if record.is_none() {
        return Ok(StatusCode::NO_CONTENT);
    }

    let record = record.unwrap();
    if record
        .to_api_json()
        .get("verified")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Ok(StatusCode::NO_CONTENT);
    }

    // email sending stubbed (no-op)
    Ok(StatusCode::NO_CONTENT)
}

pub async fn confirm_verification(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    if collection.name == "_superusers" {
        return Err(ApiError::bad_request(
            "All superusers are verified by default.",
        ));
    }

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let token = form.get("token").and_then(Value::as_str).unwrap_or("");

    let mut errors = Map::new();
    if token.is_empty() {
        errors.insert("token".into(), validation_required());
    } else {
        // checkToken logic
        let claims = pb_core::tokens::parse_unverified(token).ok();
        let email_claim = claims
            .as_ref()
            .and_then(|c| c.email.clone())
            .unwrap_or_default();
        if email_claim.is_empty() {
            errors.insert(
                "token".into(),
                json!({"code": "validation_invalid_token_claims", "message": "Missing email token claim."}),
            );
        } else {
            match pb_core::records::Record::find_auth_record_by_token(
                &conn,
                token,
                &["verification"],
            ) {
                Ok(Some(r)) => {
                    if r.collection.id != collection.id {
                        errors.insert(
                            "token".into(),
                            json!({"code": "validation_token_collection_mismatch", "message": "The provided token is for different auth collection."}),
                        );
                    } else {
                        let rec_json = r.to_api_json();
                        let rec_email = rec_json.get("email").and_then(Value::as_str).unwrap_or("");
                        if rec_email != email_claim {
                            errors.insert(
                                "token".into(),
                                json!({"code": "validation_token_email_mismatch", "message": "The record email doesn't match with the requested token claims."}),
                            );
                        }
                    }
                }
                _ => {
                    errors.insert(
                        "token".into(),
                        json!({"code": "validation_invalid_token", "message": "Invalid or expired token."}),
                    );
                }
            }
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }

    let record =
        pb_core::records::Record::find_auth_record_by_token(&conn, token, &["verification"])
            .map_err(|_| ApiError::bad_request("Invalid or expired verification token."))?
            .ok_or_else(|| ApiError::bad_request("Invalid or expired verification token."))?;

    let was_verified = record
        .to_api_json()
        .get("verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if !was_verified {
        let hash = record
            .to_api_json()
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        // set verified=true; password unchanged (unless password auth disabled, then random password)
        let password_auth_enabled = collection
            .options
            .get("passwordAuth")
            .and_then(|o| o.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let new_password = if !password_auth_enabled {
            pb_core::record_upsert::hash_password(&pb_core::ids::random_string(30), 10)
        } else {
            hash
        };
        conn.execute(
            &format!(
                "UPDATE {} SET verified = 1, password = ?1 WHERE id = ?2",
                pb_core::records::quote_ident(&collection.name)
            ),
            rusqlite::params![new_password, record.id()],
        )
        .map_err(|e| ApiError::internal(format!("failed to update record: {e}")))?;
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn request_email_change(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let auth: crate::auth::AuthContext =
        crate::auth::load_auth(&db, &headers).ok_or_else(|| {
            ApiError::unauthorized("The request requires valid record authorization token.")
        })?;

    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    if collection.name == "_superusers" {
        return Err(ApiError::bad_request(
            "All superusers can change their emails directly.",
        ));
    }
    if auth.collection.id != collection.id {
        return Err(ApiError::forbidden(format!(
            "The request requires auth record from {} collection.",
            collection.name
        )));
    }

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let new_email = form.get("newEmail").and_then(Value::as_str).unwrap_or("");

    let mut errors = Map::new();
    validate_required_string(form.get("newEmail"), &mut errors, "newEmail");
    // email validation basic
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }

    // email sending stubbed (no-op)
    let _ = new_email;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn confirm_email_change(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    if collection.name == "_superusers" {
        return Err(ApiError::bad_request(
            "All superusers can change their emails directly.",
        ));
    }

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let token = form.get("token").and_then(Value::as_str).unwrap_or("");
    let password = form.get("password").and_then(Value::as_str).unwrap_or("");

    let mut errors = Map::new();

    // `EmailChangeConfirmForm.parseToken`: payload, signature, collection and
    // email uniqueness are all reported through the `token` field.
    let claims = pb_core::tokens::parse_unverified(token).ok();
    let new_email = claims
        .as_ref()
        .and_then(|c| c.new_email.clone())
        .unwrap_or_default();

    let mut token_error: Option<Value> = None;
    let mut record: Option<pb_core::records::Record> = None;
    if token.is_empty() {
        token_error = Some(validation_required());
    } else if new_email.is_empty() {
        token_error = Some(
            json!({"code": "validation_invalid_token_payload", "message": "Invalid token payload - newEmail must be set."}),
        );
    } else {
        match pb_core::records::Record::find_auth_record_by_token(&conn, token, &["emailChange"]) {
            Ok(Some(rec)) if rec.collection.id == collection.id => {
                let duplicate = Record::find_by_email(&conn, &collection, &new_email)
                    .map_err(|e| ApiError::internal(format!("failed to load record: {e}")))?
                    .is_some();
                if duplicate {
                    token_error = Some(
                        json!({"code": "validation_invalid_token_email", "message": "The new email address is invalid."}),
                    );
                } else {
                    record = Some(rec);
                }
            }
            Ok(Some(_)) => {
                token_error = Some(
                    json!({"code": "validation_token_collection_mismatch", "message": "The provided token is for different auth collection."}),
                );
            }
            _ => {
                token_error = Some(
                    json!({"code": "validation_invalid_token", "message": "Invalid or expired token."}),
                );
            }
        }
    }

    if password.is_empty() {
        errors.insert("password".into(), validation_required());
    } else if !record
        .as_ref()
        .map(|rec| rec.validate_password(password))
        .unwrap_or(false)
    {
        errors.insert(
            "password".into(),
            json!({"code": "validation_invalid_password", "message": "Missing or invalid auth record password."}),
        );
    }
    if let Some(error) = token_error {
        errors.insert("token".into(), error);
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }
    let record = record.ok_or_else(|| ApiError::bad_request("Invalid or expired token."))?;

    // update record
    let hash_check = record
        .to_api_json()
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let _ = hash_check;
    conn.execute(
        &format!(
            "UPDATE {} SET email = ?1, verified = 1 WHERE id = ?2",
            pb_core::records::quote_ident(&collection.name)
        ),
        rusqlite::params![new_email, record.id()],
    )
    .map_err(|e| ApiError::internal(format!("failed to update record: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

struct OAuth2UserInfo {
    id: String,
    email: String,
    name: String,
    username: String,
    avatar_url: String,
    raw: Value,
    expiry: String,
    access_token: String,
    refresh_token: String,
}

fn oauth2_json_string(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        match value.get(*key) {
            Some(Value::String(text)) => return text.clone(),
            Some(Value::Number(number)) => return number.to_string(),
            Some(Value::Bool(flag)) => return flag.to_string(),
            _ => {}
        }
    }
    String::new()
}

fn oauth2_avatar_url(value: &Value) -> String {
    for key in ["avatarURL", "avatar_url", "avatar"] {
        if let Some(text) = value.get(key).and_then(Value::as_str) {
            if !text.is_empty() {
                return text.to_string();
            }
        }
    }
    if let Some(picture) = value.get("picture") {
        if let Some(text) = picture.as_str() {
            return text.to_string();
        }
        if let Some(text) = picture
            .get("data")
            .and_then(|data| data.get("url"))
            .and_then(Value::as_str)
        {
            return text.to_string();
        }
    }
    String::new()
}

fn oauth2_username(provider: &str, raw: &Value, display_name: &str) -> String {
    // v0.44.0 normalizes providers without an explicit username field.
    if matches!(
        provider,
        "apple"
            | "box"
            | "facebook"
            | "google"
            | "lark"
            | "livechat"
            | "microsoft"
            | "monday"
            | "notion"
            | "planningcenter"
            | "spotify"
    ) {
        return pb_core::inflector::slugify(display_name, "");
    }
    oauth2_json_string(
        raw,
        &[
            "username",
            "login",
            "preferred_username",
            "nickname",
            "displayName",
        ],
    )
}

fn oauth2_expiry_string(token: &Value) -> String {
    let seconds = match token.get("expires_in") {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|f| f as i64)),
        Some(Value::String(text)) => text.parse::<i64>().ok(),
        _ => None,
    };
    let Some(seconds) = seconds else {
        return String::new();
    };
    if seconds <= 0 {
        return String::new();
    }
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let now = elapsed.as_secs() as i64;
    let millis = elapsed.subsec_millis();
    let target = now.saturating_add(seconds);
    let days = target.div_euclid(86_400);
    let rem = target.rem_euclid(86_400);
    let (year, month, day) = civil_from_unix_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn civil_from_unix_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

/// `oldCanAssignUsername` (pre v0.23 compatibility checks in the OAuth2 flow).
fn old_can_assign_username(
    conn: &rusqlite::Connection,
    collection: &Collection,
    username: &str,
) -> bool {
    let mapped = collection
        .options
        .get("oauth2")
        .and_then(|config| config.get("mappedFields"))
        .and_then(|mapped| mapped.get("username"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if mapped.is_empty() {
        return false;
    }
    let fields = collection.field_list();
    let Some(field) = fields
        .items()
        .iter()
        .find(|field| pb_core::fields::field_name(field) == mapped)
    else {
        return false;
    };
    if pb_core::fields::field_type(field) == "text"
        && pb_core::record_upsert::validate_plain_text(field, username).is_some()
    {
        return false;
    }

    let indexes = collection.index_list();
    if let Some(index) = pb_core::schema_sync::find_single_column_unique_index(&indexes, mapped) {
        let column = pb_core::inflector::columnify(mapped);
        let nocase = index
            .columns
            .first()
            .map(|col| col.collate.eq_ignore_ascii_case("nocase"))
            .unwrap_or(false);
        let sql = if nocase {
            format!(
                "SELECT (1) FROM {} WHERE {} = ?1 COLLATE NOCASE LIMIT 1",
                pb_core::records::quote_ident(&collection.name),
                pb_core::records::quote_ident(&column)
            )
        } else {
            format!(
                "SELECT (1) FROM {} WHERE {} = ?1 LIMIT 1",
                pb_core::records::quote_ident(&collection.name),
                pb_core::records::quote_ident(&column)
            )
        };
        if conn.query_row(&sql, [username], |_| Ok(())).is_ok() {
            return false;
        }
    }
    true
}

fn insert_oauth2_external_auth(
    conn: &rusqlite::Connection,
    collection_id: &str,
    record_id: &str,
    provider: &str,
    provider_id: &str,
) -> Result<(), ApiError> {
    let id = pb_core::ids::default_random_id();
    let now = pb_core::fields::now_date_time();
    conn.execute(
        "INSERT INTO `_externalAuths` (`id`, `collectionRef`, `recordRef`, `provider`, `providerId`, `created`, `updated`)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        rusqlite::params![id, collection_id, record_id, provider, provider_id, now],
    )
    .map(|_| ())
    .map_err(|_| ApiError::bad_request("Failed to authenticate."))
}

fn auth_token_for_record_model(
    collection: &Collection,
    record: &RecordModel,
    refreshable: bool,
) -> Result<String, ApiError> {
    let secret = collection
        .token_secret("authToken")
        .ok_or_else(|| ApiError::internal("Failed to create auth token."))?;
    let key = tokens::signing_key(&record.token_key(), secret);
    let duration = collection.token_duration("authToken");
    tokens::new_jwt(
        &RecordClaims::auth(record.id(), &collection.id, refreshable),
        &key,
        duration,
    )
    .map_err(|e| ApiError::internal(format!("Failed to create auth token: {e}")))
}

/// The internal `POST /api/collections/{collection}/records` pipeline used by
/// OAuth2 sign-ups (`sendOAuth2RecordCreateRequest`, context `oauth2`).
fn oauth2_create_record(
    conn: &rusqlite::Connection,
    collection: &Collection,
    auth: Option<AuthContext>,
    headers: &HeaderMap,
    payload: Map<String, Value>,
    uri_path: &str,
) -> Result<RecordModel, ApiError> {
    let mut request = RequestInfo::new(auth, payload, HashMap::new(), headers, "POST");
    request.context = "oauth2".to_string();
    let is_superuser = request.is_superuser();
    if !is_superuser && collection.create_rule.is_none() {
        return Err(ApiError::forbidden(
            "Only superusers can perform this action.",
        ));
    }

    let mut record = RecordModel::new(collection);
    if is_superuser {
        record.grant_access(AccessLevel::Superuser);
    }

    let mut data = record_data_from_request(&record, &request, is_superuser);
    let skip_plain_password_validators = if !data.contains_key("password") {
        let password = pb_core::ids::random_string(30);
        data.insert("password".into(), Value::String(password.clone()));
        data.insert("passwordConfirm".into(), Value::String(password));
        true
    } else {
        false
    };
    request.body = data.clone();
    record.load(&data);
    if skip_plain_password_validators {
        record.clear_password_plain();
    }

    if !is_superuser {
        if let Some(rule) = collection.create_rule.as_deref() {
            let ctx = filter_context(conn, collection, true);
            let mut dummy = record.clone_model();
            if dummy.id().is_empty() {
                dummy.set_id(format!("__temp_id__{}", pb_core::ids::random_string(6)));
            }
            dummy.set_verified(false);
            let dummy_data = dummy.to_rule_data();
            if !rule.is_empty()
                && !rule_matches_data(conn, rule, &dummy_data, &request, &ctx)
                    .map_err(|_| ApiError::bad_request("Failed to create record."))?
            {
                return Err(ApiError::bad_request("Failed to create record."));
            }
            if !record.has_manage_access()
                && has_auth_manage_access_data(conn, collection, &dummy_data, &request, &ctx)
            {
                record.grant_access(AccessLevel::Manager);
            }
        }
    }

    if let Some(hook_data) = run_record_hook(
        "onRecordCreateRequest",
        collection,
        Some(&record),
        None,
        &request,
        uri_path,
        None,
        None,
    )? {
        apply_hook_record(&mut record, &hook_data);
    }

    match record.submit(conn) {
        Ok(()) => {}
        Err(SubmitError::Validation(errors)) => {
            let data = errors_to_value(&errors);
            run_error_hook(
                "onRecordAfterCreateError",
                collection,
                &record,
                &request,
                uri_path,
                "Failed to create record.".to_string(),
                data.clone(),
            );
            return Err(
                ApiError::new(StatusCode::BAD_REQUEST, "Failed to create record.", data)
                    .with_raw_data(pb_core::validation::errors_to_log_value(&errors)),
            );
        }
        Err(SubmitError::Raw(_)) => {
            run_error_hook(
                "onRecordAfterCreateError",
                collection,
                &record,
                &request,
                uri_path,
                "Failed to create record.".to_string(),
                json!({}),
            );
            return Err(ApiError::bad_request("Failed to create record."));
        }
    }

    Ok(record)
}

/// `txApp.Save` update half of `oauth2Submit`: persist the record, trigger the
/// after-update record hooks, and broadcast the update.
fn oauth2_save_update(
    conn: &rusqlite::Connection,
    collection: &Collection,
    auth: &Option<AuthContext>,
    headers: &HeaderMap,
    record: &mut RecordModel,
    uri_path: &str,
) -> Result<(), ApiError> {
    let request = oauth2_hook_request(auth, headers);

    match record.submit(conn) {
        Ok(()) => {}
        Err(SubmitError::Validation(errors)) => {
            let data = errors_to_value(&errors);
            run_error_hook(
                "onRecordAfterUpdateError",
                collection,
                record,
                &request,
                uri_path,
                "Failed to authenticate.".to_string(),
                data,
            );
            return Err(ApiError::bad_request("Failed to authenticate."));
        }
        Err(SubmitError::Raw(_)) => {
            run_error_hook(
                "onRecordAfterUpdateError",
                collection,
                record,
                &request,
                uri_path,
                "Failed to authenticate.".to_string(),
                json!({}),
            );
            return Err(ApiError::bad_request("Failed to authenticate."));
        }
    }

    Ok(())
}

enum OAuth2PendingSuccess {
    Create(RecordModel),
    Update(RecordModel),
}

fn oauth2_hook_request(auth: &Option<AuthContext>, headers: &HeaderMap) -> RequestInfo {
    let mut request = RequestInfo::new(auth.clone(), Map::new(), HashMap::new(), headers, "POST");
    request.context = "oauth2".to_string();
    request
}

/// `oauth2Submit`: create or update the auth record and link its external
/// OAuth2 relation. Must run inside a transaction.
#[allow(clippy::too_many_arguments)]
fn oauth2_submit(
    conn: &rusqlite::Connection,
    collection: &Collection,
    auth: &Option<AuthContext>,
    headers: &HeaderMap,
    oauth2_config: &Value,
    provider_name: &str,
    form: &Map<String, Value>,
    user: &OAuth2UserInfo,
    record_model: Option<RecordModel>,
    is_new: bool,
    external_auth_exists: bool,
    pending: &mut Vec<OAuth2PendingSuccess>,
) -> Result<RecordModel, ApiError> {
    let mut external_auth_exists = external_auth_exists;

    let mut record = if let Some(record) = record_model {
        record
    } else {
        // extra check to prevent creating a superuser record via OAuth2 in
        // case the method is used by another action
        if collection.name == pb_core::superusers::COLLECTION_NAME_SUPERUSERS {
            return Err(ApiError::bad_request("Failed to authenticate."));
        }

        let mut payload = match form.get("createData") {
            Some(Value::Object(object)) => object.clone(),
            _ => Map::new(),
        };
        let explicit_email = payload.get("email").and_then(Value::as_str).unwrap_or("");
        if explicit_email.is_empty() {
            payload.insert("email".into(), Value::String(user.email.clone()));
        }

        let mapped = oauth2_config
            .get("mappedFields")
            .cloned()
            .unwrap_or(Value::Null);
        let mapped_str = |key: &str| {
            mapped
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };

        let mapped_id = mapped_str("id");
        if !mapped_id.is_empty() && !payload.contains_key(&mapped_id) {
            payload.insert(mapped_id, Value::String(user.id.clone()));
        }
        let mapped_name = mapped_str("name");
        if !mapped_name.is_empty() && !payload.contains_key(&mapped_name) {
            payload.insert(mapped_name, Value::String(user.name.clone()));
        }
        let mapped_username = mapped_str("username");
        if !mapped_username.is_empty()
            && !payload.contains_key(&mapped_username)
            && old_can_assign_username(conn, collection, &user.username)
        {
            payload.insert(mapped_username, Value::String(user.username.clone()));
        }
        let mapped_avatar = mapped_str("avatarURL");
        if !mapped_avatar.is_empty()
            && !payload.contains_key(&mapped_avatar)
            && !user.avatar_url.is_empty()
        {
            let is_file = collection.field_list().items().iter().any(|field| {
                pb_core::fields::field_name(field) == mapped_avatar
                    && pb_core::fields::field_type(field) == "file"
            });
            if !is_file {
                payload.insert(mapped_avatar, Value::String(user.avatar_url.clone()));
            }
            // File-field avatars require a safe outbound download. The port
            // leaves the field empty instead of fetching the provider URL.
        }

        let uri_path = format!("/api/collections/{}/records", collection.name);
        let created =
            oauth2_create_record(conn, collection, auth.clone(), headers, payload, &uri_path)?;
        pending.push(OAuth2PendingSuccess::Create(created.clone()));
        created
    };

    let uri_path = format!("/api/collections/{}/records", collection.name);

    if is_new {
        if record.email() == user.email && !record.verified() {
            record.grant_access(AccessLevel::Manager);
            record.set_verified(true);
            oauth2_save_update(conn, collection, auth, headers, &mut record, &uri_path)?;
            pending.push(OAuth2PendingSuccess::Update(record.clone()));
        }
    } else {
        let mut need_update = false;
        let is_logged_auth_record = auth
            .as_ref()
            .map(|auth| auth.record.id() == record.id() && auth.collection.id == collection.id)
            .unwrap_or(false);

        // prevent pre-hijacking with password auth
        if !is_logged_auth_record && !record.verified() {
            need_update = true;
            record.set_random_password();
        }
        // prevent pre-hijacking with a different OAuth2 provider
        if !record.verified() {
            conn.execute(
                "DELETE FROM `_externalAuths` WHERE `collectionRef` = ?1 AND `recordRef` = ?2",
                rusqlite::params![collection.id, record.id()],
            )
            .map_err(|_| ApiError::internal("Failed to delete external auths."))?;
            external_auth_exists = false;
        }
        if record.email().is_empty() && !user.email.is_empty() {
            need_update = true;
            record.set_if_field_exists("email", &Value::String(user.email.clone()));
        }
        if !record.verified() && (record.email().is_empty() || record.email() == user.email) {
            need_update = true;
            record.set_verified(true);
        }
        if need_update {
            record.grant_access(AccessLevel::Manager);
            oauth2_save_update(conn, collection, auth, headers, &mut record, &uri_path)?;
            pending.push(OAuth2PendingSuccess::Update(record.clone()));
        }
    }

    if !external_auth_exists {
        insert_oauth2_external_auth(
            conn,
            &collection.id,
            record.id(),
            provider_name,
            &user.id,
        )?;
    }

    Ok(record)
}

fn run_pending_oauth2_errors(
    collection: &Collection,
    pending: &[OAuth2PendingSuccess],
    request: &RequestInfo,
    uri_path: &str,
    data: Value,
) {
    for action in pending {
        let (hook, record) = match action {
            OAuth2PendingSuccess::Create(record) => ("onRecordAfterCreateError", record),
            OAuth2PendingSuccess::Update(record) => ("onRecordAfterUpdateError", record),
        };
        run_error_hook(
            hook,
            collection,
            record,
            request,
            uri_path,
            "Failed to authenticate.".to_string(),
            data.clone(),
        );
    }
}

pub async fn auth_with_oauth2(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let auth = crate::auth::load_auth(&db, &headers);

    let (collection, oauth2_config, provider_config, form) = {
        let conn = db
            .lock()
            .map_err(|_| ApiError::internal("database lock poisoned"))?;
        let collection = find_auth_collection(&conn, &id_or_name)?;
        let oauth2_config = collection
            .options
            .get("oauth2")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !oauth2_config
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(ApiError::forbidden(
                "The collection is not configured to allow OAuth2 authentication.",
            ));
        }

        require_json(&headers)?;
        let form = parse_json_body(&body)?;
        let provider_name = form.get("provider").and_then(Value::as_str).unwrap_or("");
        let code = form.get("code").and_then(Value::as_str).unwrap_or("");
        let providers = oauth2_config
            .get("providers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut errors = Map::new();
        if provider_name.is_empty() {
            errors.insert("provider".into(), validation_required());
        } else if provider_name.chars().count() > 100 {
            errors.insert(
                "provider".into(),
                json!({
                    "code": "validation_length_too_long",
                    "message": "the length must be no more than 100.",
                    "params": {"min": 0, "max": 100}
                }),
            );
        } else if !providers
            .iter()
            .any(|p| p.get("name").and_then(Value::as_str) == Some(provider_name))
        {
            errors.insert(
                "provider".into(),
                json!({
                    "code": "validation_invalid_provider",
                    "message": format!("Provider with name {} is missing or is not enabled.", provider_name),
                    "params": {"name": provider_name}
                }),
            );
        }
        if code.is_empty() {
            errors.insert("code".into(), validation_required());
        }
        if !errors.is_empty() {
            return Err(ApiError::validation(Value::Object(errors)));
        }

        let provider_config = providers
            .iter()
            .find(|p| p.get("name").and_then(Value::as_str) == Some(provider_name))
            .cloned()
            .ok_or_else(|| ApiError::internal("Missing or invalid provider config."))?;
        (collection, oauth2_config, provider_config, form)
    };

    let provider_name = form
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let code = form
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let code_verifier = form
        .get("codeVerifier")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let redirect_url = form
        .get("redirectURL")
        .or_else(|| form.get("redirectUrl"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let client_id = provider_config
        .get("clientId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let client_secret = provider_config
        .get("clientSecret")
        .and_then(Value::as_str)
        .unwrap_or("");
    let token_url = provider_config
        .get("tokenURL")
        .and_then(Value::as_str)
        .unwrap_or("");
    let user_info_url = provider_config
        .get("userInfoURL")
        .and_then(Value::as_str)
        .unwrap_or("");

    let body_str = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}",
        urlencoding::encode(&code),
        urlencoding::encode(&redirect_url),
        urlencoding::encode(client_id),
        urlencoding::encode(client_secret)
    );
    let body_str = if !code_verifier.is_empty() {
        format!(
            "{}&code_verifier={}",
            body_str,
            urlencoding::encode(&code_verifier)
        )
    } else {
        body_str
    };

    let mut resp = ureq::post(token_url)
        .header("Accept", "application/json")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(&body_str)
        .map_err(|_| ApiError::bad_request("Failed to fetch OAuth2 token."))?;
    let token_text = resp
        .body_mut()
        .read_to_string()
        .map_err(|_| ApiError::bad_request("Failed to fetch OAuth2 token."))?;
    let token_json: Value = serde_json::from_str(&token_text)
        .map_err(|_| ApiError::bad_request("Failed to fetch OAuth2 token."))?;
    let access_token = token_json
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if access_token.is_empty() {
        return Err(ApiError::bad_request("Failed to fetch OAuth2 token."));
    }

    let mut user_resp = ureq::get(user_info_url)
        .header("Authorization", &format!("Bearer {}", access_token))
        .call()
        .map_err(|_| ApiError::bad_request("Failed to fetch OAuth2 user."))?;
    let user_text = user_resp
        .body_mut()
        .read_to_string()
        .map_err(|_| ApiError::bad_request("Failed to fetch OAuth2 user."))?;
    let user_json: Value = serde_json::from_str(&user_text)
        .map_err(|_| ApiError::bad_request("Failed to fetch OAuth2 user."))?;

    let provider_user_id = match user_json.get("id").or_else(|| user_json.get("sub")) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    };
    let email = user_json
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut name = oauth2_json_string(&user_json, &["name", "login"]);
    let username = oauth2_username(&provider_name, &user_json, &name);
    let avatar_url = oauth2_avatar_url(&user_json);

    // Apple only returns the user's name in the first redirect response. The
    // redirect handler stores it under the auth code; consume it here.
    if provider_name == "apple" && name.is_empty() {
        let name_key = format!("@redirect_name_{code}");
        if let Some(stored) = crate::oauth2_redirect::store_get(&name_key) {
            crate::oauth2_redirect::store_remove(&name_key);
            name = stored;
        } else {
            tracing::debug!("missing or already removed Apple user's name");
        }
    }

    let user = OAuth2UserInfo {
        id: provider_user_id,
        email,
        name,
        username,
        avatar_url,
        raw: user_json,
        expiry: oauth2_expiry_string(&token_json),
        access_token,
        refresh_token: token_json
            .get("refresh_token")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    };

    let mut conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;

    let external_record_ref = match conn.query_row(
        "SELECT recordRef FROM `_externalAuths` WHERE collectionRef = ?1 AND provider = ?2 AND providerId = ?3 LIMIT 1",
        rusqlite::params![collection.id, provider_name, user.id],
        |row| row.get::<_, String>(0),
    ) {
        Ok(record_ref) => Some(record_ref),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(_) => return Err(ApiError::internal("Failed OAuth2 relation check.")),
    };

    let external_auth_exists = external_record_ref.is_some();
    let mut record_model: Option<RecordModel> = None;
    if let Some(record_ref) = &external_record_ref {
        record_model = RecordModel::find_by_id(&conn, &collection, record_ref)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        if record_model.is_none() {
            return Err(ApiError::not_found(NOT_FOUND_MESSAGE)
                .with_raw_data(json!("sql: no rows in result set")));
        }
    } else if let Some(fallback) = auth
        .as_ref()
        .filter(|auth| auth.collection.id == collection.id)
    {
        record_model = RecordModel::find_by_id(&conn, &collection, fallback.record.id())
            .map_err(|e| ApiError::internal(e.to_string()))?;
    } else if !user.email.is_empty() {
        let found = Record::find_by_email(&conn, &collection, &user.email)
            .map_err(|_| ApiError::internal("Failed OAuth2 auth record check."))?;
        if let Some(found) = found {
            record_model = RecordModel::find_by_id(&conn, &collection, found.id())
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
    }

    let is_new = record_model.is_none();

    let tx = conn
        .transaction()
        .map_err(|_| ApiError::internal("Failed to start OAuth2 transaction."))?;
    let mut pending = Vec::new();
    let submit_result = oauth2_submit(
        &tx,
        &collection,
        &auth,
        &headers,
        &oauth2_config,
        &provider_name,
        &form,
        &user,
        record_model,
        is_new,
        external_auth_exists,
        &mut pending,
    );
    let uri_path = format!("/api/collections/{}/records", collection.name);
    let request = oauth2_hook_request(&auth, &headers);
    let mut record = match submit_result {
        Ok(record) => match tx.commit() {
            Ok(()) => record,
            Err(_) => {
                // A failed commit is reported as a transaction error to any
                // pending after-create/update callbacks.
                run_pending_oauth2_errors(
                    &collection,
                    &pending,
                    &request,
                    &uri_path,
                    json!({}),
                );
                return Err(ApiError::internal("Failed to commit OAuth2 transaction."));
            }
        },
        Err(err) => {
            let _ = tx.rollback();
            run_pending_oauth2_errors(
                &collection,
                &pending,
                &request,
                &uri_path,
                err.data.clone(),
            );
            return Err(err);
        }
    };

    // Like `RunInTransaction`'s `OnComplete` callbacks, successful after
    // hooks and realtime broadcasts run only after the transaction committed.
    for action in pending {
        match action {
            OAuth2PendingSuccess::Create(_) => {
                if let Some(data) = run_record_hook(
                    "onRecordAfterCreateSuccess",
                    &collection,
                    Some(&record),
                    None,
                    &request,
                    &uri_path,
                    None,
                    Some("Failed to authenticate."),
                )? {
                    apply_hook_record(&mut record, &data);
                }
                broadcast_record(&conn, &collection, &record, "create");
            }
            OAuth2PendingSuccess::Update(_) => {
                if let Some(data) = run_record_hook(
                    "onRecordAfterUpdateSuccess",
                    &collection,
                    Some(&record),
                    None,
                    &request,
                    &uri_path,
                    None,
                    Some("Failed to authenticate."),
                )? {
                    apply_hook_record(&mut record, &data);
                }
                broadcast_record(&conn, &collection, &record, "update");
            }
        }
    }

    let mut meta = Map::new();
    meta.insert("expiry".into(), Value::String(user.expiry.clone()));
    meta.insert("rawUser".into(), user.raw.clone());
    meta.insert("id".into(), Value::String(user.id.clone()));
    meta.insert("name".into(), Value::String(user.name.clone()));
    meta.insert("username".into(), Value::String(user.username.clone()));
    meta.insert("avatarURL".into(), Value::String(user.avatar_url.clone()));
    meta.insert(
        "accessToken".into(),
        Value::String(user.access_token.clone()),
    );
    meta.insert(
        "refreshToken".into(),
        Value::String(user.refresh_token.clone()),
    );
    meta.insert("email".into(), Value::String(user.email.clone()));
    meta.insert("avatarUrl".into(), Value::String(user.avatar_url.clone()));
    meta.insert("isNew".into(), Value::Bool(is_new));

    let token = auth_token_for_record_model(&collection, &record, true)?;
    let mut visibility = Visibility::default();
    visibility.ignore_email_visibility = true;
    if collection.name == pb_core::superusers::COLLECTION_NAME_SUPERUSERS {
        for field in collection.field_list().items() {
            visibility.unhide(pb_core::fields::field_name(field));
        }
    }
    Ok(Json(json!({
        "record": record.to_api_json_with(&visibility),
        "token": token,
        "meta": meta,
    })))
}

pub async fn with_password(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_auth_collection(&conn, &id_or_name)?;

    let password_auth = collection
        .options
        .get("passwordAuth")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !password_auth
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(ApiError::forbidden(
            "The collection is not configured to allow password authentication.",
        ));
    }

    require_json(&headers)?;
    let form = parse_json_body(&body)?;

    let identity = form.get("identity").and_then(Value::as_str).unwrap_or("");
    let password = form.get("password").and_then(Value::as_str).unwrap_or("");
    let identity_field = form.get("identityField").and_then(Value::as_str);
    let mfa_id_req = query
        .get("mfaId")
        .cloned()
        .or_else(|| {
            form.get("mfaId")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();

    let mut errors = Map::new();
    validate_required_string(form.get("identity"), &mut errors, "identity");
    validate_required_string(form.get("password"), &mut errors, "password");
    if let Some(field) = identity_field {
        let allowed: Vec<&str> = password_auth
            .get("identityFields")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if field.is_empty() || field.chars().count() > 255 {
            errors.insert("identityField".into(), validation_length(1, 255));
        } else if !allowed.contains(&field) {
            errors.insert(
                "identityField".into(),
                json!({"code": "validation_in", "message": "Must be one of the following: email."}),
            );
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(Value::Object(errors)));
    }

    // `findRecordByIdentityField` over the collection's identity fields, with
    // email lookup prioritized (as the oracle does).
    let mut identity_fields: Vec<String> = password_auth
        .get("identityFields")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    identity_fields.sort_by_key(|f| if f == "email" { 0 } else { 1 });

    let mut found: Option<Record> = None;
    for field in &identity_fields {
        let candidate = match field.as_str() {
            "email" => Record::find_by_email(&conn, &collection, identity),
            other => find_by_column(&conn, &collection, other, identity),
        }
        .map_err(|e| ApiError::internal(format!("failed to load record: {e}")))?;
        if candidate.is_some() {
            found = candidate;
            break;
        }
    }

    let Some(record) = found else {
        return Err(ApiError::bad_request("Failed to authenticate."));
    };
    if !record.validate_password(password) {
        return Err(ApiError::bad_request("Failed to authenticate."));
    }

    // `authRule`: "" allows everyone, null denies authentication entirely.
    match collection.options.get("authRule") {
        Some(Value::String(_)) | None => {}
        _ => {
            return Err(ApiError::forbidden(
                "The request doesn't satisfy the collection requirements to authenticate.",
            ))
        }
    }

    // MFA check
    match check_mfa(&conn, &collection, &record, "password", &mfa_id_req)? {
        Some(mfa_id) => {
            return Err(ApiError::raw(
                StatusCode::UNAUTHORIZED,
                json!({"mfaId": mfa_id}),
            ));
        }
        None => {}
    }
    // MFA requires 401 status; adjust by returning unauthorized with body
    let _ = ();

    let token = auth_token(&collection, &record, true)?;
    Ok(Json(json!({
        "record": record.to_api_json(),
        "token": token,
    })))
}

/// `POST /api/collections/{collection}/impersonate/{id}`
///
/// Superuser-only. Generates a non-refreshable static auth token for the target
/// record, with an optional custom duration in seconds.
pub async fn impersonate(
    State(db): State<Db>,
    headers: HeaderMap,
    Path((id_or_name, record_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let auth = load_auth(&db, &headers).ok_or_else(|| {
        ApiError::unauthorized("The request requires valid record authorization token.")
    })?;
    if !auth.is_superuser() {
        return Err(ApiError::forbidden(
            "The authorized record is not allowed to perform this action.",
        ));
    }

    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = match Collection::find(&conn, &id_or_name)
        .map_err(|e| ApiError::internal(format!("failed to load collection: {e}")))?
    {
        Some(collection) if collection.is_auth() => collection,
        _ => {
            return Err(ApiError::not_found(
                "Missing or invalid auth collection context.",
            ))
        }
    };
    let record = Record::find_by_id(&conn, &collection, &record_id)
        .map_err(|e| ApiError::internal(format!("failed to load record: {e}")))?
        .ok_or_else(|| {
            ApiError::not_found("The requested resource wasn't found.")
                .with_raw_data(json!("sql: no rows in result set"))
        })?;

    require_json(&headers)?;
    let form = parse_json_body(&body)?;
    let duration = match form.get("duration") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n.as_i64().ok_or_else(ApiError::body_load)?,
        Some(_) => return Err(ApiError::body_load()),
    };
    if duration < 0 {
        return Err(ApiError::validation(json!({
            "duration": {
                "code": "validation_min_greater_equal_than_required",
                "message": "must be no less than 0",
                "params": {"threshold": 0}
            }
        })));
    }

    let secret = collection
        .token_secret("authToken")
        .ok_or_else(|| ApiError::internal("Failed to create auth token."))?;
    let key = tokens::signing_key(record.token_key(), secret);
    let token_duration = if duration > 0 {
        duration
    } else {
        collection.token_duration("authToken")
    };
    let token = tokens::new_jwt(
        &RecordClaims::auth(record.id(), &collection.id, false),
        &key,
        token_duration,
    )
    .map_err(|e| ApiError::internal(format!("Failed to create auth token: {e}")))?;

    Ok(Json(json!({
        "record": record.to_api_json(),
        "token": token,
    })))
}

/// `POST /api/collections/{collection}/auth-refresh`
pub async fn refresh(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    // Resolve the auth record first: `load_auth` takes the DB lock itself.
    let auth: AuthContext = load_auth(&db, &headers).ok_or_else(|| {
        ApiError::unauthorized("The request requires valid record authorization token.")
    })?;

    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;

    let path_collection = Collection::find(&conn, &id_or_name)
        .map_err(|e| ApiError::internal(format!("failed to load collection: {e}")))?;
    match &path_collection {
        Some(c) if c.id == auth.collection.id => {}
        _ => {
            return Err(ApiError::forbidden(format!(
                "The request requires auth record from {} collection.",
                auth.collection.name
            )))
        }
    }

    // Only tokens that explicitly allow refresh are renewed; the rest are
    // returned unchanged (e.g. impersonate tokens).
    let token = match tokens::parse_unverified(
        &crate::auth::token_from_headers(&headers).unwrap_or_default(),
    ) {
        Ok(claims) if claims.refreshable.unwrap_or(false) => {
            auth_token(&auth.collection, &auth.record, true)?
        }
        _ => crate::auth::token_from_headers(&headers).unwrap_or_default(),
    };

    Ok(Json(json!({
        "record": auth.record.to_api_json(),
        "token": token,
    })))
}

fn auth_token(
    collection: &Collection,
    record: &Record,
    refreshable: bool,
) -> Result<String, ApiError> {
    let secret = collection
        .token_secret("authToken")
        .ok_or_else(|| ApiError::internal("Failed to create auth token."))?;
    let key = tokens::signing_key(record.token_key(), secret);
    let duration = collection.token_duration("authToken");
    tokens::new_jwt(
        &RecordClaims::auth(record.id(), &collection.id, refreshable),
        &key,
        duration,
    )
    .map_err(|e| ApiError::internal(format!("Failed to create auth token: {e}")))
}

fn find_by_column(
    conn: &rusqlite::Connection,
    collection: &Collection,
    column: &str,
    value: &str,
) -> anyhow::Result<Option<Record>> {
    let sql = format!(
        "SELECT * FROM {} WHERE {} = ?1 LIMIT 1",
        pb_core::records::quote_ident(&collection.name),
        pb_core::records::quote_ident(column)
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([value])?;
    match rows.next()? {
        Some(row) => Ok(Some(Record::from_row(collection, row)?)),
        None => Ok(None),
    }
}

/// Used by the router to keep `HeaderValue` in scope for future auth schemes.
#[allow(dead_code)]
fn bearer(value: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!("Bearer {value}")).ok()
}

// ---------------------------------------------------------------------------
// Records CRUD
// ---------------------------------------------------------------------------

use std::collections::HashMap;

use axum::extract::Query;
use pb_core::record_upsert::{AccessLevel, RecordModel, SubmitError, Visibility};
use pb_core::validation::errors_to_value;

const NOT_FOUND_MESSAGE: &str = "The requested resource wasn't found.";
const GENERIC_BAD_REQUEST: &str = "Something went wrong while processing your request.";

/// The per-request data that API rules and `@request.*` filters resolve
/// against (`core.RequestInfo`).
#[derive(Clone, Debug)]
struct RequestInfo {
    auth: Option<AuthContext>,
    body: Map<String, Value>,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    method: String,
    context: String,
}

impl RequestInfo {
    fn new(
        auth: Option<AuthContext>,
        body: Map<String, Value>,
        query: HashMap<String, String>,
        headers: &HeaderMap,
        method: &str,
    ) -> Self {
        let mut normalized_headers = HashMap::new();
        for (key, value) in headers {
            if let Ok(text) = value.to_str() {
                normalized_headers
                    .entry(go_snakecase(key.as_str()))
                    .or_insert_with(|| text.to_string());
            }
        }
        Self {
            auth,
            body,
            query,
            headers: normalized_headers,
            method: method.to_string(),
            context: "default".to_string(),
        }
    }

    fn is_superuser(&self) -> bool {
        self.auth
            .as_ref()
            .map(|a| a.is_superuser())
            .unwrap_or(false)
    }

    fn auth_record(&self) -> Option<&Record> {
        self.auth.as_ref().map(|a| &a.record)
    }

    fn search_data(&self) -> search::RequestData {
        search::RequestData {
            body: self.body.clone(),
            query: self.query.clone(),
            headers: self.headers.clone(),
            method: self.method.clone(),
            context: self.context.clone(),
        }
    }
}

/// Build the `e.requestInfo()` payload for JS hooks.
fn hook_request_json(request: &RequestInfo, path: &str) -> Value {
    let auth = request
        .auth
        .as_ref()
        .map(|auth| Value::Object(auth.record.data.clone().into_iter().collect()));
    json!({
        "method": request.method,
        "path": path,
        "body": request.body,
        "query": request.query,
        "headers": request.headers,
        "context": request.context,
        "auth": auth,
    })
}

/// `router.ApiError` message/data normalization for errors thrown by hooks.
///
/// `NewApiError` runs `safeErrorsData`, which only keeps per-field
/// `{code,message}` items for Go validation errors; plain JS values become the
/// generic invalid-value item.
fn hook_api_error(err: pb_js::HookError) -> ApiError {
    // Plain JS errors are not `*router.ApiError`: `ToApiError` wraps them into
    // a generic 400. ApiError constructors keep their own status/message.
    if !err.api {
        return ApiError::bad_request("Something went wrong while processing your request.");
    }
    let status = if err.status == 0 {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    };
    let data = match err.data {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, _)| {
                    (
                        key,
                        json!({"code": "validation_invalid_value", "message": "Invalid value."}),
                    )
                })
                .collect(),
        ),
        _ => json!({}),
    };
    ApiError::new(status, err.message, data)
}

/// Dispatch one record hook. Returns the record data exported by the hook
/// (mutations included), or `None` when no engine is installed.
#[allow(clippy::too_many_arguments)]
fn run_record_hook(
    hook: &str,
    collection: &Collection,
    record: Option<&RecordModel>,
    records: Option<Value>,
    request: &RequestInfo,
    path: &str,
    error: Option<Value>,
    after_fallback: Option<&str>,
) -> Result<Option<Map<String, Value>>, ApiError> {
    let Some(engine) = crate::hook_engine() else {
        return Ok(None);
    };
    let event = pb_js::HookEvent {
        collection: Some(json!({
            "id": collection.id,
            "name": collection.name,
            "type": collection.kind,
        })),
        record: record.map(|record| Value::Object(record.to_rule_data())),
        records,
        request: Some(hook_request_json(request, path)),
        error,
    };
    let tags = vec![collection.name.clone(), collection.id.clone()];
    let outcome = match engine.call(hook, &tags, event) {
        Ok(outcome) => outcome,
        Err(err) => {
            // After-success hooks run inside the oracle's form submit, so a
            // plain error is wrapped with the operation-specific message.
            if let Some(message) = after_fallback {
                if !err.api {
                    return Err(ApiError::bad_request(message));
                }
            }
            return Err(hook_api_error(err));
        }
    };
    Ok(outcome.record.and_then(|value| match value {
        Value::Object(map) => Some(map),
        _ => None,
    }))
}

/// Apply the fields a hook changed. Unchanged fields are skipped so that a
/// hook that only reads the record cannot wipe password/hidden values.
fn apply_hook_record(record: &mut RecordModel, data: &Map<String, Value>) {
    let before = record.to_rule_data();
    for (key, value) in data {
        if key == "id" {
            if let Some(id) = value.as_str() {
                if id != record.id() {
                    record.set_id(id);
                }
            }
            continue;
        }
        if before.get(key) == Some(value) {
            continue;
        }
        record.set_if_field_exists(key, value);
    }
}

/// Error hooks cannot change the response; failures are only logged.
fn run_error_hook(
    hook: &str,
    collection: &Collection,
    record: &RecordModel,
    request: &RequestInfo,
    path: &str,
    message: String,
    data: Value,
) {
    let error = json!({"message": message, "data": data});
    if let Err(err) = run_record_hook(
        hook,
        collection,
        Some(record),
        None,
        request,
        path,
        Some(error),
        None,
    ) {
        tracing::error!(hook, message = %err.message, "after-error hook failed");
    }
}

/// `inflector.Snakecase` (used to normalize `@request.headers.*` keys).
fn go_snakecase(input: &str) -> String {
    fn flush(word: &mut String, out: &mut String) {
        if word.is_empty() {
            return;
        }
        if !out.is_empty() {
            out.push('_');
        }
        let chars: Vec<char> = word.chars().collect();
        for (i, ch) in chars.iter().enumerate() {
            if ch.is_uppercase() && i > 0 && !chars[i - 1].is_uppercase() {
                out.push('_');
            }
            out.push(*ch);
        }
        word.clear();
    }

    let mut out = String::new();
    let mut word = String::new();
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            word.push(ch);
        } else {
            flush(&mut word, &mut out);
        }
    }
    flush(&mut word, &mut out);
    out.to_lowercase()
}

/// Everything the filter SQL builder needs: allowed field names, relation
/// targets of the base collection, and metadata for `@collection.*` references.
#[derive(Clone)]
struct FilterContext {
    table: String,
    allowed: Vec<String>,
    relations: HashMap<String, search::RelationInfo>,
    collections: HashMap<String, search::CollectionInfo>,
    base_types: HashMap<String, String>,
    types: search::RequestFieldTypes,
}

// removed

/// Per-database cache of built filter contexts.
///
/// Building one walks every collection in the database, so it must happen once
/// per collection version instead of once per request (and, previously, once
/// per record per expanded relation) like the Go oracle's cached collections.
struct FilterCache {
    generation: u64,
    entries: std::collections::HashMap<(String, String, bool), std::sync::Arc<FilterContext>>,
}

static FILTER_CACHE: std::sync::LazyLock<std::sync::Mutex<FilterCache>> =
    std::sync::LazyLock::new(|| {
        std::sync::Mutex::new(FilterCache {
            generation: u64::MAX,
            entries: std::collections::HashMap::new(),
        })
    });

fn filter_context(
    conn: &rusqlite::Connection,
    collection: &Collection,
    include_hidden: bool,
) -> std::sync::Arc<FilterContext> {
    // In-memory databases have no stable identity, so they are never cached.
    let Some(db_key) = pb_core::db::cache_identity(conn).map(str::to_string) else {
        return std::sync::Arc::new(build_filter_context(conn, collection, include_hidden));
    };

    let generation = pb_core::collections::cache_generation();
    let key = (db_key, collection.id.clone(), include_hidden);

    if let Ok(mut cache) = FILTER_CACHE.lock() {
        if cache.generation != generation {
            cache.entries.clear();
            cache.generation = generation;
        }
        if let Some(ctx) = cache.entries.get(&key) {
            return ctx.clone();
        }
    }

    let ctx = std::sync::Arc::new(build_filter_context(conn, collection, include_hidden));

    if let Ok(mut cache) = FILTER_CACHE.lock() {
        // Only store when the collection registry did not change mid-build.
        if cache.generation != generation {
            cache.entries.clear();
            cache.generation = generation;
        } else {
            cache.entries.insert(key, ctx.clone());
        }
    }

    ctx
}

fn build_filter_context(
    conn: &rusqlite::Connection,
    collection: &Collection,
    include_hidden: bool,
) -> FilterContext {
    let fields = collection.field_list();
    let allowed: Vec<String> = fields
        .items()
        .iter()
        .filter(|f| include_hidden || !pb_core::fields::field_bool(f, "hidden"))
        .map(|f| pb_core::fields::field_name(f).to_string())
        .chain(std::iter::once("id".to_string()))
        .collect();

    let numbers: std::collections::HashSet<String> = fields
        .items()
        .iter()
        .filter(|f| pb_core::fields::field_type(f) == "number")
        .map(|f| pb_core::fields::field_name(f).to_string())
        .collect();

    // `@collection.<name>.*` references can appear in API rules or in a
    // request filter even when the base collection has no relation field
    // (e.g. `listRule: "@collection.teams.members ?= @request.auth.id"`), so
    // the referenced-collection metadata is always needed. `load_all` is
    // cached per connection, which keeps the common case cheap.
    let all = Collection::load_all_shared(conn).unwrap_or_default();
    let by_id: HashMap<&str, &std::sync::Arc<Collection>> =
        all.iter().map(|c| (c.id.as_str(), c)).collect();

    let relations_for = |c: &Collection| {
        let mut relations: HashMap<String, search::RelationInfo> = HashMap::new();
        for f in c.field_list().items() {
            if pb_core::fields::field_type(f) == "relation" {
                let coll_id = pb_core::fields::field_str(f, "collectionId");
                if let Some(target) = by_id.get(coll_id) {
                    relations.insert(
                        pb_core::fields::field_name(f).to_string(),
                        search::RelationInfo {
                            table: target.name.clone(),
                            multiple: pb_core::fields::is_multiple(f),
                        },
                    );
                }
            }
        }
        relations
    };

    let mut collections: HashMap<String, search::CollectionInfo> = HashMap::new();
    for c in all.iter() {
        let mut field_types: HashMap<String, String> = HashMap::new();
        let mut hidden = std::collections::HashSet::new();
        for f in c.field_list().items() {
            let name = pb_core::fields::field_name(f).to_string();
            field_types.insert(name.clone(), pb_core::fields::field_type(f).to_string());
            if pb_core::fields::field_bool(f, "hidden") {
                hidden.insert(name);
            }
        }
        field_types.insert("id".to_string(), "text".to_string());
        let info = search::CollectionInfo {
            table: c.name.clone(),
            fields: c
                .field_list()
                .items()
                .iter()
                .map(|f| pb_core::fields::field_name(f).to_string())
                .chain(std::iter::once("id".to_string()))
                .collect(),
            field_types,
            hidden,
            relations: relations_for(c),
        };
        collections.insert(c.name.clone(), info.clone());
        collections.insert(c.id.clone(), info);
    }

    let mut base_types: HashMap<String, String> = fields
        .items()
        .iter()
        .map(|f| {
            (
                pb_core::fields::field_name(f).to_string(),
                pb_core::fields::field_type(f).to_string(),
            )
        })
        .collect();
    base_types.insert("id".to_string(), "text".to_string());

    FilterContext {
        table: collection.name.clone(),
        allowed,
        relations: relations_for(collection),
        collections,
        base_types,
        types: search::RequestFieldTypes { numbers },
    }
}

/// Parse + build a filter expression (list filters and API rules).
fn build_filter_sql_raw(
    ctx: &FilterContext,
    filter: &str,
    request: &RequestInfo,
) -> Result<search::SqlFilter, search::ParseError> {
    let expr = search::parse_limited(filter)?;
    let expr = search::resolve_request_fields(&expr, &request.search_data(), &ctx.types)?;
    search::build_sql_full_with_types(
        &expr,
        &ctx.allowed,
        request.auth_record(),
        &ctx.relations,
        &ctx.collections,
        &ctx.base_types,
        &ctx.table,
    )
}

/// `search.ParseSortFromString` / `SortField.BuildExpr`: an unresolved sort
/// field reports the whole token literal.
fn invalid_sort_field(field: &str) -> ApiError {
    generic_bad_request_raw(format!(
        "invalid sort field {}",
        pb_core::fields::go_quote(field)
    ))
}

fn generic_bad_request() -> ApiError {
    ApiError::bad_request(GENERIC_BAD_REQUEST)
}

/// A generic 400 carrying the oracle's internal error string as log details.
fn generic_bad_request_raw(raw: impl Into<String>) -> ApiError {
    generic_bad_request().with_raw_data(json!(raw.into()))
}

/// Go's `strconv.Atoi` error string.
pub(crate) fn go_atoi(raw: &str) -> Result<i64, String> {
    raw.parse::<i64>().map_err(|err| {
        let reason = match err.kind() {
            std::num::IntErrorKind::PosOverflow | std::num::IntErrorKind::NegOverflow => {
                "value out of range"
            }
            _ => "invalid syntax",
        };
        format!(
            "strconv.Atoi: parsing {}: {reason}",
            pb_core::fields::go_quote(raw)
        )
    })
}

/// Go's `strconv.ParseBool` error string.
pub(crate) fn go_parse_bool_error(raw: &str) -> String {
    format!(
        "strconv.ParseBool: parsing {}: invalid syntax",
        pb_core::fields::go_quote(raw)
    )
}

/// `findCollection`: 404 when the collection is missing.
fn find_collection(
    conn: &rusqlite::Connection,
    id_or_name: &str,
) -> Result<std::sync::Arc<Collection>, ApiError> {
    Collection::find_shared(conn, id_or_name)
        .map_err(|e| ApiError::internal(format!("failed to load collection: {e}")))?
        .ok_or_else(|| {
            ApiError::not_found("Missing collection context.")
                .with_raw_data(json!("sql: no rows in result set"))
        })
}

/// `e.BindBody` for the JSON content type.
fn bind_body(headers: &HeaderMap, body: &Bytes) -> Result<Map<String, Value>, ApiError> {
    if body.is_empty() {
        return Ok(Map::new());
    }
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if content_type.starts_with("application/json") {
        match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(map)) => Ok(map),
            // `json.Unmarshal` into a nil map accepts `null`.
            Ok(Value::Null) => Ok(Map::new()),
            _ => Err(generic_bad_request()),
        }
    } else {
        Err(ApiError::bad_request("Unsupported Content-Type."))
    }
}

struct UploadedFile {
    original_name: String,
    data: Vec<u8>,
}

fn is_multipart(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.starts_with("multipart/form-data"))
        .unwrap_or(false)
}

fn parse_multipart(
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<
    (
        Map<String, Value>,
        std::collections::HashMap<String, Vec<UploadedFile>>,
    ),
    ApiError,
> {
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .map(|s| s.trim().trim_matches('"').to_string())
        .ok_or_else(|| ApiError::bad_request("Unsupported Content-Type."))?;

    let delim = format!("--{}", boundary);
    let delim_bytes = delim.as_bytes();
    let mut fields: Map<String, Value> = Map::new();
    let mut files: std::collections::HashMap<String, Vec<UploadedFile>> =
        std::collections::HashMap::new();

    // split body by boundary
    // find all boundary positions
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut search_start = 0;
    while let Some(idx) = find_bytes(body, delim_bytes, search_start) {
        if search_start > 0 {
            parts.push(&body[search_start..idx]);
        }
        search_start = idx + delim_bytes.len();
        // skip CRLF after boundary
        if search_start + 2 <= body.len() && &body[search_start..search_start + 2] == b"\r\n" {
            search_start += 2;
        }
    }
    // last part after final boundary not needed

    for part in parts {
        if part.is_empty() {
            continue;
        }
        // remove leading CRLF
        let part = part.strip_prefix(b"\r\n").unwrap_or(part);
        let Some(sep_idx) = find_bytes(part, b"\r\n\r\n", 0) else {
            continue;
        };
        let headers_bytes = &part[..sep_idx];
        let mut value = &part[sep_idx + 4..];
        // trim trailing CRLF
        if value.ends_with(b"\r\n") {
            value = &value[..value.len() - 2];
        }
        // if final part has --
        if value.ends_with(b"--") {
            value = &value[..value.len() - 2];
            if value.ends_with(b"\r\n") {
                value = &value[..value.len() - 2];
            }
        }

        let headers_str = String::from_utf8_lossy(headers_bytes);
        let mut name: Option<String> = None;
        let mut filename: Option<String> = None;
        for line in headers_str.lines() {
            if line.to_lowercase().starts_with("content-disposition") {
                for seg in line.split(';') {
                    let seg = seg.trim();
                    if let Some(rest) = seg.strip_prefix("name=") {
                        name = Some(rest.trim_matches('"').to_string());
                    } else if let Some(rest) = seg.strip_prefix("filename=") {
                        filename = Some(rest.trim_matches('"').to_string());
                    }
                }
            }
        }
        let Some(name) = name else {
            continue;
        };

        if let Some(fname) = filename {
            if fname.is_empty() {
                continue;
            }
            files.entry(name).or_default().push(UploadedFile {
                original_name: fname,
                data: value.to_vec(),
            });
        } else {
            let text = String::from_utf8_lossy(value).to_string();
            let existing = fields.get(&name).cloned();
            match existing {
                Some(Value::Array(mut arr)) => {
                    arr.push(Value::String(text));
                    fields.insert(name, Value::Array(arr));
                }
                Some(Value::String(s)) => {
                    fields.insert(
                        name,
                        Value::Array(vec![Value::String(s), Value::String(text)]),
                    );
                }
                _ => {
                    fields.insert(name, Value::String(text));
                }
            }
        }
    }

    Ok((fields, files))
}

fn find_bytes(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(start);
    }
    let mut i = start;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn normalize_upload_name(original: &str) -> String {
    let ext = std::path::Path::new(original)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let clean_ext = if ext.is_empty() {
        String::new()
    } else {
        format!(".{}", ext.to_lowercase())
    };
    let stem = std::path::Path::new(original)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    format!("{}_{}{}", stem, pb_core::ids::random_string(10), clean_ext)
}

fn storage_root() -> std::path::PathBuf {
    crate::records::DATA_DIR
        .get()
        .cloned()
        .unwrap_or_else(|| std::path::PathBuf::from("pb_data"))
        .join("storage")
}

/// `isPlainFilename` (v0.43.2 `deleteFilesByNamesList`): empty names and names
/// containing path separators are skipped when deleting files.
fn is_plain_filename(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\')
}

/// Path components used as storage folder names must not escape the root.
fn is_safe_path_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains('\0')
}

fn record_storage_dir_in(
    storage_root: &std::path::Path,
    collection_id: &str,
    record_id: &str,
) -> Option<std::path::PathBuf> {
    if !is_safe_path_component(collection_id) || !is_safe_path_component(record_id) {
        return None;
    }
    Some(storage_root.join(collection_id).join(record_id))
}

fn save_uploaded_file_in(
    storage_root: &std::path::Path,
    collection_id: &str,
    record_id: &str,
    filename: &str,
    data: &[u8],
) -> Result<(), ApiError> {
    if !is_plain_filename(filename) {
        return Err(ApiError::bad_request("Invalid file name."));
    }
    let root = record_storage_dir_in(storage_root, collection_id, record_id)
        .ok_or_else(|| ApiError::internal("invalid storage path"))?;
    std::fs::create_dir_all(&root)
        .map_err(|e| ApiError::internal(format!("create storage dir failed: {e}")))?;
    std::fs::write(root.join(filename), data)
        .map_err(|e| ApiError::internal(format!("write uploaded file failed: {e}")))?;
    Ok(())
}

/// Deletes one record file and its thumbs directory. Mirrors the v0.43.2
/// `deleteFilesByNamesList` plain-filename guard.
fn delete_record_file_in(
    storage_root: &std::path::Path,
    collection_id: &str,
    record_id: &str,
    filename: &str,
) {
    if !is_plain_filename(filename) {
        return;
    }
    let Some(root) = record_storage_dir_in(storage_root, collection_id, record_id) else {
        return;
    };
    let _ = std::fs::remove_file(root.join(filename));
    let _ = std::fs::remove_dir_all(root.join(format!("thumbs_{filename}")));
}

/// `filesystem.IsEmptyDir`: only a successful directory listing with no entries
/// counts as empty; errors are treated as "not empty".
fn delete_empty_record_dir_in(
    storage_root: &std::path::Path,
    collection_id: &str,
    record_id: &str,
) {
    let Some(root) = record_storage_dir_in(storage_root, collection_id, record_id) else {
        return;
    };
    let Ok(mut entries) = std::fs::read_dir(&root) else {
        return;
    };
    if entries.next().is_none() {
        let _ = std::fs::remove_dir(&root);
    }
}

/// Deletes files uploaded by a failed create/update and, on create, the empty
/// record directory. Disarmed with [`Self::commit`] on success.
struct UploadedFilesGuard {
    storage_root: std::path::PathBuf,
    collection_id: String,
    record_id: String,
    is_new: bool,
    files: Vec<String>,
    committed: bool,
}

impl UploadedFilesGuard {
    fn new(collection_id: &str, record_id: &str, is_new: bool) -> Self {
        Self::with_root(storage_root(), collection_id, record_id, is_new)
    }

    fn with_root(
        storage_root: std::path::PathBuf,
        collection_id: &str,
        record_id: &str,
        is_new: bool,
    ) -> Self {
        Self {
            storage_root,
            collection_id: collection_id.to_string(),
            record_id: record_id.to_string(),
            is_new,
            files: Vec::new(),
            committed: false,
        }
    }

    fn write(&mut self, filename: &str, data: &[u8]) -> Result<(), ApiError> {
        self.files.push(filename.to_string());
        save_uploaded_file_in(
            &self.storage_root,
            &self.collection_id,
            &self.record_id,
            filename,
            data,
        )
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for UploadedFilesGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for filename in &self.files {
            delete_record_file_in(
                &self.storage_root,
                &self.collection_id,
                &self.record_id,
                filename,
            );
        }
        if self.is_new {
            delete_empty_record_dir_in(&self.storage_root, &self.collection_id, &self.record_id);
        }
    }
}

/// `strconv.Atoi` for a query parameter.
fn parse_int_param(query: &HashMap<String, String>, key: &str) -> Result<Option<i64>, ApiError> {
    match query.get(key) {
        Some(raw) if !raw.is_empty() => go_atoi(raw).map(Some).map_err(generic_bad_request_raw),
        _ => Ok(None),
    }
}

/// `strconv.ParseBool`.
fn go_parse_bool(raw: &str) -> Option<bool> {
    match raw {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn parse_bool_param(query: &HashMap<String, String>, key: &str) -> Result<Option<bool>, ApiError> {
    match query.get(key) {
        Some(raw) if !raw.is_empty() => go_parse_bool(raw)
            .map(Some)
            .ok_or_else(|| generic_bad_request_raw(go_parse_bool_error(raw))),
        _ => Ok(None),
    }
}

/// `checkForSuperuserOnlyRuleFields`: guests/users can't use rule-only macros
/// in their client-side filter/sort.
fn check_superuser_only_fields(request: &RequestInfo) -> Result<(), ApiError> {
    if request.query.is_empty() || request.is_superuser() {
        return Ok(());
    }
    for param in ["filter", "sort"] {
        let Some(value) = request.query.get(param) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        for field in ["@collection.", "@request."] {
            if value.contains(field) {
                return Err(ApiError::forbidden(format!(
                    "Only superusers can filter by {field}"
                )));
            }
        }
    }
    Ok(())
}

/// `RecordDataFromRequest`: resolve modifiers and drop hidden fields for
/// non-superusers (the auth `password` field is the exception).
fn record_data_from_request(
    record: &RecordModel,
    request: &RequestInfo,
    is_superuser: bool,
) -> Map<String, Value> {
    let mut result = record.replace_modifiers(&request.body);
    if !is_superuser {
        let collection = &record.collection;
        let is_auth = collection.is_auth();
        for field in collection.field_list().items() {
            if !pb_core::fields::field_bool(field, "hidden") {
                continue;
            }
            let name = pb_core::fields::field_name(field);
            if is_auth && name == "password" {
                continue;
            }
            result.remove(name);
        }
    }
    result
}

/// `Record.Get` values for a rule evaluation, including hidden fields.
fn record_rule_matches(
    conn: &rusqlite::Connection,
    collection: &Collection,
    rule: &str,
    record_id: &str,
    request: &RequestInfo,
    ctx: &FilterContext,
) -> Result<bool, ApiError> {
    let sf = build_filter_sql_raw(ctx, rule, request)
        .map_err(|_| ApiError::not_found(NOT_FOUND_MESSAGE))?;
    let sql = format!(
        "SELECT 1 FROM {} WHERE {} = ? AND ({})",
        quote_table(&collection.name),
        pb_core::records::quote_ident("id"),
        sf.sql
    );
    let mut params: Vec<rusqlite::types::Value> =
        vec![rusqlite::types::Value::Text(record_id.to_string())];
    params.extend(sf.params.iter().map(json_to_sqlite));
    Ok(conn
        .query_row(&sql, rusqlite::params_from_iter(params), |_| Ok(()))
        .is_ok())
}

/// Evaluate a rule against in-memory record data (create rule / dummy record).
fn rule_matches_data(
    conn: &rusqlite::Connection,
    rule: &str,
    data: &Map<String, Value>,
    request: &RequestInfo,
    ctx: &FilterContext,
) -> Result<bool, search::ParseError> {
    let built = search::build_rule_sql(
        rule,
        data,
        request.auth_record(),
        &request.search_data(),
        &ctx.types,
    )?;
    let Some((sql, params)) = built else {
        return Ok(true);
    };
    let full = format!("SELECT 1 WHERE ({sql})");
    let values: Vec<rusqlite::types::Value> = params.iter().map(json_to_sqlite).collect();
    Ok(conn
        .query_row(&full, rusqlite::params_from_iter(values), |_| Ok(()))
        .is_ok())
}

/// `hasAuthManageAccess` for the create flow (dummy record data).
fn has_auth_manage_access_data(
    conn: &rusqlite::Connection,
    collection: &Collection,
    data: &Map<String, Value>,
    request: &RequestInfo,
    ctx: &FilterContext,
) -> bool {
    if !collection.is_auth() {
        return false;
    }
    let Some(rule) = collection.manage_rule() else {
        return false;
    };
    if rule.is_empty() || request.auth.is_none() {
        return false;
    }
    rule_matches_data(conn, rule, data, request, ctx).unwrap_or(false)
}

/// `hasAuthManageAccess` for the update flow (stored record row).
fn has_auth_manage_access_record(
    conn: &rusqlite::Connection,
    collection: &Collection,
    record_id: &str,
    request: &RequestInfo,
    ctx: &FilterContext,
) -> bool {
    if !collection.is_auth() {
        return false;
    }
    let Some(rule) = collection.manage_rule() else {
        return false;
    };
    if rule.is_empty() || request.auth.is_none() {
        return false;
    }
    record_rule_matches(conn, collection, rule, record_id, request, ctx).unwrap_or(false)
}

/// `Record` visibility with every field unhidden (superuser view).
fn superuser_visibility(collection: &Collection) -> Visibility {
    let mut visibility = Visibility::default();
    visibility.ignore_email_visibility = true;
    for field in collection.field_list().items() {
        visibility.unhide(pb_core::fields::field_name(field));
    }
    visibility
}

/// `autoResolveRecordsFlags` + `PublicExport` visibility for one record.
fn visibility_for_record(
    conn: &rusqlite::Connection,
    collection: &Collection,
    record: &RecordModel,
    request: &RequestInfo,
    ctx: &FilterContext,
) -> Visibility {
    let mut visibility = Visibility::default();

    if request.is_superuser() {
        return superuser_visibility(collection);
    }

    if !collection.is_auth() {
        return visibility;
    }

    if let Some(auth) = &request.auth {
        if auth.record.id() == record.id() {
            visibility.ignore_email_visibility = true;
        }
    }

    if collection
        .manage_rule()
        .map(|rule| !rule.is_empty())
        .unwrap_or(false)
        && request.auth.is_some()
        && record_rule_matches(
            conn,
            collection,
            collection.manage_rule().unwrap_or_default(),
            record.id(),
            request,
            ctx,
        )
        .unwrap_or(false)
    {
        visibility.ignore_email_visibility = true;
    }

    visibility
}

/// `EnrichRecord` for a single saved record.
fn enrich_record(
    conn: &rusqlite::Connection,
    collection: &Collection,
    record: &RecordModel,
    request: &RequestInfo,
) -> Value {
    let ctx = filter_context(conn, collection, true);
    let visibility = visibility_for_record(conn, collection, record, request, &ctx);
    let mut json = record.to_api_json_with(&visibility);
    let expand = request.query.get("expand").cloned().unwrap_or_default();
    if !expand.trim().is_empty() {
        let tree = build_expand_tree(&expand);
        expand_record(conn, collection, &mut json, &tree, request);
    }
    json
}

/// `GET /api/collections/{collection}/records`
pub async fn list(
    State(db): State<Db>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let auth = load_auth(&db, &headers);
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_collection(&conn, &id_or_name)?;
    crate::rate_limit::check_collection(
        &conn,
        &collection,
        &headers,
        Some(addr),
        auth.as_ref(),
        &["list"],
        "/api/collections/{collection}/records",
        "GET",
        uri.path(),
    )?;
    let request = RequestInfo::new(auth, Map::new(), query, &headers, "GET");

    if !request.is_superuser() && collection.list_rule.is_none() {
        return Err(ApiError::forbidden(
            "Only superusers can perform this action.",
        ));
    }
    check_superuser_only_fields(&request)?;

    let page = parse_int_param(&request.query, "page")?.unwrap_or(1).max(1);
    let per_page = match parse_int_param(&request.query, "perPage")? {
        Some(value) if value <= 0 => 30,
        Some(value) => value.min(1000),
        None => 30,
    };
    let skip_total = parse_bool_param(&request.query, "skipTotal")?.unwrap_or(false);

    let sort = request.query.get("sort").cloned().unwrap_or_default();
    let order_clause = build_order(&conn, &collection, &sort)?;

    // Filter + collection list rule.
    let mut clauses: Vec<String> = Vec::new();
    let mut filter_params: Vec<Value> = Vec::new();

    if !request.is_superuser() {
        if let Some(rule) = &collection.list_rule {
            if !rule.is_empty() {
                let ctx = filter_context(&conn, &collection, true);
                let sf = build_filter_sql_raw(&ctx, rule, &request)
                    .map_err(|err| generic_bad_request_raw(err.0))?;
                clauses.push(sf.sql);
                filter_params.extend(sf.params);
            }
        }
    }
    if let Some(filter) = request.query.get("filter") {
        if !filter.is_empty() {
            // `search.Provider.Exec` checks the raw byte length before parsing.
            search::check_filter_length(filter).map_err(|err| generic_bad_request_raw(err.0))?;
            let ctx = filter_context(&conn, &collection, request.is_superuser());
            let sf = build_filter_sql_raw(&ctx, filter, &request)
                .map_err(|err| generic_bad_request_raw(err.0))?;
            clauses.push(format!("({})", sf.sql));
            filter_params.extend(sf.params);
        }
    }
    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let total: i64 = if skip_total {
        -1
    } else {
        let total_sql = if where_clause.is_empty() {
            format!("SELECT count(*) FROM {}", quote_table(&collection.name))
        } else {
            format!(
                "SELECT count(*) FROM {} {}",
                quote_table(&collection.name),
                where_clause
            )
        };
        let params: Vec<rusqlite::types::Value> =
            filter_params.iter().map(json_to_sqlite).collect();
        conn.query_row(&total_sql, rusqlite::params_from_iter(params), |r| r.get(0))
            .map_err(|e| ApiError::internal(format!("count failed: {e}")))?
    };

    let total_pages = if skip_total {
        -1
    } else {
        ((total as f64) / (per_page as f64)).ceil() as i64
    };

    let sql = format!(
        "SELECT * FROM {} {} {} LIMIT ? OFFSET ?",
        quote_table(&collection.name),
        where_clause,
        order_clause
    );
    // The admin UI reuses the exact same SQL text between requests; caching the
    // prepared statement skips SQLite's parse/plan step.
    let mut stmt = conn
        .prepare_cached(&sql)
        .map_err(|e| ApiError::internal(format!("prepare failed: {e}")))?;
    let mut all_params: Vec<rusqlite::types::Value> =
        filter_params.iter().map(json_to_sqlite).collect();
    all_params.push(rusqlite::types::Value::Integer(per_page));
    all_params.push(rusqlite::types::Value::Integer(per_page * (page - 1)));
    let mut rows = stmt
        .query(rusqlite::params_from_iter(all_params))
        .map_err(|e| ApiError::internal(format!("query failed: {e}")))?;

    let ctx = filter_context(&conn, &collection, true);
    let expand = request.query.get("expand").cloned().unwrap_or_default();
    let tree = build_expand_tree(&expand);
    // A superuser sees every field of every record, so the visibility mask is
    // identical for the whole page (this used to be rebuilt per record).
    let shared_visibility = request
        .is_superuser()
        .then(|| superuser_visibility(&collection));
    let mut records = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| ApiError::internal(format!("row failed: {e}")))?
    {
        let record = RecordModel::from_row_shared(collection.clone(), row)
            .map_err(|e| ApiError::internal(format!("from_row failed: {e}")))?;
        let record_visibility;
        let visibility = match &shared_visibility {
            Some(visibility) => visibility,
            None => {
                record_visibility =
                    visibility_for_record(&conn, &collection, &record, &request, &ctx);
                &record_visibility
            }
        };
        records.push(record.to_api_json_with(visibility));
    }
    drop(rows);
    drop(stmt);

    // Expand in one pass over the page (one query per relation path) instead
    // of rebuilding collection metadata per record per relation.
    if !tree.is_empty() {
        expand_records(&conn, &collection, &mut records, &tree, &request);
    }

    if crate::hook_engine().is_some() {
        run_record_hook(
            "onRecordsListRequest",
            &collection,
            None,
            Some(Value::Array(records.clone())),
            &request,
            uri.path(),
            None,
            None,
        )?;
    }

    project_fields(
        &mut records,
        request
            .query
            .get("fields")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let mut out = Map::new();
    out.insert("items".into(), Value::Array(records));
    out.insert("page".into(), Value::Number(page.into()));
    out.insert("perPage".into(), Value::Number(per_page.into()));
    out.insert("totalItems".into(), Value::Number(total.into()));
    out.insert("totalPages".into(), Value::Number(total_pages.into()));
    Ok(Json(Value::Object(out)))
}

/// Build a tree of expand paths (`author.mentor` -> {author: [mentor]}).
fn build_expand_tree(expand: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut tree: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for e in expand.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = e.split('.').collect();
        let top = parts[0].to_string();
        let rest = if parts.len() > 1 {
            parts[1..].join(".")
        } else {
            String::new()
        };
        tree.entry(top.clone()).or_default();
        if !rest.is_empty() {
            tree.get_mut(&top).unwrap().push(rest);
        }
    }
    tree
}

/// Whether the current request may expand (view) the given related record.
fn can_view_expanded(
    conn: &rusqlite::Connection,
    collection: &Collection,
    record: &RecordModel,
    request: &RequestInfo,
    ctx: &FilterContext,
) -> bool {
    if request.is_superuser() {
        return true;
    }
    match collection.view_rule.as_deref() {
        None => false,
        Some("") => true,
        Some(rule) => {
            record_rule_matches(conn, collection, rule, record.id(), request, ctx).unwrap_or(false)
        }
    }
}

/// Relation ids referenced by one record for `field_name`.
fn relation_ids(rec: &Value, field_name: &str, is_multiple: bool) -> Vec<String> {
    let Some(value) = rec.as_object().and_then(|obj| obj.get(field_name)) else {
        return Vec::new();
    };
    if is_multiple {
        value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    } else {
        value
            .as_str()
            .filter(|id| !id.is_empty())
            .map(|id| vec![id.to_string()])
            .unwrap_or_default()
    }
}

/// Fetch every related record of one expand path with a single query
/// (`WHERE id IN (...)`), mirroring `app.FindRecordsByIds`.
fn fetch_records_by_ids(
    conn: &rusqlite::Connection,
    collection: &std::sync::Arc<Collection>,
    ids: &[String],
) -> std::collections::HashMap<String, RecordModel> {
    let mut out = std::collections::HashMap::with_capacity(ids.len());
    // Keep the parameter count well below SQLite's variable limit.
    for chunk in ids.chunks(400) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT * FROM {} WHERE {} IN ({})",
            pb_core::records::quote_ident(&collection.name),
            pb_core::records::quote_ident("id"),
            placeholders
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            continue;
        };
        let params: Vec<&dyn rusqlite::ToSql> =
            chunk.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
        let Ok(mut rows) = stmt.query(params.as_slice()) else {
            continue;
        };
        while let Ok(Some(row)) = rows.next() {
            if let Ok(record) = RecordModel::from_row_shared(collection.clone(), row) {
                out.insert(record.id().to_string(), record);
            }
        }
    }
    out
}

/// Single-record convenience wrapper around [`expand_records`].
fn expand_record(
    conn: &rusqlite::Connection,
    collection: &Collection,
    record: &mut Value,
    tree: &std::collections::BTreeMap<String, Vec<String>>,
    request: &RequestInfo,
) {
    let _ = expand_records(
        conn,
        collection,
        std::slice::from_mut(record),
        tree,
        request,
    );
}

/// Expand a whole page of records.
///
/// The oracle expands path-by-path over the full result set: one relation
/// lookup and one `FindRecordsByIds` query per expand expression.  Doing the
/// same here keeps the cost O(#expand paths) instead of
/// O(#records × #relations) and lets the cached filter context be reused.
/// Returns `true` when at least one expand path was successfully applied.
///
/// The oracle processes each `expand` expression independently and a failed
/// path (unknown/hidden relation, missing collection, failed nested expand) is
/// simply not applied. `expand` is only present on a record if at least one
/// path succeeded; a successful path with no relation values still yields an
/// empty `expand` object.
fn expand_records(
    conn: &rusqlite::Connection,
    collection: &Collection,
    records: &mut [Value],
    tree: &std::collections::BTreeMap<String, Vec<String>>,
    request: &RequestInfo,
) -> bool {
    if records.is_empty() {
        return false;
    }

    let mut expand_maps: Vec<Map<String, Value>> = (0..records.len()).map(|_| Map::new()).collect();
    let mut expanded_any = false;

    for (field_name, nested) in tree {
        let rel_field = collection
            .field_list()
            .items()
            .iter()
            .find(|field| {
                pb_core::fields::field_name(field) == field_name
                    && pb_core::fields::field_type(field) == "relation"
            })
            .cloned();
        let Some(rel_field) = rel_field else {
            continue;
        };
        // Since v0.43.1 the oracle's expandFetch rejects hidden relation
        // fields for non-superusers, aborting the whole expand path.
        if pb_core::fields::field_bool(&rel_field, "hidden") && !request.is_superuser() {
            continue;
        }
        let coll_id = pb_core::fields::field_str(&rel_field, "collectionId").to_string();
        let Ok(Some(rel_collection)) = Collection::find_shared(conn, &coll_id) else {
            continue;
        };
        let is_multiple = pb_core::fields::is_multiple(&rel_field);
        let child_tree = build_expand_tree(&nested.join(","));
        let rel_ctx = filter_context(conn, &rel_collection, true);
        let shared_visibility = request
            .is_superuser()
            .then(|| superuser_visibility(&rel_collection));

        // Ids referenced by each record, plus the deduplicated fetch set.
        let mut per_record_ids: Vec<Vec<String>> = Vec::with_capacity(records.len());
        let mut fetch_ids: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for rec in records.iter() {
            let ids = relation_ids(rec, field_name, is_multiple);
            for id in &ids {
                if seen.insert(id.clone()) {
                    fetch_ids.push(id.clone());
                }
            }
            per_record_ids.push(ids);
        }

        if fetch_ids.is_empty() {
            // The path itself is valid, so the oracle still initializes
            // `expand` for the records even when no relation is set.
            expanded_any = true;
            continue;
        }

        let fetched = fetch_records_by_ids(conn, &rel_collection, &fetch_ids);

        // Build the child JSON values once so nested expands can batch too.
        let mut children: Vec<Value> = Vec::new();
        let mut slots: Vec<Vec<usize>> = (0..records.len()).map(|_| Vec::new()).collect();
        for (index, ids) in per_record_ids.iter().enumerate() {
            for id in ids {
                let Some(related) = fetched.get(id) else {
                    continue;
                };
                if !can_view_expanded(conn, &rel_collection, related, request, &rel_ctx) {
                    continue;
                }
                let record_visibility;
                let visibility = match &shared_visibility {
                    Some(visibility) => visibility,
                    None => {
                        record_visibility = visibility_for_record(
                            conn,
                            &rel_collection,
                            related,
                            request,
                            &rel_ctx,
                        );
                        &record_visibility
                    }
                };
                children.push(related.to_api_json_with(visibility));
                slots[index].push(children.len() - 1);
            }
        }

        // A failed nested expand aborts the whole path in the oracle, so the
        // parent relation must not be attached either. An empty child set is
        // a no-op success.
        if !child_tree.is_empty()
            && !children.is_empty()
            && !expand_records(conn, &rel_collection, &mut children, &child_tree, request)
        {
            continue;
        }

        expanded_any = true;
        for (index, child_slots) in slots.into_iter().enumerate() {
            if child_slots.is_empty() {
                continue;
            }
            let mut values: Vec<Value> = child_slots
                .into_iter()
                .map(|child| std::mem::take(&mut children[child]))
                .collect();
            let value = if is_multiple {
                Value::Array(values)
            } else {
                values.pop().expect("non-empty relation slot")
            };
            expand_maps[index].insert(field_name.clone(), value);
        }
    }

    // `expand` is appended after the record's own keys only when at least one
    // expand path succeeded (an empty object is still emitted in that case).
    if expanded_any {
        for (rec, expand_obj) in records.iter_mut().zip(expand_maps) {
            if let Some(obj) = rec.as_object_mut() {
                obj.insert("expand".into(), Value::Object(expand_obj));
            }
        }
    }

    expanded_any
}

/// `fields` projection (`picker.Pick`): keep exactly the requested keys.
fn project_fields(records: &mut Vec<Value>, fields: &str) {
    if fields.trim().is_empty() {
        return;
    }
    let parsed: Vec<String> = fields
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for rec in records.iter_mut() {
        pick_value(rec, &parsed);
    }
}

fn pick_value(value: &mut Value, fields: &[String]) {
    match value {
        Value::Object(map) => {
            let mut keep = Map::new();
            for (key, mut item) in std::mem::take(map) {
                let mut nested: Vec<String> = Vec::new();
                let mut exact = false;
                for field in fields {
                    if field == "*" || field == &key {
                        exact = true;
                        break;
                    }
                    if let Some(rest) = field
                        .strip_prefix(&format!("{key}."))
                        .or_else(|| field.strip_prefix(&format!("{key}[")))
                    {
                        nested.push(rest.to_string());
                    }
                }
                if exact {
                    keep.insert(key, item);
                } else if !nested.is_empty() {
                    pick_value(&mut item, &nested);
                    keep.insert(key, item);
                }
            }
            *map = keep;
        }
        Value::Array(items) => {
            for item in items {
                pick_value(item, fields);
            }
        }
        _ => {}
    }
}

fn quote_table(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// `search.Provider` sort parsing: `-field`, `@rowid`, `@random` and simple
/// relation paths (`author.name`).
fn build_order(
    conn: &rusqlite::Connection,
    collection: &Collection,
    sort: &str,
) -> Result<String, ApiError> {
    if sort.is_empty() {
        return Ok(String::new());
    }
    // `search.ParseSortFromString` keeps empty entries (a trailing comma is a
    // field with an empty name); `Provider.Exec` then applies both limits.
    let tokens: Vec<&str> = sort.split(',').map(str::trim).collect();
    if tokens.len() > search::DEFAULT_SORT_EXPR_LIMIT {
        return Err(generic_bad_request_raw(search::ERR_SORT_EXPR_LIMIT));
    }
    let mut parts = Vec::new();
    for token in tokens {
        let (desc, field) = if let Some(rest) = token.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = token.strip_prefix('+') {
            (false, rest)
        } else {
            (false, token)
        };
        if field.len() > search::MAX_SORT_FIELD_LENGTH {
            return Err(generic_bad_request_raw(search::ERR_SORT_FIELD_LENGTH_LIMIT));
        }
        let expr = match field {
            "@rowid" => "_rowid_".to_string(),
            "@random" => "RANDOM()".to_string(),
            other => {
                if let Some((head, sub)) = other.split_once('.') {
                    let fields = collection.field_list();
                    let rel = fields.items().iter().find(|f| {
                        pb_core::fields::field_name(f) == head
                            && pb_core::fields::field_type(f) == "relation"
                    });
                    let Some(rel) = rel else {
                        return Err(invalid_sort_field(other));
                    };
                    let coll_id = pb_core::fields::field_str(rel, "collectionId");
                    let Some(target) = Collection::find(conn, coll_id)
                        .map_err(|e| ApiError::internal(format!("find failed: {e}")))?
                    else {
                        return Err(invalid_sort_field(other));
                    };
                    let exists = target
                        .field_list()
                        .items()
                        .iter()
                        .any(|f| pb_core::fields::field_name(f) == sub)
                        || sub == "id";
                    if !exists {
                        return Err(invalid_sort_field(other));
                    }
                    // Qualify `head` with the base table: inside the
                    // correlated subquery an unqualified name resolves to the
                    // target table when both have a column with that name
                    // (e.g. `sort=siswa.email` -> `student_users.siswa`).
                    format!(
                        "(SELECT {} FROM {} WHERE {} = {}.{})",
                        pb_core::records::quote_ident(sub),
                        quote_table(&target.name),
                        pb_core::records::quote_ident("id"),
                        quote_table(&collection.name),
                        pb_core::records::quote_ident(head)
                    )
                } else {
                    let exists = collection
                        .field_list()
                        .items()
                        .iter()
                        .any(|f| pb_core::fields::field_name(f) == other);
                    if !exists {
                        return Err(invalid_sort_field(other));
                    }
                    pb_core::records::quote_ident(other)
                }
            }
        };
        let dir = if desc { "DESC" } else { "ASC" };
        parts.push(format!("{expr} {dir}"));
    }
    if parts.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("ORDER BY {}", parts.join(", ")))
    }
}

/// `GET /api/collections/{collection}/records/{id}`
pub async fn view(
    State(db): State<Db>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path((id_or_name, record_id)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let auth = load_auth(&db, &headers);
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_collection(&conn, &id_or_name)?;
    crate::rate_limit::check_collection(
        &conn,
        &collection,
        &headers,
        Some(addr),
        auth.as_ref(),
        &["view"],
        "/api/collections/{collection}/records/{id}",
        "GET",
        uri.path(),
    )?;
    let request = RequestInfo::new(auth, Map::new(), query, &headers, "GET");

    if !request.is_superuser() && collection.view_rule.is_none() {
        return Err(ApiError::forbidden(
            "Only superusers can perform this action.",
        ));
    }

    let mut record = RecordModel::find_by_id(&conn, &collection, &record_id)
        .map_err(|e| ApiError::internal(format!("find failed: {e}")))?
        .ok_or_else(|| {
            ApiError::not_found(NOT_FOUND_MESSAGE)
                .with_raw_data(json!("sql: no rows in result set"))
        })?;

    if !request.is_superuser() {
        if let Some(rule) = collection.view_rule.as_deref() {
            if !rule.is_empty() {
                let ctx = filter_context(&conn, &collection, true);
                if !record_rule_matches(&conn, &collection, rule, &record_id, &request, &ctx)? {
                    return Err(ApiError::not_found(NOT_FOUND_MESSAGE));
                }
            }
        }
    }

    if let Some(data) = run_record_hook(
        "onRecordViewRequest",
        &collection,
        Some(&record),
        None,
        &request,
        uri.path(),
        None,
        None,
    )? {
        apply_hook_record(&mut record, &data);
    }

    let mut records = vec![enrich_record(&conn, &collection, &record, &request)];
    project_fields(
        &mut records,
        request
            .query
            .get("fields")
            .map(String::as_str)
            .unwrap_or(""),
    );
    Ok(Json(records.pop().unwrap_or(Value::Null)))
}

/// `POST /api/collections/{collection}/records`
pub async fn create(
    State(db): State<Db>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(id_or_name): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    create_inner(
        db,
        headers,
        id_or_name,
        query,
        body,
        addr,
        uri.path(),
        "/api/collections/{collection}/records",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_inner(
    db: Db,
    headers: HeaderMap,
    id_or_name: String,
    query: HashMap<String, String>,
    body: Bytes,
    addr: std::net::SocketAddr,
    uri_path: &str,
    pattern: &str,
) -> Result<Json<Value>, ApiError> {
    let auth = load_auth(&db, &headers);
    let mut conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_collection(&conn, &id_or_name)?;

    if collection.is_view() {
        return Err(ApiError::bad_request("Unsupported collection type."));
    }

    crate::rate_limit::check_collection(
        &conn,
        &collection,
        &headers,
        Some(addr),
        auth.as_ref(),
        &["create"],
        pattern,
        "POST",
        uri_path,
    )?;

    let request = RequestInfo::new(auth, Map::new(), query, &headers, "POST");
    let is_superuser = request.is_superuser();
    if !is_superuser && collection.create_rule.is_none() {
        return Err(ApiError::forbidden(
            "Only superusers can perform this action.",
        ));
    }

    let mut upload_guard: Option<UploadedFilesGuard> = None;
    let (body, forced_id, uploaded_names) = if is_multipart(&headers) {
        let (mut fields, files) = parse_multipart(&headers, &body)?;
        // generate record id up front so uploaded files can be stored
        let rid = pb_core::ids::default_random_id();
        let has_files = files.values().any(|items| !items.is_empty());
        if has_files {
            // `FileField.validateRecordForFilesOP` (v0.43.2): validate the
            // record id before any file operation.
            let submitted_id = fields
                .get("id")
                .map(pb_core::fields::cast_to_string)
                .filter(|id| !id.is_empty());
            let candidate = submitted_id.as_deref().unwrap_or(&rid);
            if let Some(errors) = pb_core::record_upsert::validate_new_record_id_for_files(
                &conn,
                &collection,
                candidate,
            ) {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "Failed to create record.",
                    errors_to_value(&errors),
                )
                .with_raw_data(pb_core::validation::errors_to_log_value(&errors)));
            }
        }
        let mut guard = UploadedFilesGuard::new(&collection.id, &rid, true);
        let mut uploaded_names: Vec<String> = Vec::new();
        for (key, uploaded) in files {
            let base = key
                .trim_start_matches('+')
                .trim_end_matches('+')
                .trim_end_matches('-')
                .to_string();
            let mut names: Vec<String> = Vec::new();
            for f in uploaded {
                let fname = normalize_upload_name(&f.original_name);
                guard.write(&fname, &f.data)?;
                names.push(fname.clone());
                uploaded_names.push(fname);
            }
            // merge with any submitted existing values (no modifier)
            let mut merged: Vec<Value> = Vec::new();
            if let Some(existing) = fields.get(&base) {
                merged.extend(
                    pb_core::fields::file_slice_value(existing)
                        .into_iter()
                        .map(Value::String),
                );
            }
            merged.extend(names.into_iter().map(Value::String));
            fields.insert(base, Value::Array(merged));
        }
        upload_guard = Some(guard);
        (fields, Some(rid), uploaded_names)
    } else {
        (bind_body(&headers, &body)?, None, Vec::new())
    };
    let mut request = RequestInfo { body, ..request };

    let mut record = RecordModel::new(&collection);
    if let Some(id) = &forced_id {
        record.set_id(id.clone());
        record.set_raw("id", pb_core::record_upsert::FieldValue::Text(id.clone()));
    }
    if is_superuser {
        record.grant_access(AccessLevel::Superuser);
    }
    let data = record_data_from_request(&record, &request, is_superuser);
    request.body = data.clone();
    record.load(&data);
    record.uploaded_files = uploaded_names.clone();

    // `pbSuperusersRecordSaveExec` always marks superusers as verified.
    if collection.name == pb_core::superusers::COLLECTION_NAME_SUPERUSERS {
        record.set_verified(true);
    }

    if !is_superuser {
        if let Some(rule) = collection.create_rule.as_deref() {
            let ctx = filter_context(&conn, &collection, true);

            let mut dummy = record.clone_model();
            if dummy.id().is_empty() {
                dummy.set_id(format!(
                    "__temp_id__{}{}",
                    "__pb_create__",
                    random_string(6)
                ));
            }
            dummy.set_verified(false);
            let dummy_data = dummy.to_rule_data();

            if !rule.is_empty()
                && !rule_matches_data(&conn, rule, &dummy_data, &request, &ctx)
                    .map_err(|_| ApiError::bad_request("Failed to create record."))?
            {
                return Err(ApiError::bad_request("Failed to create record."));
            }

            if !record.has_manage_access()
                && has_auth_manage_access_data(&conn, &collection, &dummy_data, &request, &ctx)
            {
                record.grant_access(AccessLevel::Manager);
            }
        }
    }

    if let Some(data) = run_record_hook(
        "onRecordCreateRequest",
        &collection,
        Some(&record),
        None,
        &request,
        uri_path,
        None,
        None,
    )? {
        apply_hook_record(&mut record, &data);
    }

    match record.submit(&conn) {
        Ok(()) => {}
        Err(SubmitError::Validation(errors)) => {
            let data = errors_to_value(&errors);
            run_error_hook(
                "onRecordAfterCreateError",
                &collection,
                &record,
                &request,
                uri_path,
                "Failed to create record.".to_string(),
                data.clone(),
            );
            return Err(
                ApiError::new(StatusCode::BAD_REQUEST, "Failed to create record.", data)
                    .with_raw_data(pb_core::validation::errors_to_log_value(&errors)),
            );
        }
        Err(SubmitError::Raw(_)) => {
            run_error_hook(
                "onRecordAfterCreateError",
                &collection,
                &record,
                &request,
                uri_path,
                "Failed to create record.".to_string(),
                json!({}),
            );
            return Err(ApiError::bad_request("Failed to create record."));
        }
    }

    if let Some(data) = run_record_hook(
        "onRecordAfterCreateSuccess",
        &collection,
        Some(&record),
        None,
        &request,
        uri_path,
        None,
        Some("Failed to create record."),
    )? {
        apply_hook_record(&mut record, &data);
    }

    // Ensure the storage folder matches the final record id (handles id
    // regeneration by autogenerate or auth collections).
    if let Some(rid) = &forced_id {
        if record.id() != rid {
            let new_id = record.id().to_string();
            if !is_safe_path_component(&new_id) {
                return Err(ApiError::bad_request("Failed to create record."));
            }
            let root = storage_root().join(&collection.id);
            let old_dir = root.join(rid);
            let new_dir = root.join(&new_id);
            if old_dir.exists() && !new_dir.exists() {
                let _ = std::fs::rename(&old_dir, &new_dir);
            }
        }
    }
    if let Some(guard) = upload_guard.as_mut() {
        guard.commit();
    }

    broadcast_record(&conn, &collection, &record, "create");

    // `pbSuperusersRecordSaveExec`: creating the first real superuser removes
    // the installer placeholder.
    if collection.name == pb_core::superusers::COLLECTION_NAME_SUPERUSERS
        && record.email() != pb_core::superusers::DEFAULT_INSTALLER_EMAIL
    {
        remove_installer_superuser(&mut conn);
    }

    let mut records = vec![enrich_record(&conn, &collection, &record, &request)];
    project_fields(
        &mut records,
        request
            .query
            .get("fields")
            .map(String::as_str)
            .unwrap_or(""),
    );
    Ok(Json(records.pop().unwrap_or(Value::Null)))
}

/// `PATCH /api/collections/{collection}/records/{id}`
pub async fn update(
    State(db): State<Db>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path((id_or_name, record_id)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    update_inner(
        db,
        headers,
        id_or_name,
        record_id,
        query,
        body,
        addr,
        uri.path(),
        "/api/collections/{collection}/records/{id}",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn update_inner(
    db: Db,
    headers: HeaderMap,
    id_or_name: String,
    record_id: String,
    query: HashMap<String, String>,
    body: Bytes,
    addr: std::net::SocketAddr,
    uri_path: &str,
    pattern: &str,
) -> Result<Json<Value>, ApiError> {
    let auth = load_auth(&db, &headers);
    let conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_collection(&conn, &id_or_name)?;

    if collection.is_view() {
        return Err(ApiError::bad_request("Unsupported collection type."));
    }

    crate::rate_limit::check_collection(
        &conn,
        &collection,
        &headers,
        Some(addr),
        auth.as_ref(),
        &["update"],
        pattern,
        "PATCH",
        uri_path,
    )?;

    let request = RequestInfo::new(auth, Map::new(), query, &headers, "PATCH");
    let is_superuser = request.is_superuser();
    if !is_superuser && collection.update_rule.is_none() {
        return Err(ApiError::forbidden(
            "Only superusers can perform this action.",
        ));
    }

    let mut record = RecordModel::find_by_id(&conn, &collection, &record_id)
        .map_err(|e| ApiError::internal(format!("find failed: {e}")))?
        .ok_or_else(|| {
            ApiError::not_found(NOT_FOUND_MESSAGE)
                .with_raw_data(json!("sql: no rows in result set"))
        })?;

    // Collect old file names per file field so they can be removed on replacement.
    let mut old_files: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for field in collection.field_list().items() {
        if pb_core::fields::field_type(field) != "file" {
            continue;
        }
        let name = pb_core::fields::field_name(field).to_string();
        if let Some(pb_core::record_upsert::FieldValue::List(items)) = record.get_raw(&name) {
            old_files.insert(name, items.clone());
        }
    }

    let mut upload_guard: Option<UploadedFilesGuard> = None;
    let (body, uploaded_names) = if is_multipart(&headers) {
        let (mut fields, files) = parse_multipart(&headers, &body)?;
        let mut guard = UploadedFilesGuard::new(&collection.id, &record_id, false);
        let mut uploaded_names: Vec<String> = Vec::new();
        for (key, uploaded) in files {
            let base = key
                .trim_start_matches('+')
                .trim_end_matches('+')
                .trim_end_matches('-')
                .to_string();
            let mut names: Vec<String> = Vec::new();
            for f in uploaded {
                let fname = normalize_upload_name(&f.original_name);
                guard.write(&fname, &f.data)?;
                names.push(fname.clone());
                uploaded_names.push(fname);
            }
            let mut merged: Vec<Value> = Vec::new();
            if let Some(existing) = fields.get(&base) {
                merged.extend(
                    pb_core::fields::file_slice_value(existing)
                        .into_iter()
                        .map(Value::String),
                );
            }
            merged.extend(names.into_iter().map(Value::String));
            fields.insert(base, Value::Array(merged));
        }
        upload_guard = Some(guard);
        (fields, uploaded_names)
    } else {
        (bind_body(&headers, &body)?, Vec::new())
    };
    let mut request = RequestInfo { body, ..request };

    // Modifiers are resolved against the eager-fetched stored record.
    let data = record_data_from_request(&record, &request, is_superuser);
    request.body = data.clone();

    if !is_superuser {
        if let Some(rule) = collection.update_rule.as_deref() {
            if !rule.is_empty() {
                let ctx = filter_context(&conn, &collection, true);
                if !record_rule_matches(&conn, &collection, rule, &record_id, &request, &ctx)? {
                    return Err(ApiError::not_found(NOT_FOUND_MESSAGE));
                }
            }
        }
    }

    if is_superuser {
        record.grant_access(AccessLevel::Superuser);
    }
    record.load(&data);
    record.uploaded_files = uploaded_names.clone();

    // `pbSuperusersRecordSaveExec` always marks superusers as verified.
    if collection.name == pb_core::superusers::COLLECTION_NAME_SUPERUSERS {
        record.set_verified(true);
    }

    if !record.has_manage_access() {
        let ctx = filter_context(&conn, &collection, true);
        if has_auth_manage_access_record(&conn, &collection, &record_id, &request, &ctx) {
            record.grant_access(AccessLevel::Manager);
        }
    }

    if let Some(data) = run_record_hook(
        "onRecordUpdateRequest",
        &collection,
        Some(&record),
        None,
        &request,
        uri_path,
        None,
        None,
    )? {
        apply_hook_record(&mut record, &data);
    }

    match record.submit(&conn) {
        Ok(()) => {}
        Err(SubmitError::Validation(errors)) => {
            let data = errors_to_value(&errors);
            run_error_hook(
                "onRecordAfterUpdateError",
                &collection,
                &record,
                &request,
                uri_path,
                "Failed to update record.".to_string(),
                data.clone(),
            );
            return Err(
                ApiError::new(StatusCode::BAD_REQUEST, "Failed to update record.", data)
                    .with_raw_data(pb_core::validation::errors_to_log_value(&errors)),
            );
        }
        Err(SubmitError::Raw(_)) => {
            run_error_hook(
                "onRecordAfterUpdateError",
                &collection,
                &record,
                &request,
                uri_path,
                "Failed to update record.".to_string(),
                json!({}),
            );
            return Err(ApiError::bad_request("Failed to update record."));
        }
    }

    if let Some(data) = run_record_hook(
        "onRecordAfterUpdateSuccess",
        &collection,
        Some(&record),
        None,
        &request,
        uri_path,
        None,
        Some("Failed to update record."),
    )? {
        apply_hook_record(&mut record, &data);
    }

    if let Some(guard) = upload_guard.as_mut() {
        guard.commit();
    }

    // Replace old files: delete files that are no longer referenced.
    for (field_name, old_list) in &old_files {
        let new_list = match record.get_raw(field_name) {
            Some(pb_core::record_upsert::FieldValue::List(v)) => v.clone(),
            _ => Vec::new(),
        };
        for old in old_list {
            if new_list.contains(old) {
                continue;
            }
            delete_record_file_in(&storage_root(), &collection.id, &record_id, old);
        }
    }

    broadcast_record(&conn, &collection, &record, "update");

    let mut records = vec![enrich_record(&conn, &collection, &record, &request)];
    project_fields(
        &mut records,
        request
            .query
            .get("fields")
            .map(String::as_str)
            .unwrap_or(""),
    );
    Ok(Json(records.pop().unwrap_or(Value::Null)))
}

/// `DELETE /api/collections/{collection}/records/{id}`
pub async fn delete(
    State(db): State<Db>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path((id_or_name, record_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    delete_inner(
        db,
        headers,
        id_or_name,
        record_id,
        addr,
        uri.path(),
        "/api/collections/{collection}/records/{id}",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn delete_inner(
    db: Db,
    headers: HeaderMap,
    id_or_name: String,
    record_id: String,
    addr: std::net::SocketAddr,
    uri_path: &str,
    pattern: &str,
) -> Result<StatusCode, ApiError> {
    let auth = load_auth(&db, &headers);
    let mut conn = db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))?;
    let collection = find_collection(&conn, &id_or_name)?;

    if collection.is_view() {
        return Err(ApiError::bad_request("Unsupported collection type."));
    }

    crate::rate_limit::check_collection(
        &conn,
        &collection,
        &headers,
        Some(addr),
        auth.as_ref(),
        &["delete"],
        pattern,
        "DELETE",
        uri_path,
    )?;

    let request = RequestInfo::new(auth, Map::new(), HashMap::new(), &headers, "DELETE");
    if !request.is_superuser() && collection.delete_rule.is_none() {
        return Err(ApiError::forbidden(
            "Only superusers can perform this action.",
        ));
    }

    let Some(record) = RecordModel::find_by_id(&conn, &collection, &record_id)
        .map_err(|e| ApiError::internal(format!("find failed: {e}")))?
    else {
        return Err(ApiError::not_found(NOT_FOUND_MESSAGE)
            .with_raw_data(json!("sql: no rows in result set")));
    };

    if !request.is_superuser() {
        if let Some(rule) = collection.delete_rule.as_deref() {
            if !rule.is_empty() {
                let ctx = filter_context(&conn, &collection, true);
                if !record_rule_matches(&conn, &collection, rule, &record_id, &request, &ctx)? {
                    return Err(ApiError::not_found(NOT_FOUND_MESSAGE));
                }
            }
        }
    }

    if let Some(_) = run_record_hook(
        "onRecordDeleteRequest",
        &collection,
        Some(&record),
        None,
        &request,
        uri_path,
        None,
        None,
    )? {}

    match pb_core::record_delete::delete_record(&mut conn, &collection, &record) {
        Ok(deleted) => {
            run_record_hook(
                "onRecordAfterDeleteSuccess",
                &collection,
                Some(&record),
                None,
                &request,
                uri_path,
                None,
                Some("Failed to delete record. Make sure that the record is not part of a required relation reference."),
            )?;
            for item in deleted {
                broadcast_record(&conn, &item.collection, &item.record, "delete");
            }
            Ok(StatusCode::NO_CONTENT)
        }
        // `firstApiError`: a hook's ApiError keeps its own message.
        Err(pb_core::record_delete::DeleteError::Api { message }) => {
            run_error_hook(
                "onRecordAfterDeleteError",
                &collection,
                &record,
                &request,
                uri_path,
                "Failed to delete record. Make sure that the record is not part of a required relation reference.".to_string(),
                json!({}),
            );
            Err(ApiError::bad_request(message))
        }
        Err(pb_core::record_delete::DeleteError::Raw(message)) => {
            run_error_hook(
                "onRecordAfterDeleteError",
                &collection,
                &record,
                &request,
                uri_path,
                "Failed to delete record. Make sure that the record is not part of a required relation reference.".to_string(),
                json!({}),
            );
            Err(ApiError::bad_request(
                "Failed to delete record. Make sure that the record is not part of a required relation reference.",
            )
            .with_raw_data(json!(message)))
        }
    }
}

fn json_to_sqlite(value: &Value) -> rusqlite::types::Value {
    match value {
        Value::Null => rusqlite::types::Value::Null,
        Value::Bool(b) => rusqlite::types::Value::Integer(if *b { 1 } else { 0 }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                rusqlite::types::Value::Integer(i)
            } else if let Some(f) = n.as_f64() {
                rusqlite::types::Value::Real(f)
            } else {
                rusqlite::types::Value::Text(n.to_string())
            }
        }
        Value::String(s) => rusqlite::types::Value::Text(s.clone()),
        Value::Array(_) | Value::Object(_) => {
            rusqlite::types::Value::Text(serde_json::to_string(value).unwrap_or_default())
        }
    }
}

/// `security.PseudorandomString(6)` (`[A-Za-z0-9]`).
fn random_string(length: usize) -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..length)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

fn check_mfa(
    conn: &rusqlite::Connection,
    collection: &Collection,
    auth_record: &Record,
    current_method: &str,
    requested_mfa_id: &str,
) -> Result<Option<String>, ApiError> {
    let mfa_config = collection
        .options
        .get("mfa")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !mfa_config
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Ok(None);
    }
    let rule = mfa_config.get("rule").and_then(Value::as_str).unwrap_or("");
    if !rule.is_empty() {
        let data: Map<String, Value> = auth_record
            .to_api_json()
            .as_object()
            .cloned()
            .unwrap_or_default();
        let request = RequestInfo {
            auth: None,
            body: Map::new(),
            query: HashMap::new(),
            headers: HashMap::new(),
            method: "GET".to_string(),
            context: "default".to_string(),
        };
        let ctx = filter_context(conn, collection, true);
        if !rule_matches_data(conn, rule, &data, &request, &ctx)
            .map_err(|_| ApiError::bad_request("Failed to authenticate."))?
        {
            return Ok(None);
        }
    }
    let mfas_collection = Collection::find(conn, "_mfas")
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::internal("missing _mfas collection"))?;
    let duration = mfa_config
        .get("duration")
        .and_then(Value::as_i64)
        .unwrap_or(0);

    if requested_mfa_id.is_empty() {
        let mfa_id = pb_core::ids::default_random_id();
        conn.execute(
            "INSERT INTO _mfas (id, collectionRef, recordRef, method, created, updated) VALUES (?1, ?2, ?3, ?4, strftime('%Y-%m-%d %H:%M:%fZ','now'), strftime('%Y-%m-%d %H:%M:%fZ','now'))",
            rusqlite::params![mfa_id, collection.id, auth_record.id(), current_method],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = mfas_collection;
        let _ = duration;
        return Ok(Some(mfa_id));
    }

    let mfa = Record::find_by_id(conn, &mfas_collection, requested_mfa_id)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let Some(mfa) = mfa else {
        return Err(ApiError::bad_request("Invalid or expired MFA session."));
    };
    let mfa_json = mfa.to_api_json();
    let mfa_collection_ref = mfa_json
        .get("collectionRef")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mfa_record_ref = mfa_json
        .get("recordRef")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mfa_method = mfa_json.get("method").and_then(Value::as_str).unwrap_or("");
    let expired: i64 = conn
        .query_row(
            "SELECT CASE WHEN datetime(created, '+' || ?2 || ' seconds') < datetime('now') THEN 1 ELSE 0 END FROM _mfas WHERE id = ?1",
            rusqlite::params![requested_mfa_id, duration],
            |r| r.get(0),
        )
        .unwrap_or(1);
    if expired == 1 {
        conn.execute("DELETE FROM _mfas WHERE id = ?1", [requested_mfa_id])
            .ok();
        return Err(ApiError::bad_request("Invalid or expired MFA session."));
    }
    if mfa_collection_ref != collection.id || mfa_record_ref != auth_record.id() {
        return Err(ApiError::bad_request("Invalid MFA session."));
    }
    if mfa_method == current_method {
        return Err(ApiError::bad_request(
            "A different authentication method is required.",
        ));
    }
    conn.execute("DELETE FROM _mfas WHERE id = ?1", [requested_mfa_id])
        .ok();
    Ok(None)
}

/// `apis.logFilterFields`: the `search.SimpleFieldResolver` allowlist. Dotted
/// `data.*` names are JSON paths.
const LOG_FILTER_FIELDS: &[&str] = &[
    "id",
    "created",
    "level",
    "message",
    "data",
    r"^data\.[\w.:]*\w+$",
];

fn log_filter_fields() -> Vec<String> {
    LOG_FILTER_FIELDS.iter().map(|s| s.to_string()).collect()
}

/// Parse a logs filter with `search.SimpleFieldResolver` semantics.
fn logs_filter_sql(filter: &str) -> Result<Option<search::SqlFilter>, ApiError> {
    if filter.is_empty() {
        return Ok(None);
    }
    // `search.Provider.Exec` limits apply to the logs list too.
    search::check_filter_length(filter).map_err(|err| generic_bad_request_raw(err.0))?;
    let expr = search::parse_limited(filter).map_err(|err| generic_bad_request_raw(err.0))?;
    search::build_sql_simple(&expr, &log_filter_fields(), true)
        .map(Some)
        .map_err(|err| generic_bad_request_raw(err.0))
}

/// `search.ParseSortFromString` + `SortField.BuildExpr` for the logs resolver.
fn logs_order(sort: &str) -> Result<String, ApiError> {
    if sort.is_empty() {
        return Ok(String::new());
    }
    let fields = log_filter_fields();
    let resolver = search::SimpleFieldResolver::new(&fields, true);
    let tokens: Vec<&str> = sort.split(',').map(str::trim).collect();
    if tokens.len() > search::DEFAULT_SORT_EXPR_LIMIT {
        return Err(generic_bad_request_raw(search::ERR_SORT_EXPR_LIMIT));
    }
    let mut parts = Vec::new();
    for raw in tokens {
        let (name, direction) = match raw.strip_prefix('-') {
            Some(rest) => (rest, "DESC"),
            None => (raw.strip_prefix('+').unwrap_or(raw), "ASC"),
        };
        if name.len() > search::MAX_SORT_FIELD_LENGTH {
            return Err(generic_bad_request_raw(search::ERR_SORT_FIELD_LENGTH_LIMIT));
        }
        let expr = if name == "@random" {
            "RANDOM()".to_string()
        } else if name == "@rowid" {
            format!("\"_rowid_\" {direction}")
        } else {
            let resolved = resolver.resolve(name).map_err(|_| {
                generic_bad_request_raw(format!(
                    "invalid sort field {}",
                    pb_core::fields::go_quote(name)
                ))
            })?;
            format!("{} {direction}", resolved.identifier)
        };
        parts.push(expr);
    }
    Ok(format!("ORDER BY {}", parts.join(", ")))
}

pub async fn logs_list(
    State(db): State<Db>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    crate::auth::require_superuser(&db, &headers)?;

    // `search.Provider.Parse`: an invalid numeric/bool value is a generic 400.
    let mut page = match params.get("page") {
        Some(raw) if !raw.is_empty() => go_atoi(raw).map_err(generic_bad_request_raw)?,
        _ => 0,
    };
    if page <= 0 {
        page = 1;
    }
    let mut per_page = match params.get("perPage") {
        Some(raw) if !raw.is_empty() => go_atoi(raw).map_err(generic_bad_request_raw)?,
        _ => 0,
    };
    if per_page <= 0 {
        per_page = 30;
    } else if per_page > 1000 {
        per_page = 1000;
    }
    let skip_total = match params.get("skipTotal") {
        Some(raw) if !raw.is_empty() => {
            go_parse_bool(raw).ok_or_else(|| generic_bad_request_raw(go_parse_bool_error(raw)))?
        }
        _ => false,
    };
    let filter = logs_filter_sql(params.get("filter").map(String::as_str).unwrap_or(""))?;
    let order = logs_order(params.get("sort").map(String::as_str).unwrap_or(""))?;

    let aux = AUX_DB
        .get()
        .cloned()
        .ok_or_else(|| ApiError::internal("aux db not available"))?;
    let conn = aux
        .lock()
        .map_err(|_| ApiError::internal("aux lock poisoned"))?;

    let where_clause = filter
        .as_ref()
        .map(|f| format!("WHERE {}", f.sql))
        .unwrap_or_default();
    let sql_params: Vec<rusqlite::types::Value> = filter
        .as_ref()
        .map(|f| f.params.iter().map(json_to_sqlite).collect())
        .unwrap_or_default();

    let total: i64 = if skip_total {
        -1
    } else {
        let count_sql =
            format!("SELECT COUNT(DISTINCT \"_logs\".\"id\") FROM _logs {where_clause}");
        conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(sql_params.iter()),
            |r| r.get(0),
        )
        .map_err(|e| ApiError::internal(e.to_string()))?
    };
    let total_pages = if skip_total {
        -1
    } else {
        ((total as f64) / (per_page as f64)).ceil() as i64
    };

    // No default ORDER BY: the oracle returns SQLite's natural rowid order.
    let sql = format!(
        "SELECT id, level, message, data, created FROM _logs {where_clause} {order} LIMIT ? OFFSET ?"
    );
    let mut all_params = sql_params;
    all_params.push(rusqlite::types::Value::Integer(per_page));
    all_params.push(rusqlite::types::Value::Integer(per_page * (page - 1)));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(all_params.iter()), |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "level": r.get::<_, i64>(1)?,
                "message": r.get::<_, String>(2)?,
                "data": serde_json::from_str::<Value>(&r.get::<_, String>(3)?).unwrap_or(Value::Object(Map::new())),
                "created": r.get::<_, String>(4)?,
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row.map_err(|e| ApiError::internal(e.to_string()))?);
    }

    Ok(Json(json!({
        "items": items,
        "page": page,
        "perPage": per_page,
        "totalItems": total,
        "totalPages": total_pages,
    })))
}

pub async fn logs_view(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    crate::auth::require_superuser(&db, &headers)?;
    let aux = AUX_DB
        .get()
        .cloned()
        .ok_or_else(|| ApiError::internal("aux db not available"))?;
    let conn = aux
        .lock()
        .map_err(|_| ApiError::internal("aux lock poisoned"))?;
    let mut stmt = conn
        .prepare("SELECT id, level, message, data, created FROM _logs WHERE id = ?1")
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let row = stmt
        .query_row([id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "level": r.get::<_, i64>(1)?,
                "message": r.get::<_, String>(2)?,
                "data": serde_json::from_str::<Value>(&r.get::<_, String>(3)?).unwrap_or(Value::Object(Map::new())),
                "created": r.get::<_, String>(4)?,
            }))
        })
        .map_err(|_| {
            ApiError::not_found("The requested resource wasn't found.")
                .with_raw_data(json!("sql: no rows in result set"))
        })?;
    Ok(Json(row))
}

pub async fn logs_stats(
    State(db): State<Db>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    crate::auth::require_superuser(&db, &headers)?;

    // `logsStats` parses the filter itself and uses a distinct message.
    let filter = params.get("filter").map(String::as_str).unwrap_or("");
    let filter_sql = if filter.is_empty() {
        None
    } else {
        let expr = search::parse_limited(filter).map_err(|err| {
            ApiError::bad_request("Invalid filter format.").with_raw_data(json!(err.0))
        })?;
        Some(
            search::build_sql_simple(&expr, &log_filter_fields(), true).map_err(|err| {
                ApiError::bad_request("Invalid filter format.").with_raw_data(json!(err.0))
            })?,
        )
    };

    let aux = AUX_DB
        .get()
        .cloned()
        .ok_or_else(|| ApiError::internal("aux db not available"))?;
    let conn = aux
        .lock()
        .map_err(|_| ApiError::internal("aux lock poisoned"))?;
    // `core.LogsStats`: hourly grouped counts, with `types.DateTime` adding
    // the `.000Z` suffix that SQLite's `strftime` doesn't emit.
    let where_clause = filter_sql
        .as_ref()
        .map(|f| format!("WHERE {}", f.sql))
        .unwrap_or_default();
    let sql = format!(
        "SELECT strftime('%Y-%m-%d %H:00:00', created) || '.000Z' AS date,
                count(id) AS total
         FROM _logs
         {where_clause}
         GROUP BY date
         ORDER BY date ASC"
    );
    let sql_params: Vec<rusqlite::types::Value> = filter_sql
        .as_ref()
        .map(|f| f.params.iter().map(json_to_sqlite).collect())
        .unwrap_or_default();
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(sql_params.iter()), |r| {
            Ok(json!({
                "date": r.get::<_, String>(0)?,
                "total": r.get::<_, i64>(1)?,
            }))
        })
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row.map_err(|e| ApiError::internal(e.to_string()))?);
    }
    Ok(Json(Value::Array(items)))
}

pub async fn logs_truncate(
    State(db): State<Db>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    crate::auth::require_superuser(&db, &headers)?;
    let aux = AUX_DB
        .get()
        .cloned()
        .ok_or_else(|| ApiError::internal("aux db not available"))?;
    let conn = aux
        .lock()
        .map_err(|_| ApiError::internal("aux lock poisoned"))?;
    conn.execute("DELETE FROM _logs", [])
        .map_err(|e| ApiError::internal(e.to_string()))?;
    // `logsTruncate` reclaims disk space after the delete; a vacuum failure is
    // only logged as a warning by the oracle, so it must not fail the request.
    let _ = conn.execute_batch("VACUUM");
    Ok(StatusCode::NO_CONTENT)
}

struct RealtimeGuard(String);

impl Drop for RealtimeGuard {
    fn drop(&mut self) {
        crate::realtime::broker().unregister(&self.0);
    }
}

pub async fn realtime_connect(
    State(db): State<Db>,
    connect_info: Option<ConnectInfo<std::net::SocketAddr>>,
    headers: HeaderMap,
) -> axum::response::Response {
    use futures_util::stream;
    use std::time::Duration;

    let settings = {
        let conn = db.lock().unwrap();
        pb_core::settings::load(&conn).ok()
    }
    .unwrap_or_default();
    let addr = connect_info.map(|c| c.0);
    let ip = crate::rate_limit::real_ip(&headers, &settings, addr);

    let client_id = pb_core::ids::random_string(40);
    let rx = crate::realtime::broker().register(&client_id, &ip);
    let connect_data = format!(r#"{{"clientId":"{client_id}"}}"#);
    let guard = RealtimeGuard(client_id.clone());

    let stream = stream::unfold(
        (Some(rx), guard, false, client_id),
        move |(rx_opt, guard, sent, client_id)| {
            let connect_data = connect_data.clone();
            let client_id = client_id.clone();
            async move {
                if !sent {
                    let frame = format!(
                        "id:{}\nevent:PB_CONNECT\ndata:{}\n\n",
                        client_id, connect_data
                    );
                    return Some((
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(frame)),
                        (rx_opt, guard, true, client_id),
                    ));
                }
                let mut rx = rx_opt?;
                match tokio::time::timeout(Duration::from_secs(30), rx.recv()).await {
                    Ok(Some(msg)) => {
                        let frame = format!(
                            "id:{}\nevent:{}\ndata:{}\n\n",
                            client_id, msg.name, msg.data
                        );
                        Some((
                            Ok(axum::body::Bytes::from(frame)),
                            (Some(rx), guard, true, client_id),
                        ))
                    }
                    Ok(None) => None,
                    Err(_) => {
                        let frame = format!(":ping\n\n");
                        Some((
                            Ok(axum::body::Bytes::from(frame)),
                            (Some(rx), guard, true, client_id),
                        ))
                    }
                }
            }
        },
    );

    let body = axum::body::Body::from_stream(stream);
    axum::response::Response::builder()
        .status(200)
        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
        .header(axum::http::header::CACHE_CONTROL, "no-store")
        .header("X-Accel-Buffering", "no")
        .body(body)
        .unwrap()
}

pub async fn realtime_subscribe(
    State(db): State<Db>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    require_json(&headers)?;
    let form = parse_json_body(&body)?;

    let client_id = form.get("clientId").and_then(Value::as_str).unwrap_or("");
    if client_id.is_empty() {
        return Err(ApiError::form_validation(
            "",
            json!({"clientId": validation_required()}),
        ));
    }
    if client_id.chars().count() > 255 {
        return Err(ApiError::form_validation(
            "",
            json!({"clientId": validation_length(1, 255)}),
        ));
    }

    let mut subscriptions: Vec<String> = Vec::new();
    if let Some(raw) = form.get("subscriptions") {
        match raw {
            Value::Array(items) => {
                for item in items {
                    let Some(text) = item.as_str() else {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "",
                            json!({"subscriptions": {"code": "validation_invalid_type", "message": "Invalid value."}}),
                        ));
                    };
                    subscriptions.push(text.to_string());
                }
            }
            Value::Null => {}
            _ => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "",
                    json!({"subscriptions": {"code": "validation_invalid_type", "message": "Invalid value."}}),
                ));
            }
        }
    }
    if subscriptions.len() > 1000 {
        return Err(ApiError::form_validation(
            "",
            json!({"subscriptions": validation_length(0, 1000)}),
        ));
    }
    if subscriptions.iter().any(|s| s.chars().count() > 2500) {
        return Err(ApiError::form_validation(
            "",
            json!({"subscriptions": validation_length(0, 2500)}),
        ));
    }

    let broker = crate::realtime::broker();
    let Some((_stored_ip, stored_auth)) = broker.client_state(client_id) else {
        return Err(ApiError::not_found("Missing or invalid client id."));
    };

    let current_auth = load_auth(&db, &headers)
        .map(|auth| (auth.collection.id.clone(), auth.record.id().to_string()));

    // Only guest -> auth upgrades are allowed; any other auth change is forbidden.
    if let Some(existing) = &stored_auth {
        if current_auth.as_ref() != Some(existing) {
            return Err(ApiError::forbidden(
                "The current and the previous request authorization don't match.",
            ));
        }
    }

    broker.set_subscriptions(client_id, subscriptions, current_auth);

    // extra guard for modern browsers to require OAuth2 redirect confirmation
    // in case the origin of the request is from a different host
    if broker.has_subscription(client_id, crate::realtime::OAUTH2_SUBSCRIPTION_TOPIC) {
        let sec_fetch_site = headers
            .get("sec-fetch-site")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if !sec_fetch_site.is_empty()
            && sec_fetch_site != "same-origin"
            && sec_fetch_site != "same-site"
        {
            broker.set_client_value(
                client_id,
                crate::realtime::OAUTH2_REQUIRE_CONFIRMATION_KEY,
                "true".to_string(),
            );
        } else {
            broker.unset_client_value(client_id, crate::realtime::OAUTH2_REQUIRE_CONFIRMATION_KEY);
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

/// Broadcasts a record change to every subscribed realtime client, applying
/// the collection view/list API rule and the per-subscription `filter`.
/// Delete the `__pbinstaller@example.com` placeholder if it still exists.
///
/// Mirrors the `pbSuperusersRecordSaveExec` cleanup: a failure is logged by the
/// oracle and does not fail the create, so it is ignored here as well.
fn remove_installer_superuser(conn: &mut rusqlite::Connection) {
    use rusqlite::OptionalExtension as _;

    let Ok(Some(collection)) =
        Collection::find(conn, pb_core::superusers::COLLECTION_NAME_SUPERUSERS)
    else {
        return;
    };
    let installer_id: Option<String> = conn
        .query_row(
            "SELECT id FROM `_superusers` WHERE email = ?1 LIMIT 1",
            [pb_core::superusers::DEFAULT_INSTALLER_EMAIL],
            |row| row.get(0),
        )
        .optional()
        .ok()
        .flatten();
    let Some(installer_id) = installer_id else {
        return;
    };
    let Ok(Some(installer)) =
        pb_core::record_upsert::RecordModel::find_by_id(conn, &collection, &installer_id)
    else {
        return;
    };
    if let Ok(deleted) = pb_core::record_delete::delete_record(conn, &collection, &installer) {
        for item in deleted {
            broadcast_record(conn, &item.collection, &item.record, "delete");
        }
    }
}

fn broadcast_record(
    conn: &rusqlite::Connection,
    collection: &Collection,
    record: &pb_core::record_upsert::RecordModel,
    action: &str,
) {
    let clients = crate::realtime::broker().snapshot();
    if clients.is_empty() {
        return;
    }

    let record_id = record.id().to_string();
    let record_data = record.to_rule_data();

    for client in clients {
        let auth = match &client.auth {
            Some((collection_id, record_id)) => Collection::find(conn, collection_id)
                .ok()
                .flatten()
                .and_then(|auth_collection| {
                    Record::find_by_id(conn, &auth_collection, record_id)
                        .ok()
                        .flatten()
                        .map(|rec| AuthContext {
                            record: rec,
                            collection: auth_collection,
                        })
                }),
            None => None,
        };
        let is_superuser = auth.as_ref().map(|a| a.is_superuser()).unwrap_or(false);

        for topic in &client.subscriptions {
            let Some(specific) =
                crate::realtime::topic_matches(topic, &collection.id, &collection.name, &record_id)
            else {
                continue;
            };

            // The SDK registers its SSE listener under the *raw* subscription
            // string (including `?options=...`), so the event name must be the
            // untouched topic. Only the rule/filter checks use the options.
            let options = crate::realtime::subscription_options(topic);
            let request = RequestInfo {
                auth: auth.clone(),
                body: Map::new(),
                query: options.query.clone(),
                headers: options.headers.clone(),
                method: "GET".to_string(),
                context: "realtime".to_string(),
            };

            let rule = if specific {
                collection.view_rule.as_deref()
            } else {
                collection.list_rule.as_deref()
            };

            let allowed = if is_superuser {
                true
            } else {
                match rule {
                    None => false,
                    Some("") => true,
                    Some(rule) => {
                        let ctx = filter_context(conn, collection, is_superuser);
                        rule_matches_data(conn, rule, &record_data, &request, &ctx).unwrap_or(false)
                    }
                }
            };
            if !allowed {
                continue;
            }

            // `subscription.filter`: an extra client-side filter evaluated
            // against the stored record, in addition to the API rule.
            if let Some(filter) = options.query.get("filter").filter(|f| !f.is_empty()) {
                if !record_matches_filter(
                    conn,
                    collection,
                    filter,
                    &record_id,
                    &request,
                    is_superuser,
                ) {
                    continue;
                }
            }

            // Optional `expand` and `fields` from the subscription options.
            let mut record_json = record.to_api_json();
            let expand = options.query.get("expand").cloned().unwrap_or_default();
            if !expand.trim().is_empty() {
                let tree = build_expand_tree(&expand);
                expand_record(conn, collection, &mut record_json, &tree, &request);
            }
            if let Some(fields) = options.query.get("fields").filter(|f| !f.is_empty()) {
                let mut records = vec![record_json];
                project_fields(&mut records, fields);
                record_json = records.pop().unwrap_or(Value::Null);
            }
            // Go marshals the record as a map, so keys are alphabetical even
            // after `expand`/`fields` augment the payload.
            sort_top_level_keys(&mut record_json);

            let payload = json!({
                "record": record_json,
                "action": action,
            });

            let _ = client.sender.send(crate::realtime::Event {
                name: topic.clone(),
                data: payload.to_string(),
            });
        }
    }
}

/// Sorts a JSON object's top-level keys (Go marshals `map[string]any` sorted).
fn sort_top_level_keys(value: &mut Value) {
    let Value::Object(map) = value else {
        return;
    };
    let mut sorted: std::collections::BTreeMap<String, Value> = std::collections::BTreeMap::new();
    for (key, item) in std::mem::take(map) {
        sorted.insert(key, item);
    }
    for (key, item) in sorted {
        map.insert(key, item);
    }
}

/// `realtimeCanAccessRecord`'s subscription filter check: the filter is
/// evaluated against the stored row, not the in-memory record copy.
fn record_matches_filter(
    conn: &rusqlite::Connection,
    collection: &Collection,
    filter: &str,
    record_id: &str,
    request: &RequestInfo,
    is_superuser: bool,
) -> bool {
    let ctx = filter_context(conn, collection, is_superuser);
    let Ok(sf) = build_filter_sql_raw(&ctx, filter, request) else {
        return false;
    };
    let sql = format!(
        "SELECT 1 FROM {} WHERE {} = ? AND ({})",
        quote_table(&collection.name),
        pb_core::records::quote_ident("id"),
        sf.sql
    );
    let mut params: Vec<rusqlite::types::Value> =
        vec![rusqlite::types::Value::Text(record_id.to_string())];
    params.extend(sf.params.iter().map(json_to_sqlite));
    conn.query_row(&sql, rusqlite::params_from_iter(params), |_| Ok(()))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fresh() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        pb_core::migrations::migrate_data(&conn).unwrap();
        pb_core::seed::seed(&conn).unwrap();
        conn
    }

    fn create(conn: &mut rusqlite::Connection, body: serde_json::Value) -> Collection {
        let (kind, name) = pb_core::collection_write::factory_extract(&body).unwrap();
        let mut draft = pb_core::collection_write::factory(&kind, &name);
        pb_core::collection_write::apply_request(&mut draft, &body).unwrap();
        let all = Collection::load_all(conn).unwrap();
        pb_core::collection_write::save(conn, &mut draft, &all).unwrap();
        draft.collection
    }

    #[test]
    fn at_collection_refs_are_loaded_for_non_relation_bases() {
        let mut conn = fresh();
        create(
            &mut conn,
            json!({
                "type": "base", "name": "refteams",
                "fields": [{"name": "members", "type": "text"}]
            }),
        );
        let base = create(
            &mut conn,
            json!({
                "type": "base", "name": "refopen",
                "fields": [{"name": "title", "type": "text"}],
                "listRule": "@collection.refteams.members ?= @request.auth.id"
            }),
        );

        // The base has no relation field of its own, but the rule still needs
        // the referenced collection's metadata.
        assert!(!base
            .field_list()
            .items()
            .iter()
            .any(|f| pb_core::fields::field_type(f) == "relation"));
        let ctx = filter_context(&conn, &base, false);
        assert!(ctx.collections.contains_key("refteams"));
    }

    #[test]
    fn relation_sort_qualifies_outer_column_with_same_name() {
        let mut conn = fresh();
        let students = create(&mut conn, json!({"type": "base", "name": "sort_students"}));
        // The target has a `siswa` column too, which used to shadow the outer
        // `sort_jurnal.siswa` reference inside the correlated sort subquery.
        let users = create(
            &mut conn,
            json!({
                "type": "base",
                "name": "sort_users",
                "fields": [
                    {"name": "email", "type": "text"},
                    {"name": "siswa", "type": "relation", "collectionId": students.id}
                ]
            }),
        );
        let jurnal = create(
            &mut conn,
            json!({
                "type": "base",
                "name": "sort_jurnal",
                "fields": [
                    {"name": "siswa", "type": "relation", "collectionId": users.id}
                ]
            }),
        );

        conn.execute_batch(&format!(
            r#"
            INSERT INTO {students} (id) VALUES ('st1'), ('st2');
            INSERT INTO {users} (id, email, siswa) VALUES
                ('su1', 'a@x.test', 'st1'), ('su2', 'b@x.test', 'st2');
            INSERT INTO {jurnal} (id, siswa) VALUES ('r1', 'su2'), ('r2', 'su1');
            "#,
            students = quote_table(&students.name),
            users = quote_table(&users.name),
            jurnal = quote_table(&jurnal.name),
        ))
        .unwrap();

        let order = build_order(&conn, &jurnal, "siswa.email").unwrap();
        let sql = format!("SELECT id FROM {} {}", quote_table(&jurnal.name), order);
        let ids: Vec<String> = conn
            .prepare(&sql)
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(ids, vec!["r2".to_string(), "r1".to_string()]);
    }

    #[test]
    fn nested_relation_filter_qualifies_outer_column_with_same_name() {
        let mut conn = fresh();
        let students = create(
            &mut conn,
            json!({"type": "base", "name": "filter_students"}),
        );
        let users = create(
            &mut conn,
            json!({
                "type": "base",
                "name": "filter_users",
                "fields": [
                    {"name": "siswa", "type": "relation", "collectionId": students.id}
                ]
            }),
        );
        let jurnal = create(
            &mut conn,
            json!({
                "type": "base",
                "name": "filter_jurnal",
                "fields": [
                    {"name": "siswa", "type": "relation", "collectionId": users.id}
                ]
            }),
        );

        conn.execute_batch(&format!(
            r#"
            INSERT INTO {students} (id) VALUES ('st1'), ('st2');
            INSERT INTO {users} (id, siswa) VALUES ('su1', 'st1'), ('su2', 'st2');
            INSERT INTO {jurnal} (id, siswa) VALUES ('r1', 'su2'), ('r2', 'su1');
            "#,
            students = quote_table(&students.name),
            users = quote_table(&users.name),
            jurnal = quote_table(&jurnal.name),
        ))
        .unwrap();

        let request = RequestInfo::new(None, Map::new(), HashMap::new(), &HeaderMap::new(), "GET");
        let ctx = filter_context(&conn, &jurnal, true);
        let sf = build_filter_sql_raw(&ctx, "siswa.siswa.id = 'st1'", &request).unwrap();
        let sql = format!(
            "SELECT id FROM {} WHERE {}",
            quote_table(&jurnal.name),
            sf.sql
        );
        let params: Vec<rusqlite::types::Value> = sf.params.iter().map(json_to_sqlite).collect();
        let ids: Vec<String> = conn
            .prepare(&sql)
            .unwrap()
            .query_map(rusqlite::params_from_iter(params), |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(ids, vec!["r2".to_string()]);
    }

    #[test]
    fn content_types_cover_the_common_extensions() {
        assert_eq!(content_type_for("a.txt"), "text/plain; charset=utf-8");
        assert_eq!(content_type_for("a.json"), "application/json");
        assert_eq!(content_type_for("a.html"), "text/html; charset=utf-8");
        assert_eq!(content_type_for("a.xml"), "text/xml; charset=utf-8");
        assert_eq!(content_type_for("a.svg"), "image/svg+xml");
        assert_eq!(content_type_for("a.jxl"), "image/jxl");
        assert_eq!(content_type_for("a.unknown"), "application/octet-stream");
    }

    #[test]
    fn realtime_broadcast_keeps_the_raw_topic_and_applies_options() {
        let mut conn = fresh();
        let collection = create(
            &mut conn,
            json!({
                "type": "base", "name": "rttopic",
                "fields": [{"name": "title", "type": "text"}],
                "listRule": "", "viewRule": ""
            }),
        );
        let record_id = "rttopicrecord01";
        conn.execute(
            &format!(
                "INSERT INTO {} ({}, {}) VALUES (?1, ?2)",
                quote_table(&collection.name),
                pb_core::records::quote_ident("id"),
                pb_core::records::quote_ident("title"),
            ),
            rusqlite::params![record_id, "match"],
        )
        .unwrap();
        let record = pb_core::record_upsert::RecordModel::find_by_id(&conn, &collection, record_id)
            .unwrap()
            .unwrap();

        let broker = crate::realtime::broker();
        let suffix = pb_core::ids::random_string(10);
        let client_id = format!("test-{suffix}");
        let mut rx = broker.register(&client_id, "127.0.0.1");
        let plain = format!("rttopic/*?options={}", "%7B%7D");
        let filtered = format!(
            "rttopic/*?options={}",
            urlencoding::encode(&json!({"query": {"filter": "title = 'match'"}}).to_string())
        );
        broker.set_subscriptions(&client_id, vec![plain.clone(), filtered.clone()], None);

        broadcast_record(&conn, &collection, &record, "create");

        let first = rx.try_recv().expect("plain topic event");
        assert_eq!(first.name, plain);
        let second = rx.try_recv().expect("filtered topic event");
        assert_eq!(second.name, filtered);

        // The subscription filter suppresses records that don't match.
        conn.execute(
            &format!(
                "UPDATE {} SET {} = ?1 WHERE {} = ?2",
                quote_table(&collection.name),
                pb_core::records::quote_ident("title"),
                pb_core::records::quote_ident("id"),
            ),
            rusqlite::params!["other", record_id],
        )
        .unwrap();
        let record = pb_core::record_upsert::RecordModel::find_by_id(&conn, &collection, record_id)
            .unwrap()
            .unwrap();
        broadcast_record(&conn, &collection, &record, "update");

        let first = rx.try_recv().expect("plain topic still receives");
        assert_eq!(first.name, plain);
        assert!(rx.try_recv().is_err(), "filtered topic must be suppressed");
        broker.unregister(&client_id);
    }

    #[test]
    fn realtime_filter_allows_hidden_fields_for_superusers_only() {
        let mut conn = fresh();
        let collection = create(
            &mut conn,
            json!({
                "type": "base", "name": "rthidden",
                "fields": [
                    {"name": "title", "type": "text"},
                    {"name": "secret", "type": "text", "hidden": true}
                ]
            }),
        );
        let record_id = "rthiddenrecord1";
        conn.execute(
            &format!(
                "INSERT INTO {} ({}, {}, {}) VALUES (?1, ?2, ?3)",
                quote_table(&collection.name),
                pb_core::records::quote_ident("id"),
                pb_core::records::quote_ident("title"),
                pb_core::records::quote_ident("secret"),
            ),
            rusqlite::params![record_id, "visible", "topsecret"],
        )
        .unwrap();
        let request = RequestInfo::new(None, Map::new(), HashMap::new(), &HeaderMap::new(), "GET");
        let filter = "secret = 'topsecret'";
        assert!(record_matches_filter(
            &conn,
            &collection,
            filter,
            record_id,
            &request,
            true
        ));
        assert!(!record_matches_filter(
            &conn,
            &collection,
            filter,
            record_id,
            &request,
            false
        ));
    }

    fn test_storage_root() -> std::path::PathBuf {
        let suffix = pb_core::ids::random_string(10);
        std::env::temp_dir().join(format!("pb-rs-records-test-{suffix}"))
    }

    #[test]
    fn upload_guard_cleans_up_on_failure_and_keeps_on_commit() {
        let root = test_storage_root();
        let collection_id = "col123";
        let record_id = "rec123";

        // Failed create: files and the now-empty record dir are removed.
        {
            let mut guard =
                UploadedFilesGuard::with_root(root.clone(), collection_id, record_id, true);
            guard.write("a_1234567890.txt", b"one").unwrap();
            guard.write("b_1234567890.txt", b"two").unwrap();
            let dir = root.join(collection_id).join(record_id);
            assert!(dir.join("a_1234567890.txt").exists());
            assert!(dir.join("b_1234567890.txt").exists());
        }
        assert!(!root.join(collection_id).join(record_id).exists());

        // Failed update: new files are removed but the existing dir stays.
        let dir = root.join(collection_id).join(record_id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep.txt"), b"old").unwrap();
        {
            let mut guard =
                UploadedFilesGuard::with_root(root.clone(), collection_id, record_id, false);
            guard.write("new_1234567890.txt", b"new").unwrap();
        }
        assert!(!dir.join("new_1234567890.txt").exists());
        assert!(dir.join("keep.txt").exists());

        // Committed uploads stay in place.
        {
            let mut guard =
                UploadedFilesGuard::with_root(root.clone(), collection_id, record_id, true);
            guard.write("ok_1234567890.txt", b"ok").unwrap();
            guard.commit();
        }
        assert!(dir.join("ok_1234567890.txt").exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn delete_record_file_removes_thumbs_and_rejects_traversal() {
        let root = test_storage_root();
        let collection_id = "col123";
        let record_id = "rec123";
        let dir = root.join(collection_id).join(record_id);
        std::fs::create_dir_all(dir.join("thumbs_a_1234567890.txt")).unwrap();
        std::fs::write(dir.join("a_1234567890.txt"), b"data").unwrap();
        std::fs::write(
            dir.join("thumbs_a_1234567890.txt").join("thumb.png"),
            b"thumb",
        )
        .unwrap();

        // Path-like names are skipped.
        delete_record_file_in(&root, collection_id, record_id, "");
        delete_record_file_in(&root, collection_id, record_id, "../keep.txt");
        delete_record_file_in(&root, collection_id, record_id, "sub\\file.txt");
        assert!(dir.join("a_1234567890.txt").exists());
        assert!(dir.join("thumbs_a_1234567890.txt").exists());

        delete_record_file_in(&root, collection_id, record_id, "a_1234567890.txt");
        assert!(!dir.join("a_1234567890.txt").exists());
        assert!(!dir.join("thumbs_a_1234567890.txt").exists());
        assert!(dir.exists(), "the record directory itself is not removed");

        // Empty-dir cleanup only removes genuinely empty directories.
        delete_empty_record_dir_in(&root, collection_id, record_id);
        assert!(!dir.exists());
        let absent = root.join(collection_id).join("missing");
        delete_empty_record_dir_in(&root, collection_id, "missing");
        assert!(!absent.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn new_record_id_validation_rejects_duplicates_and_bad_ids() {
        let mut conn = fresh();
        let collection = create(
            &mut conn,
            json!({
                "type": "base", "name": "fidcheck",
                "fields": [{"name": "title", "type": "text"}]
            }),
        );
        conn.execute(
            &format!(
                "INSERT INTO {} (id) VALUES (?1)",
                quote_table(&collection.name)
            ),
            ["existing1234567"],
        )
        .unwrap();

        // Existing id -> validation_invalid_or_existing_id.
        let errors = pb_core::record_upsert::validate_new_record_id_for_files(
            &conn,
            &collection,
            "existing1234567",
        )
        .expect("duplicate id must be rejected");
        let value = errors_to_value(&errors);
        assert_eq!(value["id"]["code"], "validation_invalid_or_existing_id");
        assert_eq!(
            value["id"]["message"],
            "The model id is invalid or already exists."
        );

        // Fresh valid id passes.
        assert!(pb_core::record_upsert::validate_new_record_id_for_files(
            &conn,
            &collection,
            "freshid12345678"
        )
        .is_none());

        // Malformed ids fail the text field pattern/length validation.
        assert!(pb_core::record_upsert::validate_new_record_id_for_files(
            &conn,
            &collection,
            "../../evil"
        )
        .is_some());
    }
}
