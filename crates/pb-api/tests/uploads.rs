//! File upload parity tests (v0.43.2/v0.43.3 `#8384` hardening).
//!
//! Kept in a separate integration-test binary because `records::DATA_DIR` is a
//! process-wide `OnceLock` and the in-crate backup test also sets it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use pb_api::auth::Db;
use pb_core::collections::Collection;
use pb_core::tokens;
use serde_json::{json, Value};
use tower::ServiceExt;

fn test_dir() -> PathBuf {
    let suffix = pb_core::ids::random_string(10);
    std::env::temp_dir().join(format!("pb-rs-uploads-{suffix}"))
}

fn multipart(parts: &[(&str, Option<&str>, &[u8])]) -> (String, Vec<u8>) {
    let boundary = "----pb-rs-uploads-boundary";
    let mut body = Vec::new();
    for (name, filename, data) in parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        match filename {
            Some(filename) => body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: text/plain\r\n\r\n"
                )
                .as_bytes(),
            ),
            None => body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            ),
        }
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, token)
        .extension(ConnectInfo("127.0.0.1:1234".parse::<SocketAddr>().unwrap()));
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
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
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, value)
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[tokio::test]
async fn multipart_uploads_validate_and_clean_up_on_failure() {
    let dir = test_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join(pb_core::DATA_DB);

    let token = {
        let conn = pb_core::db::open(&db_path).unwrap();
        pb_core::migrations::migrate_data(&conn).unwrap();
        pb_core::seed::seed(&conn).unwrap();
        let record =
            pb_core::superusers::upsert(&conn, "admin@example.com", "pass12345678").unwrap();
        let collection =
            Collection::find(&conn, pb_core::superusers::COLLECTION_NAME_SUPERUSERS)
                .unwrap()
                .unwrap();
        let secret = collection.token_secret("authToken").unwrap();
        let key = tokens::signing_key(record.token_key(), secret);
        let claims = tokens::RecordClaims::auth(record.id(), &collection.id, false);
        tokens::new_jwt(&claims, &key, 3600).unwrap()
    };

    let db = Db::open(&db_path, 4).unwrap();
    let app = pb_api::router(db, None, Some(dir.clone()), None, None, None);

    // Collection with two file fields (single + multi-select) and a required
    // text field used to force a submit-time validation failure.
    let (status, collection) = send(
        &app,
        "POST",
        "/api/collections",
        &token,
        Some("application/json"),
        serde_json::to_vec(&json!({
            "type": "base",
            "name": "fint",
            "fields": [
                {"name": "title", "type": "text"},
                {"name": "must", "type": "text", "required": true},
                {"name": "one", "type": "file", "maxSelect": 1},
                {"name": "many", "type": "file", "maxSelect": 5}
            ]
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "create collection failed: {collection}");
    let collection_id = collection["id"].as_str().unwrap().to_string();
    let storage_root = dir.join("storage").join(&collection_id);

    // 1. Multi-file-field create succeeds and stores files under the record id.
    let record_id = "record000000001";
    let (ct, body) = multipart(&[
        ("id", None, record_id.as_bytes()),
        ("title", None, b"first"),
        ("must", None, b"yes"),
        ("one", Some("a.txt"), b"hello"),
        ("many", Some("b.txt"), b"bee"),
        ("many", Some("c.txt"), b"cee"),
    ]);
    let (status, created) = send(
        &app,
        "POST",
        "/api/collections/fint/records",
        &token,
        Some(&ct),
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "multipart create failed: {created}");
    assert_eq!(created["id"], record_id);
    let one_name = created["one"].as_str().unwrap().to_string();
    let many_names: Vec<String> = created["many"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(many_names.len(), 2, "both files in the multi field: {created}");

    let record_dir = storage_root.join(record_id);
    let stored = file_names(&record_dir);
    assert!(stored.contains(&one_name), "single file stored: {stored:?}");
    for name in &many_names {
        assert!(stored.contains(name), "multi file stored: {stored:?}");
    }
    assert_eq!(stored.len(), 3);

    // 2. Duplicate id with upload is rejected before writing and leaves the
    // existing record directory untouched.
    let (ct, body) = multipart(&[
        ("id", None, record_id.as_bytes()),
        ("must", None, b"dup"),
        ("one", Some("dup.txt"), b"duplicate"),
    ]);
    let (status, duplicate) = send(
        &app,
        "POST",
        "/api/collections/fint/records",
        &token,
        Some(&ct),
        body,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "duplicate response: {duplicate}");
    assert_eq!(
        duplicate["data"]["id"]["code"], "validation_invalid_or_existing_id",
        "duplicate envelope: {duplicate}"
    );
    assert_eq!(
        duplicate["data"]["id"]["message"],
        "The model id is invalid or already exists."
    );
    assert_eq!(file_names(&record_dir), stored);

    // 3. A traversal-shaped id is rejected by validation and writes nothing.
    let (ct, body) = multipart(&[
        ("id", None, b"../../evil"),
        ("must", None, b"evil"),
        ("one", Some("evil.txt"), b"evil"),
    ]);
    let (status, evil) = send(
        &app,
        "POST",
        "/api/collections/fint/records",
        &token,
        Some(&ct),
        body,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "traversal response: {evil}");
    assert!(evil["data"]["id"].is_object(), "id validation error: {evil}");
    assert!(!dir.join("storage").join("evil").exists());
    assert!(!dir.join("storage").join("..").join("evil").exists());

    // 4. Submit-time validation failure cleans up uploaded files and the
    // newly created empty record directory.
    let dirs_before_failure = file_names(&storage_root);
    let failed_id = "failed000000001";
    let (ct, body) = multipart(&[
        ("id", None, failed_id.as_bytes()),
        // `must` is omitted -> required validation failure after files are written.
        ("one", Some("fail.txt"), b"fail"),
        ("many", Some("fail2.txt"), b"fail2"),
    ]);
    let (status, invalid) = send(
        &app,
        "POST",
        "/api/collections/fint/records",
        &token,
        Some(&ct),
        body,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "invalid response: {invalid}");
    assert_eq!(invalid["data"]["must"]["code"], "validation_required");
    assert_eq!(
        file_names(&storage_root),
        dirs_before_failure,
        "failed create must remove its uploaded files and empty dir"
    );
    assert!(!storage_root.join(failed_id).exists());

    // 5. Failed update cleans up new files but keeps the old ones.
    let (ct, body) = multipart(&[
        // `must` submitted empty -> required validation failure.
        ("must", None, b""),
        ("one", Some("new.txt"), b"new"),
    ]);
    let (status, failed_update) = send(
        &app,
        "PATCH",
        &format!("/api/collections/fint/records/{record_id}"),
        &token,
        Some(&ct),
        body,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "failed update: {failed_update}");
    assert_eq!(file_names(&record_dir), stored, "old files must remain intact");

    // 6. Successful update replaces the old file and removes it (and its thumbs
    // directory) after commit.
    std::fs::create_dir_all(record_dir.join(format!("thumbs_{one_name}"))).unwrap();
    std::fs::write(
        record_dir.join(format!("thumbs_{one_name}")).join("thumb.webp"),
        b"thumb",
    )
    .unwrap();
    let (ct, body) = multipart(&[
        ("must", None, b"updated"),
        ("one", Some("replacement.txt"), b"replaced"),
    ]);
    let (status, updated) = send(
        &app,
        "PATCH",
        &format!("/api/collections/fint/records/{record_id}"),
        &token,
        Some(&ct),
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "update failed: {updated}");
    let new_name = updated["one"].as_str().unwrap().to_string();
    assert_ne!(new_name, one_name);
    let after = file_names(&record_dir);
    assert!(after.contains(&new_name), "new file stored: {after:?}");
    assert!(after.contains(&many_names[0]) && after.contains(&many_names[1]));
    assert!(
        !after.contains(&one_name),
        "replaced file must be deleted: {after:?}"
    );
    assert!(
        !after.contains(&format!("thumbs_{one_name}")),
        "replaced file thumbs must be deleted: {after:?}"
    );
    assert_eq!(std::fs::read(record_dir.join(&new_name)).unwrap(), b"replaced");
    assert_eq!(std::fs::read(record_dir.join(&many_names[0])).unwrap(), b"bee");

    let _ = std::fs::remove_dir_all(&dir);
}
