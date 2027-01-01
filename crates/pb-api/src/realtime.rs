//! Minimal realtime subscriptions broker.
//!
//! Mirrors the parts of `tools/subscriptions` + `apis/realtime.go` that matter
//! for API compatibility: one long-lived SSE connection per client, a
//! `PB_CONNECT` handshake event, topic subscriptions and record change
//! broadcasts filtered through the collection API rules.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use tokio::sync::mpsc;

/// `oauth2SubscriptionTopic`: the special subscription used by the OAuth2
/// "all in one" flow.
pub const OAUTH2_SUBSCRIPTION_TOPIC: &str = "@oauth2";

/// `oauth2RequireConfirmationStoreKey`: client store flag set when an OAuth2
/// subscription is made from a cross-site browser context.
pub const OAUTH2_REQUIRE_CONFIRMATION_KEY: &str = "@oauth2RequireConfirmation";

/// A single SSE message (`subscriptions.Message`).
#[derive(Clone, Debug)]
pub struct Event {
    pub name: String,
    pub data: String,
}

/// Snapshot of a registered client used while broadcasting.
#[derive(Clone)]
pub struct ClientHandle {
    pub id: String,
    pub subscriptions: Vec<String>,
    /// `(collectionId, recordId)` of the auth record at subscribe time.
    pub auth: Option<(String, String)>,
    pub sender: mpsc::UnboundedSender<Event>,
}

struct ClientEntry {
    id: String,
    ip: String,
    /// Arbitrary client-scoped values (e.g. pending OAuth2 redirect data).
    store: HashMap<String, String>,
    subscriptions: Vec<String>,
    auth: Option<(String, String)>,
    sender: mpsc::UnboundedSender<Event>,
}

pub struct Broker {
    clients: Mutex<HashMap<String, ClientEntry>>,
}

static BROKER: OnceLock<Broker> = OnceLock::new();

pub fn broker() -> &'static Broker {
    BROKER.get_or_init(|| Broker {
        clients: Mutex::new(HashMap::new()),
    })
}

impl Broker {
    pub fn register(&self, id: &str, ip: &str) -> mpsc::UnboundedReceiver<Event> {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Ok(mut clients) = self.clients.lock() {
            clients.insert(
                id.to_string(),
                ClientEntry {
                    id: id.to_string(),
                    ip: ip.to_string(),
                    store: HashMap::new(),
                    subscriptions: Vec::new(),
                    auth: None,
                    sender: tx,
                },
            );
        }
        rx
    }

    pub fn unregister(&self, id: &str) {
        if let Ok(mut clients) = self.clients.lock() {
            clients.remove(id);
        }
    }

    /// Returns `false` when the client id is unknown.
    pub fn set_subscriptions(
        &self,
        id: &str,
        subscriptions: Vec<String>,
        auth: Option<(String, String)>,
    ) -> bool {
        let Ok(mut clients) = self.clients.lock() else {
            return false;
        };
        let Some(client) = clients.get_mut(id) else {
            return false;
        };
        client.subscriptions = subscriptions;
        client.auth = auth;
        true
    }

    /// `(ip, auth)` of an existing client.
    pub fn client_state(&self, id: &str) -> Option<(String, Option<(String, String)>)> {
        let clients = self.clients.lock().ok()?;
        clients.get(id).map(|c| (c.ip.clone(), c.auth.clone()))
    }

    /// Stores an arbitrary client-scoped value (used for pending OAuth2
    /// redirect data). Returns `false` when the client id is unknown.
    pub fn set_client_value(&self, id: &str, key: &str, value: String) -> bool {
        let Ok(mut clients) = self.clients.lock() else {
            return false;
        };
        let Some(client) = clients.get_mut(id) else {
            return false;
        };
        client.store.insert(key.to_string(), value);
        true
    }

    /// Reads a client-scoped value previously set with [`Self::set_client_value`].
    pub fn get_client_value(&self, id: &str, key: &str) -> Option<String> {
        let clients = self.clients.lock().ok()?;
        clients.get(id).and_then(|c| c.store.get(key).cloned())
    }

    /// Removes a client-scoped value (`Client.Unset`). Returns `false` when the
    /// client id is unknown.
    pub fn unset_client_value(&self, id: &str, key: &str) -> bool {
        let Ok(mut clients) = self.clients.lock() else {
            return false;
        };
        let Some(client) = clients.get_mut(id) else {
            return false;
        };
        client.store.remove(key);
        true
    }

    pub fn subscriptions(&self, id: &str) -> Option<Vec<String>> {
        let clients = self.clients.lock().ok()?;
        clients.get(id).map(|c| c.subscriptions.clone())
    }

    pub fn has_subscription(&self, id: &str, topic: &str) -> bool {
        self.subscriptions(id)
            .map(|subs| subs.iter().any(|s| subscription_topic(s) == topic))
            .unwrap_or(false)
    }

    pub fn unsubscribe(&self, id: &str, topic: &str) {
        if let Ok(mut clients) = self.clients.lock() {
            if let Some(client) = clients.get_mut(id) {
                client
                    .subscriptions
                    .retain(|s| subscription_topic(s) != topic);
            }
        }
    }

    pub fn send(&self, id: &str, event: Event) {
        if let Ok(clients) = self.clients.lock() {
            if let Some(client) = clients.get(id) {
                let _ = client.sender.send(event);
            }
        }
    }

    pub fn snapshot(&self) -> Vec<ClientHandle> {
        let Ok(clients) = self.clients.lock() else {
            return Vec::new();
        };
        clients
            .values()
            .map(|c| ClientHandle {
                id: c.id.clone(),
                subscriptions: c.subscriptions.clone(),
                auth: c.auth.clone(),
                sender: c.sender.clone(),
            })
            .collect()
    }
}

/// Extracts the topic part of a subscription (`topic?options=...`).
pub fn subscription_topic(raw: &str) -> &str {
    raw.split('?').next().unwrap_or(raw)
}

/// `tools/subscriptions.DefaultClient.Subscribe` options: the `options` query
/// parameter holds a JSON object with `query` and `headers` maps.
#[derive(Clone, Debug, Default)]
pub struct SubscriptionOptions {
    pub query: std::collections::HashMap<String, String>,
    pub headers: std::collections::HashMap<String, String>,
}

/// Go's `cast.ToString` for the JSON values accepted in subscription options.
fn option_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Bool(flag) => flag.to_string(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// `X-Token` -> `x_token` (the oracle normalizes option header names with
/// `inflector.Snakecase`).
fn snakecase_header(name: &str) -> String {
    let mut out = String::new();
    for (index, ch) in name.chars().enumerate() {
        if matches!(ch, '-' | ' ') {
            out.push('_');
        } else if ch.is_ascii_uppercase() {
            if index > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parses `topic?options=<urlencoded json>` into the normalized query/headers.
pub fn subscription_options(raw: &str) -> SubscriptionOptions {
    let Some((_, query_string)) = raw.split_once('?') else {
        return SubscriptionOptions::default();
    };
    let mut encoded = None;
    for pair in query_string.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "options" {
            encoded = Some(value);
            break;
        }
    }
    let Some(encoded) = encoded else {
        return SubscriptionOptions::default();
    };
    let decoded = urlencoding::decode(encoded)
        .map(|text| text.into_owned())
        .unwrap_or_else(|_| encoded.to_string());
    let Ok(serde_json::Value::Object(mut root)) =
        serde_json::from_str::<serde_json::Value>(&decoded)
    else {
        return SubscriptionOptions::default();
    };

    let mut options = SubscriptionOptions::default();
    if let Some(serde_json::Value::Object(query)) = root.remove("query") {
        for (key, value) in query {
            options.query.insert(key, option_string(&value));
        }
    }
    if let Some(serde_json::Value::Object(headers)) = root.remove("headers") {
        for (key, value) in headers {
            options
                .headers
                .insert(snakecase_header(&key), option_string(&value));
        }
    }
    options
}

/// Returns `Some(specific)` when `topic` targets the given record:
/// `specific = true` for `collection/recordId`, `false` for
/// `collection`/`collection/*` (list topics).
pub fn topic_matches(
    topic: &str,
    collection_id: &str,
    collection_name: &str,
    record_id: &str,
) -> Option<bool> {
    let base = subscription_topic(topic);
    if base == collection_id || base == collection_name {
        return Some(false);
    }
    if base == format!("{collection_id}/*") || base == format!("{collection_name}/*") {
        return Some(false);
    }
    if base == format!("{collection_id}/{record_id}")
        || base == format!("{collection_name}/{record_id}")
    {
        return Some(true);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_options_are_normalized() {
        let raw = "posts/*?options=%7B%22query%22%3A%7B%22filter%22%3A%22title%20%3D%20%27x%27%22%7D%2C%22headers%22%3A%7B%22X-Token%22%3A%22abc%22%7D%7D";
        let options = subscription_options(raw);
        assert_eq!(options.query.get("filter").unwrap(), "title = 'x'");
        assert_eq!(options.headers.get("x_token").unwrap(), "abc");

        // The SDK sends `{}` when the caller passes an empty options object.
        let empty = subscription_options("posts/*?options=%7B%7D");
        assert!(empty.query.is_empty());
        assert!(empty.headers.is_empty());

        // No options / invalid JSON falls back to empty maps.
        assert!(subscription_options("posts/*").query.is_empty());
        assert!(subscription_options("posts/*?options=nope")
            .query
            .is_empty());
    }

    #[test]
    fn client_values_roundtrip_and_unset() {
        let broker = broker();
        let id = format!("store-{}", pb_core::ids::random_string(10));
        let _rx = broker.register(&id, "127.0.0.1");
        assert!(broker.set_client_value(&id, OAUTH2_REQUIRE_CONFIRMATION_KEY, "true".into()));
        assert_eq!(
            broker
                .get_client_value(&id, OAUTH2_REQUIRE_CONFIRMATION_KEY)
                .as_deref(),
            Some("true")
        );
        assert!(broker.unset_client_value(&id, OAUTH2_REQUIRE_CONFIRMATION_KEY));
        assert_eq!(
            broker.get_client_value(&id, OAUTH2_REQUIRE_CONFIRMATION_KEY),
            None
        );
        // Unknown clients are rejected without panicking.
        assert!(!broker.set_client_value("missing-client", "k", "v".into()));
        assert!(!broker.unset_client_value("missing-client", "k"));
        broker.unregister(&id);
    }

    #[test]
    fn topics_match_with_options_suffix() {
        assert_eq!(
            topic_matches("posts/*?options=%7B%7D", "pbc_1", "posts", "rec"),
            Some(false)
        );
        assert_eq!(
            topic_matches("posts/rec?options=%7B%7D", "pbc_1", "posts", "rec"),
            Some(true)
        );
    }
}
