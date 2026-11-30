//! The wire format of `GET /v1/sync` and the decoded snapshot held in the
//! cache.
//!
//! These types are internal on purpose: they mirror the backend's JSON, and
//! exporting them would put the server's wire format into this crate's semver
//! contract.

use std::collections::HashMap;

use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;

/// Deserialise a JSON string straight into a `SecretString` so the plaintext is
/// zeroised on drop and never reaches a `Debug` rendering.
fn deserialize_secret<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    Ok(SecretString::new(value.into_boxed_str()))
}

/// Raw JSON response from `GET /v1/sync`.
#[derive(Debug, Deserialize)]
pub(crate) struct SyncResponse {
    #[allow(dead_code)]
    pub synced_at: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub service_kind: String,
    #[serde(default)]
    pub configs: HashMap<String, ConfigEntry>,
    /// Absent entirely for `wxp_` keys - the server never sends the field.
    #[serde(default)]
    pub secrets: HashMap<String, SecretEntry>,
    #[serde(default)]
    pub flags: HashMap<String, FlagEntry>,
    /// Read loosely, so a malformed entry never fails a sync.
    #[serde(default)]
    pub errors: Value,
}

/// A resource the server reported it did not deliver, and why. Never carries a value.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SyncError {
    /// `secret_not_set`, `config_unresolved_secret`, or a code a newer server adds.
    pub code: String,
    /// `secret` or `config`.
    pub resource_type: String,
    /// The key of the resource that was not delivered.
    pub key: String,
    /// `config_unresolved_secret` only: the secret the config references.
    pub secret: Option<String>,
    /// A sentence explaining the omission.
    pub detail: String,
}

/// At most this many entries are kept from one sync.
const MAX_SYNC_ERRORS: usize = 200;
const MAX_SYNC_ERROR_ID_LEN: usize = 128;
const MAX_SYNC_ERROR_DETAIL_LEN: usize = 512;

/// Strip control characters and bound length to prevent log injection.
fn sanitize_error_field(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The well-formed entries of a sync payload's `errors` array.
pub(crate) fn parse_sync_errors(raw: &Value) -> Vec<SyncError> {
    let text = |v: &Value, k: &str, max_len: usize| {
        v.get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_error_field(s, max_len))
    };
    raw.as_array()
        .map(|items| {
            items
                .iter()
                .take(MAX_SYNC_ERRORS)
                .filter_map(|item| {
                    Some(SyncError {
                        code: text(item, "code", MAX_SYNC_ERROR_ID_LEN)?,
                        resource_type: text(item, "resource_type", MAX_SYNC_ERROR_ID_LEN)?,
                        key: text(item, "key", MAX_SYNC_ERROR_ID_LEN)?,
                        secret: text(item, "secret", MAX_SYNC_ERROR_ID_LEN),
                        detail: text(item, "detail", MAX_SYNC_ERROR_DETAIL_LEN).unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ConfigEntry {
    pub value: Value,
    #[allow(dead_code)]
    pub source: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretEntry {
    #[serde(deserialize_with = "deserialize_secret")]
    pub value: SecretString,
    #[allow(dead_code)]
    pub version: u32,
    /// `text` or `file`. An empty string is treated as `text` for backwards
    /// compatibility.
    #[serde(default, rename = "type")]
    pub secret_type: String,
    #[allow(dead_code)]
    pub source: String,
}

impl SecretEntry {
    pub(crate) fn is_file(&self) -> bool {
        self.secret_type == "file"
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct FlagEntry {
    pub is_active: bool,
    #[allow(dead_code)]
    pub source: String,
}

/// Decoded snapshot held in the in-memory cache.
#[derive(Debug, Default)]
pub(crate) struct SyncSnapshot {
    pub key_type: String,
    pub service_kind: String,
    pub configs: HashMap<String, ConfigEntry>,
    pub secrets: HashMap<String, SecretEntry>,
    /// Pre-extracted `is_active` booleans keyed by flag name.
    pub flags: HashMap<String, bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn deserializes_a_secret_key_payload() {
        let json = r#"{
            "synced_at": "2026-06-01T10:00:00Z",
            "key_type": "sk",
            "service_kind": "backend",
            "configs": {"MY_CONFIG": {"value": "hello", "source": "service"}},
            "secrets": {"DB_PASS": {"value": "s3cr3t", "version": 1, "type": "text", "source": "service"}},
            "flags": {"my-flag": {"is_active": true, "source": "service"}}
        }"#;
        let resp: SyncResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(resp.key_type, "sk");
        assert_eq!(resp.service_kind, "backend");
        assert!(resp.configs.contains_key("MY_CONFIG"));
        assert_eq!(resp.secrets["DB_PASS"].value.expose_secret(), "s3cr3t");
        assert!(resp.flags["my-flag"].is_active);
    }

    #[test]
    fn a_secret_entry_never_renders_its_value() {
        let json = r#"{
            "synced_at": "2026-06-01T10:00:00Z",
            "key_type": "sk",
            "secrets": {"DB_PASS": {"value": "s3cr3t", "version": 1, "type": "text", "source": "service"}}
        }"#;
        let resp: SyncResponse = serde_json::from_str(json).expect("deserialize");
        let rendered = format!("{:?}", resp.secrets["DB_PASS"]);
        assert!(
            !rendered.contains("s3cr3t"),
            "Debug leaked the secret value: {rendered}"
        );
    }

    #[test]
    fn a_public_key_payload_has_no_secrets_field() {
        let json = r#"{
            "synced_at": "2026-06-01T10:00:00Z",
            "key_type": "pk",
            "service_kind": "frontend",
            "configs": {},
            "flags": {}
        }"#;
        let resp: SyncResponse = serde_json::from_str(json).expect("deserialize");
        assert!(resp.secrets.is_empty());
    }

    #[test]
    fn file_type_secrets_are_identified() {
        let entry = SecretEntry {
            value: SecretString::new("content".into()),
            version: 1,
            secret_type: "file".into(),
            source: "service".into(),
        };
        assert!(entry.is_file());
        let text = SecretEntry {
            value: SecretString::new("content".into()),
            version: 1,
            secret_type: String::new(),
            source: "service".into(),
        };
        assert!(!text.is_file(), "an empty type is text for compatibility");
    }

    #[test]
    fn sync_errors_keep_only_well_formed_entries() {
        let raw = serde_json::json!([
            "not an object",
            {"code": "secret_not_set", "resource_type": "secret"},
            {"code": 7, "resource_type": "secret", "key": "k"},
            {"code": "config_unresolved_secret", "resource_type": "config", "key": "db_url", "secret": "db_pass", "detail": "no value"},
            {"code": "secret_not_set", "resource_type": "secret", "key": "api_token"}
        ]);
        let parsed = parse_sync_errors(&raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].secret.as_deref(), Some("db_pass"));
        assert_eq!(parsed[1].detail, "");
        assert!(parse_sync_errors(&serde_json::json!("nope")).is_empty());
        let many: Vec<Value> = (0..250)
            .map(|i| serde_json::json!({"code": "c", "resource_type": "t", "key": format!("k{i}")}))
            .collect();
        assert_eq!(parse_sync_errors(&Value::Array(many)).len(), 200);
    }

    /// Integers beyond 2^53 must survive the decode path exactly - an id, an
    /// amount in minor units, or a nanosecond timestamp must not be rounded.
    #[test]
    fn large_integers_survive_the_decode_path() {
        let json = r#"{
            "synced_at": "2026-06-01T10:00:00Z",
            "key_type": "sk",
            "configs": {
                "BIG": {"value": 9007199254740993, "source": "service"},
                "MAX": {"value": 18446744073709551615, "source": "service"},
                "NEG": {"value": -9007199254740993, "source": "service"}
            }
        }"#;
        let resp: SyncResponse = serde_json::from_str(json).expect("deserialize");
        assert_eq!(resp.configs["BIG"].value.as_u64(), Some(9007199254740993));
        assert_eq!(resp.configs["MAX"].value.as_u64(), Some(u64::MAX));
        assert_eq!(resp.configs["NEG"].value.as_i64(), Some(-9007199254740993));
        // And they round-trip back to the same text, not to 9.00719925474099e15.
        assert_eq!(resp.configs["BIG"].value.to_string(), "9007199254740993");
    }
}
