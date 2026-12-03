//! Integration tests for the async Nexus client.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mockito::{Matcher, Server, ServerGuard};
use westyx_nexus::{
    ExposeSecret, NexusClient, NexusConfig, NexusError, WifConfig, WifCredential,
    blocking_token_source,
};

const SK_BODY: &str = r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend",
    "configs":{"MY_CONFIG":{"value":"hello","source":"service"}},
    "secrets":{"DB_PASS":{"value":"s3cr3t","version":1,"type":"text","source":"service"}},
    "flags":{"my-flag":{"is_active":true,"source":"service"}}}"#;

const EMPTY_SK_BODY: &str = r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend","configs":{},"secrets":{},"flags":{}}"#;

/// One flag on and one off, so a three-state assertion has something to say.
const TWO_FLAG_BODY: &str = r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend",
    "configs":{},"secrets":{},
    "flags":{"on-flag":{"is_active":true,"source":"service"},"off-flag":{"is_active":false,"source":"service"}}}"#;

const PK_BODY: &str = r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"pk","service_kind":"frontend","configs":{},"flags":{}}"#;

fn config(server: &ServerGuard, api_key: &str) -> NexusConfig {
    NexusConfig {
        api_key: api_key.into(),
        endpoint: server.url(),
        ..Default::default()
    }
}

async fn sk_client(server: &mut ServerGuard) -> NexusClient {
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(EMPTY_SK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;
    NexusClient::create(config(server, "wxs_test"))
        .await
        .expect("create")
}

async fn pk_client(server: &mut ServerGuard) -> NexusClient {
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(PK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;
    NexusClient::create(config(server, "wxp_test"))
        .await
        .expect("create")
}

// ── reads ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn create_reads_configs_secrets_flags() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(SK_BODY)
        .create_async()
        .await;

    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .expect("create should succeed");

    assert_eq!(
        client.get_config("MY_CONFIG").unwrap().as_str().unwrap(),
        "hello"
    );
    assert_eq!(
        client.get_secret("DB_PASS").unwrap().expose_secret(),
        "s3cr3t"
    );
    assert!(client.get_flag("my-flag", false));
    assert!(!client.get_flag("nonexistent", false));
    assert_eq!(client.find_flag("my-flag"), Some(true));
    assert_eq!(client.find_flag("nonexistent"), None);
    assert_eq!(client.kind(), "backend");
    assert_eq!(client.key_type(), "sk");
    assert!(client.synced_at().is_some());
    assert_eq!(client.get_all_configs().len(), 1);
    assert_eq!(client.get_all_flags().len(), 1);
}

#[tokio::test]
async fn create_401_returns_unauthorized() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(401)
        .create_async()
        .await;
    let result = NexusClient::create(config(&server, "wxs_bad")).await;
    assert!(matches!(result, Err(NexusError::Unauthorized)));
}

#[tokio::test]
async fn public_key_cannot_read_secrets() {
    let mut server = Server::new_async().await;
    let client = pk_client(&mut server).await;
    assert!(matches!(
        client.get_secret("any"),
        Err(NexusError::PublicKeyRestricted)
    ));
    assert!(matches!(
        client.get_secret_file_path("any"),
        Err(NexusError::PublicKeyRestricted)
    ));
}

#[tokio::test]
async fn a_backend_pk_classification_refuses_secrets_without_the_wxp_prefix() {
    // The api key carries no `wxp_` prefix, so the local classification is
    // `sk`; the backend reports `key_type` `pk`. The guard must refuse on the
    // backend signal alone. `service_kind` is `backend` so the ServiceKindMismatch
    // path does not fire and only the key-type signal is under test.
    let mut server = Server::new_async().await;
    let body = r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"pk","service_kind":"backend","configs":{},"secrets":{},"flags":{}}"#;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(body)
        .expect_at_least(1)
        .create_async()
        .await;
    let client = NexusClient::create(config(&server, "plain_key_no_prefix"))
        .await
        .expect("create");
    assert!(matches!(
        client.get_secret("any"),
        Err(NexusError::PublicKeyRestricted)
    ));
    assert!(matches!(
        client.set_secret("k", "v").await,
        Err(NexusError::PublicKeyRestricted)
    ));
}

#[tokio::test]
async fn the_api_client_does_not_follow_a_redirect() {
    // A 302 on /v1/sync points at /leaked. A client that followed it would
    // resend X-Nexus-API-Key to the redirect target, so create must fail and
    // /leaked must never be reached.
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(302)
        .with_header("Location", "/leaked")
        .create_async()
        .await;
    let leaked = server
        .mock("GET", "/leaked")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(SK_BODY)
        .expect(0)
        .create_async()
        .await;
    let result = NexusClient::create(config(&server, "wxs_test")).await;
    assert!(
        result.is_err(),
        "create must fail rather than follow the redirect"
    );
    leaked.assert_async().await;
}

#[tokio::test]
async fn etag_304_preserves_the_cache() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_header("ETag", "\"abc123\"")
        .with_body(SK_BODY)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/sync")
        .match_header("If-None-Match", "\"abc123\"")
        .with_status(304)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        ttl: Some(Duration::from_secs(1)),
        ..config(&server, "wxs_test")
    })
    .await
    .unwrap();

    client.sync().await.expect("304 should succeed");
    assert_eq!(
        client.get_secret("DB_PASS").unwrap().expose_secret(),
        "s3cr3t"
    );
    assert!(client.synced_at().is_some());
}

// ── writes ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn set_secret_sends_the_right_body() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    let mock = server
        .mock("POST", "/v1/secrets")
        .with_status(201)
        .match_header("X-Nexus-API-Key", "wxs_test")
        .match_body(Matcher::Json(serde_json::json!({
            "key": "db.password", "value": "hunter2", "type": "text"
        })))
        .create_async()
        .await;

    client.set_secret("db.password", "hunter2").await.unwrap();
    mock.assert_async().await;
}

#[tokio::test]
async fn write_paths_reject_a_public_key_before_any_http_call() {
    let mut server = Server::new_async().await;
    let client = pk_client(&mut server).await;
    assert!(matches!(
        client.set_secret("k", "v").await,
        Err(NexusError::PublicKeyRestricted)
    ));
    assert!(matches!(
        client.delete_secret("k").await,
        Err(NexusError::PublicKeyRestricted)
    ));
    assert!(matches!(
        client.delete_secret_version("k", 1).await,
        Err(NexusError::PublicKeyRestricted)
    ));
}

#[tokio::test]
async fn set_secret_maps_429_and_402() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;

    server
        .mock("POST", "/v1/secrets")
        .with_status(429)
        .with_body("{}")
        .create_async()
        .await;
    assert!(matches!(
        client.set_secret("k", "v").await,
        Err(NexusError::RateLimited)
    ));

    let mut server2 = Server::new_async().await;
    let client2 = sk_client(&mut server2).await;
    server2
        .mock("POST", "/v1/secrets")
        .with_status(402)
        .create_async()
        .await;
    assert!(matches!(
        client2.set_secret("k", "v").await,
        Err(NexusError::Billing)
    ));
}

#[tokio::test]
async fn delete_secret_and_version() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;

    let delete = server
        .mock("DELETE", "/v1/secrets/db.password")
        .with_status(200)
        .create_async()
        .await;
    client.delete_secret("db.password").await.unwrap();
    delete.assert_async().await;

    let versioned = server
        .mock("DELETE", "/v1/secrets/db.password?version=3")
        .with_status(200)
        .create_async()
        .await;
    client
        .delete_secret_version("db.password", 3)
        .await
        .unwrap();
    versioned.assert_async().await;

    server
        .mock("DELETE", "/v1/secrets/gone")
        .with_status(404)
        .create_async()
        .await;
    assert!(matches!(
        client.delete_secret("gone").await,
        Err(NexusError::NotFound)
    ));
}

#[tokio::test]
async fn delete_secret_version_maps_a_status_error() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    server
        .mock("DELETE", "/v1/secrets/k?version=2")
        .with_status(401)
        .create_async()
        .await;
    assert!(matches!(
        client.delete_secret_version("k", 2).await,
        Err(NexusError::Unauthorized)
    ));
}

// ── AB testing ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn evaluate_ab_returns_the_results_map() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"checkout-v2":true}}"#)
        .create_async()
        .await;

    let mut attrs: HashMap<String, String> = HashMap::new();
    attrs.insert("plan".to_string(), "pro".to_string());
    let results = client
        .evaluate_ab(&["checkout-v2"], "user-abc", &attrs)
        .await
        .unwrap();
    assert_eq!(results.get("checkout-v2"), Some(&true));
}

/// The attribute map reaches the wire as a JSON object of strings. The tests
/// above assert that the call happens; this one asserts what it sends, which
/// is the half that a signature change can silently get wrong.
#[tokio::test]
async fn evaluate_ab_sends_string_attributes_verbatim() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    let mock = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "keys": ["checkout-v2"],
            "user_id": "user-abc",
            "attributes": {"plan": "pro", "region": "eu"},
        })))
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"checkout-v2":true}}"#)
        .create_async()
        .await;

    let attrs: HashMap<String, String> = HashMap::from([
        ("plan".to_string(), "pro".to_string()),
        ("region".to_string(), "eu".to_string()),
    ]);
    client
        .evaluate_ab(&["checkout-v2"], "user-abc", &attrs)
        .await
        .unwrap();

    mock.assert_async().await;
}

/// `find_flag` tells an absent flag from one that is present and false. Three
/// states, because `get_flag` returning the default for two of them is not
/// evidence that the third is distinguished.
#[tokio::test]
async fn find_flag_reports_all_three_states() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(TWO_FLAG_BODY)
        .expect_at_least(1)
        .create_async()
        .await;
    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .expect("create");

    assert_eq!(client.find_flag("on-flag"), Some(true));
    assert_eq!(client.find_flag("off-flag"), Some(false));
    assert_eq!(client.find_flag("no-such-flag"), None);

    // get_flag cannot express the difference: the caller's default comes back
    // for the absent key and for the present-and-false one alike.
    assert!(!client.get_flag("off-flag", true));
    assert!(client.get_flag("no-such-flag", true));
}

#[tokio::test]
async fn evaluate_ab_maps_403_and_401() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(403)
        .with_body(r#"{"error":"addon not available"}"#)
        .create_async()
        .await;
    assert!(matches!(
        client.evaluate_ab(&["f"], "u", &HashMap::new()).await,
        Err(NexusError::AbAddonNotAvailable)
    ));

    let mut server2 = Server::new_async().await;
    let client2 = sk_client(&mut server2).await;
    server2
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(401)
        .create_async()
        .await;
    assert!(matches!(
        client2.evaluate_ab(&["f"], "u", &HashMap::new()).await,
        Err(NexusError::Unauthorized)
    ));
}

/// Every endpoint maps 429 to `RateLimited`, `evaluate_ab` included.
#[tokio::test]
async fn evaluate_ab_maps_429_like_every_other_endpoint() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(429)
        .with_body("{}")
        .create_async()
        .await;
    assert!(matches!(
        client.evaluate_ab(&["f"], "u", &HashMap::new()).await,
        Err(NexusError::RateLimited)
    ));
}

/// A non-boolean result is a contract violation, not a `false`.
#[tokio::test]
async fn evaluate_ab_refuses_to_coerce_a_non_boolean_result() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(200)
        .with_body(r#"{"results":{"checkout-v2":"yes"}}"#)
        .create_async()
        .await;
    let err = client
        .evaluate_ab(&["checkout-v2"], "u", &HashMap::new())
        .await
        .expect_err("a string result must not silently become false");
    assert!(matches!(err, NexusError::SyncFailed(ref m) if m.contains("checkout-v2")));
}

// ── file-type secrets ────────────────────────────────────────────────────────

fn file_secret_body(key: &str, value: &str) -> String {
    format!(
        r#"{{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend",
            "configs":{{}},
            "secrets":{{"{key}":{{"value":"{value}","version":1,"type":"file","source":"service"}}}},
            "flags":{{}}}}"#
    )
}

#[tokio::test]
async fn file_secret_is_written_and_reachable_by_path() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(file_secret_body("TLS_CERT", "-----BEGIN CERTIFICATE-----"))
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .unwrap();
    let path = client.get_secret_file_path("TLS_CERT").unwrap();
    assert!(path.exists());
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );

    // A file-type entry is not a text secret.
    assert!(matches!(
        client.get_secret("TLS_CERT"),
        Err(NexusError::SecretNotFound(_))
    ));
}

/// The file is created `0600` inside a `0700` directory, at creation rather
/// than by a later chmod.
#[tokio::test]
#[cfg(unix)]
async fn file_secret_permissions_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(file_secret_body("TLS_CERT", "body"))
        .expect_at_least(1)
        .create_async()
        .await;
    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .unwrap();
    let path = client.get_secret_file_path("TLS_CERT").unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600, "file mode is {mode:o}");
    let dir_mode = std::fs::metadata(path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(dir_mode, 0o700, "directory mode is {dir_mode:o}");
}

/// Two clients holding the same secret must not share one path, and
/// dropping one must not unlink the other's file.
#[tokio::test]
async fn two_clients_holding_one_secret_do_not_collide() {
    let mut server_a = Server::new_async().await;
    let mut server_b = Server::new_async().await;
    for (server, value) in [(&mut server_a, "value-a"), (&mut server_b, "value-b")] {
        server
            .mock("GET", "/v1/sync")
            .with_status(200)
            .with_header("Content-Type", "application/json")
            .with_body(file_secret_body("SHARED", value))
            .expect_at_least(1)
            .create_async()
            .await;
    }
    let a = NexusClient::create(config(&server_a, "wxs_test"))
        .await
        .unwrap();
    let b = NexusClient::create(config(&server_b, "wxs_test"))
        .await
        .unwrap();

    let pa = a.get_secret_file_path("SHARED").unwrap();
    let pb = b.get_secret_file_path("SHARED").unwrap();
    assert_ne!(pa, pb);
    assert_eq!(std::fs::read_to_string(&pa).unwrap(), "value-a");
    assert_eq!(std::fs::read_to_string(&pb).unwrap(), "value-b");

    drop(a);
    assert!(!pa.exists(), "the dropped client removes its own file");
    assert!(pb.exists(), "and leaves the other client's alone");
}

/// `Drop` must clean up even after `run_stream()`.
#[tokio::test]
async fn dropping_a_streaming_client_still_removes_file_secrets() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(file_secret_body("STREAMED", "cert"))
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/stream")
        .with_status(200)
        .with_header("Content-Type", "text/event-stream")
        .with_body("event: resync\ndata: {}\n\n")
        .expect_at_least(0)
        .create_async()
        .await;

    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .unwrap();
    let path = client.get_secret_file_path("STREAMED").unwrap();
    client.run_stream();
    tokio::time::sleep(Duration::from_millis(150)).await;
    drop(client);
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert!(
        !path.exists(),
        "a streaming client must still clean up its secrets on drop"
    );
}

/// Both secret accessors enforce the same service-kind gate.
#[tokio::test]
async fn a_frontend_service_cannot_reach_a_file_secret_path() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(
            r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"frontend",
                "configs":{},
                "secrets":{"FRONT_CERT":{"value":"cert","version":1,"type":"file","source":"service"}},
                "flags":{}}"#,
        )
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .unwrap();
    assert!(matches!(
        client.get_secret("FRONT_CERT"),
        Err(NexusError::ServiceKindMismatch)
    ));
    assert!(matches!(
        client.get_secret_file_path("FRONT_CERT"),
        Err(NexusError::ServiceKindMismatch)
    ));
}

/// `close()` is final: it stops the background work and removes the files.
#[tokio::test]
async fn close_removes_file_secrets_and_is_idempotent() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(file_secret_body("CERT", "body"))
        .expect_at_least(1)
        .create_async()
        .await;
    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .unwrap();
    let path = client.get_secret_file_path("CERT").unwrap();
    assert!(path.exists());

    client.close();
    client.close(); // idempotent
    assert!(!path.exists());
    // Reads still work off the cache.
    assert_eq!(client.kind(), "backend");
}

// ── lifecycle ────────────────────────────────────────────────────────────────

/// Concurrent cache reads on an expired snapshot must coalesce into one
/// request.
#[tokio::test]
async fn concurrent_reads_coalesce_into_one_refresh() {
    let mut server = Server::new_async().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body_from_request(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            EMPTY_SK_BODY.as_bytes().to_vec()
        })
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        ttl: Some(Duration::from_secs(1)),
        ..config(&server, "wxs_test")
    })
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(1100)).await; // expire the cache
    let baseline = hits.load(Ordering::SeqCst);

    for _ in 0..50 {
        let _ = client.get_config("MY_CONFIG");
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let triggered = hits.load(Ordering::SeqCst) - baseline;
    assert!(
        triggered <= 2,
        "50 concurrent reads triggered {triggered} sync requests"
    );
}

/// A 402 backs the refresh off instead of latching it, and any later
/// success clears it.
#[tokio::test]
async fn billing_state_clears_on_the_next_success() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;

    let overdue = server
        .mock("GET", "/v1/sync")
        .with_status(402)
        .expect_at_least(1)
        .create_async()
        .await;
    assert!(matches!(client.sync().await, Err(NexusError::Billing)));
    assert!(client.billing_overdue());
    overdue.remove_async().await;

    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(EMPTY_SK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;
    client.sync().await.expect("recovered");
    assert!(
        !client.billing_overdue(),
        "a successful sync must clear the billing state"
    );
}

/// A far-future quarantine is clamped, and the client recovers when the
/// caller syncs explicitly.
#[tokio::test]
async fn an_absurd_quarantine_expiry_does_not_park_the_client_forever() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;

    let quarantined = server
        .mock("GET", "/v1/sync")
        .with_status(429)
        .with_body(
            r#"{"error":"quarantined","reason":"anomaly","expires_at":"999999-01-01T00:00:00Z"}"#,
        )
        .expect_at_least(1)
        .create_async()
        .await;
    match client.sync().await {
        Err(NexusError::Quarantined { reason, .. }) => assert_eq!(reason, "anomaly"),
        other => panic!("expected Quarantined, got {other:?}"),
    }
    quarantined.remove_async().await;

    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(EMPTY_SK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;
    client
        .sync()
        .await
        .expect("an explicit sync is not blocked by the quarantine back-off");
}

/// An oversized body is a size error, not a truncated document.
#[tokio::test]
async fn an_oversized_sync_body_is_rejected() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    let oversized = format!(
        r#"{{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend","configs":{{"BIG":{{"value":"{}","source":"service"}}}},"secrets":{{}},"flags":{{}}}}"#,
        "x".repeat(9 * 1024 * 1024)
    );
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(oversized)
        .create_async()
        .await;

    let err = client.sync().await.expect_err("oversized body");
    assert!(
        matches!(err, NexusError::ResponseTooLarge { .. }),
        "{err:?}"
    );
}

/// Configuration is validated once, at construction, naming the option.
#[tokio::test]
async fn invalid_configuration_is_rejected_before_any_request() {
    let err = NexusClient::create(NexusConfig {
        api_key: "wxs_x".into(),
        endpoint: "http://svc.example.com".into(),
        ..Default::default()
    })
    .await
    .expect_err("plain http must be rejected");
    assert!(
        matches!(err, NexusError::Config(ref m) if m.contains("https")),
        "{err}"
    );

    let err = NexusClient::create(NexusConfig {
        api_key: "wxs_x".into(),
        endpoint: "https://svc.westyx.dev".into(),
        ttl: Some(Duration::ZERO),
        ..Default::default()
    })
    .await
    .expect_err("a zero TTL must be rejected");
    assert!(
        matches!(err, NexusError::Config(ref m) if m.contains("`ttl`")),
        "{err}"
    );

    let err = NexusClient::create(NexusConfig {
        api_key: "wxs_x".into(),
        endpoint: "https://svc.westyx.dev".into(),
        sse_reconnect_cooldown: Some(vec![5, 0]),
        ..Default::default()
    })
    .await
    .expect_err("a zero cooldown must be rejected");
    assert!(
        matches!(err, NexusError::Config(ref m) if m.contains("sse_reconnect_cooldown[1]")),
        "{err}"
    );
}

// ── SSE ──────────────────────────────────────────────────────────────────────

/// The stream connects, sends `Accept: text/event-stream`, and a `resync`
/// event triggers a sync.
#[tokio::test]
async fn a_resync_event_triggers_a_sync() {
    let mut server = Server::new_async().await;
    let syncs = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&syncs);
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body_from_request(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            EMPTY_SK_BODY.as_bytes().to_vec()
        })
        .expect_at_least(2)
        .create_async()
        .await;
    let stream = server
        .mock("GET", "/v1/stream")
        .match_header("Accept", "text/event-stream")
        .with_status(200)
        .with_header("Content-Type", "text/event-stream")
        .with_body("event: resync\ndata: {}\n\n")
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        ttl: Some(Duration::from_secs(3600)),
        ..config(&server, "wxs_test")
    })
    .await
    .unwrap();
    let after_create = syncs.load(Ordering::SeqCst);

    client.run_stream();
    tokio::time::sleep(Duration::from_millis(400)).await;

    stream.assert_async().await;
    assert!(
        syncs.load(Ordering::SeqCst) > after_create,
        "the resync event must trigger a sync"
    );
}

/// `run_stream()` twice opens one connection, not two.
#[tokio::test]
async fn run_stream_is_idempotent() {
    let mut server = Server::new_async().await;
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(EMPTY_SK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/stream")
        .with_status(200)
        .with_header("Content-Type", "text/event-stream")
        .with_body_from_request(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            // Hold the connection open so the count reflects starts, not
            // reconnects.
            b": ping\n\n".to_vec()
        })
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .unwrap();
    let first = client.run_stream();
    let second = client.run_stream();
    assert!(first.is_owner());
    assert!(!second.is_owner(), "the second call must not start a task");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "two run_stream() calls opened more than one connection"
    );
    first.abort();
}

// ── WIF ──────────────────────────────────────────────────────────────────────

fn wif(token: &'static str) -> WifConfig {
    WifConfig {
        enabled: true,
        credential: WifCredential::Source(blocking_token_source(move || Ok(token.to_string()))),
        ..Default::default()
    }
}

#[tokio::test]
async fn wif_exchange_then_bearer_sync() {
    let mut server = Server::new_async().await;
    server
        .mock("POST", "/v1/auth/token-exchange")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"session_token":"test_session","expires_in":3600}"#)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/sync")
        .match_header("Authorization", "Bearer test_session")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(SK_BODY)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(wif("fake_oidc_token")),
        ..config(&server, "")
    })
    .await
    .expect("WIF create should succeed");
    assert_eq!(client.get_config("MY_CONFIG").unwrap(), "hello");
}

#[tokio::test]
async fn the_token_exchange_carries_the_slug_host_header() {
    let mut server = Server::new_async().await;
    let captured: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let cap = Arc::clone(&captured);
    server
        .mock("POST", "/v1/auth/token-exchange")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body_from_request(move |req| {
            let host = req
                .header("host")
                .first()
                .map(|v| v.to_str().unwrap_or_default().to_string())
                .unwrap_or_default();
            *cap.lock().unwrap() = Some(host);
            br#"{"session_token":"s","expires_in":3600}"#.to_vec()
        })
        .create_async()
        .await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(EMPTY_SK_BODY)
        .create_async()
        .await;

    NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(wif("t")),
        ..config(&server, "")
    })
    .await
    .unwrap();

    let host = captured.lock().unwrap().clone().expect("host captured");
    assert!(host.starts_with("127.0.0.1"), "Host header = {host:?}");
}

#[tokio::test]
async fn the_token_exchange_maps_400_401_403_distinctly() {
    for (status, expected) in [
        (400, "BadRequest"),
        (401, "Unauthorized"),
        (403, "Forbidden"),
    ] {
        let mut server = Server::new_async().await;
        server
            .mock("POST", "/v1/auth/token-exchange")
            .with_status(status)
            .with_body(r#"{"error":"x"}"#)
            .create_async()
            .await;
        let result = NexusClient::create(NexusConfig {
            api_key: String::new(),
            wif: Some(wif("t")),
            ..config(&server, "")
        })
        .await;
        let got = match result {
            Err(NexusError::BadRequest) => "BadRequest",
            Err(NexusError::Unauthorized) => "Unauthorized",
            Err(NexusError::Forbidden { .. }) => "Forbidden",
            other => panic!("status {status}: unexpected {other:?}"),
        };
        assert_eq!(got, expected, "status {status}");
    }
}

#[tokio::test]
async fn a_token_exchange_error_never_embeds_the_response_body() {
    let mut server = Server::new_async().await;
    server
        .mock("POST", "/v1/auth/token-exchange")
        .with_status(400)
        .with_body("SENSITIVE-BODY-MARKER")
        .create_async()
        .await;
    let result = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(wif("t")),
        ..config(&server, "")
    })
    .await;
    let msg = result.err().unwrap().to_string();
    assert!(!msg.contains("SENSITIVE-BODY-MARKER"), "body leaked: {msg}");
}

#[tokio::test]
async fn expires_in_zero_does_not_cause_a_refresh_storm() {
    let mut server = Server::new_async().await;
    let exchanges = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&exchanges);
    server
        .mock("POST", "/v1/auth/token-exchange")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body_from_request(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            br#"{"session_token":"s","expires_in":0}"#.to_vec()
        })
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(EMPTY_SK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(wif("t")),
        ..config(&server, "")
    })
    .await
    .unwrap();
    for _ in 0..3 {
        client.sync().await.unwrap();
    }
    assert_eq!(
        exchanges.load(Ordering::SeqCst),
        1,
        "expires_in=0 must be floored, not re-exchanged on every call"
    );
}

#[tokio::test]
async fn a_failed_refresh_fails_closed() {
    let mut server = Server::new_async().await;
    let sync = server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(EMPTY_SK_BODY)
        .expect(0)
        .create_async()
        .await;

    let result = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(WifConfig {
            enabled: true,
            credential: WifCredential::Source(blocking_token_source(|| {
                Err(NexusError::WifNotConfigured)
            })),
            ..Default::default()
        }),
        ..config(&server, "")
    })
    .await;

    assert!(matches!(result, Err(NexusError::WifNotConfigured)));
    sync.assert_async().await; // /v1/sync was never attempted without a bearer
}

/// A 401 forces one session refresh and one retry, instead of failing
/// with a token the server has already rejected.
#[tokio::test]
async fn a_401_forces_a_refresh_and_one_retry() {
    let mut server = Server::new_async().await;
    let exchanges = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&exchanges);
    server
        .mock("POST", "/v1/auth/token-exchange")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body_from_request(move |_| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            format!(r#"{{"session_token":"session-{n}","expires_in":3600}}"#).into_bytes()
        })
        .expect_at_least(2)
        .create_async()
        .await;

    // The first session is rejected; the second is accepted.
    server
        .mock("GET", "/v1/sync")
        .match_header("Authorization", "Bearer session-0")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(EMPTY_SK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;
    let client = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(wif("t")),
        ..config(&server, "")
    })
    .await
    .unwrap();

    server
        .mock("GET", "/v1/sync")
        .match_header("Authorization", "Bearer session-0")
        .with_status(401)
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/sync")
        .match_header("Authorization", "Bearer session-1")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(SK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;

    client
        .sync()
        .await
        .expect("the retry behind a forced refresh must succeed");
    assert_eq!(client.get_config("MY_CONFIG").unwrap(), "hello");
    assert!(exchanges.load(Ordering::SeqCst) >= 2);
}

/// A consumer-supplied source that produces the WHOLE exchange body, not
/// just an OIDC token.
#[tokio::test]
async fn a_custom_source_can_post_a_non_oidc_body() {
    struct SignedRequestSource;

    impl westyx_nexus::WifCredentialSource for SignedRequestSource {
        fn token(&self) -> westyx_nexus::WifFuture<Result<String, NexusError>> {
            // Never called: `exchange_payload` is overridden.
            Box::pin(async { Err(NexusError::WifNotConfigured) })
        }

        fn exchange_payload(
            &self,
        ) -> westyx_nexus::WifFuture<Result<serde_json::Value, NexusError>> {
            Box::pin(async {
                Ok(serde_json::json!({
                    "provider": "aws_iam",
                    "aws_sts_request": {"headers": {}, "body": "x"}
                }))
            })
        }

        fn provider_label(&self) -> &str {
            "signed-request"
        }
    }

    let mut server = Server::new_async().await;
    let exchange = server
        .mock("POST", "/v1/auth/token-exchange")
        .match_body(mockito::Matcher::Json(serde_json::json!({
            "provider": "aws_iam",
            "aws_sts_request": {"headers": {}, "body": "x"}
        })))
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"session_token":"sess","expires_in":3600}"#)
        .expect_at_least(1)
        .create_async()
        .await;
    let sync = server
        .mock("GET", "/v1/sync")
        .match_header("Authorization", "Bearer sess")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend","configs":{},"secrets":{},"flags":{}}"#)
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(WifConfig {
            enabled: true,
            credential: WifCredential::Source(std::sync::Arc::new(SignedRequestSource)),
            ..Default::default()
        }),
        ..config(&server, "")
    })
    .await
    .expect("a custom source must be accepted");

    client.close();
    exchange.assert_async().await;
    sync.assert_async().await;
}

/// A source that implements only `token()` gets the default OIDC wrapping.
#[tokio::test]
async fn the_default_exchange_payload_wraps_the_token() {
    let mut server = Server::new_async().await;
    let exchange = server
        .mock("POST", "/v1/auth/token-exchange")
        .match_body(mockito::Matcher::Json(
            serde_json::json!({"oidc_token": "workload-token"}),
        ))
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"session_token":"sess","expires_in":3600}"#)
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend","configs":{},"secrets":{},"flags":{}}"#)
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(wif("workload-token")),
        ..config(&server, "")
    })
    .await
    .expect("create");
    client.close();
    exchange.assert_async().await;
}

/// The panic guarantee has to cover an `async` implementation too, not only the
/// synchronous closure adapter.
#[tokio::test]
async fn a_panicking_async_source_becomes_a_failed_refresh() {
    struct PanickingSource;

    impl westyx_nexus::WifCredentialSource for PanickingSource {
        fn token(&self) -> westyx_nexus::WifFuture<Result<String, NexusError>> {
            Box::pin(async { panic!("consumer future blew up") })
        }
    }

    let mut server = Server::new_async().await;
    let sync = server
        .mock("GET", "/v1/sync")
        .expect(0)
        .create_async()
        .await;

    let err = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(WifConfig {
            enabled: true,
            credential: WifCredential::Source(std::sync::Arc::new(PanickingSource)),
            ..Default::default()
        }),
        ..config(&server, "")
    })
    .await
    .map(|_| ())
    .expect_err("a panicking source must fail the refresh");

    assert!(
        matches!(err, NexusError::WifTokenExchangeFailed(ref m) if m.contains("panicked")),
        "{err:?}"
    );
    sync.assert_async().await; // fail closed: no request without a bearer

    // The runtime survived: a good source still works afterwards.
    let mut ok_server = Server::new_async().await;
    ok_server
        .mock("POST", "/v1/auth/token-exchange")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"session_token":"sess","expires_in":3600}"#)
        .create_async()
        .await;
    ok_server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend","configs":{},"secrets":{},"flags":{}}"#)
        .create_async()
        .await;
    let client = NexusClient::create(NexusConfig {
        api_key: String::new(),
        wif: Some(wif("fine")),
        ..config(&ok_server, "")
    })
    .await
    .expect("the runtime survived the panic");
    client.close();
}

// The aws_iam provider is covered by deterministic unit tests in
// `src/wif_aws_iam.rs`: two SigV4 known-answer vectors asserted for full
// equality, plus the exchange payload built end to end from a credential
// provider. Those need no AWS account, so CI actually runs them - an
// integration test here would have to rely on ambient credentials and would
// silently skip.

// ── blocking facade ──────────────────────────────────────────────────────────

#[cfg(feature = "blocking")]
mod blocking_facade {
    use super::*;

    /// The blocking surface still works, and it works from a plain thread with
    /// no runtime of its own.
    #[test]
    fn blocking_client_reads_and_writes() {
        let mut server = mockito::Server::new();
        server
            .mock("GET", "/v1/sync")
            .with_status(200)
            .with_header("Content-Type", "application/json")
            .with_body(SK_BODY)
            .expect_at_least(1)
            .create();
        server.mock("POST", "/v1/secrets").with_status(201).create();

        let client = westyx_nexus::blocking::NexusClient::create(NexusConfig {
            api_key: "wxs_test".into(),
            endpoint: server.url(),
            ..Default::default()
        })
        .expect("blocking create");

        assert_eq!(
            client.get_secret("DB_PASS").unwrap().expose_secret(),
            "s3cr3t"
        );
        assert!(client.get_flag("my-flag", false));
        assert_eq!(client.kind(), "backend");
        client.sync().expect("blocking sync");
        client.set_secret("k", "v").expect("blocking write");
        client.close();
    }

    /// The blocking facade resolves the endpoint through the same rule as the async client.
    #[test]
    fn blocking_create_names_both_endpoint_sources() {
        if std::env::var_os(westyx_nexus::SERVICE_ENDPOINT_ENV).is_some() {
            return; // Tests never set the variable; one inherited from the shell changes the outcome.
        }
        let Err(err) = westyx_nexus::blocking::NexusClient::create(NexusConfig {
            api_key: "wxs_test".into(),
            ..Default::default()
        }) else {
            panic!("no endpoint from either source");
        };
        assert!(
            err.to_string()
                .contains("set it in NexusConfig or set WESTYX_SERVICE_ENDPOINT"),
            "{err}"
        );
    }

    /// Sync/async parity on the cache reads: the blocking facade answers
    /// exactly as the async client does, three states included.
    #[test]
    fn blocking_find_flag_matches_the_async_client() {
        let mut server = mockito::Server::new();
        server
            .mock("GET", "/v1/sync")
            .with_status(200)
            .with_header("Content-Type", "application/json")
            .with_body(TWO_FLAG_BODY)
            .expect_at_least(1)
            .create();

        let client = westyx_nexus::blocking::NexusClient::create(NexusConfig {
            api_key: "wxs_test".into(),
            endpoint: server.url(),
            ..Default::default()
        })
        .expect("blocking create");

        assert_eq!(client.find_flag("on-flag"), Some(true));
        assert_eq!(client.find_flag("off-flag"), Some(false));
        assert_eq!(client.find_flag("no-such-flag"), None);
        assert_eq!(client.get_all_flags().len(), 2);
        client.close();
    }

    /// And it does not panic when called from inside someone else's runtime -
    /// the reason the facade owns its own runtime threads.
    #[test]
    fn blocking_client_works_inside_another_runtime() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", "/v1/sync")
                .with_status(200)
                .with_header("Content-Type", "application/json")
                .with_body(SK_BODY)
                .expect_at_least(1)
                .create_async()
                .await;
            let url = server.url();

            tokio::task::spawn_blocking(move || {
                let client = westyx_nexus::blocking::NexusClient::create(NexusConfig {
                    api_key: "wxs_test".into(),
                    endpoint: url,
                    ..Default::default()
                })
                .expect("blocking create inside a runtime");
                assert_eq!(
                    client.get_secret("DB_PASS").unwrap().expose_secret(),
                    "s3cr3t"
                );
                client.sync().expect("blocking sync inside a runtime");
            })
            .await
            .unwrap();
        });
    }
}

#[tokio::test]
async fn x_nexus_sdk_header_is_sent_on_http_and_sse_requests() {
    let expected = format!("rust/{}", env!("CARGO_PKG_VERSION"));
    let mut server = Server::new_async().await;
    let sync_mock = server
        .mock("GET", "/v1/sync")
        .match_header("x-nexus-sdk", expected.as_str())
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(SK_BODY)
        .expect_at_least(1)
        .create_async()
        .await;
    let write_mock = server
        .mock("POST", "/v1/secrets")
        .match_header("x-nexus-sdk", expected.as_str())
        .with_status(201)
        .expect(1)
        .create_async()
        .await;
    let ab_mock = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .match_header("x-nexus-sdk", expected.as_str())
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"new-ui":true}}"#)
        .expect(1)
        .create_async()
        .await;
    let stream_mock = server
        .mock("GET", "/v1/stream")
        .match_header("x-nexus-sdk", expected.as_str())
        .with_status(200)
        .with_header("Content-Type", "text/event-stream")
        .with_body("event: resync\ndata: {}\n\n")
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .expect("create");
    client.set_secret("API_SECRET", "val").await.expect("write");
    client
        .evaluate_ab(&["new-ui"], "user-1", &HashMap::new())
        .await
        .expect("evaluate_ab");
    let handle = client.run_stream();
    tokio::time::sleep(Duration::from_millis(200)).await;
    handle.abort();
    client.close();

    sync_mock.assert_async().await;
    write_mock.assert_async().await;
    ab_mock.assert_async().await;
    stream_mock.assert_async().await;
}

#[tokio::test]
async fn secret_writes_and_deletes_enforce_frontend_and_path_guards() {
    let mut server = Server::new_async().await;
    let _sync = server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(
            r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"frontend","configs":{},"secrets":{},"flags":{}}"#,
        )
        .create_async()
        .await;
    let client = NexusClient::create(config(&server, "wxs_test"))
        .await
        .expect("create");

    assert!(matches!(
        client.set_secret("K", "V").await,
        Err(NexusError::ServiceKindMismatch)
    ));
    assert!(matches!(
        client.delete_secret("K").await,
        Err(NexusError::ServiceKindMismatch)
    ));
    assert!(matches!(
        client.delete_secret_version("K", 1).await,
        Err(NexusError::ServiceKindMismatch)
    ));
    client.close();

    let mut server2 = Server::new_async().await;
    let client2 = sk_client(&mut server2).await;
    for bad in ["", ".", "..", "a/b", "a\\b", "a?b", "a#b", "a\nb"] {
        assert!(
            matches!(client2.delete_secret(bad).await, Err(NexusError::Config(_))),
            "expected Config error for key {bad:?}"
        );
        assert!(
            matches!(
                client2.delete_secret_version(bad, 1).await,
                Err(NexusError::Config(_))
            ),
            "expected Config error for key {bad:?}"
        );
    }
    assert!(matches!(
        client2.delete_secret_version("GOOD", 0).await,
        Err(NexusError::Config(_))
    ));
    client2.close();
}

#[tokio::test]
async fn key_type_reflects_server_confirmed_value() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(
            r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"pk","service_kind":"backend","configs":{},"flags":{}}"#,
        )
        .create_async()
        .await;

    let client = NexusClient::create(config(&server, "nonstandard_public_key"))
        .await
        .expect("create");
    assert_eq!(client.key_type(), "pk");
    client.close();
}

#[tokio::test]
async fn stream_can_restart_after_abort() {
    let mut server = Server::new_async().await;
    let client = sk_client(&mut server).await;
    server
        .mock("GET", "/v1/stream")
        .with_status(200)
        .with_header("Content-Type", "text/event-stream")
        .with_body(": ping\n\n")
        .expect_at_least(1)
        .create_async()
        .await;

    let first = client.run_stream();
    assert!(first.is_owner());
    let dup = client.run_stream();
    assert!(!dup.is_owner());

    first.abort();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let restarted = client.run_stream();
    assert!(restarted.is_owner(), "stream must restart after abort");
    restarted.abort();
    client.close();
}

#[tokio::test]
async fn stream_connected_tracks_live_connection_state() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let sse_connected = Arc::new(tokio::sync::Notify::new());
    let sse_connected_srv = Arc::clone(&sse_connected);
    let sse_drop = Arc::new(tokio::sync::Notify::new());
    let sse_drop_srv = Arc::clone(&sse_drop);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let sse_connected_conn = Arc::clone(&sse_connected_srv);
            let sse_drop_conn = Arc::clone(&sse_drop_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /v1/sync") {
                    let body = r#"{"configs":{},"secrets":{},"flags":{},"synced_at":"2026-01-01T00:00:00Z","key_type":"sk"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                } else if req.starts_with("GET /v1/stream") {
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n: connected\n\n";
                    let _ = socket.write_all(headers.as_bytes()).await;
                    let _ = socket.flush().await;
                    sse_connected_conn.notify_one();
                    sse_drop_conn.notified().await;
                    let _ = socket.shutdown().await;
                }
            });
        }
    });

    let cfg = NexusConfig {
        api_key: "wxs_test_key".into(),
        endpoint: format!("http://{addr}"),
        ..Default::default()
    };
    let client = NexusClient::create(cfg).await.expect("create");
    assert!(!client.is_stream_connected());

    let handle = client.run_stream();
    tokio::time::timeout(Duration::from_secs(5), sse_connected.notified())
        .await
        .expect("initial stream connect timed out");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !client.is_stream_connected() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_stream_connected());
    assert!(handle.is_connected());

    // Server closes connection: flag must drop to false during backoff, then return to true on reconnect.
    sse_drop.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while client.is_stream_connected() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!client.is_stream_connected());
    assert!(!handle.is_connected());

    tokio::time::timeout(Duration::from_secs(5), sse_connected.notified())
        .await
        .expect("stream reconnect timed out");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !client.is_stream_connected() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_stream_connected());
    assert!(handle.is_connected());

    // abort() clears connected state.
    handle.abort();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while client.is_stream_connected() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!client.is_stream_connected());
    assert!(!handle.is_connected());

    // Restart and verify close() clears connected state immediately.
    let restarted = client.run_stream();
    tokio::time::timeout(Duration::from_secs(5), sse_connected.notified())
        .await
        .expect("stream restart timed out");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !client.is_stream_connected() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_stream_connected());
    client.close();
    assert!(!client.is_stream_connected());
    assert!(!restarted.is_connected());

    sse_drop.notify_waiters();
    srv.abort();
}

#[cfg(feature = "blocking")]
#[cfg(feature = "blocking")]
#[test]
fn blocking_client_exposes_is_stream_connected() {
    let mut server = Server::new();
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"configs":{},"secrets":{},"flags":{},"synced_at":"2026-01-01T00:00:00Z","key_type":"sk"}"#)
        .create();

    let cfg = NexusConfig {
        api_key: "wxs_test_key".into(),
        endpoint: server.url(),
        ..Default::default()
    };
    let client = westyx_nexus::blocking::NexusClient::create(cfg).expect("create");
    assert!(!client.is_stream_connected());
    client.close();
}
