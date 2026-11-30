//! Status and code on API errors, the switched-off environment, and sync omissions.

use std::time::Duration;

use mockito::{Server, ServerGuard};
use westyx_nexus::{NexusClient, NexusConfig, NexusError};

const BODY: &str = r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend",
    "configs":{"db_host":{"value":"localhost","source":"service"}},"flags":{}}"#;
const DISABLED: &str = r#"{"error":"environment_disabled"}"#;

fn config(server: &ServerGuard) -> NexusConfig {
    NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: server.url(),
        ttl: Some(Duration::from_secs(1)),
        ..Default::default()
    }
}

async fn client(server: &mut ServerGuard) -> NexusClient {
    let first = server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(BODY)
        .create_async()
        .await;
    let client = NexusClient::create(config(server)).await.expect("create");
    first.remove_async().await;
    client
}

#[tokio::test]
async fn a_switched_off_environment_fails_create_by_name() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(403)
        .with_body(DISABLED)
        .create_async()
        .await;

    let err = NexusClient::create(config(&server)).await.unwrap_err();
    assert!(
        matches!(err, NexusError::EnvironmentDisabled { operation: "sync" }),
        "{err:?}"
    );
    assert_eq!(err.status(), Some(403));
    assert_eq!(err.code(), Some("environment_disabled"));
}

#[tokio::test]
async fn an_unexpected_status_carries_status_and_code_but_not_the_body() {
    let mut server = Server::new_async().await;
    let client = client(&mut server).await;
    server
        .mock("POST", "/v1/secrets")
        .with_status(503)
        .with_body(r#"{"error":"maintenance","detail":"SENSITIVE"}"#)
        .create_async()
        .await;

    let err = client.set_secret("k", "v").await.unwrap_err();
    assert!(
        matches!(&err, NexusError::Api { operation: "secret write", status: 503, code: Some(c) } if c == "maintenance"),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "secret write failed with HTTP 503 (maintenance)"
    );
    client.close();
}

#[tokio::test]
async fn evaluate_ab_tells_a_switched_off_environment_from_the_addon_gate() {
    let mut server = Server::new_async().await;
    let client = client(&mut server).await;
    let off = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(403)
        .with_body(DISABLED)
        .create_async()
        .await;
    let err = client
        .evaluate_ab(&["f"], "u1", &Default::default())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            NexusError::EnvironmentDisabled {
                operation: "evaluate_ab"
            }
        ),
        "{err:?}"
    );
    off.remove_async().await;

    server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(403)
        .with_body(r#"{"error":"ab_addon_not_active"}"#)
        .create_async()
        .await;
    let err = client
        .evaluate_ab(&["f"], "u1", &Default::default())
        .await
        .unwrap_err();
    assert!(matches!(err, NexusError::AbAddonNotAvailable), "{err:?}");
    client.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_background_refresh_holds_while_the_environment_is_off() {
    let mut server = Server::new_async().await;
    let client = client(&mut server).await;
    let refused = server
        .mock("GET", "/v1/sync")
        .with_status(403)
        .with_body(DISABLED)
        .expect(1)
        .create_async()
        .await;

    // An explicit sync still reaches the server, and reports it.
    let err = client.sync().await.unwrap_err();
    assert!(
        matches!(err, NexusError::EnvironmentDisabled { .. }),
        "{err:?}"
    );

    // Past the TTL: the timer and a stale read would sync, but the hold stops both.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(
        client
            .get_config("db_host")
            .and_then(|v| v.as_str().map(str::to_string))
            .as_deref(),
        Some("localhost"),
        "the cached snapshot keeps serving"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    refused.assert_async().await;
    client.close();
}

#[tokio::test]
async fn sync_errors_are_listed_and_a_304_keeps_them() {
    let mut server = Server::new_async().await;
    let client = client(&mut server).await;
    assert!(client.sync_errors().is_empty());

    let with_errors = server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_header("ETag", "\"v2\"")
        .with_body(
            r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk",
                "errors":[{"code":"secret_not_set","resource_type":"secret","key":"api_token","detail":"no value yet"},
                          {"code":"config_unresolved_secret","resource_type":"config","key":"db_url","secret":"db_pass","detail":"x"}]}"#,
        )
        .create_async()
        .await;
    client.sync().await.unwrap();
    let errors = client.sync_errors();
    assert_eq!(errors.len(), 2);
    assert_eq!(errors[0].code, "secret_not_set");
    assert_eq!(errors[1].secret.as_deref(), Some("db_pass"));
    with_errors.remove_async().await;

    server
        .mock("GET", "/v1/sync")
        .with_status(304)
        .create_async()
        .await;
    client.sync().await.unwrap();
    assert_eq!(
        client.sync_errors().len(),
        2,
        "a 304 keeps what the last snapshot reported"
    );
    client.close();
}
