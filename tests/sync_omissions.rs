//! What the client does when the server stops delivering a value.
//!
//! The server leaves out a secret that has no value and a config whose secret reference does not
//! resolve, and reports both in a top-level `errors` array.

use mockito::{Matcher, Server};
use westyx_nexus::{ExposeSecret, NexusClient, NexusConfig, NexusError};

const EVERYTHING: &str = r#"{"synced_at":"2026-10-03T08:00:00Z","key_type":"sk","service_kind":"backend",
    "configs":{"DATABASE_URL":{"value":"postgres://db/app","source":"service"}},
    "secrets":{"DB_PASSWORD":{"value":"s3cret","version":1,"type":"text","source":"service"}}}"#;

const OMISSIONS: &str = r#"{"synced_at":"2026-10-03T08:01:00Z","key_type":"sk","service_kind":"backend",
    "errors":[
     {"code":"config_unresolved_secret","resource_type":"config","key":"DATABASE_URL","secret":"DB_PASSWORD","detail":"not delivered"},
     {"code":"secret_not_set","resource_type":"secret","key":"DB_PASSWORD","detail":"no value yet"}]}"#;

#[tokio::test]
async fn omitted_values_are_dropped_and_the_errors_array_is_accepted() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .match_header("if-none-match", Matcher::Missing)
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_header("ETag", "\"v1\"")
        .with_body(EVERYTHING)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/sync")
        .match_header("if-none-match", "\"v1\"")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_header("ETag", "\"v2\"")
        .with_body(OMISSIONS)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: server.url(),
        ..Default::default()
    })
    .await
    .expect("create");

    assert_eq!(
        client
            .get_secret("DB_PASSWORD")
            .expect("secret")
            .expose_secret(),
        "s3cret"
    );
    assert!(client.get_config("DATABASE_URL").is_some());

    client
        .sync()
        .await
        .expect("a payload with an errors array must parse");

    assert!(matches!(
        client.get_secret("DB_PASSWORD"),
        Err(NexusError::SecretNotFound { .. })
    ));
    assert!(client.get_config("DATABASE_URL").is_none());
}
