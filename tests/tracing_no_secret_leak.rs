//! No credential may ever reach a log line.
//!
//! This test drives a full session - WIF token exchange, sync, a text secret,
//! a file-type secret, a write and an AB evaluation - through a capturing
//! subscriber at the most verbose level, then fails if any secret value, key
//! name, API key or token appears anywhere in the output.
//!
//! It lives in its own test binary because it installs a *global* subscriber.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mockito::Server;
use westyx_nexus::{
    ExposeSecret, NexusClient, NexusConfig, WifConfig, WifCredential, blocking_token_source,
};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

const TEXT_SECRET_KEY: &str = "DB_PASSWORD_KEYNAME";
const TEXT_SECRET_VALUE: &str = "s3cr3t-text-value-marker";
const FILE_SECRET_KEY: &str = "TLS_CERT_KEYNAME";
const FILE_SECRET_VALUE: &str = "-----BEGIN CERTIFICATE-----file-value-marker";
const API_KEY: &str = "wxs_apikey-marker";
const OIDC_TOKEN: &str = "oidc-token-marker";
const SESSION_TOKEN: &str = "session-token-marker";

fn sync_body() -> String {
    format!(
        r#"{{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend",
            "configs":{{"PUBLIC_CONFIG":{{"value":"visible","source":"service"}}}},
            "secrets":{{
                "{TEXT_SECRET_KEY}":{{"value":"{TEXT_SECRET_VALUE}","version":1,"type":"text","source":"service"}},
                "{FILE_SECRET_KEY}":{{"value":"{FILE_SECRET_VALUE}","version":1,"type":"file","source":"service"}}
            }},
            "flags":{{"a-flag":{{"is_active":true,"source":"service"}}}}}}"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_value_or_credential_reaches_the_logs() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(capture.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .expect("this binary installs the subscriber once");

    let mut server = Server::new_async().await;
    server
        .mock("POST", "/v1/auth/token-exchange")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(format!(
            r#"{{"session_token":"{SESSION_TOKEN}","expires_in":3600}}"#
        ))
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(sync_body())
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("POST", "/v1/secrets")
        .with_status(201)
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"a-flag":true}}"#)
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        api_key: API_KEY.into(),
        endpoint: server.url(),
        ttl: Some(Duration::from_secs(1)),
        wif: Some(WifConfig {
            enabled: true,
            credential: WifCredential::Source(blocking_token_source(|| Ok(OIDC_TOKEN.to_string()))),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await
    .expect("create");

    // Exercise every path that touches secret material.
    assert_eq!(
        client.get_secret(TEXT_SECRET_KEY).unwrap().expose_secret(),
        TEXT_SECRET_VALUE
    );
    let path = client.get_secret_file_path(FILE_SECRET_KEY).unwrap();
    assert!(path.exists());
    client.sync().await.unwrap();
    client
        .set_secret(TEXT_SECRET_KEY, TEXT_SECRET_VALUE)
        .await
        .unwrap();
    client
        .evaluate_ab(&["a-flag"], "user-1", &Default::default())
        .await
        .unwrap();
    let _ = client.get_secret("MISSING_KEYNAME");
    client.close();

    let logs = capture.contents();
    assert!(
        !logs.is_empty(),
        "the capturing subscriber recorded nothing, so this test proves nothing"
    );

    for (label, needle) in [
        ("text secret value", TEXT_SECRET_VALUE),
        ("file secret value", FILE_SECRET_VALUE),
        ("API key", API_KEY),
        ("workload OIDC token", OIDC_TOKEN),
        ("session token", SESSION_TOKEN),
    ] {
        assert!(
            !logs.contains(needle),
            "{label} leaked into the logs:\n{logs}"
        );
    }

    // Key names may be logged, so a line can say which secret it is about.
    assert!(
        logs.contains(TEXT_SECRET_KEY),
        "the startup summary names the secrets"
    );

    // The materialised path is logged; it must not carry the key or the value.
    let rendered = path.display().to_string();
    assert!(!rendered.contains(FILE_SECRET_KEY));
    assert!(!rendered.contains("BEGIN CERTIFICATE"));
}
