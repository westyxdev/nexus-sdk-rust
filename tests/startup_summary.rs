//! The startup summary without a `tracing` subscriber: one stderr line when asked for.
//!
//! Each case re-runs this test binary as a child process, so the child's stderr
//! can be read and no subscriber from another test is installed in it.

use std::process::Command;

use westyx_nexus::{LOG_STARTUP_ENV, NexusClient, NexusConfig};

const CHILD: &str = "NEXUS_STARTUP_SUMMARY_CHILD";
const BODY: &str = r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend",
    "configs":{"z_last":{"value":"1","source":"service"},"a_first":{"value":"2","source":"service"}},
    "secrets":{"DB_PASS":{"value":"hunter2","version":1,"type":"text","source":"service"}},
    "flags":{"dark_mode":{"is_active":true,"source":"service"}}}"#;

/// What the child does: create a client against a local mock and stop.
fn create_client_in_child() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/v1/sync")
            .with_status(200)
            .with_header("Content-Type", "application/json")
            .with_body(BODY)
            .create_async()
            .await;
        let client = NexusClient::create(NexusConfig {
            api_key: "wxs_test".into(),
            endpoint: server.url(),
            ..Default::default()
        })
        .await
        .unwrap();
        client.close();
    });
}

fn run_child(test: &str, log_startup: Option<&str>) -> (String, String) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1");
    match log_startup {
        Some(value) => command.env(LOG_STARTUP_ENV, value),
        None => command.env_remove(LOG_STARTUP_ENV),
    };
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const LINE: &str =
    "westyx-nexus: client loaded configs=[a_first, z_last] secrets=[DB_PASS] flags=[dark_mode]";

#[test]
fn with_the_variable_the_summary_reaches_stderr() {
    if std::env::var(CHILD).is_ok() {
        return create_client_in_child();
    }
    let (stdout, stderr) = run_child("with_the_variable_the_summary_reaches_stderr", Some("1"));
    assert!(stderr.lines().any(|l| l == LINE), "stderr: {stderr}");
    assert!(!stdout.contains("westyx-nexus:"), "stdout: {stdout}");
    assert!(!stderr.contains("hunter2"));
}

#[test]
fn without_the_variable_a_client_with_no_subscriber_stays_silent() {
    if std::env::var(CHILD).is_ok() {
        return create_client_in_child();
    }
    let (stdout, stderr) = run_child(
        "without_the_variable_a_client_with_no_subscriber_stays_silent",
        None,
    );
    assert!(!stderr.contains("westyx-nexus:"), "stderr: {stderr}");
    assert!(!stdout.contains("westyx-nexus:"), "stdout: {stdout}");
}
