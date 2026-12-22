//! Integration tests for `wxnet` closed-network HTTP/1.1 `CONNECT` proxy and
//! custom Root CA (`WESTYX_CA_CERT`) support.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;
use westyx_nexus::{
    ExposeSecret as _, NexusClient, NexusConfig, NexusError, WifConfig, blocking_token_source,
};

struct EphemeralPki {
    ca_pem: String,
    issuer_params: CertificateParams,
    issuer_key: KeyPair,
}

impl EphemeralPki {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        Self {
            ca_pem: cert.pem(),
            issuer_params: params,
            issuer_key: key,
        }
    }

    fn issue_server_config(&self, san: &str) -> Arc<ServerConfig> {
        let issuer = Issuer::from_params(&self.issuer_params, &self.issuer_key);
        let leaf_params = CertificateParams::new(vec![san.to_string()]).unwrap();
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let cert_der: CertificateDer<'static> = leaf_cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        Arc::new(cfg)
    }
}

#[derive(Default)]
struct ServerState {
    config_value: Mutex<String>,
    saw_token_exchange: Mutex<bool>,
    saw_host_headers: Mutex<Vec<String>>,
    sse_notify: Notify,
}

async fn start_tls_nexus_server(
    server_cfg: Arc<ServerConfig>,
    state: Arc<ServerState>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let state = state.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                handle_tls_connection(tls, state).await;
            });
        }
    });
    addr
}

async fn read_http_request(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    state: &ServerState,
) -> Option<(String, String)> {
    let mut raw_headers = Vec::new();
    let mut buf = [0u8; 1];
    while !raw_headers.ends_with(b"\r\n\r\n") {
        if tls.read(&mut buf).await.ok()? != 1 {
            return None;
        }
        raw_headers.push(buf[0]);
        if raw_headers.len() > 16 * 1024 {
            return None;
        }
    }
    let header_text = String::from_utf8_lossy(&raw_headers);
    let mut lines = header_text.split("\r\n");
    let mut parts = lines.next().unwrap_or_default().split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();

    let mut content_length = 0usize;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("content-length") {
            content_length = v.trim().parse().unwrap_or(0);
        } else if k.eq_ignore_ascii_case("host") {
            state
                .saw_host_headers
                .lock()
                .unwrap()
                .push(v.trim().to_string());
        }
    }
    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        tls.read_exact(&mut body).await.ok()?;
    }
    Some((method, path))
}

async fn write_json_response(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    body: &str,
) -> bool {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(resp.as_bytes()).await.is_ok()
}

async fn serve_sse_stream(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    state: &ServerState,
) {
    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
    if tls.write_all(headers.as_bytes()).await.is_err() {
        return;
    }
    if tls.write_all(b": ping\n\n").await.is_err() {
        return;
    }
    state.sse_notify.notified().await;
    let event = "event: config.updated\ndata: {\"key\":\"greeting\"}\n\n";
    let _ = tls.write_all(event.as_bytes()).await;
    let _ = tls.flush().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
}

async fn handle_tls_connection(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    state: Arc<ServerState>,
) {
    while let Some((method, path)) = read_http_request(&mut tls, &state).await {
        match (method.as_str(), path.as_str()) {
            ("POST", "/v1/auth/token-exchange") => {
                *state.saw_token_exchange.lock().unwrap() = true;
                let body = r#"{"session_token":"session-jwt-123","expires_in":3600}"#;
                if !write_json_response(&mut tls, body).await {
                    return;
                }
            }
            ("GET", "/v1/sync") => {
                let val = state.config_value.lock().unwrap().clone();
                let body = serde_json::json!({
                    "synced_at": "2026-12-22T14:00:00Z",
                    "key_type": "sk",
                    "service_kind": "backend",
                    "configs": { "greeting": { "value": val, "source": "service" } },
                    "secrets": { "API_TOKEN": { "value": "sec-value-1", "version": 1, "type": "text", "source": "service" } },
                    "flags": { "dark-mode": { "is_active": true, "source": "service" } }
                })
                .to_string();
                if !write_json_response(&mut tls, &body).await {
                    return;
                }
            }
            ("GET", "/v1/stream") => {
                serve_sse_stream(&mut tls, &state).await;
                return;
            }
            _ => {
                let _ = tls
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        }
    }
}

async fn start_connect_proxy(
    target_addr: SocketAddr,
    seen_targets: Arc<Mutex<Vec<String>>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((client_stream, _)) = listener.accept().await else {
                return;
            };
            let seen_targets = seen_targets.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(client_stream);
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
                    return;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0
                        || line == "\r\n"
                        || line == "\n"
                    {
                        break;
                    }
                }
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let target = parts.next().unwrap_or_default().to_string();
                let mut client_stream = reader.into_inner();
                if method != "CONNECT" {
                    let _ = client_stream
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                        .await;
                    return;
                }
                seen_targets.lock().unwrap().push(target);
                let Ok(mut upstream) = TcpStream::connect(target_addr).await else {
                    let _ = client_stream
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        .await;
                    return;
                };
                if client_stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
            });
        }
    });
    proxy_addr
}

#[tokio::test]
async fn config_rejects_conflicts_http_with_proxy_and_redacts_proxy_userinfo() {
    let conflict = NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: "https://svc.nexus.internal".into(),
        closed_network: Some(false),
        proxy_url: Some("http://wxnet-sidecar:24790".into()),
        ..Default::default()
    };
    assert!(matches!(
        NexusClient::create(conflict).await,
        Err(NexusError::Config(_))
    ));

    let bad_port = NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: "https://svc.nexus.internal".into(),
        closed_network: Some(false),
        proxy_port: Some(0),
        ..Default::default()
    };
    assert!(matches!(
        NexusClient::create(bad_port).await,
        Err(NexusError::Config(_))
    ));

    let http_proxy = NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: "http://127.0.0.1:8080".into(),
        closed_network: Some(true),
        ..Default::default()
    };
    assert!(matches!(
        NexusClient::create(http_proxy).await,
        Err(NexusError::Config(_))
    ));

    let userinfo = NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: "https://svc.nexus.internal".into(),
        proxy_url: Some("http://user:s3cr3t@wxnet-sidecar:24790".into()),
        ..Default::default()
    };
    let dbg = format!("{userinfo:?}");
    assert!(!dbg.contains("s3cr3t"), "Debug leaked password: {dbg}");
    let err = NexusClient::create(userinfo)
        .await
        .expect_err("must reject userinfo");
    assert!(matches!(err, NexusError::Config(_)));
    assert!(
        !err.to_string().contains("s3cr3t"),
        "error leaked password: {err}"
    );
}

#[tokio::test]
async fn ca_cert_file_rejects_missing_dir_empty_and_comment_only_files() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, b"").unwrap();
    let comment_only = dir.path().join("comment.pem");
    std::fs::write(&comment_only, b"# comment only\n").unwrap();
    let malformed = dir.path().join("bad.pem");
    std::fs::write(
        &malformed,
        b"-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    for path in [
        dir.path().join("missing.pem"),
        dir.path().to_path_buf(),
        empty,
        comment_only,
        malformed,
    ] {
        let err = NexusClient::create(NexusConfig {
            api_key: "wxs_test".into(),
            endpoint: "https://127.0.0.1:443".into(),
            ca_cert_file: Some(path.clone()),
            ..Default::default()
        })
        .await
        .expect_err("invalid CA cert path must fail");
        assert!(matches!(err, NexusError::Config(_)), "path {path:?}: {err}");
    }
}

#[tokio::test]
async fn sync_sse_and_token_exchange_route_through_connect_proxy_with_custom_ca() {
    let pki = EphemeralPki::new();
    let dir = tempfile::tempdir().unwrap();
    let ca_path: PathBuf = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();

    let state = Arc::new(ServerState {
        config_value: Mutex::new("initial".into()),
        ..Default::default()
    });
    let server_cfg = pki.issue_server_config("svc.nexus.internal");
    let tls_addr = start_tls_nexus_server(server_cfg, state.clone()).await;

    let seen_targets = Arc::new(Mutex::new(Vec::new()));
    let proxy_addr = start_connect_proxy(tls_addr, seen_targets.clone()).await;

    let endpoint = format!("https://svc.nexus.internal:{}", tls_addr.port());
    let client = NexusClient::create(NexusConfig {
        endpoint,
        ttl: Some(Duration::from_secs(60)),
        wif: Some(WifConfig {
            enabled: true,
            credential: blocking_token_source(|| Ok("oidc-jwt-test".into())).into(),
            ..Default::default()
        }),
        closed_network: Some(true),
        proxy_port: Some(proxy_addr.port()),
        ca_cert_file: Some(ca_path),
        ..Default::default()
    })
    .await
    .expect("client must connect via CONNECT proxy with custom CA");

    assert!(*state.saw_token_exchange.lock().unwrap());
    assert_eq!(
        client
            .get_config("greeting")
            .and_then(|v| v.as_str().map(str::to_string))
            .as_deref(),
        Some("initial")
    );
    assert_eq!(
        client.get_secret("API_TOKEN").unwrap().expose_secret(),
        "sec-value-1"
    );
    assert!(client.get_flag("dark-mode", false));

    let expected_target = format!("svc.nexus.internal:{}", tls_addr.port());
    assert!(
        seen_targets
            .lock()
            .unwrap()
            .iter()
            .any(|t| t == &expected_target),
        "expected CONNECT {expected_target}, got {:?}",
        *seen_targets.lock().unwrap()
    );
    assert!(
        state
            .saw_host_headers
            .lock()
            .unwrap()
            .iter()
            .any(|h| h == &expected_target),
        "expected Host {expected_target}, got {:?}",
        *state.saw_host_headers.lock().unwrap()
    );

    let _stream = client.run_stream();
    let connected = tokio::time::timeout(Duration::from_secs(3), async {
        while !client.is_stream_connected() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(connected.is_ok(), "SSE stream must connect through proxy");

    *state.config_value.lock().unwrap() = "updated-via-sse".into();
    state.sse_notify.notify_waiters();

    let updated = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if client
                .get_config("greeting")
                .and_then(|v| v.as_str().map(str::to_string))
                .as_deref()
                == Some("updated-via-sse")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        updated.is_ok(),
        "SSE event through proxy must trigger re-sync"
    );

    client.close();
}

#[tokio::test]
async fn wrong_hostname_cert_signed_by_custom_ca_is_rejected() {
    let pki = EphemeralPki::new();
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();

    let state = Arc::new(ServerState {
        config_value: Mutex::new("secret".into()),
        ..Default::default()
    });
    let server_cfg = pki.issue_server_config("wrong.nexus.internal");
    let tls_addr = start_tls_nexus_server(server_cfg, state).await;
    let seen_targets = Arc::new(Mutex::new(Vec::new()));
    let proxy_addr = start_connect_proxy(tls_addr, seen_targets).await;

    let err = NexusClient::create(NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: format!("https://svc.nexus.internal:{}", tls_addr.port()),
        proxy_url: Some(format!("http://127.0.0.1:{}", proxy_addr.port())),
        ca_cert_file: Some(ca_path),
        ..Default::default()
    })
    .await
    .expect_err("wrong-hostname certificate must be rejected");
    assert!(
        matches!(err, NexusError::Transport(_)),
        "expected Transport error, got {err}"
    );
}

#[tokio::test]
async fn ca_cert_only_without_proxy_connects_directly() {
    let pki = EphemeralPki::new();
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();

    let state = Arc::new(ServerState {
        config_value: Mutex::new("direct-ok".into()),
        ..Default::default()
    });
    let server_cfg = pki.issue_server_config("127.0.0.1");
    let tls_addr = start_tls_nexus_server(server_cfg, state).await;

    let client = NexusClient::create(NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: format!("https://127.0.0.1:{}", tls_addr.port()),
        closed_network: Some(false),
        ca_cert_file: Some(ca_path),
        ..Default::default()
    })
    .await
    .expect("direct HTTPS with custom CA must succeed without proxy");

    assert_eq!(
        client
            .get_config("greeting")
            .and_then(|v| v.as_str().map(str::to_string))
            .as_deref(),
        Some("direct-ok")
    );
    client.close();
}
