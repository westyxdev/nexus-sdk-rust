//! HTTP plumbing shared by every endpoint: the clients the SDK owns, bounded
//! body reads, and the single status-to-error mapping.
//!
//! One mapping, one place. The previous five near-identical `match` blocks
//! disagreed with each other - `evaluate_ab` never mapped 429, the write paths
//! never mapped 403, and the token exchange never mapped 402.

use std::io::Read as _;
use std::path::Path;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Certificate, Client, ClientBuilder, Proxy, Response, StatusCode};

use crate::errors::{ENVIRONMENT_DISABLED, NexusError, SERVICE_LOCKED};

/// Standardised SDK identification header sent on every Nexus HTTP and SSE request.
const HEADER_SDK: &str = "x-nexus-sdk";

/// Upper bound applied to a server-supplied `Retry-After` delta-seconds header.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(600);

const MAX_QUARANTINE_REASON_LEN: usize = 256;
const MAX_QUARANTINE_EXPIRES_LEN: usize = 64;

/// Total request deadline for the ordinary (non-streaming) endpoints.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Connection-establishment deadline. Applies to the SSE client too, where the
/// *read* deadline is deliberately long but the *connect* deadline is not.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long an idle pooled connection may be reused. Without a finite value
/// the SDK pins one resolved address for the life of the process.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Metadata / IMDS deadline. Kept short so a non-cloud host fails fast during
/// auto-detection rather than hanging on an unroutable address.
pub(crate) const METADATA_TIMEOUT: Duration = Duration::from_secs(2);

/// Idle deadline for the SSE stream: no bytes at all - not even a keepalive
/// comment - for this long means the connection is dead, however healthy the
/// socket looks. The backend sends `: ping` every 30 s, so this is three
/// missed keepalives.
#[cfg(not(test))]
pub(crate) const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
#[cfg(test)]
pub(crate) const STREAM_IDLE_TIMEOUT: Duration = Duration::from_millis(500);

/// Upper bound on a `/v1/sync` or `evaluate-ab` response body.
pub(crate) const MAX_BODY: usize = 8 * 1024 * 1024;

/// Upper bound on a token-exchange response body.
pub(crate) const MAX_EXCHANGE_BODY: usize = 1024 * 1024;

/// Upper bound on a metadata / IMDS response body. JWTs are small; a rogue or
/// spoofed metadata responder must not be able to stream an oversized body
/// into memory.
pub(crate) const MAX_METADATA_BODY: usize = 64 * 1024;

/// Upper bound on a custom Root CA PEM bundle read from `WESTYX_CA_CERT`.
const MAX_CA_CERT_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Upper bound on an error response body (read for its error code and a quarantine).
const MAX_ERROR_BODY: usize = 64 * 1024;

/// Which endpoint a response came from. Only used to pick the right error for
/// the handful of status codes whose meaning is endpoint-specific.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Sync,
    Write,
    EvaluateAb,
    TokenExchange,
    Stream,
}

impl Endpoint {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Endpoint::Sync => "sync",
            Endpoint::Write => "secret write",
            Endpoint::EvaluateAb => "evaluate_ab",
            Endpoint::TokenExchange => "token exchange",
            Endpoint::Stream => "stream",
        }
    }
}

fn user_agent() -> String {
    format!("westyx-nexus-rust/{}", env!("CARGO_PKG_VERSION"))
}

fn nexus_default_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    let value = format!("rust/{}", env!("CARGO_PKG_VERSION"));
    if let Ok(hv) = HeaderValue::from_str(&value) {
        headers.insert(HeaderName::from_static(HEADER_SDK), hv);
    }
    headers
}

/// Read and parse a custom Root CA PEM bundle from a regular file.
///
/// Fails closed if the path is not a regular file, exceeds
/// `MAX_CA_CERT_FILE_BYTES`, cannot be parsed, or yields zero certificates
/// (e.g. an empty or comment-only file).
pub(crate) fn load_ca_certificates(path: &Path) -> Result<Vec<Certificate>, NexusError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK prevents opening a FIFO from hanging before `is_file()` rejects it.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|e| {
        NexusError::Config(format!(
            "cannot open custom CA certificate file {}: {e}",
            path.display()
        ))
    })?;
    if !file
        .metadata()
        .map_err(|e| {
            NexusError::Config(format!(
                "cannot stat custom CA certificate file {}: {e}",
                path.display()
            ))
        })?
        .is_file()
    {
        return Err(NexusError::Config(format!(
            "custom CA certificate path {} is not a regular file",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take((MAX_CA_CERT_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            NexusError::Config(format!(
                "cannot read custom CA certificate file {}: {e}",
                path.display()
            ))
        })?;
    if bytes.len() > MAX_CA_CERT_FILE_BYTES {
        return Err(NexusError::Config(format!(
            "custom CA certificate file {} exceeds the {MAX_CA_CERT_FILE_BYTES} byte limit",
            path.display()
        )));
    }
    let certs = Certificate::from_pem_bundle(&bytes).map_err(|e| {
        NexusError::Config(format!(
            "invalid PEM bundle in custom CA certificate file {}: {e}",
            path.display()
        ))
    })?;
    if certs.is_empty() {
        return Err(NexusError::Config(format!(
            "custom CA certificate file {} contains no PEM certificates",
            path.display()
        )));
    }
    // reqwest 0.13 defers rustls X.509 parsing until ClientBuilder::build();
    // disable ambient proxy env vars so unrelated proxy errors never mask CA validation.
    Client::builder()
        .no_proxy()
        .tls_certs_merge(certs.iter().cloned())
        .build()
        .map_err(|e| {
            NexusError::Config(format!(
                "invalid certificate in custom CA certificate file {}: {e}",
                path.display()
            ))
        })?;
    Ok(certs)
}

/// Apply optional closed-network proxy and custom Root CA certificates to a
/// Nexus client builder. When a proxy is active, `.no_proxy()` runs BEFORE
/// `.proxy(...)` so explicit config deterministically overrides ambient
/// `HTTPS_PROXY` / `NO_PROXY`.
fn apply_network_options(
    mut builder: ClientBuilder,
    proxy_url: Option<&str>,
    ca_certs: &[Certificate],
) -> Result<ClientBuilder, NexusError> {
    if let Some(url) = proxy_url {
        let proxy = Proxy::all(url)
            .map_err(|e| NexusError::Config(format!("invalid proxy URL configuration: {e}")))?;
        builder = builder.no_proxy().proxy(proxy);
    }
    if !ca_certs.is_empty() {
        // Merge into the default rustls root store rather than replacing it.
        builder = builder.tls_certs_merge(ca_certs.iter().cloned());
    }
    Ok(builder)
}

/// The client used for `/v1/sync`, the write endpoints, AB evaluation and the
/// token exchange. The SDK owns its pool rather than borrowing process-global
/// state, and the pool has a finite idle lifetime.
pub(crate) fn build_api_client(
    proxy_url: Option<&str>,
    ca_certs: &[Certificate],
) -> Result<Client, NexusError> {
    let builder = Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_idle_timeout(Some(POOL_IDLE_TIMEOUT))
        // Redirects are refused: a 3xx must not resend the API key or the WIF
        // session token to a host other than the one configured.
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(nexus_default_headers())
        .user_agent(user_agent());
    apply_network_options(builder, proxy_url, ca_certs)?
        .build()
        .map_err(NexusError::transport)
}

/// The SSE client: no total deadline (the connection is long-lived by design)
/// but a connect deadline and a read deadline that resets on every byte,
/// including keepalive comments.
pub(crate) fn build_stream_client(
    proxy_url: Option<&str>,
    ca_certs: &[Certificate],
) -> Result<Client, NexusError> {
    let builder = Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(STREAM_IDLE_TIMEOUT)
        .pool_idle_timeout(Some(POOL_IDLE_TIMEOUT))
        // Same as the API client: a redirect must not carry the credential to
        // another host.
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(nexus_default_headers())
        .user_agent(user_agent());
    apply_network_options(builder, proxy_url, ca_certs)?
        .build()
        .map_err(NexusError::transport)
}

/// The metadata / IMDS client: short deadline, redirects disabled (a 3xx from
/// a spoofed metadata endpoint must not redirect a credential-bearing
/// request), and no environment or system proxy.
pub(crate) fn build_metadata_client() -> Result<Client, NexusError> {
    Client::builder()
        .timeout(METADATA_TIMEOUT)
        .connect_timeout(METADATA_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(user_agent())
        .build()
        .map_err(NexusError::transport)
}

/// The HTTP client for Entra ID `client_assertion` token exchanges: 10 s
/// deadline, redirects disabled so `client_assertion` is never forwarded to
/// another host, and no cookies.
pub(crate) fn build_entra_token_client() -> Result<Client, NexusError> {
    Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_idle_timeout(Some(POOL_IDLE_TIMEOUT))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(user_agent())
        .build()
        .map_err(NexusError::transport)
}

/// Read a response body with a hard byte cap. Exceeding the cap is a size
/// error - the truncated document is never handed to the parser.
pub(crate) async fn read_bounded(resp: &mut Response, limit: usize) -> Result<Vec<u8>, NexusError> {
    // A declared Content-Length over the limit is rejected before a single
    // byte is buffered.
    if let Some(len) = resp.content_length()
        && len > limit as u64
    {
        return Err(NexusError::ResponseTooLarge { limit });
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(NexusError::transport)? {
        if buf.len() + chunk.len() > limit {
            return Err(NexusError::ResponseTooLarge { limit });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Map a non-success status to an error. Returns `None` for 2xx and 304.
///
/// `body` is the (bounded) error body, read for its `error` code. No response
/// body is ever embedded in an error: it may echo credential material.
pub(crate) fn map_status(
    endpoint: Endpoint,
    status: StatusCode,
    body: &[u8],
) -> Option<NexusError> {
    if status.is_success() || status == StatusCode::NOT_MODIFIED {
        return None;
    }
    let code = error_code(body);
    Some(match status.as_u16() {
        400 => NexusError::BadRequest,
        401 => NexusError::Unauthorized,
        402 => NexusError::Billing,
        403 if code.as_deref() == Some(ENVIRONMENT_DISABLED) => NexusError::EnvironmentDisabled {
            operation: endpoint.label(),
        },
        403 if endpoint == Endpoint::EvaluateAb && is_ab_addon_error(body) => {
            NexusError::AbAddonNotAvailable
        }
        403 => NexusError::Forbidden { code },
        404 => NexusError::NotFound,
        423 if code.as_deref() == Some(SERVICE_LOCKED) => NexusError::ServiceLocked {
            operation: endpoint.label(),
        },
        429 => parse_quarantine(body).unwrap_or(NexusError::RateLimited),
        status => NexusError::Api {
            operation: endpoint.label(),
            status,
            code,
        },
    })
}

/// Match the backend's AB-testing add-on refusal on `POST /v1/flags/evaluate-ab`
/// without mistaking WAF/proxy 403s or unrelated `scope_denied` responses for an
/// inactive add-on.
fn is_ab_addon_error(body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let Some(msg) = v.get("error").and_then(|e| e.as_str()) else {
        return false;
    };
    matches!(
        msg.to_ascii_lowercase().as_str(),
        "ab_testing add-on not active"
            | "ab_addon_not_active"
            | "addon not available"
            | "ab_addon_not_available"
            | "ab_testing_addon_not_active"
    )
}

/// Parse a `Retry-After` delta-seconds header, clamped to `[1s, MAX_RETRY_AFTER]`.
pub(crate) fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    let secs: u64 = raw.trim().parse().ok()?;
    if secs == 0 {
        return Some(Duration::from_secs(1));
    }
    Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER))
}

fn sanitize_short(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The body's `error` code when it is a plain identifier; anything else is not echoed.
fn error_code(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let code = v.get("error")?.as_str()?;
    let plain = !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    plain.then(|| code.to_string())
}

/// Recognise the anomaly-detection quarantine body.
fn parse_quarantine(body: &[u8]) -> Option<NexusError> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    if v.get("error").and_then(|e| e.as_str()) != Some("quarantined") {
        return None;
    }
    let reason = v
        .get("reason")
        .and_then(|r| r.as_str())
        .map(|s| sanitize_short(s, MAX_QUARANTINE_REASON_LEN))
        .unwrap_or_else(|| "unknown".to_string());
    let expires_at = v
        .get("expires_at")
        .and_then(|e| e.as_str())
        .map(|s| sanitize_short(s, MAX_QUARANTINE_EXPIRES_LEN))
        .unwrap_or_default();
    Some(NexusError::Quarantined { reason, expires_at })
}

/// Read up to `MAX_ERROR_BODY` bytes of an error response body. Oversized
/// responses are truncated to the prefix rather than discarded, so error codes
/// at the start of the JSON object still classify cleanly.
pub(crate) async fn read_error_body(resp: &mut Response) -> Vec<u8> {
    let mut buf = Vec::new();
    while buf.len() < MAX_ERROR_BODY {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_ERROR_BODY - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_and_not_modified_map_to_nothing() {
        assert!(map_status(Endpoint::Sync, StatusCode::OK, b"").is_none());
        assert!(map_status(Endpoint::Sync, StatusCode::NOT_MODIFIED, b"").is_none());
        assert!(map_status(Endpoint::Write, StatusCode::CREATED, b"").is_none());
    }

    #[test]
    fn every_endpoint_maps_the_same_status_the_same_way() {
        for endpoint in [
            Endpoint::Sync,
            Endpoint::Write,
            Endpoint::EvaluateAb,
            Endpoint::TokenExchange,
            Endpoint::Stream,
        ] {
            assert!(matches!(
                map_status(endpoint, StatusCode::UNAUTHORIZED, b""),
                Some(NexusError::Unauthorized)
            ));
            assert!(matches!(
                map_status(endpoint, StatusCode::PAYMENT_REQUIRED, b""),
                Some(NexusError::Billing)
            ));
            assert!(matches!(
                map_status(endpoint, StatusCode::TOO_MANY_REQUESTS, b"{}"),
                Some(NexusError::RateLimited)
            ));
            assert!(matches!(
                map_status(endpoint, StatusCode::NOT_FOUND, b""),
                Some(NexusError::NotFound)
            ));
            assert!(matches!(
                map_status(endpoint, StatusCode::BAD_REQUEST, b""),
                Some(NexusError::BadRequest)
            ));
        }
    }

    #[test]
    fn only_evaluate_ab_reads_addon_403_as_a_missing_addon() {
        for body in [
            br#"{"error":"ab_testing add-on not active"}"#.as_slice(),
            br#"{"error":"ab_addon_not_active"}"#.as_slice(),
            br#"{"error":"addon not available"}"#.as_slice(),
        ] {
            assert!(matches!(
                map_status(Endpoint::EvaluateAb, StatusCode::FORBIDDEN, body),
                Some(NexusError::AbAddonNotAvailable)
            ));
        }
        // WAF/proxy 403 or unrelated error code must NOT trigger add-on suppression.
        assert!(matches!(
            map_status(Endpoint::EvaluateAb, StatusCode::FORBIDDEN, b""),
            Some(NexusError::Forbidden { code: None })
        ));
        assert!(matches!(
            map_status(
                Endpoint::EvaluateAb,
                StatusCode::FORBIDDEN,
                br#"{"error":"scope_denied"}"#
            ),
            Some(NexusError::Forbidden { code: Some(ref c) }) if c == "scope_denied"
        ));
        assert!(matches!(
            map_status(Endpoint::Sync, StatusCode::FORBIDDEN, b""),
            Some(NexusError::Forbidden { code: None })
        ));
    }

    #[test]
    fn a_switched_off_environment_is_named_on_every_endpoint() {
        let body = br#"{"error":"environment_disabled"}"#;
        for endpoint in [
            Endpoint::Sync,
            Endpoint::Write,
            Endpoint::EvaluateAb,
            Endpoint::TokenExchange,
            Endpoint::Stream,
        ] {
            let err = map_status(endpoint, StatusCode::FORBIDDEN, body).unwrap();
            assert!(
                matches!(err, NexusError::EnvironmentDisabled { operation } if operation == endpoint.label()),
                "{endpoint:?}: {err:?}"
            );
            assert_eq!(err.status(), Some(403));
            assert_eq!(err.code(), Some("environment_disabled"));
        }
    }

    #[test]
    fn a_locked_service_is_named_on_every_endpoint() {
        let body = br#"{"error":"service_locked"}"#;
        for endpoint in [
            Endpoint::Sync,
            Endpoint::Write,
            Endpoint::EvaluateAb,
            Endpoint::TokenExchange,
            Endpoint::Stream,
        ] {
            let err = map_status(endpoint, StatusCode::LOCKED, body).unwrap();
            assert!(
                matches!(err, NexusError::ServiceLocked { operation } if operation == endpoint.label()),
                "{endpoint:?}: {err:?}"
            );
            assert_eq!(err.status(), Some(423));
            assert_eq!(err.code(), Some("service_locked"));
        }
    }

    #[test]
    fn another_forbidden_carries_its_code() {
        let err = map_status(
            Endpoint::Write,
            StatusCode::FORBIDDEN,
            br#"{"error":"scope_denied"}"#,
        )
        .unwrap();
        assert_eq!(err.code(), Some("scope_denied"));
        assert_eq!(err.to_string(), "forbidden (scope_denied)");
    }

    #[test]
    fn a_code_that_is_not_an_identifier_is_not_echoed() {
        let err = map_status(
            Endpoint::Sync,
            StatusCode::INTERNAL_SERVER_ERROR,
            b"{\"error\":\"a\\nb\"}",
        )
        .unwrap();
        assert_eq!(err.code(), None);
        assert_eq!(err.to_string(), "sync failed with HTTP 500");
    }

    #[test]
    fn quarantine_body_is_recognised_on_every_endpoint() {
        let body = br#"{"error":"quarantined","reason":"bulk_delete","expires_at":"2026-06-01T10:00:00Z"}"#;
        for endpoint in [Endpoint::Sync, Endpoint::Stream, Endpoint::Write] {
            match map_status(endpoint, StatusCode::TOO_MANY_REQUESTS, body) {
                Some(NexusError::Quarantined { reason, expires_at }) => {
                    assert_eq!(reason, "bulk_delete");
                    assert_eq!(expires_at, "2026-06-01T10:00:00Z");
                }
                other => panic!("{endpoint:?}: expected Quarantined, got {other:?}"),
            }
        }
    }

    #[test]
    fn unexpected_status_names_the_endpoint_but_not_the_body() {
        let err = map_status(Endpoint::Write, StatusCode::IM_A_TEAPOT, b"SENSITIVE").unwrap();
        assert!(matches!(
            err,
            NexusError::Api {
                status: 418,
                code: None,
                ..
            }
        ));
        assert_eq!(err.status(), Some(418));
        let msg = err.to_string();
        assert!(msg.contains("secret write"), "{msg}");
        assert!(msg.contains("418"), "{msg}");
        assert!(!msg.contains("SENSITIVE"), "{msg}");
    }

    fn make_ephemeral_ca_and_leaf(
        san: &str,
    ) -> (
        String,
        rustls_pki_types::CertificateDer<'static>,
        rustls_pki_types::PrivateKeyDer<'static>,
    ) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        use rustls_pki_types::PrivatePkcs8KeyDer;

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let leaf_params = CertificateParams::new(vec![san.to_string()]).unwrap();
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            leaf_key.serialize_der(),
        ));
        (ca_cert.pem(), leaf_cert.der().clone(), leaf_key_der)
    }

    #[test]
    fn load_ca_certificates_validates_bundle_contents() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.pem");
        assert!(matches!(
            load_ca_certificates(&missing),
            Err(NexusError::Config(_))
        ));
        assert!(matches!(
            load_ca_certificates(dir.path()),
            Err(NexusError::Config(_))
        ));

        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(
            load_ca_certificates(&empty),
            Err(NexusError::Config(_))
        ));

        let comment_only = dir.path().join("comment.pem");
        std::fs::write(&comment_only, b"# just a comment\n").unwrap();
        assert!(matches!(
            load_ca_certificates(&comment_only),
            Err(NexusError::Config(_))
        ));

        let malformed = dir.path().join("bad.pem");
        std::fs::write(
            &malformed,
            b"-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(matches!(
            load_ca_certificates(&malformed),
            Err(NexusError::Config(_))
        ));

        let (ca_pem, _, _) = make_ephemeral_ca_and_leaf("127.0.0.1");
        let valid = dir.path().join("ca.pem");
        std::fs::write(&valid, ca_pem.as_bytes()).unwrap();
        assert_eq!(load_ca_certificates(&valid).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn wif_metadata_and_entra_clients_do_not_trust_nexus_custom_ca() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let (ca_pem, leaf_der, leaf_key) = make_ephemeral_ca_and_leaf("127.0.0.1");
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], leaf_key)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 1024];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });

        let ca_certs = Certificate::from_pem_bundle(ca_pem.as_bytes()).unwrap();
        let url = format!("https://127.0.0.1:{}/", addr.port());

        let api_client = build_api_client(None, &ca_certs).unwrap();
        assert_eq!(
            api_client
                .get(&url)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );

        let stream_client = build_stream_client(None, &ca_certs).unwrap();
        assert_eq!(
            stream_client
                .get(&url)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "ok"
        );

        let metadata_client = build_metadata_client().unwrap();
        assert!(metadata_client.get(&url).send().await.is_err());

        let entra_client = build_entra_token_client().unwrap();
        assert!(entra_client.get(&url).send().await.is_err());

        server.abort();
    }
}
