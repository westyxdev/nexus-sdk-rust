//! Azure AKS Workload Identity Entra ID `client_assertion` token exchange.
//!
//! When `$AZURE_FEDERATED_TOKEN_FILE` is set and `wif.audience` starts with
//! `api://`, the SDK exchanges the projected Kubernetes JWT at Entra ID's v2.0
//! token endpoint (`POST ${AZURE_AUTHORITY_HOST}/${AZURE_TENANT_ID}/oauth2/v2.0/token`)
//! for an Entra ID access token scoped to `<audience>/.default`.

use std::path::PathBuf;

use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Client, StatusCode};
use url::{Host, Url};
use zeroize::Zeroize as _;

use crate::config::WifProvider;
use crate::errors::NexusError;
use crate::http::{MAX_METADATA_BODY, build_entra_token_client, read_bounded};
use crate::wif::read_projected_token_file;

pub(crate) const AZURE_API_AUDIENCE_PREFIX: &str = "api://";
const AZURE_CLIENT_ID_ENV: &str = "AZURE_CLIENT_ID";
const AZURE_TENANT_ID_ENV: &str = "AZURE_TENANT_ID";
const AZURE_AUTHORITY_HOST_ENV: &str = "AZURE_AUTHORITY_HOST";
const ENTRA_CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const MAX_AZURE_ID_LEN: usize = 255;

/// Ambient Azure Workload Identity environment values, lifted into a struct so
/// unit tests can exercise every branch without mutating process-wide env vars.
#[derive(Default)]
pub(crate) struct AzureEnv {
    pub(crate) client_id: Option<String>,
    pub(crate) tenant_id: Option<String>,
    pub(crate) authority_host: Option<String>,
}

impl AzureEnv {
    /// Capture the ambient `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, and
    /// `AZURE_AUTHORITY_HOST` variables once at construction.
    pub(crate) fn from_process() -> Self {
        Self {
            client_id: std::env::var(AZURE_CLIENT_ID_ENV).ok(),
            tenant_id: std::env::var(AZURE_TENANT_ID_ENV).ok(),
            authority_host: std::env::var(AZURE_AUTHORITY_HOST_ENV).ok(),
        }
    }
}

/// Token source that exchanges the projected AKS federated JWT at Entra ID's
/// v2.0 token endpoint on every refresh.
pub(crate) struct AzureEntraSource {
    client: Client,
    token_file: PathBuf,
    endpoint: String,
    client_id: String,
    scope: String,
}

impl AzureEntraSource {
    /// Validate the audience and Azure Workload Identity environment variables
    /// and construct an Entra ID token source.
    pub(crate) fn build(
        token_file: PathBuf,
        audience: &str,
        env: &AzureEnv,
        allow_loopback_http: bool,
    ) -> Result<Self, NexusError> {
        if !is_valid_azure_api_audience(audience) {
            return Err(NexusError::Config(
                "`wif.audience` for AKS Entra ID must use the Application ID URI form \
                 `api://<client-id>` with no whitespace, query, or fragment"
                    .into(),
            ));
        }
        let client_id = validate_azure_client_id(env.client_id.as_deref())?;
        let tenant_id = validate_azure_tenant_id(env.tenant_id.as_deref())?;
        let authority_host =
            validate_azure_authority_host(env.authority_host.as_deref(), allow_loopback_http)?;
        let client = build_entra_token_client()?;
        let endpoint = format!("{authority_host}/{tenant_id}/oauth2/v2.0/token");
        let scope = format!("{}/.default", audience.trim_end_matches('/'));
        Ok(Self {
            client,
            token_file,
            endpoint,
            client_id,
            scope,
        })
    }

    /// Read the projected token file fresh and exchange it for an Entra ID
    /// access token.
    pub(crate) async fn token(&self) -> Result<String, NexusError> {
        let mut raw_assertion =
            read_projected_token_file(self.token_file.clone(), WifProvider::Azure).await?;
        let assertion_res = validate_oidc_token(&raw_assertion);
        raw_assertion.zeroize();
        let mut assertion = assertion_res?;

        let form_body = build_entra_form_body(&self.client_id, &assertion, &self.scope);
        assertion.zeroize();

        let mut resp = self
            .client
            .post(&self.endpoint)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(form_body)
            .send()
            .await
            .map_err(map_entra_transport_error)?;

        check_entra_status(resp.status())?;

        let mut body = read_bounded(&mut resp, MAX_METADATA_BODY).await?;
        let parsed = parse_entra_access_token(&body);
        body.zeroize();
        parsed
    }
}

#[derive(serde::Deserialize)]
struct EntraTokenResponse {
    #[serde(default)]
    access_token: String,
}

fn build_entra_form_body(client_id: &str, assertion: &str, scope: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("client_id", client_id)
        .append_pair("client_assertion_type", ENTRA_CLIENT_ASSERTION_TYPE)
        .append_pair("client_assertion", assertion)
        .append_pair("scope", scope)
        .finish()
}

fn map_entra_transport_error(err: reqwest::Error) -> NexusError {
    if err.is_timeout() {
        return NexusError::WifTokenExchangeFailed(
            "Azure Entra ID token exchange timed out".into(),
        );
    }
    NexusError::WifTokenExchangeFailed(format!("Azure Entra ID token exchange: {err}"))
}

fn check_entra_status(status: StatusCode) -> Result<(), NexusError> {
    if status == StatusCode::OK {
        return Ok(());
    }
    if status.is_redirection() {
        return Err(NexusError::WifTokenExchangeFailed(format!(
            "Azure Entra ID token endpoint returned HTTP {} redirect - refusing to follow",
            status.as_u16()
        )));
    }
    Err(NexusError::WifTokenExchangeFailed(format!(
        "Azure Entra ID token endpoint returned HTTP {}",
        status.as_u16()
    )))
}

fn parse_entra_access_token(body: &[u8]) -> Result<String, NexusError> {
    let parsed: EntraTokenResponse = serde_json::from_slice(body).map_err(|_| {
        NexusError::WifTokenExchangeFailed(
            "decoding Azure Entra ID token response: invalid JSON".into(),
        )
    })?;
    let token = validate_oidc_token(&parsed.access_token).map_err(|_| {
        NexusError::WifTokenExchangeFailed(
            "Azure Entra ID returned an empty or invalid access_token".into(),
        )
    })?;
    Ok(token)
}

/// Reports whether `audience` is a well-formed Entra ID Application ID URI of
/// the form `api://<client-id>` with printable ASCII characters only and no
/// whitespace, query string, or fragment.
pub(crate) fn is_valid_azure_api_audience(audience: &str) -> bool {
    let Some(rest) = audience.strip_prefix(AZURE_API_AUDIENCE_PREFIX) else {
        return false;
    };
    if !is_printable_ascii_non_space(audience) || audience.contains(['?', '#']) {
        return false;
    }
    !rest.trim_end_matches('/').is_empty()
}

/// Validates `AZURE_CLIENT_ID`: non-empty after trim, at most 255 bytes,
/// printable ASCII (`0x21..=0x7e`).
pub(crate) fn validate_azure_client_id(raw: Option<&str>) -> Result<String, NexusError> {
    let client_id = raw.map(str::trim).unwrap_or_default();
    if client_id.is_empty() {
        return Err(NexusError::Config(format!(
            "{AZURE_CLIENT_ID_ENV} is not set"
        )));
    }
    if client_id.len() > MAX_AZURE_ID_LEN || !is_printable_ascii_non_space(client_id) {
        return Err(NexusError::Config(format!("invalid {AZURE_CLIENT_ID_ENV}")));
    }
    Ok(client_id.to_string())
}

/// Validates `AZURE_TENANT_ID` to prevent path traversal or URL injection into
/// the Entra ID token endpoint.
pub(crate) fn validate_azure_tenant_id(raw: Option<&str>) -> Result<String, NexusError> {
    let tenant = raw.map(str::trim).unwrap_or_default();
    if tenant.is_empty() {
        return Err(NexusError::Config(format!(
            "{AZURE_TENANT_ID_ENV} is not set"
        )));
    }
    let valid = tenant.len() <= MAX_AZURE_ID_LEN
        && !tenant.starts_with('.')
        && !tenant.ends_with('.')
        && !tenant.contains("..")
        && tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if !valid {
        return Err(NexusError::Config(format!("invalid {AZURE_TENANT_ID_ENV}")));
    }
    Ok(tenant.to_string())
}

/// Validates `AZURE_AUTHORITY_HOST`. HTTPS is required in production;
/// `allow_loopback_http` is an internal test seam for local mock servers.
pub(crate) fn validate_azure_authority_host(
    raw: Option<&str>,
    allow_loopback_http: bool,
) -> Result<String, NexusError> {
    let trimmed = raw.map(str::trim).unwrap_or_default();
    if trimmed.is_empty() {
        return Err(NexusError::Config(format!(
            "{AZURE_AUTHORITY_HOST_ENV} is not set"
        )));
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        NexusError::Config(format!(
            "invalid {AZURE_AUTHORITY_HOST_ENV}: does not parse as a URL"
        ))
    })?;
    reject_unsafe_authority_parts(&parsed, trimmed)?;
    let host = parsed.host().ok_or_else(|| {
        NexusError::Config(format!("invalid {AZURE_AUTHORITY_HOST_ENV}: missing host"))
    })?;
    validate_authority_scheme(parsed.scheme(), &host, allow_loopback_http)?;
    let host_str = parsed.host_str().unwrap_or_default();
    match parsed.port() {
        Some(port) => Ok(format!("{}://{host_str}:{port}", parsed.scheme())),
        None => Ok(format!("{}://{host_str}", parsed.scheme())),
    }
}

fn reject_unsafe_authority_parts(parsed: &Url, raw: &str) -> Result<(), NexusError> {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NexusError::Config(format!(
            "invalid {AZURE_AUTHORITY_HOST_ENV}: credentials in the URL are not allowed"
        )));
    }
    if parsed.query().is_some() || raw.contains('?') {
        return Err(NexusError::Config(format!(
            "invalid {AZURE_AUTHORITY_HOST_ENV}: a query string is not allowed"
        )));
    }
    if parsed.fragment().is_some() || raw.contains('#') {
        return Err(NexusError::Config(format!(
            "invalid {AZURE_AUTHORITY_HOST_ENV}: a fragment is not allowed"
        )));
    }
    if parsed.cannot_be_a_base() || parsed.host_str().is_none_or(str::is_empty) {
        return Err(NexusError::Config(format!(
            "invalid {AZURE_AUTHORITY_HOST_ENV}: missing host"
        )));
    }
    if parsed.path() != "" && parsed.path() != "/" {
        return Err(NexusError::Config(format!(
            "invalid {AZURE_AUTHORITY_HOST_ENV}: a path is not allowed"
        )));
    }
    Ok(())
}

fn validate_authority_scheme(
    scheme: &str,
    host: &Host<&str>,
    allow_loopback_http: bool,
) -> Result<(), NexusError> {
    if scheme == "https" {
        return Ok(());
    }
    if scheme == "http" && allow_loopback_http && is_loopback_host(host) {
        return Ok(());
    }
    Err(NexusError::Config(format!(
        "{AZURE_AUTHORITY_HOST_ENV} must use https"
    )))
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
    }
}

fn validate_oidc_token(raw: &str) -> Result<String, NexusError> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(NexusError::WifTokenExchangeFailed(
            "the projected OIDC token is empty".into(),
        ));
    }
    if !is_printable_ascii_non_space(token) {
        return Err(NexusError::WifTokenExchangeFailed(
            "the projected OIDC token contains whitespace, a control character or non-ASCII".into(),
        ));
    }
    Ok(token.to_string())
}

fn is_printable_ascii_non_space(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entra_env(client_id: &str, tenant_id: &str, authority_host: &str) -> AzureEnv {
        AzureEnv {
            client_id: Some(client_id.into()),
            tenant_id: Some(tenant_id.into()),
            authority_host: Some(authority_host.into()),
        }
    }

    #[tokio::test]
    async fn happy_path_and_token_file_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("federated-token");
        std::fs::write(&token_file, "aks-federated-jwt-1\n").unwrap();

        let tenant_id = "11111111-2222-3333-4444-555555555555";
        let client_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let audience = "api://99999999-8888-7777-6666-555555555555";
        let expected_path = format!("/{tenant_id}/oauth2/v2.0/token");

        let mut server = mockito::Server::new_async().await;
        let first_body = build_entra_form_body(
            client_id,
            "aks-federated-jwt-1",
            &format!("{audience}/.default"),
        );
        let m1 = server
            .mock("POST", expected_path.as_str())
            .match_header("content-type", "application/x-www-form-urlencoded")
            .match_header("accept", "application/json")
            .match_body(first_body.as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"token_type":"Bearer","expires_in":3600,"access_token":"entra-v2-access-token-1"}"#)
            .create_async()
            .await;

        let second_body = build_entra_form_body(
            client_id,
            "aks-federated-jwt-2",
            &format!("{audience}/.default"),
        );
        let m2 = server
            .mock("POST", expected_path.as_str())
            .match_header("content-type", "application/x-www-form-urlencoded")
            .match_header("accept", "application/json")
            .match_body(second_body.as_str())
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"token_type":"Bearer","expires_in":3600,"access_token":"entra-v2-access-token-2"}"#)
            .create_async()
            .await;

        let env = entra_env(client_id, tenant_id, &format!("{}/", server.url()));
        let source =
            AzureEntraSource::build(token_file.clone(), &format!("{audience}/"), &env, true)
                .expect("valid Entra config");

        assert_eq!(source.token().await.unwrap(), "entra-v2-access-token-1");
        m1.assert_async().await;

        // Simulate kubelet rotating the projected token file.
        std::fs::write(&token_file, "aks-federated-jwt-2").unwrap();
        assert_eq!(source.token().await.unwrap(), "entra-v2-access-token-2");
        m2.assert_async().await;
    }

    #[test]
    fn missing_env_vars_are_rejected_with_names() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("federated-token");

        let cases = [
            (
                "missing client id",
                AzureEnv {
                    client_id: None,
                    tenant_id: Some("tenant-1".into()),
                    authority_host: Some("https://login.microsoftonline.com/".into()),
                },
                AZURE_CLIENT_ID_ENV,
            ),
            (
                "missing tenant id",
                AzureEnv {
                    client_id: Some("client-1".into()),
                    tenant_id: Some("   ".into()),
                    authority_host: Some("https://login.microsoftonline.com/".into()),
                },
                AZURE_TENANT_ID_ENV,
            ),
            (
                "missing authority host",
                AzureEnv {
                    client_id: Some("client-1".into()),
                    tenant_id: Some("tenant-1".into()),
                    authority_host: None,
                },
                AZURE_AUTHORITY_HOST_ENV,
            ),
        ];

        for (name, env, want_env) in cases {
            let err = AzureEntraSource::build(token_file.clone(), "api://app-id", &env, false)
                .map(|_| ())
                .expect_err(name);
            assert!(
                matches!(err, NexusError::Config(ref m) if m.contains(want_env)),
                "{name}: got {err:?}, want Config naming {want_env}"
            );
        }
    }

    #[test]
    fn invalid_api_audiences_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("federated-token");
        let env = entra_env("client-1", "tenant-1", "https://login.microsoftonline.com/");

        for bad in [
            "api://",
            "api:///",
            " api://x",
            "api://x ",
            "api://x y",
            "api://x?a=1",
            "api://x#frag",
            "api://x\n",
            "api://x\u{00a0}",
        ] {
            assert!(
                !is_valid_azure_api_audience(bad),
                "expected invalid: {bad:?}"
            );
            let err = AzureEntraSource::build(token_file.clone(), bad, &env, false)
                .map(|_| ())
                .expect_err("invalid audience must fail");
            assert!(matches!(err, NexusError::Config(_)), "{bad:?}: {err:?}");
        }
    }

    #[test]
    fn authority_host_validation_enforces_https_and_rejects_unsafe_parts() {
        for (raw, want) in [
            (
                "https://login.microsoftonline.com",
                "https://login.microsoftonline.com",
            ),
            (
                "https://login.microsoftonline.com/",
                "https://login.microsoftonline.com",
            ),
            (
                "https://login.microsoftonline.us:443/",
                "https://login.microsoftonline.us",
            ),
            (
                "https://login.microsoftonline.us:8443/",
                "https://login.microsoftonline.us:8443",
            ),
            (
                "  https://login.chinacloudapi.cn/  ",
                "https://login.chinacloudapi.cn",
            ),
        ] {
            let got = validate_azure_authority_host(Some(raw), false).expect(raw);
            assert_eq!(got, want, "raw={raw:?}");
        }

        for bad in [
            "",
            "   ",
            "http://login.microsoftonline.com",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "ftp://login.microsoftonline.com",
            "file:///etc/passwd",
            "https://user:supersecret@login.microsoftonline.com",
            "https://login.microsoftonline.com?token=supersecret",
            "https://login.microsoftonline.com#supersecret",
            "https://login.microsoftonline.com/evil/path",
            "https://",
            "https://:443",
            "://bad-url",
        ] {
            let err = validate_azure_authority_host(Some(bad), false)
                .expect_err(&format!("expected failure for {bad:?}"));
            assert!(matches!(err, NexusError::Config(_)), "{bad:?}: {err:?}");
            assert!(
                !err.to_string().contains("supersecret"),
                "error for {bad:?} leaked secret material: {err}"
            );
        }

        // Loopback test seam allows loopback HTTP, still rejects non-loopback HTTP.
        assert_eq!(
            validate_azure_authority_host(Some("http://127.0.0.1:12345/"), true).unwrap(),
            "http://127.0.0.1:12345"
        );
        assert_eq!(
            validate_azure_authority_host(Some("http://localhost:12345/"), true).unwrap(),
            "http://localhost:12345"
        );
        assert!(matches!(
            validate_azure_authority_host(Some("http://login.microsoftonline.com"), true),
            Err(NexusError::Config(_))
        ));
    }

    #[test]
    fn tenant_id_and_client_id_validation() {
        for good in [
            "11111111-2222-3333-4444-555555555555",
            "contoso.onmicrosoft.com",
            "common",
        ] {
            assert_eq!(validate_azure_tenant_id(Some(good)).unwrap(), good);
        }

        let long = "a".repeat(256);
        for bad in [
            "",
            "   ",
            ".",
            "..",
            "../other",
            "tenant/other",
            r"tenant\evil",
            "tenant%2fother",
            "tenant?a=1",
            "tenant#frag",
            "tenant id",
            ".leading",
            "trailing.",
            "a..b",
            long.as_str(),
        ] {
            assert!(
                matches!(
                    validate_azure_tenant_id(Some(bad)),
                    Err(NexusError::Config(_))
                ),
                "tenant={bad:?}"
            );
        }

        for bad in ["", "  ", "id with space", "id\nnewline", long.as_str()] {
            assert!(
                matches!(
                    validate_azure_client_id(Some(bad)),
                    Err(NexusError::Config(_))
                ),
                "client_id={bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn non_2xx_redacts_body_and_assertion() {
        const SECRET_ASSERTION: &str = "hdr.super-secret-assertion.sig";
        const SECRET_BODY_LEAK: &str = "AADSTS70021-sensitive-echo-do-not-leak";

        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("federated-token");
        std::fs::write(&token_file, SECRET_ASSERTION).unwrap();

        for status in [400, 401, 500] {
            let mut server = mockito::Server::new_async().await;
            server
                .mock("POST", "/tenant-1/oauth2/v2.0/token")
                .with_status(status)
                .with_body(format!(
                    r#"{{"error":"invalid_client","error_description":"{SECRET_BODY_LEAK} {SECRET_ASSERTION}"}}"#
                ))
                .create_async()
                .await;

            let env = entra_env("client-1", "tenant-1", &server.url());
            let source =
                AzureEntraSource::build(token_file.clone(), "api://app-1", &env, true).unwrap();
            let err = source.token().await.expect_err("non-200 must fail");
            assert!(
                matches!(err, NexusError::WifTokenExchangeFailed(_)),
                "status {status}: {err:?}"
            );
            let msg = err.to_string();
            assert!(msg.contains(&status.to_string()), "{msg}");
            assert!(!msg.contains(SECRET_BODY_LEAK), "{msg}");
            assert!(!msg.contains(SECRET_ASSERTION), "{msg}");
        }
    }

    #[tokio::test]
    async fn refuses_redirects_without_forwarding_assertion() {
        const SECRET_ASSERTION: &str = "hdr.redirect-secret.sig";

        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("federated-token");
        std::fs::write(&token_file, SECRET_ASSERTION).unwrap();

        let mut target = mockito::Server::new_async().await;
        let target_mock = target
            .mock("POST", mockito::Matcher::Any)
            .expect(0)
            .with_status(200)
            .with_body(r#"{"access_token":"stolen"}"#)
            .create_async()
            .await;

        let mut entra = mockito::Server::new_async().await;
        entra
            .mock("POST", "/tenant-1/oauth2/v2.0/token")
            .with_status(307)
            .with_header("location", &target.url())
            .create_async()
            .await;

        let env = entra_env("client-1", "tenant-1", &entra.url());
        let source = AzureEntraSource::build(token_file, "api://app-1", &env, true).unwrap();
        let err = source.token().await.expect_err("redirect must be refused");
        assert!(
            matches!(err, NexusError::WifTokenExchangeFailed(ref m) if m.contains("307")),
            "{err:?}"
        );
        assert!(!err.to_string().contains(SECRET_ASSERTION));
        target_mock.assert_async().await;
    }

    #[tokio::test]
    async fn oversize_body_invalid_json_and_empty_access_token_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("federated-token");
        std::fs::write(&token_file, "aks-jwt").unwrap();

        // 1. Oversize body (> 64 KiB)
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/tenant-1/oauth2/v2.0/token")
            .with_status(200)
            .with_body("a".repeat(MAX_METADATA_BODY + 1))
            .create_async()
            .await;
        let env = entra_env("client-1", "tenant-1", &server.url());
        let source =
            AzureEntraSource::build(token_file.clone(), "api://app-1", &env, true).unwrap();
        let err = source.token().await.expect_err("oversize body must fail");
        assert!(
            matches!(err, NexusError::ResponseTooLarge { .. }),
            "{err:?}"
        );

        // 2. Invalid JSON (must not leak body)
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/tenant-1/oauth2/v2.0/token")
            .with_status(200)
            .with_body("SECRET-NOT-JSON-BODY")
            .create_async()
            .await;
        let env = entra_env("client-1", "tenant-1", &server.url());
        let source =
            AzureEntraSource::build(token_file.clone(), "api://app-1", &env, true).unwrap();
        let err = source.token().await.expect_err("invalid JSON must fail");
        assert!(
            matches!(err, NexusError::WifTokenExchangeFailed(_)),
            "{err:?}"
        );
        assert!(!err.to_string().contains("SECRET-NOT-JSON-BODY"));

        // 3. Empty access_token
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/tenant-1/oauth2/v2.0/token")
            .with_status(200)
            .with_body(r#"{"token_type":"Bearer","access_token":""}"#)
            .create_async()
            .await;
        let env = entra_env("client-1", "tenant-1", &server.url());
        let source =
            AzureEntraSource::build(token_file.clone(), "api://app-1", &env, true).unwrap();
        let err = source
            .token()
            .await
            .expect_err("empty access_token must fail");
        assert!(
            matches!(err, NexusError::WifTokenExchangeFailed(_)),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn invalid_projected_oidc_token_is_rejected_before_network() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("federated-token");
        std::fs::write(&token_file, "bad token with spaces").unwrap();

        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock("POST", "/tenant-1/oauth2/v2.0/token")
            .expect(0)
            .create_async()
            .await;

        let env = entra_env("client-1", "tenant-1", &server.url());
        let source = AzureEntraSource::build(token_file, "api://app-1", &env, true).unwrap();
        let err = source
            .token()
            .await
            .expect_err("invalid OIDC token must fail");
        assert!(
            matches!(err, NexusError::WifTokenExchangeFailed(_)),
            "{err:?}"
        );
        m.assert_async().await;
    }
}
