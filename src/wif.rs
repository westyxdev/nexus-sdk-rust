//! Workload Identity Federation (WIF) token sources and exchange payloads.
//!
//! The SDK exchanges a workload credential for a Nexus session JWT at
//! `POST /v1/auth/token-exchange`. Most providers produce a raw OIDC token
//! that is wrapped in `{"oidc_token": ...}`; the `aws_iam` provider produces a
//! signed STS `GetCallerIdentity` request wrapped in
//! `{"provider":"aws_iam","aws_sts_request":{...}}` (feature `aws-iam`).

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use reqwest::Client;
use serde_json::{Value, json};
use zeroize::Zeroize as _;

use crate::config::{WifConfig, WifCredential, WifProvider};
use crate::errors::NexusError;
use crate::http::{MAX_METADATA_BODY, build_metadata_client, read_bounded};
use crate::wif_azure_entra::{
    AZURE_API_AUDIENCE_PREFIX, AzureEntraSource, AzureEnv, is_valid_azure_api_audience,
};
use crate::wif_source::WifCredentialSource;

pub(crate) const DEFAULT_WIF_AUDIENCE: &str = "westyx-nexus";

const K8S_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const AWS_TOKEN_ENV: &str = "AWS_WEB_IDENTITY_TOKEN_FILE";
const AZURE_FEDERATED_TOKEN_ENV: &str = "AZURE_FEDERATED_TOKEN_FILE";

const GCP_IMDS_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";
const GCP_IMDS_PROBE_URL: &str = "http://metadata.google.internal/computeMetadata/v1/";
const AZURE_IMDS_URL: &str = "http://169.254.169.254/metadata/identity/oauth2/token";
const AZURE_IMDS_PROBE_URL: &str =
    "http://169.254.169.254/metadata/instance?api-version=2018-02-01";

/// The header carrying the Nexus server-id (the BaseURL host) that is signed
/// into the SigV4 signature on the `aws_iam` path.
#[cfg(feature = "aws-iam")]
pub(crate) const AWS_IAM_SERVER_ID_HEADER: &str = "X-Nexus-Server-ID";

/// The exact STS request body signed on the `aws_iam` path.
#[cfg(feature = "aws-iam")]
pub(crate) const AWS_STS_BODY: &str = "Action=GetCallerIdentity&Version=2011-06-15";

/// Where a raw OIDC token comes from.
pub(crate) enum TokenSource {
    /// A projected token file, re-read on every refresh because the platform
    /// rotates it.
    File {
        path: PathBuf,
        provider: WifProvider,
    },
    /// The GCE metadata server.
    GcpImds {
        client: Client,
        url: String,
        audience: String,
    },
    /// The Azure IMDS managed-identity endpoint.
    AzureImds {
        client: Client,
        url: String,
        audience: String,
    },
    /// Azure AKS Workload Identity federated token exchanged at Entra ID's
    /// v2.0 token endpoint via `client_assertion`.
    AzureEntra(AzureEntraSource),
}

impl TokenSource {
    async fn token(&self) -> Result<String, NexusError> {
        match self {
            TokenSource::File { path, provider } => {
                read_projected_token_file(path.clone(), *provider).await
            }
            TokenSource::GcpImds {
                client,
                url,
                audience,
            } => fetch_gcp_imds_token(client, url, audience).await,
            TokenSource::AzureImds {
                client,
                url,
                audience,
            } => fetch_azure_imds_token(client, url, audience).await,
            TokenSource::AzureEntra(source) => source.token().await,
        }
    }
}

pub(crate) async fn read_projected_token_file(
    path: PathBuf,
    provider: WifProvider,
) -> Result<String, NexusError> {
    let mut contents =
        crate::wif_source::run_blocking(move || read_token_file_sync(&path, provider)).await??;
    let token = contents.trim().to_string();
    contents.zeroize();
    if token.is_empty() {
        return Err(NexusError::WifTokenExchangeFailed(format!(
            "{provider}: the projected token file is empty"
        )));
    }
    Ok(token)
}

fn read_token_file_sync(path: &Path, provider: WifProvider) -> Result<String, NexusError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK ensures opening a FIFO returns immediately
        // so `meta.is_file()` rejects it instead of blocking.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(NexusError::WifTokenExchangeFailed(format!(
            "{provider}: projected token path is not a regular file"
        )));
    }
    let mut buf = String::new();
    file.take((MAX_METADATA_BODY + 1) as u64)
        .read_to_string(&mut buf)?;
    if buf.len() > MAX_METADATA_BODY {
        buf.zeroize();
        return Err(NexusError::ResponseTooLarge {
            limit: MAX_METADATA_BODY,
        });
    }
    Ok(buf)
}

async fn fetch_gcp_imds_token(
    client: &Client,
    url: &str,
    audience: &str,
) -> Result<String, NexusError> {
    let mut resp = client
        .get(url)
        .query(&[("audience", audience)])
        .header("Metadata-Flavor", "Google")
        .send()
        .await
        .map_err(|e| NexusError::WifTokenExchangeFailed(format!("GCP metadata: {e}")))?;
    if !resp.status().is_success() {
        return Err(NexusError::WifTokenExchangeFailed(format!(
            "GCP metadata returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let mut body = read_bounded(&mut resp, MAX_METADATA_BODY).await?;
    let token = String::from_utf8_lossy(&body).trim().to_string();
    body.zeroize();
    if token.is_empty() {
        return Err(NexusError::WifTokenExchangeFailed(
            "GCP metadata returned an empty identity token".into(),
        ));
    }
    Ok(token)
}

async fn fetch_azure_imds_token(
    client: &Client,
    url: &str,
    audience: &str,
) -> Result<String, NexusError> {
    let mut resp = client
        .get(url)
        .query(&[("api-version", "2018-02-01"), ("resource", audience)])
        .header("Metadata", "true")
        .send()
        .await
        .map_err(|e| NexusError::WifTokenExchangeFailed(format!("Azure IMDS: {e}")))?;
    if !resp.status().is_success() {
        return Err(NexusError::WifTokenExchangeFailed(format!(
            "Azure IMDS returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let mut body = read_bounded(&mut resp, MAX_METADATA_BODY).await?;
    let parsed: Value = serde_json::from_slice(&body)?;
    body.zeroize();
    let token = parsed
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if token.is_empty() {
        return Err(NexusError::WifTokenExchangeFailed(
            "Azure IMDS returned an empty access_token".into(),
        ));
    }
    Ok(token.to_string())
}

/// Produces the full JSON request body for `POST /v1/auth/token-exchange`.
pub(crate) enum ExchangeSource {
    /// Wraps a raw OIDC token in `{"oidc_token": ...}`.
    Oidc(TokenSource),
    /// A consumer-supplied source, which may produce the whole body itself.
    Custom(Arc<dyn WifCredentialSource>),
    /// The signed `{"provider":"aws_iam","aws_sts_request":{...}}` variant.
    #[cfg(feature = "aws-iam")]
    AwsIam(crate::wif_aws_iam::AwsIamSource),
}

impl ExchangeSource {
    pub(crate) async fn payload(&self) -> Result<Value, NexusError> {
        match self {
            ExchangeSource::Oidc(source) => {
                let token = source.token().await?;
                Ok(json!({ "oidc_token": token }))
            }
            ExchangeSource::Custom(source) => {
                // On its own task: a panic in a consumer implementation - whether
                // synchronous inside `exchange_payload()`/`token()` or async while
                // polling - becomes a failed refresh, not a dead background task.
                crate::wif_source::run_guarded(source).await
            }
            #[cfg(feature = "aws-iam")]
            ExchangeSource::AwsIam(source) => source.payload().await,
        }
    }
}

/// What the SDK does with a resolved WIF credential.
///
/// Two shapes, because `developer` is the one provider that performs no
/// exchange: `westyx dev setup` already did it, and the SDK sends the resulting
/// session token straight through as the bearer.
pub(crate) enum ResolvedWif {
    /// Exchange this payload at `POST /v1/auth/token-exchange`.
    Exchange(ExchangeSource),
    /// Use this already-issued Nexus session token directly.
    Session(crate::wif_developer::DevCredential),
}

/// Resolve the credential for the given WIF configuration.
///
/// `base_host` is the BaseURL host (the service slug host): the `aws_iam`
/// provider signs it into `X-Nexus-Server-ID`, and the `developer` provider
/// matches it against the endpoint recorded in `dev-credentials.json`.
pub(crate) async fn build_wif_credential(
    wif: WifConfig,
    base_host: &str,
) -> Result<ResolvedWif, NexusError> {
    let raw_audience = wif.audience.as_deref().unwrap_or("");
    let gcp_audience = if raw_audience.is_empty() {
        DEFAULT_WIF_AUDIENCE.to_string()
    } else {
        raw_audience.to_string()
    };

    let provider = match wif.credential {
        WifCredential::Source(source) => {
            return Ok(ResolvedWif::Exchange(ExchangeSource::Custom(source)));
        }
        WifCredential::Provider(provider) => provider,
    };

    // Exhaustive on purpose: no catch-all arm, so a new variant of
    // `WifProvider` cannot be added without deciding what it resolves to.
    match provider {
        WifProvider::Kubernetes => Ok(ResolvedWif::Exchange(ExchangeSource::Oidc(k8s_source()))),
        WifProvider::Aws => Ok(ResolvedWif::Exchange(ExchangeSource::Oidc(
            env_file_source(AWS_TOKEN_ENV, WifProvider::Aws)?,
        ))),
        WifProvider::AwsIam => Ok(ResolvedWif::Exchange(
            build_aws_iam_source(base_host, wif.aws_region.as_deref()).await?,
        )),
        WifProvider::Gcp => Ok(ResolvedWif::Exchange(ExchangeSource::Oidc(gcp_source(
            GCP_IMDS_URL.to_string(),
            gcp_audience,
        )?))),
        WifProvider::Azure => azure_source(raw_audience).map(ResolvedWif::Exchange),
        WifProvider::Developer => {
            let host = base_host.to_string();
            crate::wif_source::run_blocking(move || crate::wif_developer::discover(&host))
                .await??
                .into_resolved()
        }
        WifProvider::Auto => auto_detect(raw_audience, base_host).await,
    }
}

trait IntoResolvedWif {
    fn into_resolved(self) -> Result<ResolvedWif, NexusError>;
}

impl IntoResolvedWif for crate::wif_developer::DevCredential {
    fn into_resolved(self) -> Result<ResolvedWif, NexusError> {
        Ok(ResolvedWif::Session(self))
    }
}

/// Auto-detect the provider by probing the environment in priority order:
///
///  1. AWS IRSA web-identity token file (`$AWS_WEB_IDENTITY_TOKEN_FILE` set
///     AND the file exists - a stale env var alone does not select AWS)
///  2. Azure Workload Identity projected token file (routed through Entra ID
///     `client_assertion` exchange when `audience` starts with `api://`)
///  3. Kubernetes projected service-account token file
///  4. GCE metadata server (live probe)
///  5. Azure IMDS (live probe; requires an explicit `api://<client-id>`
///     audience)
///  6. `developer` - a session token from `westyx dev setup` on this machine
///
/// `developer` is ALWAYS last, so a real cloud credential always wins on real
/// cloud compute. `aws_iam` is deliberately NOT auto-detected: resolvable AWS
/// credentials alone (e.g. a developer laptop's `~/.aws/credentials`) are too
/// weak a signal.
async fn auto_detect(audience: &str, base_host: &str) -> Result<ResolvedWif, NexusError> {
    let token_file = crate::wif_source::run_blocking(|| {
        detect_token_file(
            std::path::Path::new(K8S_TOKEN_PATH),
            existing_env_path(AWS_TOKEN_ENV),
            existing_env_path(AZURE_FEDERATED_TOKEN_ENV),
        )
    })
    .await?;
    let azure_env = AzureEnv::from_process();
    auto_detect_with(
        audience,
        base_host,
        token_file,
        &MetadataProbes::Live,
        None,
        &azure_env,
        false,
    )
    .await
}

/// Which metadata servers answer.
///
/// Injected rather than always probed, so the chain's ordering is provable on
/// any host. Without this the "no cloud identity, so `developer` wins" test is
/// green on a laptop and red on a CI runner that happens to sit on GCE - and
/// the security-relevant direction, that a live metadata server outranks a
/// developer credential, cannot be proven at all.
pub(crate) enum MetadataProbes {
    /// Probe the real metadata endpoints, lazily and in order.
    Live,
    /// Pre-decided answers, for a deterministic test.
    #[cfg(test)]
    Fixed { gcp: bool, azure: bool },
}

impl MetadataProbes {
    async fn gcp(&self) -> bool {
        match self {
            MetadataProbes::Live => probe(GCP_IMDS_PROBE_URL, "Metadata-Flavor", "Google").await,
            #[cfg(test)]
            MetadataProbes::Fixed { gcp, .. } => *gcp,
        }
    }

    async fn azure(&self) -> bool {
        match self {
            MetadataProbes::Live => probe(AZURE_IMDS_PROBE_URL, "Metadata", "true").await,
            #[cfg(test)]
            MetadataProbes::Fixed { azure, .. } => *azure,
        }
    }
}

/// The chain itself, with every ambient lookup lifted into a parameter.
///
/// `dev_dir` is the credentials directory; `None` means the ambient one.
async fn auto_detect_with(
    audience: &str,
    base_host: &str,
    token_file: Option<TokenSource>,
    probes: &MetadataProbes,
    dev_dir: Option<PathBuf>,
    azure_env: &AzureEnv,
    allow_loopback_http: bool,
) -> Result<ResolvedWif, NexusError> {
    if let Some(source) = token_file {
        if let TokenSource::File {
            path,
            provider: WifProvider::Azure,
        } = source
        {
            return azure_source_with(Some(path), audience, azure_env, allow_loopback_http)
                .map(ResolvedWif::Exchange);
        }
        return Ok(ResolvedWif::Exchange(ExchangeSource::Oidc(source)));
    }
    if probes.gcp().await {
        let gcp_audience = if audience.is_empty() {
            DEFAULT_WIF_AUDIENCE.to_string()
        } else {
            audience.to_string()
        };
        return Ok(ResolvedWif::Exchange(ExchangeSource::Oidc(gcp_source(
            GCP_IMDS_URL.to_string(),
            gcp_audience,
        )?)));
    }
    if probes.azure().await {
        return azure_source_with(None, audience, azure_env, allow_loopback_http)
            .map(ResolvedWif::Exchange);
    }
    // Last, deliberately. `discover_in` reports WifNotConfigured when there is
    // no developer credential either, which keeps the terminal error unchanged.
    let host = base_host.to_string();
    crate::wif_source::run_blocking(move || crate::wif_developer::discover_in(dev_dir, &host))
        .await??
        .into_resolved()
}

/// The three free file probes, in order, with the environment lookups lifted
/// out so the ordering can be exercised without mutating process-wide state.
fn detect_token_file(
    k8s_path: &std::path::Path,
    aws_file: Option<PathBuf>,
    azure_file: Option<PathBuf>,
) -> Option<TokenSource> {
    if let Some(path) = aws_file {
        return Some(TokenSource::File {
            path,
            provider: WifProvider::Aws,
        });
    }
    if let Some(path) = azure_file {
        return Some(TokenSource::File {
            path,
            provider: WifProvider::Azure,
        });
    }
    if k8s_path.exists() {
        return Some(TokenSource::File {
            path: k8s_path.to_path_buf(),
            provider: WifProvider::Kubernetes,
        });
    }
    None
}

fn existing_env_path(var: &str) -> Option<PathBuf> {
    let raw = std::env::var(var).ok()?;
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    path.exists().then_some(path)
}

fn k8s_source() -> TokenSource {
    TokenSource::File {
        path: PathBuf::from(K8S_TOKEN_PATH),
        provider: WifProvider::Kubernetes,
    }
}

/// The env var is captured once, at construction, so a later refresh cannot
/// silently switch files.
fn env_file_source(var: &str, provider: WifProvider) -> Result<TokenSource, NexusError> {
    let raw = std::env::var(var).map_err(|_| NexusError::WifNotConfigured)?;
    if raw.is_empty() {
        return Err(NexusError::WifNotConfigured);
    }
    Ok(TokenSource::File {
        path: PathBuf::from(raw),
        provider,
    })
}

pub(crate) fn gcp_source(url: String, audience: String) -> Result<TokenSource, NexusError> {
    Ok(TokenSource::GcpImds {
        client: build_metadata_client()?,
        url,
        audience,
    })
}

pub(crate) fn azure_imds_source(url: String, audience: String) -> Result<TokenSource, NexusError> {
    Ok(TokenSource::AzureImds {
        client: build_metadata_client()?,
        url,
        audience,
    })
}

/// Pick the Azure credential path:
///   - AKS Workload Identity (`$AZURE_FEDERATED_TOKEN_FILE`) with an
///     `api://<client-id>` audience: exchange the projected JWT at Entra ID's
///     v2.0 token endpoint for an Entra ID access token.
///   - AKS Workload Identity without an `api://` audience: send the projected
///     JWT directly (backward-compatible path).
///   - Otherwise: fetch a managed-identity token from Azure IMDS (requires an
///     explicit `api://<client-id>` audience).
fn azure_source(audience: &str) -> Result<ExchangeSource, NexusError> {
    let env = AzureEnv::from_process();
    azure_source_with(env_path(AZURE_FEDERATED_TOKEN_ENV), audience, &env, false)
}

/// The decision itself, with the environment lookups lifted out so it can be
/// exercised without mutating process-wide state.
fn azure_source_with(
    federated_file: Option<PathBuf>,
    audience: &str,
    azure_env: &AzureEnv,
    allow_loopback_http: bool,
) -> Result<ExchangeSource, NexusError> {
    if let Some(path) = federated_file {
        if audience.trim().starts_with(AZURE_API_AUDIENCE_PREFIX) {
            let source = AzureEntraSource::build(path, audience, azure_env, allow_loopback_http)?;
            return Ok(ExchangeSource::Oidc(TokenSource::AzureEntra(source)));
        }
        return Ok(ExchangeSource::Oidc(TokenSource::File {
            path,
            provider: WifProvider::Azure,
        }));
    }
    // Strict Azure IMDS audience check (untrimmed): prevents minting broad ARM
    // tokens (e.g. https://management.azure.com) and sending them to Nexus.
    if !is_valid_azure_api_audience(audience) {
        return Err(NexusError::Config(
            "`wif.audience` for Azure IMDS must use the Application ID URI form `api://<client-id>` with no whitespace".into(),
        ));
    }
    Ok(ExchangeSource::Oidc(azure_imds_source(
        AZURE_IMDS_URL.to_string(),
        audience.to_string(),
    )?))
}

/// A non-empty path from an environment variable, without requiring that it
/// exists.
fn env_path(var: &str) -> Option<PathBuf> {
    let raw = std::env::var(var).ok()?;
    (!raw.is_empty()).then(|| PathBuf::from(raw))
}

/// Return true if a metadata endpoint answers. Used only by auto-detection -
/// it consumes no token.
async fn probe(url: &str, header: &str, value: &str) -> bool {
    let Ok(client) = build_metadata_client() else {
        return false;
    };
    client
        .get(url)
        .header(header, value)
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

// ── aws_iam provider (feature-gated) ─────────────────────────────────────────

/// Unreachable through the public API - `config::resolve` rejects the selection
/// first, naming the feature. Kept so the match stays total.
#[cfg(not(feature = "aws-iam"))]
async fn build_aws_iam_source(
    _base_host: &str,
    _aws_region: Option<&str>,
) -> Result<ExchangeSource, NexusError> {
    Err(NexusError::WifTokenExchangeFailed(
        "the aws_iam provider requires the 'aws-iam' cargo feature; \
         add it with `westyx-nexus = { version = \"...\", features = [\"aws-iam\"] }`"
            .to_string(),
    ))
}

#[cfg(feature = "aws-iam")]
async fn build_aws_iam_source(
    base_host: &str,
    aws_region: Option<&str>,
) -> Result<ExchangeSource, NexusError> {
    let source =
        crate::wif_aws_iam::AwsIamSource::build(base_host, aws_region.map(str::to_string)).await?;
    Ok(ExchangeSource::AwsIam(source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wif_source::blocking_token_source;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg(feature = "aws-iam")]
    fn wif(provider: WifProvider) -> WifConfig {
        WifConfig {
            enabled: true,
            credential: provider.into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn gcp_source_sends_the_metadata_header_and_audience() {
        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock("GET", "/identity")
            .match_query(mockito::Matcher::UrlEncoded(
                "audience".into(),
                "westyx-nexus".into(),
            ))
            .match_header("Metadata-Flavor", "Google")
            .with_status(200)
            .with_body("gcp-identity-jwt")
            .create_async()
            .await;

        let source = gcp_source(
            format!("{}/identity", server.url()),
            "westyx-nexus".to_string(),
        )
        .unwrap();
        assert_eq!(source.token().await.unwrap(), "gcp-identity-jwt");
        m.assert_async().await;
    }

    #[tokio::test]
    async fn azure_imds_source_sends_the_metadata_header_and_resource() {
        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock("GET", "/token")
            .match_query(mockito::Matcher::UrlEncoded(
                "resource".into(),
                "api://11111111-2222-3333-4444-555555555555".into(),
            ))
            .match_header("Metadata", "true")
            .with_status(200)
            .with_body(r#"{"access_token":"azure-imds-jwt"}"#)
            .create_async()
            .await;

        let source = azure_imds_source(
            format!("{}/token", server.url()),
            "api://11111111-2222-3333-4444-555555555555".to_string(),
        )
        .unwrap();
        assert_eq!(source.token().await.unwrap(), "azure-imds-jwt");
        m.assert_async().await;
    }

    #[tokio::test]
    async fn imds_non_2xx_status_is_rejected_without_leaking_body() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/identity")
            .match_query(mockito::Matcher::Any)
            .with_status(404)
            .with_body("SECRET-GCP-HTML-ERROR")
            .create_async()
            .await;
        let gcp = gcp_source(format!("{}/identity", server.url()), "aud".into()).unwrap();
        let err = gcp.token().await.expect_err("404 must fail");
        let msg = err.to_string();
        assert!(msg.contains("404"), "{msg}");
        assert!(!msg.contains("SECRET-GCP-HTML-ERROR"), "{msg}");

        server
            .mock("GET", "/token")
            .match_query(mockito::Matcher::Any)
            .with_status(500)
            .with_body("SECRET-AZURE-ERROR")
            .create_async()
            .await;
        let az = azure_imds_source(format!("{}/token", server.url()), "api://x".into()).unwrap();
        let err = az.token().await.expect_err("500 must fail");
        let msg = err.to_string();
        assert!(msg.contains("500"), "{msg}");
        assert!(!msg.contains("SECRET-AZURE-ERROR"), "{msg}");
    }

    #[tokio::test]
    async fn synchronous_panic_in_custom_source_is_contained() {
        struct SyncPanicSource;
        impl WifCredentialSource for SyncPanicSource {
            fn token(&self) -> crate::WifFuture<Result<String, NexusError>> {
                panic!("sync panic before returning future");
            }
        }
        let source = ExchangeSource::Custom(Arc::new(SyncPanicSource));
        let err = source
            .payload()
            .await
            .expect_err("sync panic must become error");
        assert!(
            matches!(err, NexusError::WifTokenExchangeFailed(ref m) if m.contains("panicked")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn a_metadata_body_over_the_cap_is_rejected() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/identity")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body("x".repeat(MAX_METADATA_BODY + 1))
            .create_async()
            .await;

        let source = gcp_source(format!("{}/identity", server.url()), "aud".to_string()).unwrap();
        let err = source.token().await.expect_err("oversized body");
        assert!(
            matches!(err, NexusError::ResponseTooLarge { .. }),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn azure_imds_enforces_strict_api_audience() {
        let env = AzureEnv::default();
        for audience in [
            "",
            DEFAULT_WIF_AUDIENCE,
            "https://management.azure.com",
            " api://x",
            "api://x ",
            "api://x y",
            "api://",
            "api:///",
            "api://x?a=1",
            "api://x#frag",
        ] {
            let err = azure_source_with(None, audience, &env, false)
                .map(|_| ())
                .expect_err("non-api:// or malformed audience must be refused");
            assert!(
                matches!(err, NexusError::Config(ref m) if m.contains("api://<client-id>")),
                "audience={audience:?}: {err:?}"
            );
        }
        azure_source_with(
            None,
            "api://11111111-2222-3333-4444-555555555555",
            &env,
            false,
        )
        .expect("valid api://<guid> audience must be accepted");
    }

    #[tokio::test]
    async fn azure_prefers_the_federated_token_file_for_non_api_audiences() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("federated-token");
        std::fs::write(&path, "federated-jwt\n").unwrap();

        let env = AzureEnv::default();
        for audience in ["", DEFAULT_WIF_AUDIENCE, "https://management.azure.com"] {
            let source = azure_source_with(Some(path.clone()), audience, &env, false)
                .expect("the federated file resolves without Entra env vars");
            assert!(matches!(
                source,
                ExchangeSource::Oidc(TokenSource::File {
                    provider: WifProvider::Azure,
                    ..
                })
            ));
            let payload = source.payload().await.expect("payload");
            assert_eq!(payload["oidc_token"], "federated-jwt");
        }
    }

    #[tokio::test]
    async fn azure_federated_file_with_api_audience_uses_entra_exchange() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("federated-token");
        std::fs::write(&path, "aks-projected-jwt\n").unwrap();

        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock("POST", "/tenant-1/oauth2/v2.0/token")
            .with_status(200)
            .with_body(r#"{"access_token":"entra-v2-jwt"}"#)
            .create_async()
            .await;

        let env = AzureEnv {
            client_id: Some("client-1".into()),
            tenant_id: Some("tenant-1".into()),
            authority_host: Some(server.url()),
        };
        let source = azure_source_with(Some(path), "api://app-1", &env, true)
            .expect("Entra source resolves");
        assert!(matches!(
            source,
            ExchangeSource::Oidc(TokenSource::AzureEntra(_))
        ));
        let payload = source.payload().await.expect("payload");
        assert_eq!(payload["oidc_token"], "entra-v2-jwt");
        m.assert_async().await;
    }

    #[tokio::test]
    async fn a_projected_token_file_is_re_read_on_every_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "first\n").unwrap();
        let source = TokenSource::File {
            path: path.clone(),
            provider: WifProvider::Kubernetes,
        };
        assert_eq!(source.token().await.unwrap(), "first");
        std::fs::write(&path, "rotated\n").unwrap();
        assert_eq!(source.token().await.unwrap(), "rotated");
    }

    #[cfg(feature = "aws-iam")]
    #[tokio::test]
    async fn aws_iam_with_an_empty_base_host_is_rejected() {
        let err = build_wif_credential(wif(WifProvider::AwsIam), "")
            .await
            .map(|_| ())
            .expect_err("an empty base host must error");
        assert!(matches!(err, NexusError::WifNotConfigured), "{err:?}");
    }

    /// A consumer callback that panics must surface as an error - not take a
    /// background task down with it.
    #[tokio::test]
    async fn a_panicking_token_source_becomes_an_error() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let source = ExchangeSource::Custom(blocking_token_source(move || {
            c.fetch_add(1, Ordering::SeqCst);
            panic!("consumer callback blew up");
        }));

        let err = source
            .payload()
            .await
            .expect_err("a panic must become an error");
        assert!(
            matches!(err, NexusError::WifTokenExchangeFailed(ref m) if m.contains("panicked")),
            "{err:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // The task is still alive and usable afterwards.
        let ok = ExchangeSource::Custom(blocking_token_source(|| Ok("fine".to_string())));
        assert_eq!(ok.payload().await.unwrap()["oidc_token"], "fine");
    }

    #[tokio::test]
    async fn an_empty_user_token_is_rejected() {
        let source = ExchangeSource::Custom(blocking_token_source(|| Ok(String::new())));
        assert!(matches!(
            source.payload().await,
            Err(NexusError::WifNotConfigured)
        ));
    }

    #[test]
    fn aws_and_azure_files_win_over_the_kubernetes_file() {
        let dir = tempfile::tempdir().unwrap();
        let k8s = dir.path().join("k8s-token");
        std::fs::write(&k8s, "k8s\n").unwrap();
        let aws = dir.path().join("aws-token");
        std::fs::write(&aws, "aws\n").unwrap();
        let azure = dir.path().join("azure-token");
        std::fs::write(&azure, "azure\n").unwrap();

        let source = detect_token_file(&k8s, Some(aws.clone()), Some(azure.clone()))
            .expect("aws must outrank k8s and azure");
        assert!(matches!(
            source,
            TokenSource::File {
                provider: WifProvider::Aws,
                ref path,
            } if path == &aws
        ));

        let azure_source =
            detect_token_file(&k8s, None, Some(azure.clone())).expect("azure must outrank k8s");
        assert!(matches!(
            azure_source,
            TokenSource::File {
                provider: WifProvider::Azure,
                ref path,
            } if path == &azure
        ));

        let k8s_source = detect_token_file(&k8s, None, None)
            .expect("kubernetes must be selected when aws and azure files are absent");
        assert!(matches!(
            k8s_source,
            TokenSource::File {
                provider: WifProvider::Kubernetes,
                ref path,
            } if path == &k8s
        ));
    }

    #[tokio::test]
    async fn auto_detect_with_selects_aws_and_direct_azure_over_kubernetes() {
        let dir = tempfile::tempdir().unwrap();
        let k8s = dir.path().join("k8s-token");
        std::fs::write(&k8s, "k8s\n").unwrap();
        let aws = dir.path().join("aws-token");
        std::fs::write(&aws, "aws\n").unwrap();
        let azure = dir.path().join("azure-token");
        std::fs::write(&azure, "azure\n").unwrap();

        let resolved_aws = auto_detect_with(
            "westyx-nexus",
            "svc.westyx.dev",
            detect_token_file(&k8s, Some(aws.clone()), Some(azure.clone())),
            &MetadataProbes::Fixed {
                gcp: false,
                azure: false,
            },
            None,
            &AzureEnv::default(),
            false,
        )
        .await
        .expect("aws must resolve");
        assert!(matches!(
            resolved_aws,
            ResolvedWif::Exchange(ExchangeSource::Oidc(TokenSource::File {
                provider: WifProvider::Aws,
                ref path,
            })) if path == &aws
        ));

        let resolved_azure = auto_detect_with(
            "westyx-nexus",
            "svc.westyx.dev",
            detect_token_file(&k8s, None, Some(azure.clone())),
            &MetadataProbes::Fixed {
                gcp: false,
                azure: false,
            },
            None,
            &AzureEnv::default(),
            false,
        )
        .await
        .expect("direct azure must resolve");
        assert!(matches!(
            resolved_azure,
            ResolvedWif::Exchange(ExchangeSource::Oidc(TokenSource::File {
                provider: WifProvider::Azure,
                ref path,
            })) if path == &azure
        ));
    }

    #[test]
    fn the_aws_file_wins_over_the_azure_file() {
        let dir = tempfile::tempdir().unwrap();
        let aws = dir.path().join("aws-token");
        std::fs::write(&aws, "aws\n").unwrap();
        let azure = dir.path().join("azure-token");
        std::fs::write(&azure, "azure\n").unwrap();

        let source = detect_token_file(&dir.path().join("absent"), Some(aws), Some(azure))
            .expect("aws must be detected");
        assert!(matches!(
            source,
            TokenSource::File {
                provider: WifProvider::Aws,
                ..
            }
        ));
    }

    #[test]
    fn no_token_file_leaves_the_chain_to_the_later_probes() {
        let dir = tempfile::tempdir().unwrap();
        assert!(detect_token_file(&dir.path().join("absent"), None, None).is_none());
    }

    /// Writes a credentials file the developer provider will match.
    fn dev_credentials_dir(host: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let expires = "2999-01-01T00:00:00Z";
        let text = format!(
            r#"{{"version":1,"credentials":[{{"service_name":"my-api","endpoint":"http://{host}","token":"placeholder.token.value","expires_at":"{expires}"}}]}}"#
        );
        let path = dir.path().join("dev-credentials.json");
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        dir
    }

    /// The security-relevant direction: a live cloud metadata server outranks a
    /// developer credential sitting on the same machine.
    #[tokio::test]
    async fn a_live_gcp_metadata_server_outranks_a_developer_credential() {
        let dir = dev_credentials_dir("svc.westyx.dev");
        let resolved = auto_detect_with(
            "westyx-nexus",
            "svc.westyx.dev",
            None,
            &MetadataProbes::Fixed {
                gcp: true,
                azure: false,
            },
            Some(dir.path().to_path_buf()),
            &AzureEnv::default(),
            false,
        )
        .await
        .expect("gcp must be selected");
        assert!(
            matches!(
                resolved,
                ResolvedWif::Exchange(ExchangeSource::Oidc(TokenSource::GcpImds { .. }))
            ),
            "gcp must win over the developer credential"
        );
    }

    #[tokio::test]
    async fn a_live_azure_imds_outranks_a_developer_credential() {
        let dir = dev_credentials_dir("svc.westyx.dev");
        let resolved = auto_detect_with(
            "api://11111111-2222-3333-4444-555555555555",
            "svc.westyx.dev",
            None,
            &MetadataProbes::Fixed {
                gcp: false,
                azure: true,
            },
            Some(dir.path().to_path_buf()),
            &AzureEnv::default(),
            false,
        )
        .await
        .expect("azure must be selected");
        assert!(
            matches!(
                resolved,
                ResolvedWif::Exchange(ExchangeSource::Oidc(TokenSource::AzureImds { .. }))
            ),
            "azure IMDS must win over the developer credential"
        );
    }

    #[tokio::test]
    async fn auto_detect_routes_azure_federated_file_through_entra_for_api_audience() {
        let dir = tempfile::tempdir().unwrap();
        let k8s_file = dir.path().join("k8s-token");
        std::fs::write(&k8s_file, "k8s-sa-jwt\n").unwrap();
        let token_file = dir.path().join("azure-federated-token");
        std::fs::write(&token_file, "aks-auto-jwt\n").unwrap();

        let env = AzureEnv {
            client_id: Some("client-1".into()),
            tenant_id: Some("tenant-1".into()),
            authority_host: Some("https://login.microsoftonline.com/".into()),
        };

        let resolved = auto_detect_with(
            "api://app-1",
            "svc.westyx.dev",
            detect_token_file(&k8s_file, None, Some(token_file.clone())),
            &MetadataProbes::Fixed {
                gcp: false,
                azure: false,
            },
            None,
            &env,
            false,
        )
        .await
        .expect("auto detect must resolve Azure Entra source");
        assert!(matches!(
            resolved,
            ResolvedWif::Exchange(ExchangeSource::Oidc(TokenSource::AzureEntra(_)))
        ));

        // Non-api:// audience stays on the backward-compatible direct file path.
        let direct = auto_detect_with(
            "",
            "svc.westyx.dev",
            detect_token_file(&dir.path().join("absent"), None, Some(token_file)),
            &MetadataProbes::Fixed {
                gcp: false,
                azure: false,
            },
            None,
            &AzureEnv::default(),
            false,
        )
        .await
        .expect("auto detect must resolve direct Azure file source");
        assert!(matches!(
            direct,
            ResolvedWif::Exchange(ExchangeSource::Oidc(TokenSource::File {
                provider: WifProvider::Azure,
                ..
            }))
        ));
    }

    /// A projected token file outranks everything, including a live metadata
    /// server - the free check comes before the network one.
    #[tokio::test]
    async fn a_token_file_outranks_a_live_metadata_server() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("aws-token");
        std::fs::write(&token_file, "aws\n").unwrap();

        let resolved = auto_detect_with(
            "westyx-nexus",
            "svc.westyx.dev",
            detect_token_file(&dir.path().join("absent"), Some(token_file), None),
            &MetadataProbes::Fixed {
                gcp: true,
                azure: true,
            },
            None,
            &AzureEnv::default(),
            false,
        )
        .await
        .expect("the file must be selected");
        assert!(matches!(
            resolved,
            ResolvedWif::Exchange(ExchangeSource::Oidc(TokenSource::File {
                provider: WifProvider::Aws,
                ..
            }))
        ));
    }

    /// And the other direction: with no cloud identity at all, `developer` is
    /// what the chain ends on.
    #[tokio::test]
    async fn developer_is_reached_only_after_every_cloud_probe() {
        let dir = dev_credentials_dir("svc.westyx.dev");
        let resolved = auto_detect_with(
            "westyx-nexus",
            "svc.westyx.dev",
            None,
            &MetadataProbes::Fixed {
                gcp: false,
                azure: false,
            },
            Some(dir.path().to_path_buf()),
            &AzureEnv::default(),
            false,
        )
        .await
        .expect("the developer credential must be selected");
        assert!(matches!(resolved, ResolvedWif::Session(_)));
    }

    #[tokio::test]
    async fn no_credential_anywhere_still_reports_wif_not_configured() {
        // The one ambient input the seam cannot take over: the env var is read
        // by `discover_in` before any directory. A developer who has exported
        // it is not a broken build, so skip rather than fail.
        if std::env::var(crate::wif_developer::DEV_TOKEN_ENV).is_ok_and(|v| !v.trim().is_empty()) {
            eprintln!("skipped: $WESTYX_DEV_TOKEN is set in this environment");
            return;
        }
        let empty = tempfile::tempdir().unwrap();
        let err = auto_detect_with(
            "westyx-nexus",
            "svc.westyx.dev",
            None,
            &MetadataProbes::Fixed {
                gcp: false,
                azure: false,
            },
            Some(empty.path().to_path_buf()),
            &AzureEnv::default(),
            false,
        )
        .await
        .map(|_| ())
        .expect_err("no credential must be reported");
        assert!(matches!(err, NexusError::WifNotConfigured), "{err:?}");
    }
}
