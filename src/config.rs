//! Public configuration types and the validation applied once, at
//! construction.
//!
//! Every option is resolved and checked before the client exists. A rejected
//! value names the option, the value, and - for list options - the index, so
//! the mistake is visible immediately instead of resurfacing days later as
//! unexplained load or a stalled stream.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;

use crate::errors::NexusError;
use crate::wif_source::WifCredentialSource;

/// Default cache lifetime when [`NexusConfig::ttl`] is `None`.
pub(crate) const DEFAULT_TTL: Duration = Duration::from_secs(60);

/// Smallest cache lifetime the SDK accepts. A zero TTL means "always
/// expired", which turns every read into a refresh.
pub(crate) const MIN_TTL: Duration = Duration::from_secs(1);

/// Largest cache lifetime the SDK accepts (24 h). Bounds `tokio::time::interval`
/// so extreme durations like `Duration::MAX` cannot panic at client creation.
pub(crate) const MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Default SSE reconnect schedule, in minutes.
pub(crate) const DEFAULT_POLLING_SCHEDULE_MINS: &[u64] = &[5, 10, 20, 40, 60];

/// Largest reconnect cooldown the SDK accepts, in minutes (24 h).
const MAX_COOLDOWN_MINS: u64 = 24 * 60;

/// A Workload Identity Federation provider.
///
/// `#[non_exhaustive]`: a future provider is an added variant, not a breaking
/// change. It forbids an exhaustive `match` downstream (add a `_` arm); it does
/// not restrict construction, and it does not apply inside this crate, so the
/// SDK's own dispatch stays total.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WifProvider {
    /// Detect the provider from the environment. SDK-local: never sent to the
    /// service.
    #[default]
    Auto,
    /// Kubernetes projected service-account token.
    Kubernetes,
    /// AWS EKS IRSA web-identity token file.
    Aws,
    /// AWS IAM caller identity: a SigV4-signed STS `GetCallerIdentity` request
    /// that Nexus replays. Requires the `aws-iam` cargo feature and is never
    /// auto-detected.
    AwsIam,
    /// GCE instance identity token from the metadata server.
    Gcp,
    /// Azure Workload Identity projected token file, or the IMDS
    /// managed-identity endpoint.
    Azure,
    /// A Nexus session token already issued by `westyx dev setup` on this
    /// machine. Performs no token exchange, and is probed last so a real cloud
    /// credential always wins.
    Developer,
}

impl WifProvider {
    /// Every variant. Internal: a public slice would freeze the variant list
    /// into the API, which is exactly what `#[non_exhaustive]` avoids.
    pub(crate) const ALL: &'static [WifProvider] = &[
        WifProvider::Auto,
        WifProvider::Kubernetes,
        WifProvider::Aws,
        WifProvider::AwsIam,
        WifProvider::Gcp,
        WifProvider::Azure,
        WifProvider::Developer,
    ];

    /// The provider's name. Of these only `aws_iam` ever travels on the wire,
    /// inside the payload `src/wif_aws_iam.rs` assembles; `auto` is SDK-local.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        // Exhaustive with no catch-all: adding a variant must fail to compile
        // here rather than silently acquire a name.
        match self {
            WifProvider::Auto => "auto",
            WifProvider::Kubernetes => "kubernetes",
            WifProvider::Aws => "aws",
            WifProvider::AwsIam => "aws_iam",
            WifProvider::Gcp => "gcp",
            WifProvider::Azure => "azure",
            WifProvider::Developer => "developer",
        }
    }

    /// The accepted names, for an error message.
    pub(crate) fn names() -> String {
        WifProvider::ALL
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl std::fmt::Display for WifProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for WifProvider {
    type Err = NexusError;

    /// Parse a provider name, ASCII case-insensitively. An empty or
    /// whitespace-only string is [`WifProvider::Auto`], matching the default.
    ///
    /// # Errors
    /// [`NexusError::Config`] naming the input and the accepted set.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let name = s.trim();
        if name.is_empty() {
            return Ok(WifProvider::Auto);
        }
        WifProvider::ALL
            .iter()
            .copied()
            .find(|p| name.eq_ignore_ascii_case(p.as_str()))
            .ok_or_else(|| {
                NexusError::Config(format!(
                    "unknown WIF provider {name:?} - expected one of: {}",
                    WifProvider::names()
                ))
            })
    }
}

/// How the workload proves its identity.
///
/// One field, so a provider and a consumer-supplied source cannot both be
/// configured. `#[non_exhaustive]` for the same reason as [`WifProvider`]: it
/// is applied at introduction, because adding it later would itself break.
#[non_exhaustive]
pub enum WifCredential {
    /// Ambient discovery, or one named provider.
    Provider(WifProvider),
    /// A consumer-supplied source. Build one with
    /// [`blocking_token_source`](crate::blocking_token_source) or implement
    /// [`WifCredentialSource`](crate::WifCredentialSource).
    Source(Arc<dyn WifCredentialSource>),
}

impl Default for WifCredential {
    fn default() -> Self {
        WifCredential::Provider(WifProvider::Auto)
    }
}

impl From<WifProvider> for WifCredential {
    fn from(provider: WifProvider) -> Self {
        WifCredential::Provider(provider)
    }
}

impl From<Arc<dyn WifCredentialSource>> for WifCredential {
    fn from(source: Arc<dyn WifCredentialSource>) -> Self {
        WifCredential::Source(source)
    }
}

impl std::fmt::Debug for WifCredential {
    /// Hand-written: `Arc<dyn WifCredentialSource>` has no `Debug`. A source
    /// prints its label, never anything it produces.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WifCredential::Provider(p) => f.debug_tuple("Provider").field(&p.as_str()).finish(),
            WifCredential::Source(s) => f.debug_tuple("Source").field(&s.provider_label()).finish(),
        }
    }
}

/// The environment variable an empty [`NexusConfig::endpoint`] falls back to.
/// `westyx dev run` sets it to the endpoint of the script's service.
pub const SERVICE_ENDPOINT_ENV: &str = "WESTYX_SERVICE_ENDPOINT";

/// The environment variable [`NexusConfig::closed_network`] falls back to when `None`.
pub const CLOSED_NETWORK_ENV: &str = "WESTYX_CLOSED_NETWORK";

/// The environment variable [`NexusConfig::proxy_port`] falls back to when `None`.
pub const PROXY_PORT_ENV: &str = "WESTYX_PROXY_PORT";

/// The environment variable [`NexusConfig::proxy_url`] falls back to when unset.
pub const PROXY_URL_ENV: &str = "WESTYX_PROXY_URL";

/// The environment variable [`NexusConfig::ca_cert_file`] falls back to when unset.
pub const CA_CERT_ENV: &str = "WESTYX_CA_CERT";

/// Default loopback HTTP/1.1 `CONNECT` proxy port used when closed-network mode
/// is enabled without an explicit [`NexusConfig::proxy_url`] or [`NexusConfig::proxy_port`].
pub const DEFAULT_PROXY_PORT: u16 = 24790;

/// Configuration for creating a [`crate::NexusClient`].
///
/// It implements [`Default`], so construct it with struct-update syntax and a
/// later release can add an option without touching your call site:
///
/// ```no_run
/// use westyx_nexus::NexusConfig;
///
/// let config = NexusConfig {
///     api_key: "wxs_...".into(),
///     endpoint: "https://swift-ocean-a5rx7.westyx.dev".into(),
///     ..Default::default()
/// };
/// ```
#[derive(Default)]
pub struct NexusConfig {
    /// Raw API key: `wxs_<hex>` (full access) or `wxp_<hex>` (public only).
    /// Required unless `wif.enabled` is true.
    pub api_key: String,

    /// Full service endpoint URL, e.g. `https://swift-ocean-a5rx7.westyx.dev`.
    /// The host is sent as the `Host` header (Double-Gate). Left empty, it is
    /// read from [`SERVICE_ENDPOINT_ENV`] when the client is created.
    pub endpoint: String,

    /// Local cache lifetime. Defaults to 60 s when `None`; must be at least
    /// 1 s.
    pub ttl: Option<Duration>,

    /// Workload Identity Federation config. Backend services only.
    pub wif: Option<WifConfig>,

    /// Schedule for reconnecting SSE after falling back to TTL polling.
    /// Unit: **minutes**.
    ///
    /// - `None` (default): exponential `[5, 10, 20, 40, 60]` minutes
    /// - `Some(vec![10])`: fixed 10-minute interval
    /// - `Some(vec![1, 2, 5])`: custom schedule (stays at the last value)
    ///
    /// An empty vector falls back to the default. Values below 1 minute or
    /// above 24 hours are rejected at construction.
    pub sse_reconnect_cooldown: Option<Vec<u64>>,

    /// Log a `tracing` warning for each config or secret the server newly
    /// reports it did not deliver. `None` (the default) and `Some(true)` log;
    /// `Some(false)` keeps the list in [`crate::NexusClient::sync_errors`]
    /// without the warnings.
    pub log_sync_errors: Option<bool>,

    /// Enable closed-network mode, routing Nexus HTTP/SSE traffic through a
    /// local HTTP/1.1 `CONNECT` proxy (`http://127.0.0.1:<proxy_port>` unless
    /// a proxy URL is resolved). When `None`, read from [`CLOSED_NETWORK_ENV`].
    /// `Some(false)` disables the Nexus proxy even if environment variables are
    /// set (combining `Some(false)` with an explicit `proxy_url` is rejected).
    pub closed_network: Option<bool>,

    /// Loopback HTTP/1.1 `CONNECT` proxy port in `1..=65535` (defaults to
    /// [`DEFAULT_PROXY_PORT`]). When `None`, read from [`PROXY_PORT_ENV`].
    /// Validated even when proxy mode is disabled or `proxy_url` is set.
    pub proxy_port: Option<u16>,

    /// Full HTTP/1.1 `CONNECT` proxy URL override (e.g.
    /// `http://wxnet-sidecar:24790`). Only `http://` without userinfo, query,
    /// fragment, or non-root path is accepted. When unset or blank, read from
    /// [`PROXY_URL_ENV`]. Applies exclusively to Nexus API, SSE, and token
    /// exchange clients and requires an `https://` Nexus endpoint.
    pub proxy_url: Option<String>,

    /// Path to a PEM bundle of custom Root CA certificates that augment the
    /// default `rustls` root store for Nexus HTTPS connections. Usable both
    /// with and without a proxy. When unset or blank, read from [`CA_CERT_ENV`].
    pub ca_cert_file: Option<PathBuf>,
}

/// Workload Identity Federation configuration.
///
/// Implements [`Default`] - construct it with struct-update syntax, so a new
/// option in a later release does not touch your call site.
#[derive(Default)]
pub struct WifConfig {
    /// Turns WIF on. When false the rest of the struct is ignored.
    pub enabled: bool,

    /// How the workload proves its identity. Defaults to
    /// [`WifCredential::Provider`]`(`[`WifProvider::Auto`]`)`, which detects
    /// the provider from the environment.
    pub credential: WifCredential,

    /// Audience requested from the workload identity provider. Required by the
    /// Azure IMDS path, where it MUST be the app registration's Application ID
    /// URI (`api://<client-id>`) - the generic default is refused. On AKS
    /// Workload Identity (`$AZURE_FEDERATED_TOKEN_FILE`), an `api://<client-id>`
    /// audience exchanges the projected JWT at Entra ID's v2.0 token endpoint
    /// for an Entra ID access token; any other value sends the projected JWT
    /// directly. Defaults to `westyx-nexus` for GCP; informational for other
    /// file-based providers.
    pub audience: Option<String>,

    /// AWS region for the `aws_iam` STS endpoint
    /// (`sts.<region>.amazonaws.com`). Accepted only with
    /// [`WifProvider::AwsIam`], which must be selected explicitly; any other
    /// credential rejects it at construction. When `None` the region comes from
    /// the standard AWS configuration chain (env, shared config, EC2 IMDS).
    pub aws_region: Option<String>,
}

impl std::fmt::Debug for WifConfig {
    /// Hand-written rather than derived. The derive is unavailable anyway -
    /// `WifCredential::Source` holds a trait object - but the reason to write
    /// it is that the Rust API guidelines tell every public type to implement
    /// `Debug`, and this struct sits one field away from a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WifConfig")
            .field("enabled", &self.enabled)
            .field("credential", &self.credential)
            .field("audience", &self.audience)
            .field("aws_region", &self.aws_region)
            .finish()
    }
}

impl std::fmt::Debug for NexusConfig {
    /// Hand-written so that printing a config cannot print the API key or any
    /// URL userinfo it carries. `api_key` renders as set/unset - never a prefix,
    /// never a length.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NexusConfig")
            .field("endpoint", &redact_url(&self.endpoint))
            .field("api_key", &presence(!self.api_key.trim().is_empty()))
            .field("ttl", &self.ttl)
            .field("wif", &self.wif)
            .field("sse_reconnect_cooldown", &self.sse_reconnect_cooldown)
            .field("log_sync_errors", &self.log_sync_errors)
            .field("closed_network", &self.closed_network)
            .field("proxy_port", &self.proxy_port)
            .field("proxy_url", &self.proxy_url.as_deref().map(redact_url))
            .field("ca_cert_file", &self.ca_cert_file)
            .finish()
    }
}

/// Strip any embedded userinfo from a URL before rendering it in diagnostics or errors.
pub(crate) fn redact_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = url::Url::parse(trimmed)
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        let _ = parsed.set_username("REDACTED");
        let _ = parsed.set_password(None);
        return parsed.to_string();
    }
    // Fallback for malformed URLs (e.g. `http://user:pass@:badport`) so userinfo never leaks.
    let prefix_end = trimmed.find("://").map(|i| i + 3).unwrap_or(0);
    let rest = &trimmed[prefix_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if let Some(at) = rest[..authority_end].rfind('@') {
        return format!("{}REDACTED{}", &trimmed[..prefix_end], &rest[at..]);
    }
    raw.to_string()
}

/// Renders a credential's presence without revealing any of it.
fn presence(is_set: bool) -> &'static str {
    if is_set { "set" } else { "unset" }
}

/// A validated configuration. Constructing one is the only way into the
/// client, so every later stage can assume the values are sane.
///
/// `WifConfig` holds a closure and cannot derive `Debug`, so the derive here
/// is hand-limited to what a test failure needs to print.
pub(crate) struct ResolvedConfig {
    pub base: String,
    pub host: String,
    pub api_key: Option<SecretString>,
    pub key_type: &'static str,
    pub ttl: Duration,
    pub cooldown: Vec<Duration>,
    pub wif: Option<WifConfig>,
    pub log_sync_errors: bool,
    pub proxy_url: Option<String>,
    pub ca_cert_file: Option<PathBuf>,
}

impl std::fmt::Debug for ResolvedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedConfig")
            .field("host", &self.host)
            .field("key_type", &self.key_type)
            .field("ttl", &self.ttl)
            .field("cooldown", &self.cooldown)
            .field("wif", &self.wif.is_some())
            .field("proxy_url", &self.proxy_url.as_deref().map(redact_url))
            .field("ca_cert_file", &self.ca_cert_file)
            .finish_non_exhaustive()
    }
}

/// Validate and resolve a [`NexusConfig`].
pub(crate) fn resolve(config: NexusConfig) -> Result<ResolvedConfig, NexusError> {
    resolve_with_env(config, read_env_var)
}

/// Reads an environment variable; a value that is not UTF-8 is an error, not "unset".
fn read_env_var(name: &str) -> Result<Option<String>, NexusError> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(NexusError::Config(format!("{name} is not valid UTF-8")))
        }
    }
}

/// Reads a trimmed, non-empty environment variable value.
fn read_trimmed_env(
    name: &str,
    env: &mut impl FnMut(&str) -> Result<Option<String>, NexusError>,
) -> Result<Option<String>, NexusError> {
    Ok(env(name)?
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty()))
}

/// The endpoint and the name of its source: the field when it is set, else the
/// trimmed variable, which `env` reads only in that case.
fn endpoint_source(
    field: &str,
    env: &mut impl FnMut(&str) -> Result<Option<String>, NexusError>,
) -> Result<(String, &'static str), NexusError> {
    let field = field.trim();
    if !field.is_empty() {
        return Ok((field.to_string(), "`endpoint`"));
    }
    match read_trimmed_env(SERVICE_ENDPOINT_ENV, env)? {
        Some(value) => Ok((value, SERVICE_ENDPOINT_ENV)),
        None => Err(NexusError::Config(format!(
            "`endpoint` is required - set it in NexusConfig or set {SERVICE_ENDPOINT_ENV}"
        ))),
    }
}

/// Resolve and validate `proxy_port` (always evaluated even when proxy is disabled).
fn resolve_proxy_port(
    field: Option<u16>,
    env: &mut impl FnMut(&str) -> Result<Option<String>, NexusError>,
) -> Result<u16, NexusError> {
    if let Some(port) = field {
        if port == 0 {
            return Err(NexusError::Config(
                "`proxy_port` must be in the range 1..=65535 (got 0)".into(),
            ));
        }
        return Ok(port);
    }
    let Some(raw) = read_trimmed_env(PROXY_PORT_ENV, env)? else {
        return Ok(DEFAULT_PROXY_PORT);
    };
    let port: u16 = raw.parse().map_err(|_| {
        NexusError::Config(format!(
            "{PROXY_PORT_ENV} must be an integer in the range 1..=65535 (got {raw:?})"
        ))
    })?;
    if port == 0 {
        return Err(NexusError::Config(format!(
            "{PROXY_PORT_ENV} must be in the range 1..=65535 (got 0)"
        )));
    }
    Ok(port)
}

/// Resolve `closed_network` from [`CLOSED_NETWORK_ENV`] when the field is `None`.
fn parse_closed_network_env(
    env: &mut impl FnMut(&str) -> Result<Option<String>, NexusError>,
) -> Result<Option<bool>, NexusError> {
    let Some(raw) = read_trimmed_env(CLOSED_NETWORK_ENV, env)? else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(Some(true)),
        "false" | "0" | "no" | "off" => Ok(Some(false)),
        _ => Err(NexusError::Config(format!(
            "{CLOSED_NETWORK_ENV} must be a boolean (got {raw:?})"
        ))),
    }
}

/// Validate a proxy URL: `http://` only, non-empty host, non-zero port if
/// specified, no userinfo, no query, no fragment, and no non-root path.
fn validate_proxy_url(raw: &str, source: &str) -> Result<String, NexusError> {
    let parsed = url::Url::parse(raw).map_err(|e| {
        NexusError::Config(format!(
            "{source} is not a valid URL ({}): {e}",
            redact_url(raw)
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NexusError::Config(format!(
            "{source} must not contain embedded credentials (userinfo)"
        )));
    }
    if parsed.scheme() != "http" {
        return Err(NexusError::Config(format!(
            "{source} must use http:// (got {})",
            redact_url(raw)
        )));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(NexusError::Config(format!(
            "{source} has no host component ({})",
            redact_url(raw)
        )));
    }
    if parsed.port() == Some(0) {
        return Err(NexusError::Config(format!(
            "{source} port must be in the range 1..=65535 (got 0)"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(NexusError::Config(format!(
            "{source} must not contain a query string or fragment ({})",
            redact_url(raw)
        )));
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err(NexusError::Config(format!(
            "{source} must not contain a path ({})",
            redact_url(raw)
        )));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Resolve the effective Nexus proxy URL using ADR 0010 per-field precedence.
fn resolve_proxy_url(
    closed_network: Option<bool>,
    proxy_port: Option<u16>,
    proxy_url: Option<&str>,
    env: &mut impl FnMut(&str) -> Result<Option<String>, NexusError>,
) -> Result<Option<String>, NexusError> {
    // Always validate proxy_port and env closed_network even when proxy_url is set.
    let port = resolve_proxy_port(proxy_port, env)?;
    let env_closed_network = if closed_network.is_none() {
        parse_closed_network_env(env)?
    } else {
        None
    };
    let explicit_proxy_url = proxy_url.map(str::trim).filter(|s| !s.is_empty());

    if explicit_proxy_url.is_some() && closed_network == Some(false) {
        return Err(NexusError::Config(
            "`proxy_url` cannot be combined with `closed_network: Some(false)`".into(),
        ));
    }
    if closed_network == Some(false) {
        return Ok(None);
    }
    if let Some(raw) = explicit_proxy_url {
        return validate_proxy_url(raw, "`proxy_url`").map(Some);
    }
    if let Some(raw) = read_trimmed_env(PROXY_URL_ENV, env)? {
        return validate_proxy_url(&raw, PROXY_URL_ENV).map(Some);
    }
    if closed_network.or(env_closed_network).unwrap_or(false) {
        return Ok(Some(format!("http://127.0.0.1:{port}")));
    }
    Ok(None)
}

/// Resolve `ca_cert_file` from the explicit field (blank counts as unset) or [`CA_CERT_ENV`].
fn resolve_ca_cert_file(
    field: Option<PathBuf>,
    env: &mut impl FnMut(&str) -> Result<Option<String>, NexusError>,
) -> Result<Option<PathBuf>, NexusError> {
    if let Some(path) = field {
        match path.to_str() {
            Some(s) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Ok(Some(PathBuf::from(trimmed)));
                }
            }
            None => return Ok(Some(path)),
        }
    }
    Ok(read_trimmed_env(CA_CERT_ENV, env)?.map(PathBuf::from))
}

struct ResolvedEndpoint {
    base: String,
    host: String,
    scheme: String,
    source: &'static str,
}

fn resolve_endpoint(
    raw_endpoint: &str,
    env: &mut impl FnMut(&str) -> Result<Option<String>, NexusError>,
) -> Result<ResolvedEndpoint, NexusError> {
    let (endpoint, source) = endpoint_source(raw_endpoint, env)?;
    let base = endpoint.trim_end_matches('/').to_string();
    let parsed = url::Url::parse(&base).map_err(|e| {
        NexusError::Config(format!(
            "{source} is not a valid URL ({}): {e}",
            redact_url(&base)
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NexusError::Config(format!(
            "{source} must not contain embedded credentials (userinfo)"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(NexusError::Config(format!(
            "{source} must not contain a query string or fragment ({})",
            redact_url(&base)
        )));
    }
    let bare_host = parsed.host_str().map(str::to_string).ok_or_else(|| {
        NexusError::Config(format!(
            "{source} has no host component ({})",
            redact_url(&base)
        ))
    })?;
    // Credentials (API key, OIDC token, session JWT) travel on every request,
    // so only https is accepted (plain http is allowed solely for loopback).
    let scheme_ok = match parsed.scheme() {
        "https" => true,
        "http" => is_loopback_host(&bare_host),
        _ => false,
    };
    if !scheme_ok {
        return Err(NexusError::Config(format!(
            "{source} must use https (got {}) - plain http is allowed only for localhost/loopback",
            redact_url(&base)
        )));
    }
    // `Url::port` is None for default scheme ports, so `:443` is dropped and `:8443` kept.
    let host = match parsed.port() {
        Some(port) => format!("{bare_host}:{port}"),
        None => bare_host,
    };
    Ok(ResolvedEndpoint {
        base,
        host,
        scheme: parsed.scheme().to_string(),
        source,
    })
}

fn resolve_ttl(ttl: Option<Duration>) -> Result<Duration, NexusError> {
    match ttl {
        None => Ok(DEFAULT_TTL),
        Some(t) if t < MIN_TTL => Err(NexusError::Config(format!(
            "`ttl` is {t:?}, which is below the {MIN_TTL:?} minimum - a zero or sub-second TTL makes every read trigger a refresh"
        ))),
        Some(t) if t > MAX_TTL => Err(NexusError::Config(format!(
            "`ttl` is {t:?}, which exceeds the {MAX_TTL:?} maximum"
        ))),
        Some(t) => Ok(t),
    }
}

fn resolve_api_key(raw_key: &str) -> Result<(Option<SecretString>, &'static str), NexusError> {
    let trimmed_key = raw_key.trim();
    if trimmed_key.is_empty() {
        return Ok((None, ""));
    }
    if reqwest::header::HeaderValue::from_str(trimmed_key).is_err() {
        return Err(NexusError::Config(
            "`api_key` contains invalid HTTP header characters (control characters or newlines)"
                .into(),
        ));
    }
    let kt = detect_key_type(trimmed_key);
    Ok((
        Some(SecretString::new(trimmed_key.to_owned().into_boxed_str())),
        kt,
    ))
}

/// [`resolve`] with the variable reader injected, so tests never touch the process environment.
pub(crate) fn resolve_with_env(
    config: NexusConfig,
    mut env: impl FnMut(&str) -> Result<Option<String>, NexusError>,
) -> Result<ResolvedConfig, NexusError> {
    let wif_enabled = config.wif.as_ref().is_some_and(|w| w.enabled);

    if config.api_key.trim().is_empty() && !wif_enabled {
        return Err(NexusError::Config(
            "`api_key` is empty and `wif.enabled` is false - one of the two is required".into(),
        ));
    }
    let endpoint = resolve_endpoint(&config.endpoint, &mut env)?;
    let proxy_url = resolve_proxy_url(
        config.closed_network,
        config.proxy_port,
        config.proxy_url.as_deref(),
        &mut env,
    )?;
    if proxy_url.is_some() && endpoint.scheme != "https" {
        return Err(NexusError::Config(format!(
            "{} must use https:// when closed-network proxy mode is active (got {})",
            endpoint.source,
            redact_url(&endpoint.base)
        )));
    }
    let ca_cert_file = resolve_ca_cert_file(config.ca_cert_file, &mut env)?;
    let ttl = resolve_ttl(config.ttl)?;
    let cooldown = resolve_cooldown(config.sse_reconnect_cooldown.as_deref())?;
    let log_sync_errors = config.log_sync_errors.unwrap_or(true);
    let (api_key, key_type) = resolve_api_key(&config.api_key)?;

    let wif = config.wif.filter(|w| w.enabled);
    if let Some(ref w) = wif {
        validate_wif(w)?;
    }

    Ok(ResolvedConfig {
        base: endpoint.base,
        host: endpoint.host,
        api_key,
        key_type,
        ttl,
        cooldown,
        wif,
        log_sync_errors,
        proxy_url,
        ca_cert_file,
    })
}

/// Validate an AWS region name against `^[a-z]{2}(-[a-z]+)+-\d+$`, matching
/// the backend's STS host allow-list.
pub(crate) fn is_valid_aws_region(region: &str) -> bool {
    let mut parts = region.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.len() != 2 || !first.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    if rest.len() < 2 {
        return false;
    }
    let Some((last, middle)) = rest.split_last() else {
        return false;
    };
    if last.is_empty() || !last.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    middle
        .iter()
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_lowercase()))
}

/// Reject a WIF configuration whose options contradict each other. Only
/// reached when `enabled` is true, so a stale option inside a disabled block is
/// not an error.
fn validate_wif(wif: &WifConfig) -> Result<(), NexusError> {
    let explicit_aws_iam = matches!(wif.credential, WifCredential::Provider(WifProvider::AwsIam));

    if let Some(region) = wif
        .aws_region
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        if !explicit_aws_iam {
            return Err(NexusError::Config(format!(
                "`wif.aws_region` is set but the credential is {:?} - the region is used only by the `aws_iam` provider, which is never auto-detected; select `WifProvider::AwsIam` explicitly or drop `aws_region`",
                wif.credential
            )));
        }
        if !is_valid_aws_region(region) {
            return Err(NexusError::Config(format!(
                "`wif.aws_region` ({region:?}) is not a valid AWS region (expected e.g. eu-central-1)"
            )));
        }
    }

    #[cfg(not(feature = "aws-iam"))]
    if explicit_aws_iam {
        return Err(NexusError::Config(format!(
            "`wif.credential` selects `WifProvider::AwsIam`, which requires the `aws-iam` cargo feature - enable it with `westyx-nexus = {{ version = \"{}\", features = [\"aws-iam\"] }}`",
            env!("CARGO_PKG_VERSION")
        )));
    }

    Ok(())
}

/// Turn the reconnect schedule (minutes) into durations, rejecting values that
/// would produce a reconnect storm or a schedule that never fires.
fn resolve_cooldown(raw: Option<&[u64]>) -> Result<Vec<Duration>, NexusError> {
    let mins: Vec<u64> = match raw {
        None => DEFAULT_POLLING_SCHEDULE_MINS.to_vec(),
        Some([]) => DEFAULT_POLLING_SCHEDULE_MINS.to_vec(),
        Some(v) => {
            for (index, &m) in v.iter().enumerate() {
                if m == 0 {
                    return Err(NexusError::Config(format!(
                        "`sse_reconnect_cooldown[{index}]` is 0 minutes - a zero cooldown reconnects in a tight loop; the minimum is 1"
                    )));
                }
                if m > MAX_COOLDOWN_MINS {
                    return Err(NexusError::Config(format!(
                        "`sse_reconnect_cooldown[{index}]` is {m} minutes, above the {MAX_COOLDOWN_MINS} minute maximum"
                    )));
                }
            }
            v.to_vec()
        }
    };
    Ok(mins.iter().map(|&m| Duration::from_secs(m * 60)).collect())
}

/// Public keys carry the `wxp_` prefix; everything else (secret keys `wxs_`,
/// MCP keys `wxm_`) is treated as a full-access key.
pub(crate) fn detect_key_type(api_key: &str) -> &'static str {
    if api_key.starts_with("wxp_") {
        "pk"
    } else {
        "sk"
    }
}

/// Return true when `host` names the local machine - the only case where a
/// plain-http endpoint is tolerated (local development / tests). Handles the
/// `localhost` name, IPv4 loopback (127.0.0.0/8) and IPv6 `::1`. `url::Url::host_str`
/// preserves brackets around IPv6 addresses (`[::1]`), so brackets are trimmed before
/// parsing as `IpAddr`.
pub(crate) fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> NexusConfig {
        NexusConfig {
            api_key: "wxs_test".into(),
            endpoint: "https://svc.westyx.dev".into(),
            ..Default::default()
        }
    }

    #[test]
    fn detect_key_type_uses_wxp_prefix_for_public() {
        assert_eq!(detect_key_type("wxp_abc123"), "pk");
        assert_eq!(detect_key_type("wxs_abc123"), "sk");
        assert_eq!(detect_key_type("wxm_abc123"), "sk");
        assert_eq!(detect_key_type(""), "sk");
    }

    #[test]
    fn is_loopback_host_matches_local_only() {
        for (host, want) in [
            ("localhost", true),
            ("127.0.0.1", true),
            ("::1", true),
            ("[::1]", true),
            ("svc.example.com", false),
            ("10.0.0.5", false),
            ("169.254.169.254", false),
        ] {
            assert_eq!(is_loopback_host(host), want, "host = {host}");
        }
    }

    fn env_of(value: &str) -> impl FnMut(&str) -> Result<Option<String>, NexusError> {
        let value = value.to_string();
        move |name| {
            if name == SERVICE_ENDPOINT_ENV {
                Ok(Some(value.clone()))
            } else {
                Ok(None)
            }
        }
    }

    fn env_map<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl FnMut(&str) -> Result<Option<String>, NexusError> + 'a {
        move |name| {
            Ok(pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_string()))
        }
    }

    fn keyed(endpoint: &str) -> NexusConfig {
        NexusConfig {
            endpoint: endpoint.into(),
            ..base_config()
        }
    }

    fn config_error(result: Result<ResolvedConfig, NexusError>) -> String {
        match result.expect_err("must be rejected") {
            NexusError::Config(message) => message,
            other => panic!("expected a config error, got {other}"),
        }
    }

    #[test]
    fn the_variable_supplies_an_empty_endpoint_trimmed() {
        let resolved = resolve_with_env(keyed(""), env_of("  https://env.westyx.dev:8443/  "))
            .expect("the variable is used");
        assert_eq!(resolved.base, "https://env.westyx.dev:8443");
        // The developer credential and aws_iam key on this, as for a field-supplied endpoint.
        assert_eq!(resolved.host, "env.westyx.dev:8443");
    }

    #[test]
    fn a_blank_field_counts_as_empty() {
        let resolved = resolve_with_env(keyed("   "), env_of("https://env.westyx.dev"))
            .expect("the variable is used");
        assert_eq!(resolved.host, "env.westyx.dev");
    }

    #[test]
    fn the_field_wins_and_the_variable_is_not_read() {
        let resolved = resolve_with_env(keyed("https://field.westyx.dev"), |name| {
            if name == SERVICE_ENDPOINT_ENV {
                panic!("the variable must not be read when the field is set")
            }
            Ok(None)
        })
        .expect("the field is used");
        assert_eq!(resolved.host, "field.westyx.dev");
    }

    #[test]
    fn http_on_loopback_from_the_variable_is_accepted() {
        let resolved = resolve_with_env(keyed(""), env_of("http://localhost:8080"))
            .expect("loopback http is allowed");
        assert_eq!(resolved.base, "http://localhost:8080");
    }

    #[test]
    fn endpoint_errors_name_their_source() {
        let unset = |_: &str| Ok(None);
        assert_eq!(
            config_error(resolve_with_env(keyed(""), unset)),
            "`endpoint` is required - set it in NexusConfig or set WESTYX_SERVICE_ENDPOINT"
        );
        for (field, variable, want) in [
            ("", "   ", "`endpoint` is required"),
            (
                "",
                "svc.westyx.dev",
                "WESTYX_SERVICE_ENDPOINT is not a valid URL",
            ),
            (
                "",
                "http://svc.westyx.dev",
                "WESTYX_SERVICE_ENDPOINT must use https",
            ),
            (
                "",
                "mailto:ops@westyx.dev",
                "WESTYX_SERVICE_ENDPOINT has no host component",
            ),
            (
                "http://svc.westyx.dev",
                "https://env.westyx.dev",
                "`endpoint` must use https",
            ),
        ] {
            let message = config_error(resolve_with_env(keyed(field), env_of(variable)));
            assert!(
                message.starts_with(want),
                "field {field:?}, variable {variable:?}: {message}"
            );
        }
    }

    #[test]
    fn a_variable_that_cannot_be_read_is_an_error_not_unset() {
        let unreadable = |name: &str| {
            if name == SERVICE_ENDPOINT_ENV {
                Err(NexusError::Config(format!(
                    "{SERVICE_ENDPOINT_ENV} is not valid UTF-8"
                )))
            } else {
                Ok(None)
            }
        };
        let message = config_error(resolve_with_env(keyed(""), unreadable));
        assert_eq!(message, "WESTYX_SERVICE_ENDPOINT is not valid UTF-8");
    }

    #[test]
    fn rejects_plain_http_but_allows_loopback() {
        let err = resolve(NexusConfig {
            endpoint: "http://svc.example.com".into(),
            ..base_config()
        })
        .expect_err("plain http must be rejected");
        assert!(
            matches!(err, NexusError::Config(ref m) if m.contains("https")),
            "{err}"
        );

        resolve(NexusConfig {
            endpoint: "http://127.0.0.1:3000".into(),
            ..base_config()
        })
        .expect("loopback http is allowed");
    }

    #[test]
    fn rejects_a_zero_ttl_naming_the_option() {
        let err = resolve(NexusConfig {
            ttl: Some(Duration::ZERO),
            ..base_config()
        })
        .expect_err("a zero TTL must be rejected");
        assert!(
            matches!(err, NexusError::Config(ref m) if m.contains("`ttl`")),
            "{err}"
        );
    }

    #[test]
    fn rejects_excessive_ttl_bad_schemes_userinfo_query_fragment_and_bad_api_key() {
        let err = resolve(NexusConfig {
            ttl: Some(Duration::MAX),
            ..base_config()
        })
        .expect_err("Duration::MAX TTL must be rejected");
        assert!(matches!(err, NexusError::Config(ref m) if m.contains("`ttl`")));

        for bad_url in [
            "ftp://localhost",
            "file://localhost/etc/passwd",
            "https://svc.westyx.dev?x=1",
            "https://svc.westyx.dev#frag",
        ] {
            assert!(
                matches!(
                    resolve(NexusConfig {
                        endpoint: bad_url.into(),
                        ..base_config()
                    }),
                    Err(NexusError::Config(_))
                ),
                "expected Config error for {bad_url}"
            );
        }

        let userinfo_cfg = NexusConfig {
            endpoint: "https://alice:supersecret@svc.westyx.dev".into(),
            ..base_config()
        };
        let dbg = format!("{userinfo_cfg:?}");
        assert!(!dbg.contains("supersecret"), "Debug leaked password: {dbg}");
        let err = resolve(userinfo_cfg).expect_err("userinfo must be rejected");
        assert!(
            !err.to_string().contains("supersecret"),
            "error leaked password: {err}"
        );

        let err = resolve(NexusConfig {
            api_key: "wxs_bad\r\nX-Injected: 1".into(),
            ..base_config()
        })
        .expect_err("CRLF in api_key must be rejected");
        assert!(matches!(err, NexusError::Config(_)));
        assert!(!err.to_string().contains("wxs_bad"));
    }

    #[test]
    fn validates_aws_region_format() {
        for good in [
            "eu-central-1",
            "us-east-1",
            "us-gov-west-1",
            "ap-southeast-2",
        ] {
            assert!(is_valid_aws_region(good), "expected valid: {good}");
        }
        for bad in [
            "",
            "eu-central-1.evil.com",
            "EU-CENTRAL-1",
            "eu-1",
            "eu-central-1/foo",
            "eu-central-1?x=1",
        ] {
            assert!(!is_valid_aws_region(bad), "expected invalid: {bad}");
        }
    }

    #[test]
    fn rejects_a_zero_cooldown_naming_the_index() {
        let err = resolve(NexusConfig {
            sse_reconnect_cooldown: Some(vec![5, 0, 20]),
            ..base_config()
        })
        .expect_err("a zero cooldown must be rejected");
        assert!(
            matches!(err, NexusError::Config(ref m) if m.contains("sse_reconnect_cooldown[1]")),
            "{err}"
        );
    }

    #[test]
    fn rejects_an_absurd_cooldown_naming_the_index() {
        let err = resolve(NexusConfig {
            sse_reconnect_cooldown: Some(vec![u64::MAX]),
            ..base_config()
        })
        .expect_err("an absurd cooldown must be rejected");
        assert!(
            matches!(err, NexusError::Config(ref m) if m.contains("sse_reconnect_cooldown[0]")),
            "{err}"
        );
    }

    #[test]
    fn empty_cooldown_vector_falls_back_to_the_default() {
        let resolved = resolve(NexusConfig {
            sse_reconnect_cooldown: Some(vec![]),
            ..base_config()
        })
        .expect("an empty vector is allowed");
        assert_eq!(resolved.cooldown.len(), DEFAULT_POLLING_SCHEDULE_MINS.len());
        assert_eq!(resolved.cooldown[0], Duration::from_secs(5 * 60));
    }

    #[test]
    fn the_resolved_host_carries_a_non_default_port_and_drops_the_default() {
        let with_port = resolve(NexusConfig {
            endpoint: "https://svc.westyx.dev:8443".into(),
            ..base_config()
        })
        .expect("valid endpoint");
        assert_eq!(with_port.host, "svc.westyx.dev:8443");

        for endpoint in ["https://svc.westyx.dev:443", "https://svc.westyx.dev"] {
            let resolved = resolve(NexusConfig {
                endpoint: endpoint.into(),
                ..base_config()
            })
            .expect("valid endpoint");
            assert_eq!(resolved.host, "svc.westyx.dev", "for {endpoint}");
        }
    }

    #[test]
    fn provider_strings_are_pinned_and_round_trip() {
        use std::str::FromStr as _;

        // Written out, not derived: a variant rename must fail here, not
        // silently change what the SDK reports.
        let expected: &[(WifProvider, &str)] = &[
            (WifProvider::Auto, "auto"),
            (WifProvider::Kubernetes, "kubernetes"),
            (WifProvider::Aws, "aws"),
            (WifProvider::AwsIam, "aws_iam"),
            (WifProvider::Gcp, "gcp"),
            (WifProvider::Azure, "azure"),
            (WifProvider::Developer, "developer"),
        ];
        assert_eq!(
            expected.len(),
            WifProvider::ALL.len(),
            "a variant was added or removed without updating this test"
        );
        for (provider, name) in expected {
            assert_eq!(provider.as_str(), *name);
            assert_eq!(provider.to_string(), *name);
            assert_eq!(WifProvider::from_str(name).unwrap(), *provider);
        }
        for provider in WifProvider::ALL {
            assert_eq!(WifProvider::from_str(provider.as_str()).unwrap(), *provider);
        }
    }

    #[test]
    fn provider_parsing_is_case_insensitive_and_empty_means_auto() {
        use std::str::FromStr as _;
        assert_eq!(
            WifProvider::from_str("AWS_IAM").unwrap(),
            WifProvider::AwsIam
        );
        assert_eq!(WifProvider::from_str("  gcp  ").unwrap(), WifProvider::Gcp);
        assert_eq!(WifProvider::from_str("").unwrap(), WifProvider::Auto);
        assert_eq!(WifProvider::from_str("   ").unwrap(), WifProvider::Auto);
        assert_eq!(WifProvider::default(), WifProvider::Auto);
    }

    #[test]
    fn an_unknown_provider_name_is_rejected_naming_the_accepted_set() {
        use std::str::FromStr as _;
        let err = WifProvider::from_str("okta").expect_err("unknown provider must be rejected");
        match err {
            NexusError::Config(msg) => {
                assert!(msg.contains("okta"), "{msg}");
                assert!(
                    msg.contains("aws_iam") && msg.contains("developer"),
                    "{msg}"
                );
            }
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn the_default_credential_is_auto_detection() {
        let wif = WifConfig::default();
        assert!(matches!(
            wif.credential,
            WifCredential::Provider(WifProvider::Auto)
        ));
    }

    #[test]
    fn aws_region_is_rejected_when_the_provider_is_not_aws_iam() {
        for credential in [
            WifCredential::Provider(WifProvider::Auto),
            WifCredential::Provider(WifProvider::Kubernetes),
            WifCredential::Source(crate::blocking_token_source(|| Ok("t".into()))),
        ] {
            let err = resolve(NexusConfig {
                wif: Some(WifConfig {
                    enabled: true,
                    credential,
                    aws_region: Some("eu-central-1".into()),
                    ..Default::default()
                }),
                ..base_config()
            })
            .expect_err("aws_region outside aws_iam must be rejected");
            assert!(
                matches!(err, NexusError::Config(ref m) if m.contains("`wif.aws_region`")),
                "{err}"
            );
        }
    }

    #[test]
    fn a_disabled_wif_block_is_not_validated() {
        // enabled: false drops the whole block, so a stale aws_region in it is
        // not a configuration error.
        resolve(NexusConfig {
            wif: Some(WifConfig {
                enabled: false,
                aws_region: Some("eu-central-1".into()),
                ..Default::default()
            }),
            ..base_config()
        })
        .expect("a disabled WIF block is ignored");
    }

    #[cfg(not(feature = "aws-iam"))]
    #[test]
    fn aws_iam_without_the_feature_is_a_configuration_error_naming_the_feature() {
        let err = resolve(NexusConfig {
            wif: Some(WifConfig {
                enabled: true,
                credential: WifProvider::AwsIam.into(),
                ..Default::default()
            }),
            ..base_config()
        })
        .expect_err("aws_iam without the feature must be rejected");
        match err {
            NexusError::Config(msg) => assert!(msg.contains("aws-iam"), "{msg}"),
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[cfg(feature = "aws-iam")]
    #[test]
    fn aws_region_is_accepted_with_the_aws_iam_provider() {
        resolve(NexusConfig {
            wif: Some(WifConfig {
                enabled: true,
                credential: WifProvider::AwsIam.into(),
                aws_region: Some("eu-central-1".into()),
                ..Default::default()
            }),
            ..base_config()
        })
        .expect("aws_region belongs to aws_iam");
    }

    /// Printing a config must not print the credential it carries. Every
    /// formatting channel a `Debug` impl covers is asserted, and each assertion
    /// also checks the output is useful, so a future impl returning a constant
    /// is caught.
    #[test]
    fn printing_a_config_never_prints_the_api_key() {
        const API_KEY: &str = "wxs_THE-API-KEY";
        let config = NexusConfig {
            api_key: API_KEY.into(),
            endpoint: "https://svc.westyx.dev".into(),
            wif: Some(WifConfig {
                enabled: true,
                credential: WifProvider::Kubernetes.into(),
                ..Default::default()
            }),
            ..Default::default()
        };

        for rendered in [
            format!("{config:?}"),
            format!("{config:#?}"),
            format!("{:?}", config.wif.as_ref().unwrap()),
        ] {
            assert!(!rendered.is_empty());
            assert!(
                !rendered.contains(API_KEY),
                "the API key leaked: {rendered}"
            );
            assert!(
                !rendered.contains("wxs_"),
                "a key prefix leaked: {rendered}"
            );
        }

        let rendered = format!("{config:?}");
        assert!(rendered.contains("svc.westyx.dev"), "{rendered}");
        assert!(rendered.contains("set"), "{rendered}");
        assert!(rendered.contains("kubernetes"), "{rendered}");

        let unset = NexusConfig {
            endpoint: "https://svc.westyx.dev".into(),
            ..Default::default()
        };
        assert!(format!("{unset:?}").contains("unset"), "{unset:?}");
    }

    #[test]
    fn a_custom_credential_source_prints_only_its_label() {
        let credential =
            WifCredential::Source(crate::blocking_token_source(|| Ok("SECRET-TOKEN".into())));
        let rendered = format!("{credential:?}");
        assert!(rendered.contains("custom"), "{rendered}");
        assert!(!rendered.contains("SECRET-TOKEN"), "{rendered}");
    }

    #[test]
    fn requires_a_credential() {
        let err = resolve(NexusConfig {
            api_key: String::new(),
            ..base_config()
        })
        .expect_err("no credential must be rejected");
        assert!(matches!(err, NexusError::Config(_)), "{err}");
    }

    #[test]
    fn closed_network_precedence_follows_adr_0010() {
        // Explicit closed_network: Some(false) disables proxy even when env vars are set.
        let disabled = resolve_with_env(
            NexusConfig {
                closed_network: Some(false),
                ..base_config()
            },
            env_map(&[
                (CLOSED_NETWORK_ENV, "true"),
                (PROXY_URL_ENV, "http://wxnet-sidecar:24790"),
            ]),
        )
        .expect("explicit false disables proxy");
        assert_eq!(disabled.proxy_url, None);

        // Explicit proxy_url + closed_network: Some(false) fails closed.
        let conflict = config_error(resolve_with_env(
            NexusConfig {
                closed_network: Some(false),
                proxy_url: Some("http://wxnet-sidecar:24790".into()),
                ..base_config()
            },
            env_map(&[]),
        ));
        assert!(conflict.contains("proxy_url"), "{conflict}");

        // Explicit closed_network: Some(true) still honors env WESTYX_PROXY_URL.
        let env_proxy = resolve_with_env(
            NexusConfig {
                closed_network: Some(true),
                ..base_config()
            },
            env_map(&[(PROXY_URL_ENV, "  http://wxnet-sidecar:24790/  ")]),
        )
        .expect("env proxy URL wins over default loopback");
        assert_eq!(
            env_proxy.proxy_url.as_deref(),
            Some("http://wxnet-sidecar:24790")
        );

        // Explicit proxy_url overrides env WESTYX_PROXY_URL.
        let explicit_proxy = resolve_with_env(
            NexusConfig {
                proxy_url: Some("http://127.0.0.1:24999/".into()),
                ..base_config()
            },
            env_map(&[(PROXY_URL_ENV, "http://other:24790")]),
        )
        .expect("explicit proxy_url wins");
        assert_eq!(
            explicit_proxy.proxy_url.as_deref(),
            Some("http://127.0.0.1:24999")
        );

        // closed_network: true without proxy_url uses default port or proxy_port.
        let default_port = resolve_with_env(
            NexusConfig {
                closed_network: None,
                ..base_config()
            },
            env_map(&[(CLOSED_NETWORK_ENV, "  TRUE ")]),
        )
        .expect("env closed network true");
        assert_eq!(
            default_port.proxy_url.as_deref(),
            Some("http://127.0.0.1:24790")
        );

        let custom_port = resolve_with_env(
            NexusConfig {
                closed_network: Some(true),
                proxy_port: Some(18080),
                ..base_config()
            },
            env_map(&[(PROXY_PORT_ENV, "9999")]),
        )
        .expect("explicit proxy_port wins");
        assert_eq!(
            custom_port.proxy_url.as_deref(),
            Some("http://127.0.0.1:18080")
        );

        let env_port = resolve_with_env(
            NexusConfig {
                closed_network: Some(true),
                ..base_config()
            },
            env_map(&[(PROXY_PORT_ENV, "  19090  ")]),
        )
        .expect("env proxy_port");
        assert_eq!(
            env_port.proxy_url.as_deref(),
            Some("http://127.0.0.1:19090")
        );
    }

    #[test]
    fn proxy_port_and_bool_errors_fail_closed_even_when_disabled() {
        assert!(
            config_error(resolve_with_env(
                NexusConfig {
                    closed_network: Some(false),
                    proxy_port: Some(0),
                    ..base_config()
                },
                env_map(&[]),
            ))
            .contains("proxy_port")
        );
        for bad_port in ["0", "65536", "-1", "abc"] {
            assert!(
                config_error(resolve_with_env(
                    NexusConfig {
                        closed_network: Some(false),
                        ..base_config()
                    },
                    env_map(&[(PROXY_PORT_ENV, bad_port)]),
                ))
                .contains(PROXY_PORT_ENV),
                "bad port {bad_port:?} must fail"
            );
        }
        assert!(
            config_error(resolve_with_env(
                base_config(),
                env_map(&[(CLOSED_NETWORK_ENV, "maybe")]),
            ))
            .contains(CLOSED_NETWORK_ENV)
        );
        // Invalid WESTYX_CLOSED_NETWORK must still fail closed when WESTYX_PROXY_URL is set.
        assert!(
            config_error(resolve_with_env(
                base_config(),
                env_map(&[
                    (CLOSED_NETWORK_ENV, "maybe"),
                    (PROXY_URL_ENV, "http://wxnet-sidecar:24790"),
                ]),
            ))
            .contains(CLOSED_NETWORK_ENV)
        );
        // Env WESTYX_PROXY_URL implicitly enables proxy mode when config.closed_network is None.
        let env_proxy_wins = resolve_with_env(
            base_config(),
            env_map(&[
                (CLOSED_NETWORK_ENV, "false"),
                (PROXY_URL_ENV, "http://wxnet-sidecar:24790"),
            ]),
        )
        .expect("WESTYX_PROXY_URL implicitly enables proxy mode");
        assert_eq!(
            env_proxy_wins.proxy_url.as_deref(),
            Some("http://wxnet-sidecar:24790")
        );
    }

    #[test]
    fn proxy_url_validation_rejects_bad_urls_and_redacts_userinfo() {
        for bad in [
            "https://wxnet-sidecar:24790",
            "socks5://wxnet-sidecar:1080",
            "http://wxnet-sidecar:0",
            "http://wxnet-sidecar:24790/path",
            "http://wxnet-sidecar:24790?a=1",
            "http://wxnet-sidecar:24790#frag",
            "not-a-url",
        ] {
            assert!(
                matches!(
                    resolve_with_env(
                        NexusConfig {
                            proxy_url: Some(bad.into()),
                            ..base_config()
                        },
                        env_map(&[]),
                    ),
                    Err(NexusError::Config(_))
                ),
                "expected rejection for {bad}"
            );
        }

        for userinfo_url in [
            "http://alice:topsecret@wxnet-sidecar:24790",
            "http://alice:topsecret@:badport",
        ] {
            let cfg = NexusConfig {
                proxy_url: Some(userinfo_url.into()),
                ..base_config()
            };
            let dbg = format!("{cfg:?}");
            assert!(
                !dbg.contains("topsecret") && !dbg.contains("alice"),
                "Debug leaked userinfo: {dbg}"
            );
            let msg = config_error(resolve_with_env(cfg, env_map(&[])));
            assert!(
                !msg.contains("topsecret") && !msg.contains("alice"),
                "Error leaked userinfo: {msg}"
            );
        }
    }

    #[test]
    fn non_https_endpoint_with_active_proxy_fails_closed() {
        let msg = config_error(resolve_with_env(
            NexusConfig {
                endpoint: "http://127.0.0.1:8080".into(),
                closed_network: Some(true),
                ..base_config()
            },
            env_map(&[]),
        ));
        assert!(msg.contains("https://"), "{msg}");
    }

    #[test]
    fn ca_cert_file_trims_and_falls_back_to_env() {
        let from_env = resolve_with_env(
            NexusConfig {
                ca_cert_file: Some(PathBuf::from("   ")),
                ..base_config()
            },
            env_map(&[(CA_CERT_ENV, "  /etc/wxnet/ca.pem  ")]),
        )
        .expect("env ca cert");
        assert_eq!(
            from_env.ca_cert_file.as_deref(),
            Some(std::path::Path::new("/etc/wxnet/ca.pem"))
        );

        let from_field = resolve_with_env(
            NexusConfig {
                ca_cert_file: Some(PathBuf::from("  /custom/ca.pem  ")),
                ..base_config()
            },
            env_map(&[(CA_CERT_ENV, "/etc/wxnet/ca.pem")]),
        )
        .expect("field ca cert");
        assert_eq!(
            from_field.ca_cert_file.as_deref(),
            Some(std::path::Path::new("/custom/ca.pem"))
        );
    }
}
