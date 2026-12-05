//! Public configuration types and the validation applied once, at
//! construction.
//!
//! Every option is resolved and checked before the client exists. A rejected
//! value names the option, the value, and - for list options - the index, so
//! the mistake is visible immediately instead of resurfacing days later as
//! unexplained load or a stalled stream.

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
            .finish()
    }
}

/// Strip any embedded userinfo from a URL before rendering it in diagnostics or errors.
pub(crate) fn redact_url(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(mut parsed) if !parsed.username().is_empty() || parsed.password().is_some() => {
            let _ = parsed.set_username("REDACTED");
            let _ = parsed.set_password(None);
            parsed.to_string()
        }
        _ => raw.to_string(),
    }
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
}

impl std::fmt::Debug for ResolvedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedConfig")
            .field("host", &self.host)
            .field("key_type", &self.key_type)
            .field("ttl", &self.ttl)
            .field("cooldown", &self.cooldown)
            .field("wif", &self.wif.is_some())
            .finish_non_exhaustive()
    }
}

/// Validate and resolve a [`NexusConfig`].
pub(crate) fn resolve(config: NexusConfig) -> Result<ResolvedConfig, NexusError> {
    resolve_with_env(config, service_endpoint_from_env)
}

/// Reads [`SERVICE_ENDPOINT_ENV`]; a value that is not UTF-8 is an error, not "unset".
fn service_endpoint_from_env() -> Result<Option<String>, NexusError> {
    match std::env::var(SERVICE_ENDPOINT_ENV) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(NexusError::Config(format!(
            "{SERVICE_ENDPOINT_ENV} is not valid UTF-8"
        ))),
    }
}

/// The endpoint and the name of its source: the field when it is set, else the
/// trimmed variable, which `env` reads only in that case.
fn endpoint_source(
    field: &str,
    env: impl FnOnce() -> Result<Option<String>, NexusError>,
) -> Result<(String, &'static str), NexusError> {
    let field = field.trim();
    if !field.is_empty() {
        return Ok((field.to_string(), "`endpoint`"));
    }
    match env()?
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        Some(value) => Ok((value, SERVICE_ENDPOINT_ENV)),
        None => Err(NexusError::Config(format!(
            "`endpoint` is required - set it in NexusConfig or set {SERVICE_ENDPOINT_ENV}"
        ))),
    }
}

/// [`resolve`] with the variable's reader injected, so tests never touch the process environment.
pub(crate) fn resolve_with_env(
    config: NexusConfig,
    env: impl FnOnce() -> Result<Option<String>, NexusError>,
) -> Result<ResolvedConfig, NexusError> {
    let wif_enabled = config.wif.as_ref().is_some_and(|w| w.enabled);

    if config.api_key.trim().is_empty() && !wif_enabled {
        return Err(NexusError::Config(
            "`api_key` is empty and `wif.enabled` is false - one of the two is required".into(),
        ));
    }
    let (endpoint, source) = endpoint_source(&config.endpoint, env)?;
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

    // The service identity: host plus a non-default port. `Url::port` is already
    // None for the scheme's default, so `:443` is dropped and `:8443` kept. This
    // is what the backend matches `X-Nexus-Server-ID` against (aws_iam) and what
    // the developer credential is selected on - two local services on the same
    // host differ only by port.
    let host = match parsed.port() {
        Some(port) => format!("{bare_host}:{port}"),
        None => bare_host,
    };

    let ttl = match config.ttl {
        None => DEFAULT_TTL,
        Some(t) if t < MIN_TTL => {
            return Err(NexusError::Config(format!(
                "`ttl` is {t:?}, which is below the {MIN_TTL:?} minimum - a zero or sub-second TTL makes every read trigger a refresh"
            )));
        }
        Some(t) if t > MAX_TTL => {
            return Err(NexusError::Config(format!(
                "`ttl` is {t:?}, which exceeds the {MAX_TTL:?} maximum"
            )));
        }
        Some(t) => t,
    };

    let cooldown = resolve_cooldown(config.sse_reconnect_cooldown.as_deref())?;
    let log_sync_errors = config.log_sync_errors.unwrap_or(true);

    let trimmed_key = config.api_key.trim();
    let (api_key, key_type) = if trimmed_key.is_empty() {
        (None, "")
    } else {
        if reqwest::header::HeaderValue::from_str(trimmed_key).is_err() {
            return Err(NexusError::Config(
                "`api_key` contains invalid HTTP header characters (control characters or newlines)"
                    .into(),
            ));
        }
        let kt = detect_key_type(trimmed_key);
        (
            Some(SecretString::new(trimmed_key.to_owned().into_boxed_str())),
            kt,
        )
    };

    let wif = config.wif.filter(|w| w.enabled);
    if let Some(ref w) = wif {
        validate_wif(w)?;
    }

    Ok(ResolvedConfig {
        base,
        host,
        api_key,
        key_type,
        ttl,
        cooldown,
        wif,
        log_sync_errors,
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

    fn env_of(value: &str) -> impl FnOnce() -> Result<Option<String>, NexusError> {
        let value = value.to_string();
        move || Ok(Some(value))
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
        let resolved = resolve_with_env(keyed("https://field.westyx.dev"), || {
            panic!("the variable must not be read when the field is set")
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
        let unset = || Ok(None);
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
        let unreadable = || {
            Err(NexusError::Config(format!(
                "{SERVICE_ENDPOINT_ENV} is not valid UTF-8"
            )))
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
}
