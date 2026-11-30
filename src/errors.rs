use thiserror::Error;

/// The server's `error` code for a switched-off environment.
pub(crate) const ENVIRONMENT_DISABLED: &str = "environment_disabled";

/// The server's `error` code for a locked service (HTTP 423).
pub(crate) const SERVICE_LOCKED: &str = "service_locked";

/// All errors that can be returned by the Nexus SDK.
///
/// The enum is `#[non_exhaustive]`: new variants can be added without a
/// breaking change, so `match` on it with a `_` arm.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NexusError {
    /// A configuration value was rejected at construction time. The message
    /// names the offending option, its value, and - for list options - the
    /// index.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// The API key or session token was rejected (HTTP 401).
    #[error("unauthorized")]
    Unauthorized,

    /// The request body was malformed (HTTP 400). For the WIF token exchange
    /// this maps the backend's "malformed body" rejection. No response body is
    /// ever embedded in the error.
    #[error("bad request")]
    BadRequest,

    /// The request was understood but refused (HTTP 403). `code` is the
    /// server's `error` code, when it sent a plain identifier. No response body
    /// is ever embedded in the error.
    #[error("forbidden{}", code_suffix(.code.as_deref()))]
    Forbidden {
        /// The server's `error` code, e.g. `wif_not_enabled`.
        code: Option<String>,
    },

    /// HTTP 403 `environment_disabled`: the environment is switched off in the
    /// Nexus console. The credential is still valid; nothing succeeds until the
    /// environment is switched back on. The background refresh and the stream
    /// wait five minutes between attempts meanwhile.
    #[error("{operation} refused: the environment is switched off in the Nexus console")]
    EnvironmentDisabled {
        /// The call that was refused: `sync`, `secret write`, `evaluate_ab`,
        /// `stream` or `token exchange`.
        operation: &'static str,
    },

    /// HTTP 423 `service_locked`: the service is locked down in the Nexus console.
    /// Background refreshes and the SSE stream stop immediately until unlocked.
    #[error("{operation} refused: the service is locked in the Nexus console")]
    ServiceLocked {
        /// The call that was refused: `sync`, `secret write`, `evaluate_ab`,
        /// `stream` or `token exchange`.
        operation: &'static str,
    },

    /// Any status no other variant describes. No response body is ever
    /// embedded in the error.
    #[error("{operation} failed with HTTP {status}{}", code_suffix(.code.as_deref()))]
    Api {
        /// The call that failed.
        operation: &'static str,
        /// The HTTP status.
        status: u16,
        /// The server's `error` code, when it sent a plain identifier.
        code: Option<String>,
    },

    /// The requested resource does not exist (HTTP 404).
    #[error("not found")]
    NotFound,

    /// Attempted to read or write secrets using a public key (`wxp_` prefix).
    #[error("cannot read or write secrets with a public key")]
    PublicKeyRestricted,

    /// Attempted to read secrets from a frontend-kind service.
    #[error("service kind mismatch: secrets are not available on frontend services")]
    ServiceKindMismatch,

    /// The requested secret key does not exist in the local cache.
    #[error("secret not found: {0}")]
    SecretNotFound(String), // key is truncated to 128 chars at the call site

    /// A response or a stream was unusable: a malformed `evaluate_ab` result, an
    /// idle or oversized stream. A refused request is [`NexusError::Api`].
    #[error("sync failed: {0}")]
    SyncFailed(String),

    /// Tenant has overdue invoices (HTTP 402). Background sync backs off and
    /// keeps serving the cached snapshot; it resumes on the next success.
    #[error("billing overdue")]
    Billing,

    /// Too many requests (HTTP 429 without a quarantine body).
    #[error("rate limited")]
    RateLimited,

    /// API key quarantined by anomaly detection. Do NOT retry until
    /// `expires_at`.
    /// Body: `{"error":"quarantined","reason":"...","expires_at":"..."}`.
    #[error("quarantined until {expires_at}: {reason}")]
    Quarantined {
        /// Why the key was quarantined, as reported by the backend.
        reason: String,
        /// RFC 3339 timestamp at which the quarantine expires.
        expires_at: String,
    },

    /// WIF was requested but no provider could be detected.
    #[error("WIF not configured: no OIDC provider detected")]
    WifNotConfigured,

    /// The server rejected the workload credential during the WIF token
    /// exchange.
    #[error("WIF token exchange failed: {0}")]
    WifTokenExchangeFailed(String),

    /// A `developer` WIF credential was found on this machine but cannot be
    /// used - it has expired, the file is readable by other local users, or the
    /// file is malformed. The message names the concrete command or `chmod` to
    /// run, and never carries the token.
    #[error("developer credentials: {0}")]
    DeveloperCredentials(String),

    /// The WIF session expired, the refresh failed, and no API key is configured
    /// to fall back to. `source` is the refresh error.
    #[error("session expired: {source}")]
    SessionExpired {
        /// Why the refresh failed.
        #[source]
        source: Box<NexusError>,
    },

    /// The AB Testing add-on is not active for this tenant/service (HTTP 403).
    #[error("AB testing add-on not available")]
    AbAddonNotAvailable,

    /// A response body exceeded the size the SDK is willing to buffer. The
    /// document is rejected rather than truncated and handed to the parser.
    #[error("response body exceeds the {limit} byte limit")]
    ResponseTooLarge {
        /// The limit that was exceeded, in bytes.
        limit: usize,
    },

    /// A transport or TLS error.
    ///
    /// The HTTP client is an implementation detail, so the concrete error type
    /// is erased. Recover it with
    /// [`std::error::Error::source`] and `downcast_ref`.
    #[error("HTTP transport error: {0}")]
    Transport(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// Response body was not valid JSON.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem I/O error (file-type secret materialisation).
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// ` (code)` for a present code, nothing otherwise.
fn code_suffix(code: Option<&str>) -> String {
    code.map(|c| format!(" ({c})")).unwrap_or_default()
}

impl NexusError {
    /// The HTTP status this error was raised for, when it was raised for one.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            NexusError::BadRequest => Some(400),
            NexusError::Unauthorized => Some(401),
            NexusError::Billing => Some(402),
            NexusError::Forbidden { .. }
            | NexusError::EnvironmentDisabled { .. }
            | NexusError::AbAddonNotAvailable => Some(403),
            NexusError::NotFound => Some(404),
            NexusError::ServiceLocked { .. } => Some(423),
            NexusError::RateLimited | NexusError::Quarantined { .. } => Some(429),
            NexusError::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The server's `error` code, when the response carried one.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        match self {
            NexusError::Forbidden { code } | NexusError::Api { code, .. } => code.as_deref(),
            NexusError::EnvironmentDisabled { .. } => Some(ENVIRONMENT_DISABLED),
            NexusError::ServiceLocked { .. } => Some(SERVICE_LOCKED),
            NexusError::Quarantined { .. } => Some("quarantined"),
            _ => None,
        }
    }

    /// Wrap a transport-layer error without naming the HTTP client in the
    /// public API. Deliberately not a `From` impl: an
    /// `impl From<reqwest::Error>` would put the HTTP client into the crate's
    /// semver contract.
    pub(crate) fn transport<E>(err: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        NexusError::Transport(Box::new(err))
    }
}
