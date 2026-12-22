use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use tokio::task::JoinHandle;
use zeroize::Zeroize as _;

use crate::config::{ResolvedConfig, resolve};
use crate::errors::NexusError;
use crate::file_secrets::FileSecretStore;
use crate::http::{
    Endpoint, MAX_BODY, MAX_EXCHANGE_BODY, build_api_client, build_stream_client,
    load_ca_certificates, map_status, parse_retry_after, read_bounded, read_error_body,
};
use crate::stream::StreamHandle;
use crate::sync_types::{SyncError, SyncSnapshot};
use crate::timeutil::{DEFAULT_QUARANTINE, MAX_QUARANTINE, future_instant_from_rfc3339};
use crate::wif::ResolvedWif;

/// Path-segment encoding set: encodes everything except unreserved characters
/// (A-Z a-z 0-9 - . _ ~) as defined by RFC 3986 §2.3. Non-ASCII bytes are
/// always percent-encoded by `utf8_percent_encode`, whatever the set says.
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

// ── Constants ────────────────────────────────────────────────────────────────

pub(crate) const SESSION_REFRESH_WINDOW: Duration = Duration::from_secs(60);
pub(crate) const HEADER_API_KEY: &str = "X-Nexus-API-Key";

/// How long the background refresh backs off after a 402. It backs off rather
/// than halting: a halt can only be cleared by the very sync it prevents.
pub(crate) const BILLING_BACKOFF: Duration = Duration::from_secs(300);

/// How long the background refresh and the stream wait while the environment is switched off.
pub(crate) const ENVIRONMENT_HOLD: Duration = Duration::from_secs(300);

/// How long the background refresh backs off on terminal/auth/not-found errors
/// (401, 403, 404, 410) so a revoked key or deleted tenant does not hammer the
/// server or trip `BruteForceGuard`.
pub(crate) const TERMINAL_BACKOFF: Duration = Duration::from_secs(300);

const KEY_TYPE_UNSET: u8 = 0;
const KEY_TYPE_SK: u8 = 1;
const KEY_TYPE_PK: u8 = 2;
const KEY_TYPE_WIF: u8 = 3;

/// Names listed per kind in the startup summary before it says how many more.
const STARTUP_NAMES_LIMIT: usize = 50;

/// Set to `1` with no `tracing` subscriber installed, writes the startup summary to stderr.
pub const LOG_STARTUP_ENV: &str = "WESTYX_NEXUS_LOG_STARTUP";

const SYNC_PATH: &str = "/v1/sync";
const STREAM_PATH: &str = "/v1/stream";
const TOKEN_EXCHANGE_PATH: &str = "/v1/auth/token-exchange";
const EVALUATE_AB_PATH: &str = "/v1/flags/evaluate-ab";
const SECRETS_PATH: &str = "/v1/secrets";

/// Take a lock without propagating poisoning.
///
/// The guarded state (a cache snapshot, a path map, an instant) has no
/// invariant that a panic could leave half-written, and the accessors that
/// read it cannot return an error - so panicking there would turn one fault
/// anywhere in the process into a permanently unusable client.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Why a sync is running. Determines whether the billing/quarantine gates
/// apply and whether a freshly filled cache can short-circuit it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncTrigger {
    /// `client.sync()` - an explicit request from the application.
    Manual,
    /// An SSE event said the data changed.
    Event,
    /// The TTL timer fired.
    Timer,
    /// A cache read found the snapshot stale.
    Read,
}

pub(crate) struct Session {
    pub token: SecretString,
    pub expires_at: Instant,
}

impl Session {
    pub(crate) fn is_expiring_soon(&self) -> bool {
        self.expires_at
            .checked_duration_since(Instant::now())
            .map(|rem| rem < SESSION_REFRESH_WINDOW)
            .unwrap_or(true)
    }
}

pub(crate) struct CacheState {
    pub snapshot: SyncSnapshot,
    pub etag: Option<String>,
    pub synced_at: Option<Instant>,
}

impl CacheState {
    fn empty() -> Self {
        CacheState {
            snapshot: SyncSnapshot::default(),
            etag: None,
            synced_at: None,
        }
    }

    fn is_expired(&self, ttl: Duration) -> bool {
        self.synced_at.map(|t| t.elapsed() >= ttl).unwrap_or(true)
    }
}

/// Billing state. `overdue` is what `billing_overdue()` reports; `retry_after`
/// is when the background refresh may try again.
#[derive(Default)]
struct BillingState {
    overdue: bool,
    retry_after: Option<Instant>,
}

/// A switched-off environment: when background work may try again, and whether it was reported.
#[derive(Default)]
struct EnvironmentState {
    held_until: Option<Instant>,
    reported: bool,
}

pub(crate) struct Inner {
    pub sync_url: String,
    pub stream_url: String,
    pub token_exchange_url: String,
    pub evaluate_ab_url: String,
    pub secrets_url: String,
    pub host: String,
    pub api_key: Option<SecretString>,
    pub key_type: &'static str,
    effective_key_type: AtomicU8,
    token_service_kind: Mutex<String>,
    pub ttl: Duration,
    pub cooldown: Vec<Duration>,
    pub http: Client,
    pub stream_http: Client,
    pub cache: Mutex<CacheState>,
    snapshot_version: AtomicU64,
    pub session: Mutex<Option<Session>>,
    /// Serialises WIF session refreshes so concurrent callers share a single
    /// in-flight token exchange.
    refresh_lock: tokio::sync::Mutex<()>,
    /// Serialises syncs. One request at a time means no stampede from
    /// concurrent cache reads and no out-of-order snapshot application.
    sync_lock: tokio::sync::Mutex<()>,
    /// Guards `ensure_fresh` so at most one opportunistic background refresh
    /// task is spawned at a time.
    sync_in_flight: AtomicBool,
    pub wif: Option<ResolvedWif>,
    billing: Mutex<BillingState>,
    environment: Mutex<EnvironmentState>,
    service_locked: AtomicBool,
    quarantine_until: Mutex<Option<Instant>>,
    retry_after_until: Mutex<Option<Instant>>,
    terminal_backoff_until: Mutex<Option<Instant>>,
    log_sync_errors: bool,
    sync_errors: Mutex<Vec<SyncError>>,
    file_secrets: Arc<Mutex<FileSecretStore>>,
    /// The runtime the client was created on. Background refreshes are spawned
    /// onto it explicitly, so a cache read from a plain thread (the `blocking`
    /// facade) cannot panic for want of a runtime context.
    runtime: tokio::runtime::Handle,
    stream_started: AtomicBool,
    stream_connected: Arc<AtomicBool>,
    closed: AtomicBool,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Declared LAST so `blocking::Runtime` is dropped only after `Inner::drop`
    /// aborts tasks and cleans up file secrets, keeping `as_async()` clones alive.
    #[allow(dead_code)]
    runtime_guard: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

/// Nexus SDK client. `Clone` is cheap (an `Arc` bump) and every clone shares
/// one cache, one connection pool and one background refresh.
#[derive(Clone)]
pub struct NexusClient {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for NexusClient {
    /// Redacting by hand: the client transitively holds an API key and a
    /// session token, so a derived `Debug` would print credentials.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NexusClient")
            .field("endpoint", &self.inner.host)
            .field("key_type", &self.inner.key_type)
            .field("ttl", &self.inner.ttl)
            .field("closed", &self.inner.closed.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl NexusClient {
    /// Create a client and perform the initial sync.
    ///
    /// Every configuration value is validated first; a rejected value names
    /// the option and, for lists, the index.
    pub async fn create(config: crate::NexusConfig) -> Result<Self, NexusError> {
        Self::create_internal(config, None, None).await
    }

    #[cfg(feature = "blocking")]
    pub(crate) async fn create_with_runtime_guard(
        config: crate::NexusConfig,
        runtime_guard: Arc<dyn std::any::Any + Send + Sync>,
    ) -> Result<Self, NexusError> {
        Self::create_internal(config, None, Some(runtime_guard)).await
    }

    /// Construct with an optional already-resolved WIF credential.
    ///
    /// [`NexusClient::create`] resolves the credential from the configuration
    /// and delegates here. The split exists so a test can supply a credential
    /// directly: ambient discovery reads the machine's environment and
    /// filesystem, which is exactly what a deterministic test must not depend
    /// on.
    #[cfg(test)]
    pub(crate) async fn create_with_wif(
        config: crate::NexusConfig,
        wif_override: Option<ResolvedWif>,
    ) -> Result<Self, NexusError> {
        Self::create_internal(config, wif_override, None).await
    }

    #[tracing::instrument(
        name = "nexus.create",
        skip_all,
        fields(endpoint = tracing::field::Empty, key_type = tracing::field::Empty)
    )]
    async fn create_internal(
        config: crate::NexusConfig,
        wif_override: Option<ResolvedWif>,
        runtime_guard: Option<Arc<dyn std::any::Any + Send + Sync>>,
    ) -> Result<Self, NexusError> {
        let mut resolved: ResolvedConfig = resolve(config)?;
        let span = tracing::Span::current();
        span.record("endpoint", resolved.host.as_str());
        span.record("key_type", resolved.key_type);

        // Load and validate custom Root CA certs on the blocking pool before WIF
        // discovery or HTTP requests so invalid bundles fail fast.
        let ca_certs = match resolved.ca_cert_file.take() {
            Some(path) => {
                crate::wif_source::run_blocking(move || load_ca_certificates(&path)).await??
            }
            None => Vec::new(),
        };

        let http = build_api_client(resolved.proxy_url.as_deref(), &ca_certs)?;
        let stream_http = build_stream_client(resolved.proxy_url.as_deref(), &ca_certs)?;

        let wif = match wif_override {
            Some(wif) => Some(wif),
            None => match resolved.wif.take() {
                Some(wif) => Some(crate::wif::build_wif_credential(wif, &resolved.host).await?),
                None => None,
            },
        };

        let inner = Arc::new(Inner {
            sync_url: format!("{}{}", resolved.base, SYNC_PATH),
            stream_url: format!("{}{}", resolved.base, STREAM_PATH),
            token_exchange_url: format!("{}{}", resolved.base, TOKEN_EXCHANGE_PATH),
            evaluate_ab_url: format!("{}{}", resolved.base, EVALUATE_AB_PATH),
            secrets_url: format!("{}{}", resolved.base, SECRETS_PATH),
            host: resolved.host,
            api_key: resolved.api_key,
            key_type: resolved.key_type,
            effective_key_type: AtomicU8::new(KEY_TYPE_UNSET),
            token_service_kind: Mutex::new(String::new()),
            ttl: resolved.ttl,
            cooldown: resolved.cooldown,
            http,
            stream_http,
            cache: Mutex::new(CacheState::empty()),
            snapshot_version: AtomicU64::new(0),
            session: Mutex::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
            sync_lock: tokio::sync::Mutex::new(()),
            sync_in_flight: AtomicBool::new(false),
            wif,
            billing: Mutex::new(BillingState::default()),
            environment: Mutex::new(EnvironmentState::default()),
            service_locked: AtomicBool::new(false),
            quarantine_until: Mutex::new(None),
            retry_after_until: Mutex::new(None),
            terminal_backoff_until: Mutex::new(None),
            log_sync_errors: resolved.log_sync_errors,
            sync_errors: Mutex::new(Vec::new()),
            file_secrets: Arc::new(Mutex::new(FileSecretStore::new())),
            runtime: tokio::runtime::Handle::current(),
            stream_started: AtomicBool::new(false),
            stream_connected: Arc::new(AtomicBool::new(false)),
            closed: AtomicBool::new(false),
            tasks: Mutex::new(Vec::new()),
            runtime_guard,
        });

        if inner.wif.is_some() {
            inner.refresh_session(false).await?;
        }
        inner.sync(SyncTrigger::Manual).await?;

        // Background TTL refresh. It holds a Weak so that dropping the last
        // client releases Inner - and with it the file-secret directory.
        let weak = Arc::downgrade(&inner);
        let ttl = inner.ttl;
        let task = inner.runtime.spawn(async move {
            let mut ticker = tokio::time::interval(ttl);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // the first tick completes immediately
            loop {
                ticker.tick().await;
                let Some(inner) = Weak::upgrade(&weak) else {
                    return; // the last client was dropped
                };
                if inner.closed.load(Ordering::Relaxed) {
                    return;
                }
                if let Err(err) = inner.sync(SyncTrigger::Timer).await {
                    tracing::warn!(error = %err, "background sync failed; serving the cached snapshot");
                }
            }
        });
        lock(&inner.tasks).push(task);

        inner.report_startup();
        Ok(NexusClient { inner })
    }

    /// Opportunistic background refresh: never blocks the caller, never spawns
    /// more than one in-flight task at a time, and skips when background sync
    /// is currently held or backed off.
    fn ensure_fresh(&self) {
        if self.inner.closed.load(Ordering::Relaxed) {
            return;
        }
        if self.inner.may_sync_now().is_some() {
            return;
        }
        if !lock(&self.inner.cache).is_expired(self.inner.ttl) {
            return;
        }
        if self
            .inner
            .sync_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        self.inner.runtime.spawn(async move {
            let Some(inner) = Weak::upgrade(&weak) else {
                return;
            };
            struct ResetInFlight<'a>(&'a AtomicBool);
            impl Drop for ResetInFlight<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _guard = ResetInFlight(&inner.sync_in_flight);
            if let Err(err) = inner.sync(SyncTrigger::Read).await {
                tracing::debug!(error = %err, "opportunistic refresh failed; serving the cached snapshot");
            }
        });
    }

    /// Get a config value by key. Returns `None` if the key is absent.
    pub fn get_config(&self, key: &str) -> Option<Value> {
        self.ensure_fresh();
        lock(&self.inner.cache)
            .snapshot
            .configs
            .get(key)
            .map(|e| e.value.clone())
    }

    /// Get all configs as a key -> value map.
    pub fn get_all_configs(&self) -> HashMap<String, Value> {
        self.ensure_fresh();
        lock(&self.inner.cache)
            .snapshot
            .configs
            .iter()
            .map(|(k, e)| (k.clone(), e.value.clone()))
            .collect()
    }

    /// Get the value of a text-type secret by key.
    ///
    /// Returned as a [`SecretString`], which zeroises its buffer on drop and
    /// renders as `[REDACTED]` under `Debug`. Read the plaintext with
    /// [`ExposeSecret::expose_secret`].
    pub fn get_secret(&self, key: &str) -> Result<SecretString, NexusError> {
        self.guard_secret_access()?;
        self.ensure_fresh();
        lock(&self.inner.cache)
            .snapshot
            .secrets
            .get(key)
            .filter(|e| !e.is_file())
            .map(|e| SecretString::new(e.value.expose_secret().to_owned().into_boxed_str()))
            .ok_or_else(|| NexusError::SecretNotFound(truncate_key(key)))
    }

    /// Get the filesystem path of a file-type secret.
    ///
    /// The file lives in a private, mode-`0700` directory owned by this client
    /// and is itself mode `0600`. It is removed when the last clone of the
    /// client is dropped, or on [`NexusClient::close`].
    pub fn get_secret_file_path(&self, key: &str) -> Result<PathBuf, NexusError> {
        // Same material, same gate as get_secret.
        self.guard_secret_access()?;
        self.ensure_fresh();
        lock(&self.inner.file_secrets)
            .path_of(key)
            .ok_or_else(|| NexusError::SecretNotFound(truncate_key(key)))
    }

    /// A key is public if either the local prefix classification or the
    /// backend's `key_type` says so. The guard refuses on either signal, so a
    /// public key that does not carry the `wxp_` prefix is still refused rather
    /// than trusted on the prefix alone.
    fn is_public_key(&self) -> bool {
        self.inner.key_type == "pk" || lock(&self.inner.cache).snapshot.key_type == "pk"
    }

    /// Both secret accessors share one authorisation check.
    fn guard_secret_access(&self) -> Result<(), NexusError> {
        if self.is_public_key() {
            return Err(NexusError::PublicKeyRestricted);
        }
        if self.kind() == "frontend" {
            return Err(NexusError::ServiceKindMismatch);
        }
        Ok(())
    }

    /// Get the `is_active` state of a feature flag. Returns `default_value` if
    /// absent.
    pub fn get_flag(&self, key: &str, default_value: bool) -> bool {
        self.ensure_fresh();
        lock(&self.inner.cache)
            .snapshot
            .flags
            .get(key)
            .copied()
            .unwrap_or(default_value)
    }

    /// Look a flag up without supplying a default: `None` means the flag is
    /// not in the snapshot at all, which is a different answer from "present
    /// and false".
    #[must_use]
    pub fn find_flag(&self, key: &str) -> Option<bool> {
        self.ensure_fresh();
        lock(&self.inner.cache).snapshot.flags.get(key).copied()
    }

    /// Get all flags as a key -> `is_active` map.
    pub fn get_all_flags(&self) -> HashMap<String, bool> {
        self.ensure_fresh();
        lock(&self.inner.cache).snapshot.flags.clone()
    }

    /// Return the service kind: `backend`, `frontend`, or `""` if unknown.
    #[must_use]
    pub fn kind(&self) -> String {
        let snap_kind = lock(&self.inner.cache).snapshot.service_kind.clone();
        if !snap_kind.is_empty() {
            return snap_kind;
        }
        lock(&self.inner.token_service_kind).clone()
    }

    /// Return the effective key type: `sk`, `pk`, `wif`, or `""` if unknown.
    /// Reflects the server-confirmed key type once synced, falling back to the
    /// construction-time prefix classification.
    #[must_use]
    pub fn key_type(&self) -> &str {
        match self.inner.effective_key_type.load(Ordering::Acquire) {
            KEY_TYPE_SK => "sk",
            KEY_TYPE_PK => "pk",
            KEY_TYPE_WIF => "wif",
            _ => self.inner.key_type,
        }
    }

    /// Return true if the most recent sync was refused for overdue billing
    /// (HTTP 402). Cleared by the next successful sync.
    #[must_use]
    pub fn billing_overdue(&self) -> bool {
        lock(&self.inner.billing).overdue
    }

    /// When the cache was last filled successfully, if ever.
    #[must_use]
    pub fn synced_at(&self) -> Option<Instant> {
        lock(&self.inner.cache).synced_at
    }

    /// Monotonically increasing revision incremented on every applied sync
    /// snapshot (and 304 recovery). Used by wrappers such as the OpenFeature
    /// provider to invalidate memoised state when the snapshot changes.
    #[must_use]
    pub fn snapshot_version(&self) -> u64 {
        self.inner.snapshot_version.load(Ordering::Acquire)
    }

    /// Return true after [`NexusClient::close`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    /// What the last sync reported it did not deliver - empty when everything
    /// arrived. A `304` keeps the previous list.
    #[must_use]
    pub fn sync_errors(&self) -> Vec<SyncError> {
        lock(&self.inner.sync_errors).clone()
    }

    /// Create or update a text secret (`POST /v1/secrets`). Requires a secret
    /// key on a backend service; a public key or frontend service is refused
    /// before any HTTP call.
    #[tracing::instrument(name = "nexus.set_secret", skip_all)]
    pub async fn set_secret(&self, key: &str, value: &str) -> Result<(), NexusError> {
        self.guard_secret_access()?;
        validate_secret_key(key)?;
        let body = serde_json::json!({ "key": key, "value": value, "type": "text" });
        let url = self.inner.secrets_url.clone();
        self.inner
            .send(Endpoint::Write, Method::POST, url, Some(body))
            .await
            .map(|_| ())
    }

    /// Delete all versions of a secret (`DELETE /v1/secrets/:key`).
    #[tracing::instrument(name = "nexus.delete_secret", skip_all)]
    pub async fn delete_secret(&self, key: &str) -> Result<(), NexusError> {
        self.guard_secret_access()?;
        validate_secret_key(key)?;
        let url = format!(
            "{}/{}",
            self.inner.secrets_url,
            utf8_percent_encode(key, PATH_SEGMENT)
        );
        self.inner
            .send(Endpoint::Write, Method::DELETE, url, None)
            .await
            .map(|_| ())
    }

    /// Delete one version of a secret (`DELETE /v1/secrets/:key?version=N`).
    #[tracing::instrument(name = "nexus.delete_secret_version", skip_all, fields(version))]
    pub async fn delete_secret_version(&self, key: &str, version: u32) -> Result<(), NexusError> {
        self.guard_secret_access()?;
        validate_secret_key(key)?;
        if version == 0 {
            return Err(NexusError::Config(
                "secret version must be greater than zero".into(),
            ));
        }
        let url = format!(
            "{}/{}?version={version}",
            self.inner.secrets_url,
            utf8_percent_encode(key, PATH_SEGMENT)
        );
        self.inner
            .send(Endpoint::Write, Method::DELETE, url, None)
            .await
            .map(|_| ())
    }

    /// Start SSE live updates.
    ///
    /// Idempotent: a second call is a no-op and returns a handle to the task
    /// already running. Drop the returned handle to leave the stream running,
    /// or call [`StreamHandle::abort`] to stop it.
    pub fn run_stream(&self) -> StreamHandle {
        crate::stream::start(&self.inner)
    }

    /// True while the SSE live-update stream has an active connection (after a successful 2xx response).
    #[must_use]
    pub fn is_stream_connected(&self) -> bool {
        self.inner.is_stream_connected()
    }

    /// Trigger a sync explicitly. Unlike the background refresh, this ignores
    /// the billing and quarantine back-offs - the caller asked for it.
    pub async fn sync(&self) -> Result<(), NexusError> {
        self.inner.sync(SyncTrigger::Manual).await
    }

    /// Batch-evaluate AB Testing flags for a user
    /// (`POST /v1/flags/evaluate-ab`).
    ///
    /// Attribute values are strings. The service compares them with `eq`,
    /// `neq` and `in`, so string equality is the whole of what a cohort rule
    /// can express; a value of any other JSON type is rejected by the endpoint.
    /// Numeric and boolean targeting would need typed operators in the cohort
    /// matcher, which is a separate capability.
    #[tracing::instrument(name = "nexus.evaluate_ab", skip_all, fields(keys = keys.len()))]
    pub async fn evaluate_ab(
        &self,
        keys: &[&str],
        user_id: &str,
        attributes: &HashMap<String, String>,
    ) -> Result<HashMap<String, bool>, NexusError> {
        let body = serde_json::json!({
            "keys": keys,
            "user_id": user_id,
            "attributes": attributes,
        });
        let url = self.inner.evaluate_ab_url.clone();
        let bytes = self
            .inner
            .send(Endpoint::EvaluateAb, Method::POST, url, Some(body))
            .await?;
        let data: Value = serde_json::from_slice(&bytes)?;
        let results = data
            .get("results")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                NexusError::SyncFailed("evaluate_ab: response has no 'results' object".into())
            })?;

        let mut out = HashMap::with_capacity(results.len());
        for (k, v) in results {
            match v.as_bool() {
                Some(b) => {
                    out.insert(k.clone(), b);
                }
                None => {
                    // Never silently coerce: a non-boolean here means the
                    // contract changed.
                    return Err(NexusError::SyncFailed(format!(
                        "evaluate_ab: result for '{k}' is not a boolean"
                    )));
                }
            }
        }
        Ok(out)
    }

    /// Replace the WIF session, so a test can put it inside the refresh window.
    #[cfg(test)]
    pub(crate) fn set_session_for_test(&self, token: &str, expires_at: Instant) {
        *lock(&self.inner.session) = Some(Session {
            token: SecretString::new(token.to_owned().into_boxed_str()),
            expires_at,
        });
    }

    /// Stop all background activity and remove materialised file-type secrets.
    ///
    /// Final: nothing restarts the stream or the timer afterwards, and an
    /// in-flight sync cannot re-arm them. Calling it twice is a no-op. The
    /// client's cache stays readable.
    pub fn close(&self) {
        self.inner.shutdown();
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // On Inner, not on NexusClient: this runs exactly once, when the last
        // clone is gone, and cannot race two concurrent drops into both
        // skipping the cleanup.
        self.shutdown();
    }
}

impl Inner {
    fn shutdown(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.stream_connected.store(false, Ordering::Release);
        for task in lock(&self.tasks).drain(..) {
            task.abort();
        }
        lock(&self.file_secrets).clear();
        tracing::debug!("Nexus client closed; background tasks stopped and file secrets removed");
    }

    /// True when the background refresh is allowed to run right now.
    fn may_sync_now(&self) -> Option<&'static str> {
        let now = Instant::now();
        if self.service_locked.load(Ordering::Relaxed) {
            return Some("service locked");
        }
        if let Some(until) = *lock(&self.quarantine_until)
            && now < until
        {
            return Some("quarantined");
        }
        if let Some(until) = *lock(&self.retry_after_until)
            && now < until
        {
            return Some("rate limited (Retry-After)");
        }
        if let Some(retry) = lock(&self.billing).retry_after
            && now < retry
        {
            return Some("billing backoff");
        }
        if let Some(until) = lock(&self.environment).held_until
            && now < until
        {
            return Some("environment switched off");
        }
        if let Some(until) = *lock(&self.terminal_backoff_until)
            && now < until
        {
            return Some("terminal error backoff");
        }
        None
    }

    /// Record a `Retry-After` backoff window from a 429 response.
    pub(crate) fn note_retry_after(&self, delay: Duration) {
        *lock(&self.retry_after_until) = Instant::now().checked_add(delay);
    }

    /// Back off background refreshes after terminal/auth/not-found statuses
    /// (401, 403, 404, 410) so a revoked key or deleted tenant does not hammer
    /// the backend or trip `BruteForceGuard`.
    pub(crate) fn note_terminal_backoff(&self) {
        *lock(&self.terminal_backoff_until) = Instant::now().checked_add(TERMINAL_BACKOFF);
    }

    /// Propagate server state signals from any error returned by a Nexus endpoint
    /// (including `/v1/auth/token-exchange`). Terminal backoff applies ONLY to
    /// background/auth control-plane endpoints (`Sync`, `Stream`, `TokenExchange`)
    /// so user-level errors like `delete_secret("missing")` (404) or quota 403 on
    /// `Write`/`EvaluateAb` never freeze background cache refreshes.
    pub(crate) fn record_error_state(
        &self,
        endpoint: Endpoint,
        err: &NexusError,
        retry_after: Option<Duration>,
    ) {
        let is_control_plane = matches!(
            endpoint,
            Endpoint::Sync | Endpoint::Stream | Endpoint::TokenExchange
        );
        match err {
            NexusError::Billing => self.note_billing(),
            NexusError::EnvironmentDisabled { operation } => {
                self.note_environment_disabled(operation);
            }
            NexusError::ServiceLocked { operation } => {
                self.note_service_locked(operation);
            }
            NexusError::Quarantined { expires_at, .. } => {
                self.note_quarantine(expires_at);
            }
            NexusError::RateLimited => {
                if let Some(delay) = retry_after {
                    self.note_retry_after(delay);
                }
            }
            NexusError::Unauthorized
            | NexusError::NotFound
            | NexusError::Forbidden { .. }
            | NexusError::Api { status: 410, .. }
                if is_control_plane =>
            {
                self.note_terminal_backoff();
            }
            _ => {}
        }
    }

    /// Remaining quarantine wait duration, if currently quarantined.
    pub(crate) fn quarantine_remaining(&self) -> Duration {
        lock(&self.quarantine_until)
            .map(|until| until.saturating_duration_since(Instant::now()))
            .unwrap_or(DEFAULT_QUARANTINE)
    }

    /// Hold background work for five minutes; the first refusal since the last success is logged.
    pub(crate) fn note_environment_disabled(&self, operation: &str) {
        let mut env = lock(&self.environment);
        env.held_until = Instant::now().checked_add(ENVIRONMENT_HOLD);
        if !env.reported {
            env.reported = true;
            tracing::warn!(
                operation,
                retry_in_secs = ENVIRONMENT_HOLD.as_secs(),
                "the environment is switched off in the Nexus console; serving the cached snapshot"
            );
        }
    }

    /// Halt background refreshes until a manual sync succeeds.
    pub(crate) fn note_service_locked(&self, operation: &str) {
        if !self.service_locked.swap(true, Ordering::SeqCst) {
            tracing::warn!(
                operation,
                "the service is locked in the Nexus console (HTTP 423); halting background sync"
            );
        }
    }

    /// The startup record: the names the first sync delivered, never a value.
    fn report_startup(&self) {
        let (configs, secrets, flags) = {
            let cache = lock(&self.cache);
            (
                startup_names(cache.snapshot.configs.keys()),
                startup_names(cache.snapshot.secrets.keys()),
                startup_names(cache.snapshot.flags.keys()),
            )
        };
        tracing::info!(
            endpoint = %self.host,
            key_type = self.key_type,
            ttl_secs = self.ttl.as_secs(),
            configs = %configs,
            secrets = %secrets,
            flags = %flags,
            "Nexus client ready"
        );
        let silent =
            tracing::dispatcher::get_default(|d| d.is::<tracing::subscriber::NoSubscriber>());
        if silent && std::env::var(LOG_STARTUP_ENV).as_deref() == Ok("1") {
            eprintln!(
                "westyx-nexus: client loaded configs=[{configs}] secrets=[{secrets}] flags=[{flags}]"
            );
        }
    }

    /// Keep the current omissions and warn once about each one the previous sync did not report.
    fn record_sync_errors(&self, current: Vec<SyncError>) {
        let mut held = lock(&self.sync_errors);
        if self.log_sync_errors {
            for e in current.iter().filter(|e| !held.contains(e)) {
                tracing::warn!(
                    code = %e.code,
                    resource_type = %e.resource_type,
                    key = %e.key,
                    secret = e.secret.as_deref().unwrap_or(""),
                    detail = %e.detail,
                    "the server did not deliver a resource"
                );
            }
        }
        *held = current;
    }

    #[tracing::instrument(name = "nexus.sync", skip_all, fields(trigger = ?trigger))]
    pub(crate) async fn sync(&self, trigger: SyncTrigger) -> Result<(), NexusError> {
        if self.closed.load(Ordering::Relaxed) {
            return Ok(());
        }
        if trigger != SyncTrigger::Manual
            && let Some(reason) = self.may_sync_now()
        {
            tracing::debug!(reason, "skipping background sync");
            return Ok(());
        }

        // One sync at a time: coalesces a burst of triggers and keeps an older
        // snapshot from landing on top of a newer one.
        let _guard = self.sync_lock.lock().await;
        if trigger == SyncTrigger::Read && !lock(&self.cache).is_expired(self.ttl) {
            // Another sync filled the cache while this one waited.
            return Ok(());
        }

        let etag = lock(&self.cache).etag.clone();
        let mut request = self.http.get(&self.sync_url);
        if let Some(ref e) = etag {
            request = request.header("If-None-Match", e);
        }

        let mut resp = self.send_authed(Endpoint::Sync, request).await?;
        let status = resp.status();

        if self.is_closed() {
            return Ok(());
        }

        if status == StatusCode::NOT_MODIFIED {
            self.handle_not_modified();
            return Ok(());
        }

        let new_etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut body = read_bounded(&mut resp, MAX_BODY).await?;
        let sr_res: Result<crate::sync_types::SyncResponse, _> = serde_json::from_slice(&body);
        body.zeroize();
        let sr = sr_res?;
        let omissions = crate::sync_types::parse_sync_errors(&sr.errors);
        let service_kind = self.resolve_service_kind(sr.service_kind);
        let key_type_code = Self::parse_key_type_code(&sr.key_type);

        let snapshot = SyncSnapshot {
            key_type: sr.key_type,
            service_kind,
            configs: sr.configs,
            flags: sr
                .flags
                .into_iter()
                .map(|(k, v)| (k, v.is_active))
                .collect(),
            secrets: sr.secrets,
        };

        if self.is_closed() {
            return Ok(());
        }

        self.materialise_file_secrets(&snapshot).await;

        if self.is_closed() {
            return Ok(());
        }

        if key_type_code != KEY_TYPE_UNSET {
            self.effective_key_type
                .store(key_type_code, Ordering::Release);
        }

        let counts = (
            snapshot.configs.len(),
            snapshot.secrets.len(),
            snapshot.flags.len(),
        );
        {
            let mut cache = lock(&self.cache);
            cache.snapshot = snapshot;
            cache.etag = new_etag;
            cache.synced_at = Some(Instant::now());
        }
        self.note_sync_success();
        self.snapshot_version.fetch_add(1, Ordering::Release);
        self.record_sync_errors(omissions);
        tracing::debug!(
            configs = counts.0,
            secrets = counts.1,
            flags = counts.2,
            "sync applied"
        );
        Ok(())
    }

    fn handle_not_modified(&self) {
        let mut cache = lock(&self.cache);
        cache.synced_at = Some(Instant::now());
        drop(cache);
        if self.note_sync_success() {
            // Only bump revision on 304 when recovering from a held/locked
            // state so OpenFeature clears its holds without flushing valid
            // targeting entries on every routine 304 heartbeat.
            self.snapshot_version.fetch_add(1, Ordering::Release);
        }
        tracing::debug!("sync: 304 Not Modified");
    }

    fn parse_key_type_code(key_type: &str) -> u8 {
        match key_type {
            "sk" => KEY_TYPE_SK,
            "pk" => KEY_TYPE_PK,
            "wif" => KEY_TYPE_WIF,
            _ => KEY_TYPE_UNSET,
        }
    }

    fn resolve_service_kind(&self, from_sync: String) -> String {
        if !from_sync.is_empty() {
            return from_sync;
        }
        let from_token = lock(&self.token_service_kind).clone();
        if !from_token.is_empty() {
            return from_token;
        }
        lock(&self.cache).snapshot.service_kind.clone()
    }

    /// Materialise file-type secrets on Tokio's blocking pool so disk I/O
    /// and fsync never stall async worker threads. `FileSecretStore::apply_files`
    /// is a strict no-op if `close()` ran concurrently.
    async fn materialise_file_secrets(&self, snapshot: &SyncSnapshot) {
        let file_entries: Vec<(String, SecretString)> = snapshot
            .secrets
            .iter()
            .filter(|(_, entry)| entry.is_file())
            .map(|(k, entry)| {
                (
                    k.clone(),
                    SecretString::new(entry.value.expose_secret().to_owned().into_boxed_str()),
                )
            })
            .collect();
        let store = Arc::clone(&self.file_secrets);
        let _ = tokio::task::spawn_blocking(move || {
            lock(&store).apply_files(&file_entries);
        })
        .await;
    }

    /// Any successful sync clears all sticky/backoff states. Returns `true` if
    /// an environment-disabled or service-locked hold was active and cleared.
    fn note_sync_success(&self) -> bool {
        let mut billing = lock(&self.billing);
        if billing.overdue {
            tracing::info!("billing state cleared by a successful sync");
        }
        billing.overdue = false;
        billing.retry_after = None;
        drop(billing);
        *lock(&self.quarantine_until) = None;
        *lock(&self.retry_after_until) = None;
        *lock(&self.terminal_backoff_until) = None;
        let mut env = lock(&self.environment);
        let env_was_held = env.held_until.is_some();
        *env = EnvironmentState::default();
        drop(env);
        let was_locked = self.service_locked.swap(false, Ordering::SeqCst);
        env_was_held || was_locked
    }

    /// Record a 402: report it, and back the background refresh off instead of
    /// halting it, so the next success can clear the state.
    pub(crate) fn note_billing(&self) {
        let mut billing = lock(&self.billing);
        billing.overdue = true;
        billing.retry_after = Instant::now().checked_add(BILLING_BACKOFF);
        tracing::warn!(
            retry_in_secs = BILLING_BACKOFF.as_secs(),
            "billing overdue (HTTP 402); backing the background refresh off"
        );
    }

    /// Record a quarantine, clamped so one absurd `expires_at` cannot park the
    /// refresh for the life of the process.
    pub(crate) fn note_quarantine(&self, expires_at: &str) -> Instant {
        let until = future_instant_from_rfc3339(expires_at, MAX_QUARANTINE)
            .or_else(|| Instant::now().checked_add(DEFAULT_QUARANTINE))
            .unwrap_or_else(Instant::now);
        *lock(&self.quarantine_until) = Some(until);
        tracing::warn!(
            expires_at,
            "API key quarantined by anomaly detection; pausing sync"
        );
        until
    }

    /// Send a request that carries credentials, mapping the response status
    /// and reading a bounded body.
    ///
    /// A 401 on a WIF client is retried exactly once behind a forced session
    /// refresh: the local expiry clock can disagree with the server's, and
    /// without this the client would keep sending a token the server has
    /// already rejected.
    pub(crate) async fn send(
        &self,
        endpoint: Endpoint,
        method: Method,
        url: String,
        body: Option<Value>,
    ) -> Result<Vec<u8>, NexusError> {
        let mut request = self.http.request(method, url);
        if let Some(ref b) = body {
            request = request.json(b);
        }
        let mut resp = self.send_authed(endpoint, request).await?;
        read_bounded(&mut resp, MAX_BODY).await
    }

    async fn send_authed(
        &self,
        endpoint: Endpoint,
        request: RequestBuilder,
    ) -> Result<reqwest::Response, NexusError> {
        let retryable = request.try_clone();
        let prepared = self.apply_auth(request).await?;
        let mut resp = prepared.send().await.map_err(NexusError::transport)?;

        if resp.status() == StatusCode::UNAUTHORIZED
            && self.wif.is_some()
            && let Some(retry) = retryable
        {
            resp = self.retry_after_wif_401(retry).await?;
        }

        if let Some(err) = self.check_response_error(endpoint, &mut resp).await {
            return Err(err);
        }
        Ok(resp)
    }

    async fn retry_after_wif_401(
        &self,
        retry: RequestBuilder,
    ) -> Result<reqwest::Response, NexusError> {
        tracing::debug!("401 with WIF enabled; forcing a session refresh and retrying once");
        self.clear_session();
        let prepared = match self.refresh_session(true).await {
            Ok(()) => self.apply_auth(retry).await?,
            Err(err) => {
                let Some(ref api_key) = self.api_key else {
                    return Err(fail_closed(err));
                };
                tracing::warn!(
                    error = %err,
                    "WIF refresh after 401 failed; falling back to the explicitly configured API key"
                );
                retry.header(HEADER_API_KEY, api_key.expose_secret())
            }
        };
        prepared.send().await.map_err(NexusError::transport)
    }

    async fn check_response_error(
        &self,
        endpoint: Endpoint,
        resp: &mut reqwest::Response,
    ) -> Option<NexusError> {
        let status = resp.status();
        let body = if status.is_success() || status == StatusCode::NOT_MODIFIED {
            Vec::new()
        } else {
            read_error_body(resp).await
        };
        let err = map_status(endpoint, status, &body)?;
        let retry_after = matches!(err, NexusError::RateLimited)
            .then(|| parse_retry_after(resp.headers()))
            .flatten();
        self.record_error_state(endpoint, &err, retry_after);
        Some(err)
    }

    /// Discard the cached WIF session (e.g. after the server rejected it with 401).
    pub(crate) fn clear_session(&self) {
        *lock(&self.session) = None;
    }

    /// Attach credentials. WIF sessions are refreshed pre-emptively; a failed
    /// refresh fails closed - a stale bearer is never sent, and the static
    /// API-key fallback is used only when one was explicitly configured. A
    /// `developer` session is installed by the same path without an exchange.
    pub(crate) async fn apply_auth(
        &self,
        request: RequestBuilder,
    ) -> Result<RequestBuilder, NexusError> {
        if self.wif.is_some() {
            let live = {
                let session = lock(&self.session);
                match session.as_ref() {
                    Some(s) if !s.is_expiring_soon() => Some(SecretString::new(
                        s.token.expose_secret().to_owned().into_boxed_str(),
                    )),
                    _ => None,
                }
            };
            if let Some(token) = live {
                return Ok(request.bearer_auth(token.expose_secret()));
            }
            let err = match self.refresh_session(false).await {
                Ok(()) => match self.valid_session_token() {
                    Some(token) => return Ok(request.bearer_auth(token.expose_secret())),
                    None => NexusError::WifTokenExchangeFailed(
                        "the refresh left no usable session".into(),
                    ),
                },
                Err(err) => err,
            };
            if let Some(token) = self.valid_session_token() {
                tracing::warn!(
                    error = %err,
                    "WIF refresh failed; the current session is used until it expires"
                );
                return Ok(request.bearer_auth(token.expose_secret()));
            }
            if let Some(ref api_key) = self.api_key {
                tracing::warn!(
                    error = %err,
                    "WIF refresh failed; falling back to the explicitly configured API key"
                );
                return Ok(request.header(HEADER_API_KEY, api_key.expose_secret()));
            }
            return Err(fail_closed(err));
        }
        if let Some(ref api_key) = self.api_key {
            return Ok(request.header(HEADER_API_KEY, api_key.expose_secret()));
        }
        Err(NexusError::WifNotConfigured)
    }

    /// The session's token while it has not expired, refresh window or not.
    fn valid_session_token(&self) -> Option<SecretString> {
        lock(&self.session)
            .as_ref()
            .filter(|s| Instant::now() < s.expires_at)
            .map(|s| SecretString::new(s.token.expose_secret().to_owned().into_boxed_str()))
    }

    /// Exchange the workload credential for a Nexus session JWT.
    ///
    /// `force` bypasses the "still fresh" check. The `auth_expiring` control
    /// event uses it: the backend sends that event about five minutes ahead,
    /// while the local refresh window is one minute, so without `force` the
    /// event would do nothing at all.
    #[tracing::instrument(name = "nexus.refresh_session", skip_all, fields(force))]
    pub(crate) async fn refresh_session(&self, force: bool) -> Result<(), NexusError> {
        let Some(wif) = self.wif.as_ref() else {
            return Err(NexusError::WifNotConfigured);
        };

        let _guard = self.refresh_lock.lock().await;
        if !force
            && let Some(ref s) = *lock(&self.session)
            && !s.is_expiring_soon()
        {
            return Ok(()); // another caller refreshed while this one waited
        }

        let source = match wif {
            ResolvedWif::Session(dev) => {
                // No token exchange: `westyx dev setup` already performed it.
                let session = dev.session().await?;
                *lock(&self.session) = Some(Session {
                    token: session.token,
                    expires_at: session.expires_at,
                });
                tracing::info!(source = dev.label(), "developer WIF session installed");
                return Ok(());
            }
            ResolvedWif::Exchange(source) => source,
        };

        // Never cached: the aws_iam SigV4 timestamp must stay fresh.
        let body = source.payload().await?;

        // reqwest/hyper emits Host (HTTP/1.1) or :authority (HTTP/2) from the
        // request URL automatically.
        let mut resp = self
            .http
            .post(&self.token_exchange_url)
            .json(&body)
            .send()
            .await
            .map_err(NexusError::transport)?;

        let status = resp.status();
        if let Some(err) = {
            let body = if status.is_success() {
                Vec::new()
            } else {
                read_error_body(&mut resp).await
            };
            map_status(Endpoint::TokenExchange, status, &body)
        } {
            let retry_after = if matches!(err, NexusError::RateLimited) {
                parse_retry_after(resp.headers())
            } else {
                None
            };
            self.record_error_state(Endpoint::TokenExchange, &err, retry_after);
            return Err(err);
        }

        let mut raw = read_bounded(&mut resp, MAX_EXCHANGE_BODY).await?;

        #[derive(serde::Deserialize)]
        struct TokenResponse {
            session_token: String,
            #[serde(default)]
            expires_in: i64,
            #[serde(default)]
            service_kind: String,
        }
        let tr_res: Result<TokenResponse, _> = serde_json::from_slice(&raw);
        raw.zeroize();
        let tr = tr_res?;
        if tr.session_token.is_empty() {
            return Err(NexusError::WifTokenExchangeFailed(
                "token exchange returned an empty session_token".into(),
            ));
        }
        if !tr.service_kind.is_empty() {
            *lock(&self.token_service_kind) = tr.service_kind;
        }

        let expires_in = crate::timeutil::clamp_expires_in(tr.expires_in);
        let expires_at = Instant::now()
            .checked_add(Duration::from_secs(expires_in))
            .ok_or_else(|| {
                NexusError::WifTokenExchangeFailed("session expiry is out of range".into())
            })?;
        *lock(&self.session) = Some(Session {
            token: SecretString::new(tr.session_token.into_boxed_str()),
            expires_at,
        });
        tracing::info!(expires_in_secs = expires_in, "WIF session established");
        Ok(())
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub(crate) fn mark_stream_started(&self) -> bool {
        !self.stream_started.swap(true, Ordering::SeqCst)
    }

    pub(crate) fn clear_stream_started(&self) {
        self.stream_started.store(false, Ordering::SeqCst);
    }

    pub(crate) fn stream_connected_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stream_connected)
    }

    pub(crate) fn is_stream_connected(&self) -> bool {
        !self.is_closed() && self.stream_connected.load(Ordering::Acquire)
    }

    pub(crate) fn register_task(&self, task: JoinHandle<()>) {
        lock(&self.tasks).push(task);
    }

    pub(crate) fn runtime(&self) -> &tokio::runtime::Handle {
        &self.runtime
    }
}

/// Reject empty, dot-segment, path-separator, or control-character secret keys
/// locally before interpolating into `/v1/secrets/:key`.
fn validate_secret_key(key: &str) -> Result<(), NexusError> {
    if key.is_empty()
        || key == "."
        || key == ".."
        || key
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '?' | '#'))
    {
        return Err(NexusError::Config(
            "secret key must be non-empty and must not be `.`, `..`, or contain path separators or control characters".into(),
        ));
    }
    Ok(())
}

/// The error for a refresh that failed with no valid session and no API key.
fn fail_closed(err: NexusError) -> NexusError {
    match err {
        // Already the actionable cause: the command to run, or the console switch.
        NexusError::DeveloperCredentials(_)
        | NexusError::EnvironmentDisabled { .. }
        | NexusError::ServiceLocked { .. }
        | NexusError::WifNotConfigured => err,
        other => NexusError::SessionExpired {
            source: Box::new(other),
        },
    }
}

/// Sorted, at most [`STARTUP_NAMES_LIMIT`] then `+N more`, on one line.
fn startup_names<'a>(keys: impl Iterator<Item = &'a String>) -> String {
    let mut names: Vec<&str> = keys.map(String::as_str).collect();
    names.sort_unstable();
    let extra = names.len().saturating_sub(STARTUP_NAMES_LIMIT);
    names.truncate(STARTUP_NAMES_LIMIT);
    let mut out = names.join(", ");
    if extra > 0 {
        out.push_str(&format!(", +{extra} more"));
    }
    out.replace(['\r', '\n'], " ")
}

fn truncate_key(key: &str) -> String {
    key.chars().take(128).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_names_are_sorted_capped_and_on_one_line() {
        let keys: Vec<String> = (0..60).rev().map(|i| format!("k{i:02}")).collect();
        let listed = startup_names(keys.iter());
        assert!(listed.starts_with("k00, k01"), "{listed}");
        assert!(listed.ends_with("k49, +10 more"), "{listed}");
        let evil = ["a\nb".to_string()];
        assert_eq!(startup_names(evil.iter()), "a b");
    }

    #[test]
    fn a_failed_refresh_fails_closed_with_its_cause() {
        let err = fail_closed(NexusError::Unauthorized);
        assert!(
            matches!(&err, NexusError::SessionExpired { source } if matches!(**source, NexusError::Unauthorized))
        );
        assert!(std::error::Error::source(&err).is_some());
        assert!(matches!(
            fail_closed(NexusError::EnvironmentDisabled {
                operation: "token exchange"
            }),
            NexusError::EnvironmentDisabled { .. }
        ));
        assert!(matches!(
            fail_closed(NexusError::DeveloperCredentials("run it".into())),
            NexusError::DeveloperCredentials(_)
        ));
    }

    #[test]
    fn truncate_key_caps_at_128_chars() {
        let long = "k".repeat(500);
        assert_eq!(truncate_key(&long).chars().count(), 128);
    }

    #[test]
    fn path_segment_encoding_covers_separators_and_non_ascii() {
        assert_eq!(
            utf8_percent_encode("a/b c?d", PATH_SEGMENT).to_string(),
            "a%2Fb%20c%3Fd"
        );
        // Non-ASCII is always percent-encoded, whatever the AsciiSet contains.
        assert_eq!(
            utf8_percent_encode("kulcső", PATH_SEGMENT).to_string(),
            "kulcs%C5%91"
        );
        // Unreserved characters stay as they are, so `db.password` is not
        // mangled.
        assert_eq!(
            utf8_percent_encode("db.password-1_x~y", PATH_SEGMENT).to_string(),
            "db.password-1_x~y"
        );
    }

    #[test]
    fn a_session_is_expiring_soon_inside_the_refresh_window() {
        let soon = Session {
            token: SecretString::new("t".into()),
            expires_at: Instant::now() + Duration::from_secs(10),
        };
        let later = Session {
            token: SecretString::new("t".into()),
            expires_at: Instant::now() + Duration::from_secs(3600),
        };
        assert!(soon.is_expiring_soon());
        assert!(!later.is_expiring_soon());
    }
}
