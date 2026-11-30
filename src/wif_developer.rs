//! The `developer` WIF provider: a Nexus session token issued by
//! `westyx dev setup` on this machine.
//!
//! The only provider that performs no token exchange - the CLI already did it,
//! and the SDK sends the resulting session token as the bearer. No Keycloak
//! refresh token is read, stored or used. It is probed last, so a real cloud
//! credential always wins.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};

use crate::dev_credentials::{self, DevEntry};
use crate::errors::NexusError;
use crate::timeutil::parse_rfc3339_epoch_secs;

/// A pre-issued session token supplied directly, bypassing the file.
pub(crate) const DEV_TOKEN_ENV: &str = "WESTYX_DEV_TOKEN";

/// An env-var token carries no expiry, so the SDK assumes this lifetime. A 401
/// still forces one refresh and retry, which surfaces a rejected token.
const ENV_TOKEN_ASSUMED_TTL: Duration = Duration::from_secs(8 * 60 * 60);

/// Upper bound on a parsed developer session lifetime (30 days) so a far-future
/// `expires_at` can never overflow `Instant::checked_add`.
const MAX_DEV_SESSION_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Where an already-issued developer session token is read from.
pub(crate) enum DevCredential {
    /// From `$WESTYX_DEV_TOKEN`, captured once: an environment variable does
    /// not rotate, and capturing it means a later refresh cannot silently
    /// switch tokens.
    Env(SecretString),
    /// From `dev-credentials.json`, re-read on every refresh so a mid-run
    /// `westyx dev setup` takes effect without restarting the application.
    File { dir: PathBuf, host: String },
}

/// A session token ready to send, with the expiry the client's refresh clock
/// uses.
pub(crate) struct DevSession {
    pub token: SecretString,
    pub expires_at: Instant,
}

impl std::fmt::Debug for DevSession {
    /// Hand-written: the struct holds a live session token, so a derive would
    /// print it from any `{:?}`, including the one a failing assertion emits.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevSession")
            .field("token", &"<set>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl DevCredential {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            DevCredential::Env(_) => "developer (WESTYX_DEV_TOKEN)",
            DevCredential::File { .. } => "developer (dev-credentials.json)",
        }
    }

    /// Produce the session token to send.
    ///
    /// # Errors
    /// [`NexusError::DeveloperCredentials`] when the credential has expired or
    /// vanished, naming the command that renews it.
    pub(crate) async fn session(&self) -> Result<DevSession, NexusError> {
        match self {
            DevCredential::Env(token) => {
                let trimmed = token.expose_secret().trim();
                if trimmed.is_empty() {
                    return Err(NexusError::DeveloperCredentials(format!(
                        "${DEV_TOKEN_ENV} is empty - unset it, or run `westyx dev setup --service=<name>`"
                    )));
                }
                let expires_at = Instant::now()
                    .checked_add(ENV_TOKEN_ASSUMED_TTL)
                    .ok_or_else(|| {
                        NexusError::DeveloperCredentials(
                            "system clock overflowed while computing session expiry".into(),
                        )
                    })?;
                Ok(DevSession {
                    token: SecretString::new(trimmed.to_owned().into_boxed_str()),
                    expires_at,
                })
            }
            DevCredential::File { dir, host } => {
                let Some(target) = endpoint_key(host) else {
                    return Err(NexusError::DeveloperCredentials(format!(
                        "the configured service identity {host} could not be parsed - \
                         run `westyx dev setup --service=<name>`"
                    )));
                };
                let dir = dir.clone();
                // The read touches the filesystem, so it goes on the blocking
                // pool like every other file-backed token source.
                let entry =
                    crate::wif_source::run_blocking(move || select_entry(&dir, &target)).await??;
                let service_host = host_of(&entry.endpoint).unwrap_or_else(|| host.clone());
                session_from_entry(&entry, &service_host)
            }
        }
    }
}

/// Discover a developer credential for `base_host`.
///
/// The environment variable wins over the file. A matching but expired entry is
/// still returned, because it produces an actionable error at first use, which
/// beats the generic "no provider detected".
///
/// # Errors
/// [`NexusError::WifNotConfigured`] when there is no credential at all - the
/// terminal error of the auto-detect chain, unchanged.
pub(crate) fn discover(base_host: &str) -> Result<DevCredential, NexusError> {
    discover_in(None, base_host)
}

/// [`discover`] with the credentials directory supplied instead of looked up.
///
/// `None` means the ambient directory. A test passes a `tempdir`, so the
/// outcome does not depend on whether the machine running it happens to have
/// run `westyx dev setup`.
pub(crate) fn discover_in(
    dir: Option<PathBuf>,
    base_host: &str,
) -> Result<DevCredential, NexusError> {
    if let Ok(token) = std::env::var(DEV_TOKEN_ENV) {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            tracing::debug!("developer WIF: using ${DEV_TOKEN_ENV}");
            return Ok(DevCredential::Env(SecretString::new(
                trimmed.to_owned().into_boxed_str(),
            )));
        }
    }

    let host = base_host.trim().to_ascii_lowercase();
    let Some(target) = endpoint_key(&host) else {
        return Err(NexusError::WifNotConfigured);
    };
    let Some(dir) = dir.or_else(dev_credentials::credentials_dir) else {
        return Err(NexusError::WifNotConfigured);
    };
    let Some(entries) = dev_credentials::load(&dir)? else {
        return Err(NexusError::WifNotConfigured);
    };
    if !entries.iter().any(|e| matches_endpoint(e, &target)) {
        return Err(NexusError::WifNotConfigured);
    }
    tracing::debug!(host = %host, "developer WIF: matched an entry in dev-credentials.json");
    Ok(DevCredential::File { dir, host })
}

/// Re-read the file and pick the entry for `target`.
fn select_entry(dir: &std::path::Path, target: &EndpointKey) -> Result<DevEntry, NexusError> {
    let entries = dev_credentials::load(dir)?.unwrap_or_default();
    entries
        .into_iter()
        .find(|e| matches_endpoint(e, target))
        .ok_or_else(|| {
            let where_ = match target.port {
                Some(p) => format!("{}:{p}", target.host),
                None => target.host.clone(),
            };
            NexusError::DeveloperCredentials(format!(
                "no entry for {where_} in {} - run `westyx dev setup --service=<name>`",
                dir.join(dev_credentials::FILE_NAME).display()
            ))
        })
}

/// Turn an entry into a session, refusing one that has expired or is about to.
///
/// "About to" matters: the client refreshes 60 s before expiry, so a token
/// inside that window would be re-read on every request and then rejected by
/// the service. Refusing it early gives the developer the actionable message
/// instead of a 401.
fn session_from_entry(entry: &DevEntry, service_host: &str) -> Result<DevSession, NexusError> {
    let renew = || {
        format!(
            "run `westyx dev setup --service={}` to renew",
            entry.service_name
        )
    };
    let Some(epoch) = parse_rfc3339_epoch_secs(&entry.expires_at) else {
        return Err(NexusError::DeveloperCredentials(format!(
            "the entry for {service_host} has an unreadable `expires_at` - {}",
            renew()
        )));
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            NexusError::DeveloperCredentials(
                "system clock is before the Unix epoch; refusing to validate session expiry".into(),
            )
        })?
        .as_secs();
    let now_i64 = i64::try_from(now)
        .map_err(|_| NexusError::DeveloperCredentials("system clock is out of range".into()))?;
    let remaining = epoch.checked_sub(now_i64).unwrap_or(0);
    if remaining <= crate::client::SESSION_REFRESH_WINDOW.as_secs() as i64 {
        tracing::warn!(
            service = %entry.service_name,
            "developer WIF credentials have expired or are about to; not using them"
        );
        return Err(NexusError::DeveloperCredentials(format!(
            "the session token for {service_host} expires at {} - {}",
            entry.expires_at,
            renew()
        )));
    }
    let trimmed = entry.token.expose_secret().trim();
    if trimmed.is_empty() {
        return Err(NexusError::DeveloperCredentials(format!(
            "the entry for {service_host} has an empty `token` - {}",
            renew()
        )));
    }
    let ttl = Duration::from_secs(remaining as u64).min(MAX_DEV_SESSION_TTL);
    let expires_at = Instant::now().checked_add(ttl).ok_or_else(|| {
        NexusError::DeveloperCredentials(
            "system clock overflowed while computing session expiry".into(),
        )
    })?;
    Ok(DevSession {
        token: SecretString::new(trimmed.to_owned().into_boxed_str()),
        expires_at,
    })
}

/// A service's identity for entry selection: its host and a non-default port.
/// The host identifies the service and the port distinguishes two local ones;
/// `Url::port` is already `None` for the scheme's default, so `:443` cannot cause
/// a miss and `:8443` is told apart from `:9443`.
#[derive(PartialEq, Eq)]
struct EndpointKey {
    host: String,
    port: Option<u16>,
}

/// Parse either a full URL (an entry's `endpoint`) or a bare authority (the
/// resolved service identity `host[:port]`, which has no scheme) into a key.
fn endpoint_key(endpoint: &str) -> Option<EndpointKey> {
    let s = endpoint.trim();
    // A placeholder scheme lets `url` parse a bare authority; it has no known
    // default port, so an explicit port survives - while a real URL's own scheme
    // still normalises `:443` away. The resolved identity never carries `:443`.
    let parsed = if s.contains("://") {
        url::Url::parse(s).ok()?
    } else {
        url::Url::parse(&format!("nexus://{s}")).ok()?
    };
    Some(EndpointKey {
        host: parsed.host_str()?.to_ascii_lowercase(),
        port: parsed.port(),
    })
}

/// Match an entry to the SDK's configured endpoint by host and port.
fn matches_endpoint(entry: &DevEntry, target: &EndpointKey) -> bool {
    match endpoint_key(&entry.endpoint) {
        Some(key) => key == *target,
        // Not a URL: fall back to comparing the normalised host only when no
        // non-default port is expected.
        None => {
            target.port.is_none()
                && entry
                    .endpoint
                    .trim()
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(&target.host)
        }
    }
}

fn host_of(endpoint: &str) -> Option<String> {
    url::Url::parse(endpoint.trim())
        .ok()?
        .host_str()
        .map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const TOKEN: &str = "placeholder-header.placeholder-payload.placeholder-signature";

    fn write_credentials(dir: &Path, entries: &[(&str, &str, &str, &str)]) {
        let body: Vec<String> = entries
            .iter()
            .map(|(name, endpoint, token, expires)| {
                format!(
                    r#"{{"service_name":"{name}","endpoint":"{endpoint}","token":"{token}","expires_at":"{expires}"}}"#
                )
            })
            .collect();
        let text = format!(r#"{{"version":1,"credentials":[{}]}}"#, body.join(","));
        let path = dir.join(dev_credentials::FILE_NAME);
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// An RFC 3339 timestamp `offset_secs` from now.
    fn stamp(offset_secs: i64) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        epoch_to_rfc3339(now + offset_secs)
    }

    /// Minimal UTC formatter - the crate carries no date-time dependency.
    fn epoch_to_rfc3339(epoch: i64) -> String {
        let days = epoch.div_euclid(86_400);
        let secs = epoch.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }

    fn civil_from_days(z: i64) -> (i64, i64, i64) {
        let z = z + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        (if m <= 2 { y + 1 } else { y }, m, d)
    }

    #[test]
    fn an_entry_is_selected_by_host() {
        let dir = tempfile::tempdir().unwrap();
        write_credentials(
            dir.path(),
            &[
                ("other-a", "https://a.westyx.dev", TOKEN, &stamp(3600)),
                ("wanted", "https://wanted.westyx.dev/", TOKEN, &stamp(3600)),
                ("other-b", "https://b.westyx.dev", TOKEN, &stamp(3600)),
            ],
        );
        let entry = select_entry(dir.path(), &endpoint_key("wanted.westyx.dev").unwrap())
            .expect("host must match");
        assert_eq!(entry.service_name, "wanted");
    }

    #[test]
    fn a_non_matching_host_selects_nothing() {
        let dir = tempfile::tempdir().unwrap();
        write_credentials(
            dir.path(),
            &[("other", "https://a.westyx.dev", TOKEN, &stamp(3600))],
        );
        let err = select_entry(dir.path(), &endpoint_key("absent.westyx.dev").unwrap())
            .expect_err("no match");
        match err {
            NexusError::DeveloperCredentials(msg) => {
                assert!(msg.contains("absent.westyx.dev"), "{msg}");
                assert!(msg.contains("westyx dev setup"), "{msg}");
                assert!(!msg.contains(TOKEN), "{msg}");
            }
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
    }

    #[test]
    fn an_expired_entry_is_refused_with_the_renew_command() {
        let entry = DevEntry {
            service_name: "my-api".into(),
            endpoint: "https://a.westyx.dev".into(),
            token: SecretString::new(TOKEN.into()),
            expires_at: stamp(-3600),
        };
        let err = session_from_entry(&entry, "a.westyx.dev").expect_err("expired");
        match err {
            NexusError::DeveloperCredentials(msg) => {
                assert!(msg.contains("westyx dev setup --service=my-api"), "{msg}");
                assert!(!msg.contains(TOKEN), "{msg}");
            }
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
    }

    #[test]
    fn an_entry_inside_the_refresh_window_is_refused() {
        let entry = DevEntry {
            service_name: "my-api".into(),
            endpoint: "https://a.westyx.dev".into(),
            token: SecretString::new(TOKEN.into()),
            expires_at: stamp(30),
        };
        let err =
            session_from_entry(&entry, "a.westyx.dev").expect_err("inside the refresh window");
        assert!(
            matches!(err, NexusError::DeveloperCredentials(_)),
            "{err:?}"
        );
    }

    #[test]
    fn a_valid_entry_yields_a_session_with_the_remaining_lifetime() {
        let entry = DevEntry {
            service_name: "my-api".into(),
            endpoint: "https://a.westyx.dev".into(),
            token: SecretString::new(TOKEN.into()),
            expires_at: stamp(3600),
        };
        let session = session_from_entry(&entry, "a.westyx.dev").expect("valid");
        assert_eq!(session.token.expose_secret(), TOKEN);
        let remaining = session.expires_at.saturating_duration_since(Instant::now());
        assert!(
            remaining > Duration::from_secs(3500) && remaining <= Duration::from_secs(3600),
            "{remaining:?}"
        );
    }

    #[test]
    fn an_unreadable_expires_at_is_refused() {
        let entry = DevEntry {
            service_name: "my-api".into(),
            endpoint: "https://a.westyx.dev".into(),
            token: SecretString::new(TOKEN.into()),
            expires_at: "not-a-timestamp".into(),
        };
        let err = session_from_entry(&entry, "a.westyx.dev").expect_err("unreadable");
        match err {
            NexusError::DeveloperCredentials(msg) => {
                assert!(msg.contains("expires_at"), "{msg}");
                assert!(!msg.contains(TOKEN), "{msg}");
            }
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_token_is_refused() {
        let entry = DevEntry {
            service_name: "my-api".into(),
            endpoint: "https://a.westyx.dev".into(),
            token: SecretString::new("   ".into()),
            expires_at: stamp(3600),
        };
        let err = session_from_entry(&entry, "a.westyx.dev").expect_err("empty token");
        match err {
            NexusError::DeveloperCredentials(msg) => assert!(msg.contains("`token`"), "{msg}"),
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_env_credential_needs_no_file() {
        let session = DevCredential::Env(SecretString::new(TOKEN.into()))
            .session()
            .await
            .expect("an env token needs no filesystem access");
        assert_eq!(session.token.expose_secret(), TOKEN);
    }

    #[tokio::test]
    async fn an_empty_env_token_is_refused() {
        let err = DevCredential::Env(SecretString::new("  ".into()))
            .session()
            .await
            .expect_err("an empty env token must be refused");
        match err {
            NexusError::DeveloperCredentials(msg) => {
                assert!(msg.contains(DEV_TOKEN_ENV), "{msg}");
            }
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_file_credential_reads_through_the_blocking_pool() {
        let dir = tempfile::tempdir().unwrap();
        write_credentials(
            dir.path(),
            &[("my-api", "https://a.westyx.dev", TOKEN, &stamp(3600))],
        );
        let credential = DevCredential::File {
            dir: dir.path().to_path_buf(),
            host: "a.westyx.dev".into(),
        };
        let session = credential.session().await.expect("a valid entry");
        assert_eq!(session.token.expose_secret(), TOKEN);
        assert_eq!(credential.label(), "developer (dev-credentials.json)");
    }

    #[tokio::test]
    async fn the_file_is_re_read_on_every_refresh() {
        let dir = tempfile::tempdir().unwrap();
        write_credentials(
            dir.path(),
            &[(
                "my-api",
                "https://a.westyx.dev",
                "first-token",
                &stamp(3600),
            )],
        );
        let credential = DevCredential::File {
            dir: dir.path().to_path_buf(),
            host: "a.westyx.dev".into(),
        };
        assert_eq!(
            credential.session().await.unwrap().token.expose_secret(),
            "first-token"
        );

        write_credentials(
            dir.path(),
            &[(
                "my-api",
                "https://a.westyx.dev",
                "renewed-token",
                &stamp(3600),
            )],
        );
        assert_eq!(
            credential.session().await.unwrap().token.expose_secret(),
            "renewed-token"
        );
    }

    /// The security-relevant guarantee: the `developer` credential is sent as
    /// the bearer and NO token exchange happens. `westyx dev setup` already
    /// performed the exchange; repeating it would need a Keycloak refresh
    /// token, which this SDK never reads.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_developer_credential_sends_the_bearer_and_performs_no_exchange() {
        let mut server = mockito::Server::new_async().await;
        let host = url::Url::parse(&server.url())
            .unwrap()
            .host_str()
            .unwrap()
            .to_string();

        let exchange = server
            .mock("POST", "/v1/auth/token-exchange")
            .expect(0)
            .create_async()
            .await;
        let sync = server
            .mock("GET", "/v1/sync")
            .match_header("Authorization", format!("Bearer {TOKEN}").as_str())
            .with_status(200)
            .with_header("Content-Type", "application/json")
            .with_body(
                r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend",
                    "configs":{"C":{"value":"\"v\"","source":"service"}},
                    "secrets":{},"flags":{}}"#,
            )
            .expect_at_least(1)
            .create_async()
            .await;

        let dir = tempfile::tempdir().unwrap();
        write_credentials(
            dir.path(),
            &[("my-api", &format!("http://{host}"), TOKEN, &stamp(3600))],
        );

        let client = crate::NexusClient::create_with_wif(
            crate::NexusConfig {
                endpoint: server.url(),
                wif: Some(crate::WifConfig {
                    enabled: true,
                    credential: crate::WifProvider::Developer.into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Some(crate::wif::ResolvedWif::Session(DevCredential::File {
                dir: dir.path().to_path_buf(),
                host: host.clone(),
            })),
        )
        .await
        .expect("a valid developer credential must construct a client");

        assert!(
            client.get_config("C").is_some(),
            "the sync must have been applied, so the bearer was accepted"
        );
        client.close();
        exchange.assert_async().await; // zero calls
        sync.assert_async().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_expired_developer_credential_fails_with_the_renew_command() {
        let mut server = mockito::Server::new_async().await;
        let host = url::Url::parse(&server.url())
            .unwrap()
            .host_str()
            .unwrap()
            .to_string();
        let sync = server
            .mock("GET", "/v1/sync")
            .expect(0)
            .create_async()
            .await;

        let dir = tempfile::tempdir().unwrap();
        write_credentials(
            dir.path(),
            &[("my-api", &format!("http://{host}"), TOKEN, &stamp(-60))],
        );

        let err = crate::NexusClient::create_with_wif(
            crate::NexusConfig {
                endpoint: server.url(),
                wif: Some(crate::WifConfig {
                    enabled: true,
                    credential: crate::WifProvider::Developer.into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Some(crate::wif::ResolvedWif::Session(DevCredential::File {
                dir: dir.path().to_path_buf(),
                host,
            })),
        )
        .await
        .map(|_| ())
        .expect_err("an expired credential must fail at construction");

        match err {
            NexusError::DeveloperCredentials(msg) => {
                assert!(msg.contains("westyx dev setup --service=my-api"), "{msg}");
                assert!(!msg.contains(TOKEN), "{msg}");
            }
            other => panic!("expected DeveloperCredentials, got {other:?}"),
        }
        // Failing closed: no request was made without a usable credential.
        sync.assert_async().await;
    }

    /// No `tracing` event may carry the developer session token.
    ///
    /// A thread-local subscriber on the default current-thread runtime, so the
    /// whole flow is captured without installing a global one - this binary
    /// runs many tests.
    #[tokio::test]
    async fn no_tracing_event_carries_a_developer_session_token() {
        use std::io;
        use std::sync::Mutex;

        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<Mutex<Vec<u8>>>);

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

        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();

        let dir = tempfile::tempdir().unwrap();
        write_credentials(
            dir.path(),
            &[("my-api", "https://a.westyx.dev", TOKEN, &stamp(3600))],
        );

        let logs = {
            let _guard = tracing::subscriber::set_default(subscriber);
            // Discovery, the read, and the expired path - every branch that
            // touches the token.
            let credential = discover_in(Some(dir.path().to_path_buf()), "a.westyx.dev")
                .expect("the entry must be discovered");
            let _ = credential.session().await.expect("a valid entry");

            write_credentials(
                dir.path(),
                &[("my-api", "https://a.westyx.dev", TOKEN, &stamp(-60))],
            );
            let _ = credential.session().await.expect_err("now expired");

            String::from_utf8_lossy(&capture.0.lock().unwrap()).to_string()
        };

        assert!(
            !logs.is_empty(),
            "the capturing subscriber recorded nothing, so this test proves nothing"
        );
        assert!(!logs.contains(TOKEN), "the session token leaked:\n{logs}");
    }

    /// A resolved service identity built by the same parser the SDK uses.
    fn key(s: &str) -> EndpointKey {
        endpoint_key(s).expect("a test target must parse")
    }

    #[test]
    fn the_default_port_scheme_and_trailing_slash_do_not_hide_a_match() {
        let entry = DevEntry {
            service_name: "my-api".into(),
            endpoint: "https://A.Westyx.Dev:443/".into(),
            token: SecretString::new(TOKEN.into()),
            expires_at: stamp(3600),
        };
        // `:443` is the scheme default and the resolved identity omits it, so the
        // entry matches; case and the trailing slash do not hide it.
        assert!(matches_endpoint(&entry, &key("a.westyx.dev")));
        assert!(!matches_endpoint(&entry, &key("b.westyx.dev")));
    }

    #[test]
    fn a_non_default_port_distinguishes_two_local_services() {
        // The defect the plan measured: matching on host alone selected an entry
        // issued for :8443 when the client is configured for :9443.
        let entry = DevEntry {
            service_name: "svc-8443".into(),
            endpoint: "https://svc.westyx.dev:8443".into(),
            token: SecretString::new(TOKEN.into()),
            expires_at: stamp(3600),
        };
        assert!(matches_endpoint(&entry, &key("svc.westyx.dev:8443")));
        assert!(!matches_endpoint(&entry, &key("svc.westyx.dev:9443")));
        // A non-default port is not confused with the default either.
        assert!(!matches_endpoint(&entry, &key("svc.westyx.dev")));
    }

    #[test]
    fn a_scheme_less_entry_still_matches_on_host() {
        let entry = DevEntry {
            service_name: "bare".into(),
            endpoint: "a.westyx.dev".into(),
            token: SecretString::new(TOKEN.into()),
            expires_at: stamp(3600),
        };
        assert!(matches_endpoint(&entry, &key("a.westyx.dev")));
        assert!(!matches_endpoint(&entry, &key("b.westyx.dev")));
    }

    /// A client on a developer session, plus the credentials directory, for the refresh tests.
    async fn dev_client(
        server: &mut mockito::ServerGuard,
    ) -> (crate::NexusClient, tempfile::TempDir) {
        let host = url::Url::parse(&server.url())
            .unwrap()
            .host_str()
            .unwrap()
            .to_string();
        server
            .mock("GET", "/v1/sync")
            .with_status(200)
            .with_header("Content-Type", "application/json")
            .with_body(
                r#"{"synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend"}"#,
            )
            .create_async()
            .await;
        let dir = tempfile::tempdir().unwrap();
        write_credentials(
            dir.path(),
            &[("my-api", &format!("http://{host}"), TOKEN, &stamp(3600))],
        );
        let client = crate::NexusClient::create_with_wif(
            crate::NexusConfig {
                endpoint: server.url(),
                wif: Some(crate::WifConfig {
                    enabled: true,
                    credential: crate::WifProvider::Developer.into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Some(crate::wif::ResolvedWif::Session(DevCredential::File {
                dir: dir.path().to_path_buf(),
                host,
            })),
        )
        .await
        .unwrap();
        (client, dir)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refresh_that_fails_while_the_session_is_valid_keeps_the_session() {
        let mut server = mockito::Server::new_async().await;
        let (client, dir) = dev_client(&mut server).await;
        std::fs::remove_file(dir.path().join(dev_credentials::FILE_NAME)).unwrap();
        // Inside the refresh window, not yet expired.
        client.set_session_for_test(
            "still-valid-token",
            Instant::now() + Duration::from_secs(30),
        );
        let still_valid = server
            .mock("GET", "/v1/sync")
            .match_header("Authorization", "Bearer still-valid-token")
            .with_status(304)
            .expect(1)
            .create_async()
            .await;

        client
            .sync()
            .await
            .expect("the valid session carries the request");
        still_valid.assert_async().await;
        client.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn once_the_session_has_expired_the_renew_command_reaches_the_caller() {
        let mut server = mockito::Server::new_async().await;
        let (client, dir) = dev_client(&mut server).await;
        std::fs::remove_file(dir.path().join(dev_credentials::FILE_NAME)).unwrap();
        client.set_session_for_test("expired-token", Instant::now());

        let err = client
            .sync()
            .await
            .expect_err("no valid session, no API key");
        assert!(
            matches!(err, NexusError::DeveloperCredentials(_)),
            "{err:?}"
        );
        client.close();
    }
}
