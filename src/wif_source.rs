//! The consumer-supplied WIF credential source, and the guards the SDK runs it
//! behind.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::errors::NexusError;

/// The future returned by [`WifCredentialSource`] methods.
///
/// `async fn` in a trait is stable but not dyn-compatible, so the methods are
/// desugared by hand. The future is `'static`: clone what it needs out of
/// `&self` before returning it.
pub type WifFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// A consumer-supplied workload credential.
///
/// Implement it when the credential comes from somewhere the SDK does not know
/// about - a sidecar, a secret manager, a test double. The SDK calls it on
/// every session refresh and runs it on its own task, so a panic inside it is
/// reported through `tracing` and becomes a failed refresh rather than taking
/// a background task down.
///
/// Register it with
/// [`WifCredential::Source`](crate::WifCredential::Source); a provider and a
/// custom source cannot both be configured.
pub trait WifCredentialSource: Send + Sync + 'static {
    /// Produce a raw OIDC token.
    ///
    /// # Errors
    /// Any failure to obtain the token. An empty token is rejected by the SDK.
    fn token(&self) -> WifFuture<Result<String, NexusError>>;

    /// The complete JSON body posted to `POST /v1/auth/token-exchange`.
    ///
    /// The default wraps [`WifCredentialSource::token`] in
    /// `{"oidc_token": "..."}`. Override it for a credential that is not an
    /// OIDC token - a signed request, a platform attestation - in which case
    /// `token` is never called and may simply return an error.
    ///
    /// # Errors
    /// Any failure to produce the body.
    fn exchange_payload(&self) -> WifFuture<Result<Value, NexusError>> {
        let token = self.token();
        Box::pin(async move {
            let token = token.await?;
            if token.trim().is_empty() {
                return Err(NexusError::WifNotConfigured);
            }
            Ok(json!({ "oidc_token": token }))
        })
    }

    /// Name used in diagnostics. Never sent to the service.
    fn provider_label(&self) -> &str {
        "custom"
    }
}

/// Adapt a synchronous closure into a [`WifCredentialSource`].
///
/// The closure runs on tokio's blocking pool, so a source that reads a file or
/// calls a network service cannot stall a runtime worker.
///
/// ```no_run
/// use westyx_nexus::{WifConfig, WifCredential, blocking_token_source};
///
/// let wif = WifConfig {
///     enabled: true,
///     credential: WifCredential::Source(blocking_token_source(|| {
///         Ok(std::fs::read_to_string("/var/run/my-token")?.trim().to_string())
///     })),
///     ..Default::default()
/// };
/// ```
#[must_use]
pub fn blocking_token_source<F>(f: F) -> Arc<dyn WifCredentialSource>
where
    F: Fn() -> Result<String, NexusError> + Send + Sync + 'static,
{
    Arc::new(BlockingTokenSource(Arc::new(f)))
}

struct BlockingTokenSource<F>(Arc<F>);

impl<F> WifCredentialSource for BlockingTokenSource<F>
where
    F: Fn() -> Result<String, NexusError> + Send + Sync + 'static,
{
    fn token(&self) -> WifFuture<Result<String, NexusError>> {
        let f = Arc::clone(&self.0);
        Box::pin(async move { run_blocking(move || f()).await? })
    }
}

/// Run a filesystem- or consumer-facing closure on the blocking pool, turning a
/// panic into an error rather than letting it take a task down.
pub(crate) async fn run_blocking<T, F>(f: F) -> Result<T, NexusError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(value) => Ok(value),
        Err(join_err) if join_err.is_panic() => {
            tracing::error!(
                "the configured WIF credential source panicked; treating it as a failed refresh"
            );
            Err(NexusError::WifTokenExchangeFailed(
                "the configured credential source panicked".into(),
            ))
        }
        Err(join_err) => Err(NexusError::WifTokenExchangeFailed(format!(
            "credential source task failed: {join_err}"
        ))),
    }
}

/// Invoke and drive a consumer-supplied credential source on its own task, so
/// both synchronous panics inside `exchange_payload()`/`token()` and async
/// panics during polling become a failed refresh rather than an aborted task.
pub(crate) async fn run_guarded(
    source: &Arc<dyn WifCredentialSource>,
) -> Result<Value, NexusError> {
    let source = Arc::clone(source);
    match tokio::spawn(async move { source.exchange_payload().await }).await {
        Ok(result) => result,
        Err(join_err) if join_err.is_panic() => {
            tracing::error!(
                "the configured WIF credential source panicked; treating it as a failed refresh"
            );
            Err(NexusError::WifTokenExchangeFailed(
                "the configured credential source panicked".into(),
            ))
        }
        Err(join_err) => Err(NexusError::WifTokenExchangeFailed(format!(
            "credential source task failed: {join_err}"
        ))),
    }
}
