//! Rust SDK for [Westyx Nexus](https://westyx.dev) - centralised
//! secrets, configuration and feature flags for backend services.
//!
//! The client is **async** and built on `tokio` + `reqwest`. Cache reads stay
//! synchronous: they touch in-memory state only, so making them `async` would
//! add `.await` noise without adding a suspension point.
//!
//! ```no_run
//! use westyx_nexus::{NexusClient, NexusConfig};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let client = NexusClient::create(NexusConfig {
//!     api_key: std::env::var("NEXUS_API_KEY")?,
//!     // `endpoint` left empty: read from WESTYX_SERVICE_ENDPOINT
//!     ..Default::default()
//! })
//! .await?;
//!
//! client.run_stream(); // SSE live updates
//!
//! let db_password = client.get_secret("DB_PASSWORD")?; // synchronous cache read
//! let enabled = client.get_flag("new-checkout", false);
//! # let _ = (db_password, enabled);
//! # Ok(())
//! # }
//! ```
//!
//! With no async runtime of your own, enable the `blocking` feature and use
//! [`blocking::NexusClient`], which owns a small runtime and exposes the same
//! surface synchronously.
//!
//! # Local development
//!
//! With no API key and no cloud workload identity, the SDK picks up the Nexus
//! session token `westyx dev setup` issued on this machine. It is probed after
//! every cloud provider, so a real workload credential always wins, and it
//! performs no token exchange - the CLI already did that.
//!
//! With [`NexusConfig::endpoint`] left empty, the endpoint is read from
//! [`SERVICE_ENDPOINT_ENV`] (`WESTYX_SERVICE_ENDPOINT`) when the client is
//! created; `westyx dev run` sets it for the script's service. A value in the
//! field always wins, and an error about the variable's value names the variable.
//!
//! # Diagnostics
//!
//! The SDK emits `tracing` spans and events. `tracing` is a no-op until the
//! application installs a subscriber, so nothing starts logging unexpectedly.
//! No span field or event ever carries a secret value, an API key, a session
//! token or a workload OIDC token. The `Nexus client ready` event names the
//! configs, secrets and flags the first sync delivered; with no subscriber
//! installed, [`LOG_STARTUP_ENV`] set to `1` writes that summary to stderr.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod client;
mod config;
mod dev_credentials;
mod errors;
mod file_secrets;
mod http;
mod stream;
mod sync_types;
mod timeutil;
mod wif;
#[cfg(feature = "aws-iam")]
mod wif_aws_iam;
mod wif_azure_entra;
mod wif_developer;
mod wif_source;

#[cfg(feature = "blocking")]
#[cfg_attr(docsrs, doc(cfg(feature = "blocking")))]
pub mod blocking;

pub use client::{LOG_STARTUP_ENV, NexusClient};
pub use config::{
    CA_CERT_ENV, CLOSED_NETWORK_ENV, DEFAULT_PROXY_PORT, NexusConfig, PROXY_PORT_ENV,
    PROXY_URL_ENV, SERVICE_ENDPOINT_ENV, WifConfig, WifCredential, WifProvider,
};
pub use errors::NexusError;
pub use stream::StreamHandle;
pub use sync_types::SyncError;
pub use wif_source::{WifCredentialSource, WifFuture, blocking_token_source};

// Re-exported so a consumer can name the secret type and read it with
// `expose_secret()` without depending on `secrecy` directly. This puts
// secrecy's major version into the public contract, which is deliberate.
pub use secrecy::{ExposeSecret, SecretString};

#[cfg(test)]
mod send_sync_tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn public_types_are_send_and_sync() {
        assert_send_sync::<NexusClient>();
        assert_send_sync::<NexusConfig>();
        assert_send_sync::<WifConfig>();
        assert_send_sync::<WifCredential>();
        assert_send_sync::<WifProvider>();
        assert_send_sync::<NexusError>();
        assert_send_sync::<StreamHandle>();
        assert_send_sync::<SyncError>();
        #[cfg(feature = "blocking")]
        assert_send_sync::<blocking::NexusClient>();
    }
}
