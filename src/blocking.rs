//! Synchronous facade over the async client, for applications with no runtime
//! of their own.
//!
//! Enable the `blocking` feature to get it. The facade owns a small
//! multi-threaded runtime on dedicated threads and hands work to it, so a
//! blocking call also works from inside another runtime, where a bare
//! `Runtime::block_on` would panic. (Blocking a runtime worker is still a bad
//! idea - if you have a runtime, use the async client.)

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use secrecy::{ExposeSecret as _, SecretString};
use serde_json::Value;

use crate::errors::NexusError;
use crate::{NexusConfig, StreamHandle};

/// Synchronous Nexus client. `Clone` is cheap and every clone shares one
/// cache, one connection pool and one runtime.
#[derive(Clone)]
pub struct NexusClient {
    // Declared first so it drops first: the async client's cleanup (removing
    // materialised file secrets) must run before the runtime goes away.
    inner: crate::NexusClient,
    runtime: Arc<Runtime>,
}

impl std::fmt::Debug for NexusClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("blocking::NexusClient")
            .field("inner", &self.inner)
            .finish()
    }
}

/// A runtime that shuts down without blocking, whatever context it is dropped
/// in.
struct Runtime(Option<tokio::runtime::Runtime>);

impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

impl Runtime {
    fn handle(&self) -> &tokio::runtime::Handle {
        self.0
            .as_ref()
            .expect("runtime is present until drop")
            .handle()
    }
}

fn build_runtime() -> Result<Runtime, NexusError> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("westyx-nexus")
        .enable_all()
        .build()
        .map(|rt| Runtime(Some(rt)))
        .map_err(NexusError::Io)
}

/// Run a future to completion on the SDK's own runtime and block until it
/// finishes. Returns an error rather than panicking if the task is cancelled or
/// panics.
fn run_on<F, T>(runtime: &Runtime, future: F) -> Result<T, NexusError>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    runtime.handle().spawn(async move {
        let _ = tx.send(future.await);
    });
    rx.recv().map_err(|_| {
        NexusError::SyncFailed("the Nexus runtime dropped a task before it completed".into())
    })
}

impl NexusClient {
    /// Create a client and perform the initial sync, blocking until it
    /// completes.
    pub fn create(config: NexusConfig) -> Result<Self, NexusError> {
        let runtime = Arc::new(build_runtime()?);
        let guard: Arc<dyn std::any::Any + Send + Sync> = runtime.clone();
        let inner = run_on(
            &runtime,
            crate::NexusClient::create_with_runtime_guard(config, guard),
        )??;
        Ok(NexusClient { inner, runtime })
    }

    /// The async client underneath, if you later need it.
    ///
    /// Clones of the returned async client keep the underlying blocking runtime
    /// alive until the last clone is dropped.
    #[must_use]
    pub fn as_async(&self) -> &crate::NexusClient {
        &self.inner
    }

    fn run<F, T>(&self, future: F) -> Result<T, NexusError>
    where
        F: Future<Output = Result<T, NexusError>> + Send + 'static,
        T: Send + 'static,
    {
        run_on(&self.runtime, future)?
    }

    /// See [`crate::NexusClient::get_config`].
    pub fn get_config(&self, key: &str) -> Option<Value> {
        self.inner.get_config(key)
    }

    /// See [`crate::NexusClient::get_all_configs`].
    pub fn get_all_configs(&self) -> HashMap<String, Value> {
        self.inner.get_all_configs()
    }

    /// See [`crate::NexusClient::get_secret`].
    pub fn get_secret(&self, key: &str) -> Result<SecretString, NexusError> {
        self.inner.get_secret(key)
    }

    /// See [`crate::NexusClient::get_secret_file_path`].
    pub fn get_secret_file_path(&self, key: &str) -> Result<PathBuf, NexusError> {
        self.inner.get_secret_file_path(key)
    }

    /// See [`crate::NexusClient::get_flag`].
    pub fn get_flag(&self, key: &str, default_value: bool) -> bool {
        self.inner.get_flag(key, default_value)
    }

    /// See [`crate::NexusClient::find_flag`].
    pub fn find_flag(&self, key: &str) -> Option<bool> {
        self.inner.find_flag(key)
    }

    /// See [`crate::NexusClient::get_all_flags`].
    pub fn get_all_flags(&self) -> HashMap<String, bool> {
        self.inner.get_all_flags()
    }

    /// See [`crate::NexusClient::kind`].
    pub fn kind(&self) -> String {
        self.inner.kind()
    }

    /// See [`crate::NexusClient::key_type`].
    pub fn key_type(&self) -> &str {
        self.inner.key_type()
    }

    /// See [`crate::NexusClient::billing_overdue`].
    pub fn billing_overdue(&self) -> bool {
        self.inner.billing_overdue()
    }

    /// See [`crate::NexusClient::synced_at`].
    pub fn synced_at(&self) -> Option<Instant> {
        self.inner.synced_at()
    }

    /// See [`crate::NexusClient::sync_errors`].
    pub fn sync_errors(&self) -> Vec<crate::SyncError> {
        self.inner.sync_errors()
    }

    /// See [`crate::NexusClient::run_stream`].
    pub fn run_stream(&self) -> StreamHandle {
        self.inner.run_stream()
    }

    /// See [`crate::NexusClient::is_stream_connected`].
    #[must_use]
    pub fn is_stream_connected(&self) -> bool {
        self.inner.is_stream_connected()
    }

    /// See [`crate::NexusClient::sync`].
    pub fn sync(&self) -> Result<(), NexusError> {
        let client = self.inner.clone();
        self.run(async move { client.sync().await })
    }

    /// See [`crate::NexusClient::set_secret`].
    pub fn set_secret(&self, key: &str, value: &str) -> Result<(), NexusError> {
        let client = self.inner.clone();
        let key = key.to_string();
        let value = SecretString::new(value.to_owned().into_boxed_str());
        self.run(async move { client.set_secret(&key, value.expose_secret()).await })
    }

    /// See [`crate::NexusClient::delete_secret`].
    pub fn delete_secret(&self, key: &str) -> Result<(), NexusError> {
        let client = self.inner.clone();
        let key = key.to_string();
        self.run(async move { client.delete_secret(&key).await })
    }

    /// See [`crate::NexusClient::delete_secret_version`].
    pub fn delete_secret_version(&self, key: &str, version: u32) -> Result<(), NexusError> {
        let client = self.inner.clone();
        let key = key.to_string();
        self.run(async move { client.delete_secret_version(&key, version).await })
    }

    /// See [`crate::NexusClient::evaluate_ab`].
    pub fn evaluate_ab(
        &self,
        keys: &[&str],
        user_id: &str,
        attributes: &HashMap<String, String>,
    ) -> Result<HashMap<String, bool>, NexusError> {
        let client = self.inner.clone();
        let keys: Vec<String> = keys.iter().map(|k| (*k).to_string()).collect();
        let user_id = user_id.to_string();
        let attributes = attributes.clone();
        self.run(async move {
            let borrowed: Vec<&str> = keys.iter().map(String::as_str).collect();
            client.evaluate_ab(&borrowed, &user_id, &attributes).await
        })
    }

    /// See [`crate::NexusClient::close`].
    pub fn close(&self) {
        self.inner.close();
    }
}
