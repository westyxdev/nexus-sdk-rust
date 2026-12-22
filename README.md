# westyx-nexus

Official Rust SDK for [Westyx Nexus](https://westyx.dev) - centralised secrets, configuration and
feature flags for backend services. **Async-first** on `tokio` + `reqwest` (TLS via `rustls`, no
OpenSSL); cache reads stay synchronous, since they touch in-memory state only. The `blocking`
feature gives the same surface to applications with no runtime of their own, and the
[`westyx-nexus-openfeature`](https://crates.io/crates/westyx-nexus-openfeature) crate is an
OpenFeature provider over it.

**Documentation: [docs.westyx.dev/sdks/rust](https://docs.westyx.dev/sdks/rust)** - start with
[Installation](https://docs.westyx.dev/sdks/rust/installation).

## Package

`westyx-nexus` on [crates.io](https://crates.io/crates/westyx-nexus). Minimum supported Rust
version **1.91.1**, tested in CI next to stable. The crate is on the beta track, so its public surface
may still change between releases; pin an exact version if that matters to you. Latest release:
**v0.19.0-beta.2** - see the [version history](https://docs.westyx.dev/sdks/rust/version-history).

## Install

```toml
[dependencies]
westyx-nexus = "0.19.0-beta.2"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

Optional features: `blocking` (the synchronous surface) and `aws-iam` (the `aws_iam` WIF provider for
non-EKS AWS compute).

## Closed-network proxy and custom Root CA

For Self-Hosted Nexus reachable only through a `wxnet` loopback or sidecar HTTP/1.1 `CONNECT` proxy
(or behind a private Root CA), configure the SDK via `NexusConfig` or environment variables
(`explicit config > env var`):

| Env var | `NexusConfig` field | Default | Notes |
|---|---|---|---|
| `WESTYX_CLOSED_NETWORK` | `closed_network: Option<bool>` | unset (`false`) | Routes Nexus API, SSE, and token-exchange clients via `http://127.0.0.1:<proxy_port>` when no `proxy_url` resolves. `Some(false)` disables the proxy even if env vars are set. |
| `WESTYX_PROXY_PORT` | `proxy_port: Option<u16>` | `24790` | Loopback proxy port in `1..=65535`; validated even when proxy mode is disabled. |
| `WESTYX_PROXY_URL` | `proxy_url: Option<String>` | unset | Full `http://` proxy override (no userinfo, query, fragment, or non-root path). Combining an explicit `proxy_url` with `closed_network: Some(false)` fails closed. |
| `WESTYX_CA_CERT` | `ca_cert_file: Option<PathBuf>` | unset | PEM bundle augmenting the default `rustls` root store. Usable with or without a proxy. |

Proxy mode requires an `https://` Nexus endpoint (even for loopback). Neither proxy nor custom Root
CA ever applies to cloud WIF metadata/IMDS or Azure Entra token-exchange clients.

## Quick start

```rust,no_run
use westyx_nexus::{ExposeSecret, NexusClient, NexusConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = NexusClient::create(NexusConfig {
        api_key: std::env::var("NEXUS_API_KEY")?,
        endpoint: "https://blue-ocean-a5rx7.westyx.dev".into(),
        ..Default::default()
    })
    .await?;

    client.run_stream(); // SSE live updates on a background task

    let db_url = client.get_config("database.url");
    let password = client.get_secret("DB_PASSWORD")?;
    let enabled = client.get_flag("new-checkout", false);
    let _ = (db_url, password.expose_secret(), enabled);
    Ok(())
}
```

## Development

```bash
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

## Publishing

A pushed semver tag publishes both crates to crates.io, taking the version from the tag.
Committing to `main` releases nothing.

## License

MIT
