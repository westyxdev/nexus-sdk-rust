# westyx-nexus

Official Rust SDK for [Westyx Nexus](https://westyx.dev) - centralised secrets, configuration and
feature flags for backend services. **Async-first** on `tokio` + `reqwest` (TLS via `rustls`, no
OpenSSL); cache reads stay synchronous, since they touch in-memory state only. The `blocking`
feature gives the same surface to applications with no runtime of their own, and the
[`westyx-nexus-openfeature`](https://crates.io/crates/westyx-nexus-openfeature) crate is an
OpenFeature provider over it.

**Documentation: [docs.westyx.dev/sdks/rust](https://docs.westyx.dev/sdks/rust)** - start with
[Installation](https://docs.westyx.dev/sdks/rust/installation). The
[wiki](https://github.com/westyxdev/nexus-sdk-rust/wiki) carries the same pages.

## Package

`westyx-nexus` on [crates.io](https://crates.io/crates/westyx-nexus). Minimum supported Rust
version **1.91.1**, tested in CI next to stable. The crate is on the beta track, so its public surface
may still change between releases; pin an exact version if that matters to you. Latest release:
**v0.18.0-beta.2** - see the [version history](https://docs.westyx.dev/sdks/rust/version-history).

## Install

```toml
[dependencies]
westyx-nexus = "0.18.0-beta.2"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

Optional features: `blocking` (the synchronous surface) and `aws-iam` (the `aws_iam` WIF provider for
non-EKS AWS compute).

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
