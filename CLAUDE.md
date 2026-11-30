# Nexus Rust SDK

This is one of the Westyx Nexus SDKs - eight backend SDKs (Go, .NET, Node.js, Python, Spring Boot, Kotlin, PHP, Rust) and three browser SDKs (Angular, React, Vue) sharing one wire contract against the Nexus API. Two invariants apply everywhere: `is_public` was removed from the sync contract (2026-05-25) - a public (`wxp_`) key receives all configs and flags with no per-item visibility filter, and a secret operation is refused by key type/service kind instead; and every release is **tag-driven** - a pushed `vX.Y.Z` git tag on a commit reachable from `origin/main` triggers the publish pipeline, a `main` commit alone releases nothing. This file covers only this repository's own identity, build, test and release commands.

## Identity
- Workspace with two published crates:
  - `westyx-nexus` (crates.io) - the client. Async-first on `tokio` + `reqwest` (rustls, so no OpenSSL system dependency); cache reads are synchronous. Optional features: `blocking` (a synchronous facade over the async core) and `aws-iam` (the AWS IAM Caller Identity WIF provider).
  - `westyx-nexus-openfeature` (crates.io, `openfeature/`) - the OpenFeature provider; wraps an existing client, opens no second connection.
- Edition 2024, minimum supported Rust version **1.91.1** (measured, and enforced by the `msrv` CI job).
- Pre-1.0. A version number is not kept here: `Cargo.toml` is the fact, and a number in an instructions file is one nothing verifies.
- `.cargo/config.toml` sets `resolver.incompatible-rust-versions = "fallback"`, so dependencies resolve against the declared `rust-version` rather than whatever toolchain is installed. Without it, `--features aws-iam` selects AWS crates that require a far newer compiler than the SDK advertises.

## Build / test
- Build: `cargo build --workspace`
- Test: `cargo test --workspace` - also `--features blocking`, `--features aws-iam`, `--all-features`
- Lint: `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `cargo fmt --all --check`
- Advisories: `cargo audit`
- Minimum-version check: build and test with the 1.91.1 toolchain

## Release
Tag-driven. Push a semver tag `vX.Y.Z` on a commit reachable from `origin/main`; CI rewrites both manifest versions from the tag, publishes the core crate, waits for it to appear on crates.io, then publishes the provider. Committing to `main` does not release. No tag = no release - and wait for the `main` pipeline to pass before tagging.

**`CARGO_REGISTRY_TOKEN` needs the `publish-new` scope, not only `publish-update`.** Publishing a crate name for the first time is a different crates.io permission from publishing a new version of an existing crate; without it the job fails with `403 ... this token does not have the required permissions`. If the token is crate-scoped, the pattern must cover both names - `westyx-nexus` and `westyx-nexus-*`. This bit the `westyx-nexus-openfeature` release: the core published and the provider did not.

Each publish step checks the registry first and skips a version already there, so re-running the job after a partial release finishes it rather than failing on "crate version already exists".

## Docs to update on release
- This repo's own README, plus `openfeature/README.md`
- This SDK's wiki - a separate git repository (`rust.wiki`)
- This SDK's page in the `public-documentation` repository's `sdks/rust` directory, sibling to this repo
