# Changelog

## [Unreleased]

### Added

- **Closed-network HTTP/1.1 `CONNECT` proxy and custom Root CA support (`wxnet`):** added
  `closed_network`, `proxy_port`, `proxy_url`, and `ca_cert_file` to `NexusConfig` (with env
  constants `CLOSED_NETWORK_ENV` / `WESTYX_CLOSED_NETWORK`, `PROXY_PORT_ENV` / `WESTYX_PROXY_PORT`,
  `PROXY_URL_ENV` / `WESTYX_PROXY_URL`, `CA_CERT_ENV` / `WESTYX_CA_CERT`, and
  `DEFAULT_PROXY_PORT = 24790`).
  - Follows ADR 0010 per-field precedence (`explicit config > env var`); `closed_network: Some(false)`
    disables the proxy even when env vars are set, while combining `Some(false)` with an explicit
    `proxy_url` fails closed.
  - Enforces `http://`-only proxy URLs with no userinfo (redacted in `Debug` and error messages),
    query, fragment, or non-root path, validates `proxy_port` (`1..=65535`) even when disabled, and
    requires an `https://` Nexus endpoint when proxy mode is active.
  - Calls `.no_proxy()` before `.proxy(...)` on Nexus API and SSE clients so explicit config
    deterministically overrides ambient `HTTPS_PROXY`/`NO_PROXY`; merges custom Root CA bundles
    via `Certificate::from_pem_bundle` and `tls_certs_merge` after a bounded regular-file read
    (failing fast on missing, non-regular, oversized, empty, comment-only, or malformed files).
  - Leaves WIF metadata/IMDS (`build_metadata_client`) and Azure Entra token-exchange
    (`build_entra_token_client`) clients completely isolated from Nexus proxy and custom CA settings.

### Changed

- **Version bump to `0.20.0-beta.1` (unreleased):** adding public fields to `NexusConfig`
  (without `#[non_exhaustive]`) requires a `0.x` minor bump for semver compatibility. Construct
  `NexusConfig` with `..Default::default()` to remain insulated from future options.
- **Note for `westyx dev run`:** `westyx dev run` sets `WESTYX_CLOSED_NETWORK=true` (plus an
  ephemeral `WESTYX_PROXY_PORT`), which requires an `https://` `WESTYX_SERVICE_ENDPOINT`.

## [0.19.0-beta.2] - 2026-12-06

Released in lockstep with `westyx-nexus-openfeature v0.19.0-beta.2`.

### Fixed

- **WIF `auto` detection order:** check `$AWS_WEB_IDENTITY_TOKEN_FILE` and
  `$AZURE_FEDERATED_TOKEN_FILE` before `/var/run/secrets/kubernetes.io/serviceaccount/token`, so
  EKS IRSA and AKS Workload Identity pods using `WifProvider::Auto` select `Aws` or `Azure`
  (including Entra ID `client_assertion` exchange when `audience` is `api://<client-id>`) instead
  of the mounted Kubernetes ServiceAccount token.

### Changed

- **Upgrade note (`WifProvider::Auto` on EKS IRSA / AKS pods):** pods that mount both the default
  Kubernetes ServiceAccount token and `$AWS_WEB_IDENTITY_TOKEN_FILE` or
  `$AZURE_FEDERATED_TOKEN_FILE` now send the cloud-projected token (or Entra ID access token when
  `audience` is `api://...`) instead of the ServiceAccount token. Deployments relying on a
  `kubernetes` trust policy matched to the ServiceAccount token should either update the trust
  policy or set `WifProvider::Kubernetes` explicitly.

## [0.19.0-beta.1] - 2026-12-05

Released in lockstep with `westyx-nexus-openfeature v0.19.0-beta.1`.

### Changed

- **Azure AKS Workload Identity Entra ID `client_assertion` exchange:** when `$AZURE_FEDERATED_TOKEN_FILE` is set and `wif.audience` uses an Entra ID Application ID URI (`api://<client-id>`), `WifProvider::Azure` (and `WifProvider::Auto` when `$AZURE_FEDERATED_TOKEN_FILE` is selected, i.e. when no Kubernetes or AWS token file takes precedence; use `WifProvider::Azure` explicitly on AKS pods with a mounted Kubernetes service-account token) now exchanges the projected Kubernetes JWT at `${AZURE_AUTHORITY_HOST}/${AZURE_TENANT_ID}/oauth2/v2.0/token` for an Entra ID access token scoped to `<audience>/.default`. Requires `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, and HTTPS-only `AZURE_AUTHORITY_HOST`, refuses HTTP redirects, bounds responses to 64 KiB, and redacts sensitive assertion and error body content. Non-`api://` audiences preserve the backward-compatible direct projected token file exchange.
- **Stricter Azure `api://` audience validation:** both the AKS Entra ID and Azure IMDS paths now reject `api:///`, query strings (`?`), fragments (`#`), and non-ASCII or control characters in `wif.audience`.

## [0.18.0-beta.3] - 2026-11-30

### Changed

- Updated package repository metadata to `https://github.com/westyxdev/nexus-sdk-rust`.

## [0.18.0-beta.2] - 2026-11-27

- **Internal cleanup:** decomposed complex sync, auth-retry, SSE stream, and WIF token-source helpers to satisfy SonarQube Rust cognitive complexity rules (`rust:S3776`) with zero behavioral changes.

## [0.18.0-beta.1] - 2026-11-27

Released in lockstep with `westyx-nexus-openfeature v0.18.0-beta.1` (Security Audit 2611).

- **Security hardening:** hardened file-secret materialisation with `O_CREAT | O_EXCL | O_NOFOLLOW` via `libc` across Unix architectures, `O_NONBLOCK` FIFO rejection on projected WIF and dev credential files, bounded `TargetingMemo` eviction and detached-task coalescing, and non-blocking file I/O on Tokio's blocking pool.
- **Protocol & resilience:** added `X-Nexus-SDK` header on every HTTP/SSE request, preserved 64-bit integer precision (`9007199254740993`) across sync and OpenFeature paths, isolated SSE stream HTTP pool with idle timeout and terminal-status backoff, narrowed AB add-on 403 suppression, and enforced strict `NexusConfig` validation.
- **Dependencies:** bumped `url` to `2.5.9` (`RUSTSEC-2026-0592`) and cleared `deny.toml` advisory ignores.

## [0.17.0-beta.2] - 2026-11-19

- **OpenFeature `423 service_locked` hold:** uses a timed suppression window (default 5 minutes) matching `environment_disabled`, so `evaluate_ab` recovers automatically once the lockdown is lifted.
- **Secret file background refresh:** `get_secret_file_path()` now triggers `ensure_fresh()` consistently with the other read methods.

## [0.17.0-beta.1] - 2026-11-19

- **HTTP 423 `service_locked`:** adds `NexusError::ServiceLocked`; stops the SSE stream immediately and halts background sync retries until an explicit sync succeeds.
- **OpenFeature provider:** suppresses repeated `evaluate_ab` requests while the service is locked down, serving the cached snapshot as `STALE`.
- **Error propagation:** `send_authed` records `EnvironmentDisabled` and `ServiceLocked` across every endpoint.

## [v0.16.0-beta.1] - 2026-11-12

Released in lockstep with `westyx-nexus-openfeature v0.16.0-beta.1`. It breaks matches on
`NexusError::Forbidden`, `NexusError::SessionExpired` and status-carrying `SyncFailed` - see
**Migrating** below.

### Added
- `NexusError::EnvironmentDisabled { operation }`: the API's `403 {"error":"environment_disabled"}`
  on every request, the stream and the token exchange. The cached snapshot keeps serving; the
  background refresh and the stream wait five minutes between attempts, one warning is logged, and
  the first successful sync clears it. The OpenFeature provider serves the snapshot as `STALE` and
  stops calling evaluate-ab for its `addon_suppression` window.
- `NexusError::Api { operation, status, code }` for any status no other variant describes, and
  `NexusError::status()` / `NexusError::code()` on every error. No message carries a response body;
  a code that is not a plain identifier is not echoed.
- `NexusClient::sync_errors()` and `SyncError`: what the last sync reported it did not deliver, each
  new omission logged once as a `tracing` warning; `NexusConfig::log_sync_errors: Some(false)` keeps
  the list without the warnings.
- The startup summary: the `Nexus client ready` event carries `configs`, `secrets` and `flags` -
  the names the first sync delivered, never a value. With no `tracing` subscriber installed,
  `WESTYX_NEXUS_LOG_STARTUP=1` (`LOG_STARTUP_ENV`) writes it to stderr as one line.

### Changed
- `NexusError::Forbidden` carries `code: Option<String>`.
- `NexusError::SessionExpired` carries the refresh error as `source`; it is returned when the session
  has expired, a refresh failed and no API key is configured. A developer credential problem, a
  switched-off environment and an undetectable provider are returned as themselves.
- A WIF refresh that fails while the session is still valid keeps the session and logs a warning
  instead of failing the request.
- A stream connection that stayed up for 30 seconds restarts the error count, the backoff and the
  cooldown step however it ended; one that ends sooner counts as an error.
- Secret key names appear in `tracing` output (the startup summary, the omission warnings); secret
  values never do.
- `tracing` floor raised to `0.1.37`, the version the `-Z minimal-versions` build resolves to. CI
  runs on `rust:1.99.1`; the MSRV and floor legs on 1.91.1.
- Dependencies refreshed to clear the open advisories: `rustls` 0.23.46, `rustls-webpki`, `tokio`,
  `quinn-proto`, `webpki-roots`, and the AWS crates (`aws-smithy-json` 0.62.7). `pin-utils`
  (unmaintained, no successor, `aws-iam` only) is an accepted `cargo deny` exception.

### Migrating to v0.16.0-beta.1
- **Minimum supported Rust version 1.91.1** (was 1.88): the oldest toolchain that resolves a
  dependency set with no open advisory - the `aws-smithy-json` fix for CVE-2026-18140 (`aws-iam`)
  needs it. A project pinned below 1.91.1 stays on `0.15.0-beta.1`.
- `NexusError::Forbidden` becomes `NexusError::Forbidden { .. }` in a pattern.
- `NexusError::SessionExpired` becomes `NexusError::SessionExpired { .. }`; the cause is
  `std::error::Error::source`.
- Code that read the status out of `SyncFailed("...: unexpected status N")` matches
  `NexusError::Api { status, .. }` or calls `err.status()`.
- A `NexusConfig` built without `..Default::default()` adds `log_sync_errors: None`.

## [v0.15.0-beta.1] - 2026-09-30

Released in lockstep with `westyx-nexus-openfeature v0.15.0-beta.1`.

### Added
- An empty `NexusConfig::endpoint` is read from `WESTYX_SERVICE_ENDPOINT` at `create`; `SERVICE_ENDPOINT_ENV` names the variable. A non-UTF-8 value is a configuration error.

### Fixed
- The `aws-iam` feature error names the installed crate version instead of a fixed one.
- Examples and docs use the `<slug>.westyx.dev` service host.

### Changed
- `rustls` bumped to `0.23.45` for RUSTSEC-2026-0285, and the yanked `chacha20 0.10.1` to `0.10.2`.

## [v0.14.0-beta.2] - 2026-08-29

### Fixed

- **Three declared dependency floors did not actually build.** `serde_json = "1"` resolved to `1.0.0` under `-Z minimal-versions`, whose `json!` macro cannot find `json_internal` under a path-based import (fixed upstream in `1.0.25`); `tempfile = "3"` resolved to `3.0.2`, which has no `Builder::permissions()` (added in `3.10.0`); the dev-only `mockito = "1"` resolved to `1.0.0`, whose `Request::header()` returns `Vec<&str>` rather than `Vec<&HeaderValue>` (changed in `1.3.0`). Floors raised to the versions that actually compile; a pinned `lazy_static = "1.1.0"` dev-dependency closes the same class of bug one level down, in `sharded-slab`'s own `lazy_static = "1"` floor.

### Internal

- CI gains a `floor` stage: a `-Z minimal-versions` lockfile built and tested against the MSRV toolchain, in its own stage so it cannot run concurrently with `msrv` and double the runner's disk usage.

## [v0.14.0-beta.1] - 2026-08-20

A security-hardening release. Released in lockstep with
`westyx-nexus-openfeature v0.14.0-beta.1`.

### Breaking
- **`get_secret` returns `SecretString`, not `String`.** `NexusClient::get_secret` and `blocking::NexusClient::get_secret` now return `Result<SecretString, NexusError>`. The value is held as `secrecy::SecretString` end to end - zeroised on drop, so a replaced cache snapshot leaves no plaintext in freed memory, and redacted (`[REDACTED]`) under `Debug`. Read the plaintext with `ExposeSecret::expose_secret()`; both `SecretString` and `ExposeSecret` are re-exported from the crate root.

### Security
- **Credential-bearing requests refuse redirects.** The API and stream clients set `redirect::Policy::none()`, so a 3xx response cannot resend the API key or the WIF session token to a different host.
- **The public-key guard honours the backend's `key_type`.** A key the backend classifies as public is refused secret access whether or not it carries the `wxp_` prefix; the guard reads either signal instead of trusting the prefix alone.

### Fixed
- **The `developer` credential matches a service on host and port**, so two local services sharing a host but listening on different ports resolve to their own sessions.

### Changed
- **`h2` bumped to `0.4.16`** for RUSTSEC-2026-0258.

### Internal
- CI gains a coverage job (`cargo llvm-cov`, LCOV imported by SonarQube), `cargo deny`, `cargo semver-checks`, and a `[workspace.lints]` policy inherited by both crates.

## [v0.13.0-beta.1] - 2026-08-09

The WIF credential API: a typed provider vocabulary, an async credential source
that can express a whole exchange body, and the `developer` provider for local
machines. Released in lockstep with `westyx-nexus-openfeature v0.13.0-beta.1`.

### Breaking
- **`WifConfig.provider: String` is replaced by `WifConfig.credential: WifCredential`**, where `WifCredential::Provider(WifProvider)` names the provider through a `#[non_exhaustive]` enum. `provider: "kubernetes".into()` becomes `credential: WifProvider::Kubernetes.into()`. The provider names were previously `pub(crate)` constants with no exported symbol, so the strings had to be written by hand.
- **`WifConfig.token_source` is replaced by `WifCredential::Source(Arc<dyn WifCredentialSource>)`.** The trait is async - hand-desugared, so it stays dyn-compatible - and its defaulted `exchange_payload` can produce the entire exchange body, not only an OIDC token. `blocking_token_source(closure)` adapts an existing synchronous closure and keeps the blocking-pool and panic-guard behaviour.
- **A provider and a custom source can no longer both be configured.** The combination was previously accepted and silently took the bearer path, so `aws_iam` together with a token source never signed an STS request.
- **`wif.aws_region` set with any credential other than `WifProvider::AwsIam` is rejected at construction.** It was previously read only on the `aws_iam` branch and ignored everywhere else - including under `auto`, where `aws_iam` is never detected.
- **Selecting `WifProvider::AwsIam` without the `aws-iam` cargo feature is now a `NexusError::Config` at construction**, naming the feature, instead of a `WifTokenExchangeFailed` at the first refresh.

### Added
- **The `developer` provider.** On a machine where `westyx dev setup` has run, the SDK picks up the Nexus session token it issued and sends it as the bearer. It performs no token exchange, reads no Keycloak refresh token, and is probed **last** so a real cloud credential always wins. `WESTYX_DEV_TOKEN` takes precedence over the file. The credentials file is re-read on each refresh, so renewing mid-run needs no restart.
- **`NexusError::DeveloperCredentials`**, whose message names the command or `chmod` that fixes the problem and never carries the token.
- **`WifProvider` implements `Display` and `FromStr`**, so a provider read from an environment variable is validated at the configuration boundary rather than deep inside a refresh.
- **RFC 3339 timestamps with a non-UTC offset are parsed** (`+HH:MM` and `+HHMM`, either sign).

### Fixed
- **A credentials file readable by other local users is refused rather than used**, with a message naming the `chmod` that fixes it.
- **A panic inside any custom credential source** - not only a synchronous closure - is reported through `tracing` and becomes a failed refresh.

### Security
- **`NexusConfig` and `WifConfig` now implement a redacted `Debug`.** Printing either renders the API key as `set`/`unset`, never a prefix and never a length. Neither type implemented `Debug` at all before, so nothing could previously print them - the impls exist so the Rust API guidelines' "eagerly implement common traits" can be satisfied without opening a disclosure channel.

### Design decisions recorded
- **`WifProvider` is a flat, dataless enum.** A data-carrying form (`Azure { audience }`, `AwsIam { region }`) would make the irrelevant fields unrepresentable and a reviewer will reach for it - but such a variant has no string form, and the type must round-trip through `FromStr`/`Display` for a twelve-factor consumer reading it out of an environment variable. The provider-specific data stays as sibling fields on `WifConfig`, validated against the credential at construction. `WifCredential` *is* data-carrying, where no string round trip is required.
- **`secrecy` was considered for `get_secret` and rejected.** The AWS SDK for Rust returns `Option<String>` from `GetSecretValueOutput::secret_string` and hand-writes a redacted `Debug` instead; the value's destination is a `String`, so a wrapper is unwrapped at the first call site and absent from the struct that later gets printed.

## [v0.12.0-beta.1] - 2026-08-04

### Added
- **`find_flag` on the blocking client**, matching the async one. `Some(true)`, `Some(false)` and `None` distinguish a disabled flag from an absent one on both surfaces; the blocking client previously offered only `get_flag` and `get_all_flags`, so the distinction was unavailable there.

### Changed
- **Breaking: `evaluate_ab` takes `attributes: &HashMap<String, String>`** on both the async and the blocking client, replacing `&HashMap<String, Value>`. The service compares attribute values with `eq`, `neq` and `in`, and rejected a non-string value with a 400, so the signature now matches what the endpoint accepts. Values built with `json!("pro")` become `"pro".to_string()`. Typed attribute matching would need typed operators in the cohort matcher and is not part of this release.

## `westyx-nexus-openfeature` [v0.12.0-beta.1] - 2026-08-04

Released in lockstep with the core crate.

### Added
- **Per-user targeting.** A boolean evaluation whose `EvaluationContext` carries a targeting key is resolved through the Nexus AB Testing add-on, so rollout percentages and cohort rules apply. One request covers every flag in the snapshot, results are memoised per targeting key for 30 seconds, and concurrent evaluations for the same key coalesce into one call. An evaluation with no targeting key remains a cache read. Only boolean resolutions are targeted; config values are not.
- **`NexusProviderOptions`** - `targeting_ttl`, `max_targeting_keys` and `addon_suppression`, each validated when the provider is built, with the offending option named.
- **A provider test suite.** Nineteen cases drive the `resolve_*` methods against a mock service, covering the targeted, cached, stale and add-on-inactive paths; the crate's tests previously exercised only the value converters.

### Fixed
- **A whole number written with a decimal point resolves as an integer.** JSON has one number type, so `5.0` is `5`. A fractional value such as `3.14` resolves as `TYPE_MISMATCH` with the caller's default rather than being truncated. Values beyond the float range keep their exact value.
- **A composite config value containing a JSON null resolves as `TYPE_MISMATCH`** instead of being handed over with the null dropped, which shortened an array and shifted every position after it, and removed the key from an object. The OpenFeature value model has no null, so such a value cannot be represented; read it as raw JSON through `provider.client()`.
- **`variant` is populated on every scalar resolution** - the lowercase string form of the value - and absent on a composite one, matching every other Westyx Nexus SDK.
- **A non-string evaluation-context attribute is dropped and logged** at debug level rather than reaching the service, which would reject the request.

## [v0.11.0-beta.2] - 2026-07-29

The largest rework in the crate's history: an async-first client, structured diagnostics, and a hardened on-disk contract for file-type secrets. **Breaking** - see "Migrating from v0.10.x" in the README for the one-line change per break.

`v0.11.0-beta.1` published the core crate only, so this is the first version where `westyx-nexus` and `westyx-nexus-openfeature` are both available and in lockstep. The two versions are otherwise identical in content; use `0.11.0-beta.2`.

### Added
- **Async API.** `create`, `sync`, `set_secret`, `delete_secret`, `delete_secret_version` and `evaluate_ab` are `async fn`, on `tokio` + `reqwest`. Cache reads stay synchronous. `spawn_blocking` wrappers are no longer needed.
- **`blocking` feature** - `westyx_nexus::blocking::NexusClient` with the same surface, backed by a runtime the SDK owns; usable from inside another runtime.
- **`tracing` instrumentation** with structured fields: spans on create, sync, the token exchange and the stream loop, `info` on ready and stream connect, `warn` on sync failure with cache fallback and on quarantine, `debug` on cache application. A no-op until a subscriber is installed.
- **`close()`** stops all background work and removes materialised file secrets; final and idempotent.
- **`synced_at()`** returns the time of the last successful sync, and **`find_flag()`** distinguishes an absent flag from one that is present and false.
- **`StreamHandle`** returned by `run_stream()`, with `abort()`. `run_stream()` is idempotent - a second call no longer opens a second connection.
- **OpenFeature provider** in the new `westyx-nexus-openfeature` crate.
- **CI:** `cargo fmt`, `clippy -D warnings`, `cargo audit`, a published-package shape check, a minimum-Rust-version job, and a feature matrix. `--features aws-iam` is now built and tested; its SigV4 known-answer vectors had never executed in CI.

### Security
- **File-type secrets are owner-only.** Each client materialises them into its own private `0700` directory, and each file is created `0600` **at creation** via `create_new` + `O_NOFOLLOW` plus an atomic rename. Previously the mode was left to the process umask in a shared temp directory, and the path was derived from the key alone, so two clients collided and a pre-placed symlink at the predictable path was followed. Rotate any secret whose `file` value was materialised by an earlier version on a host with other local users.
- **Bounded response bodies** on every path (sync, AB evaluation, token exchange, metadata), with a size error instead of a truncated document handed to the parser.
- **SSE deadlines** - a connect deadline plus an idle deadline that resets on every byte, including keepalive comments, so a connection dropped by a load balancer is detected rather than read as healthy indefinitely.
- **`get_secret_file_path` enforces the service-kind gate** that `get_secret` already applied.
- **A 401 forces one session refresh and one retry**, so a client whose local expiry clock disagrees with the server re-authenticates instead of repeating a rejected token.
- **Dependency advisory fix** - the tree pulled `time` 0.3.45, affected by RUSTSEC-2026-0009 (denial of service via stack exhaustion); it is now 0.3.54.

### Fixed
- **File secrets are cleaned up when the SSE stream is running.** The stream task held a strong reference to the client's shared state, so `Drop` never reached its cleanup - the documented behaviour did not happen for any streaming client.
- **A secret removed server-side is removed from disk** and its path stops resolving.
- **A 402 backs the background refresh off instead of halting it.** The halt could only be cleared by the very sync it prevented.
- **Concurrent cache reads coalesce into one refresh.** Fifty concurrent reads on a stale snapshot previously produced fifty threads and fifty requests, and responses could apply out of order.
- **The read path honours the quarantine and billing back-offs** that the background refresh already respected.
- **`auth_expiring` refreshes the session.** The backend sends it about five minutes ahead while the local refresh window is one minute, so the event previously did nothing.
- **A quarantine expiry is clamped to 24 hours**, so one absurd `expires_at` cannot park the background refresh for the life of the process.
- **RFC 3339 dates use exact civil-date arithmetic.** A quarantine expiring between 1 March and 31 December of a leap year was computed one day early, and the century rules were missing.
- **One status-to-error mapping for every endpoint.** `evaluate_ab` now maps 429 to `RateLimited`, the write paths map 403, and the token exchange maps 402 - each of which previously fell through to a generic error on some endpoints.
- **`evaluate_ab` no longer coerces a non-boolean result to `false`**; it reports the offending key.
- **The connection pool has a finite idle lifetime**, so the SDK no longer pins one resolved address for the life of the process.
- **A failed file-secret write is reported** instead of resurfacing later as an unexplained `SecretNotFound`.
- **A panicking consumer `token_source` becomes a failed refresh**, reported through `tracing`, instead of silently killing a background task.
- **Lock poisoning no longer bricks the client** - the accessors that cannot return an error no longer panic on a mutex poisoned elsewhere.
- **Cleanup moved to the shared state's own `Drop`**, so two clones dropped concurrently cannot both skip it.

### Changed
- **`NexusError::Http(Box<ureq::Error>)` → `Transport(Box<dyn Error + Send + Sync>)`**, so the HTTP client is no longer part of the semver contract. Recover the concrete error via `source()`. `NexusError` is now `#[non_exhaustive]` and gained `Config` and `ResponseTooLarge` variants; configuration problems no longer arrive as `SyncFailed`.
- **Configuration is validated once, at construction**, naming the option and - for lists - the index. A zero or sub-second `ttl`, a zero cooldown entry, and an absurd cooldown are now rejected instead of coerced.
- **`NexusConfig` and `WifConfig` implement `Default`** - build them with `..Default::default()`.
- **The wire types are private.** `sync_types` is no longer exported; the backend's JSON shape is not part of this crate's contract.
- **Edition 2024**, `thiserror 2`, `reqwest` 0.13 with `rustls` (no OpenSSL system dependency), and **minimum supported Rust version 1.88** - measured against the real dependency set and verified by a CI job.
- **`NexusClient` implements `Debug`** with credentials redacted.
- **The published package contains only the crate.** `CLAUDE.md`, the CI configuration and the ignore file are no longer uploaded to crates.io, and `LICENSE` now is.
- **`Cargo.lock` is committed**, matching Cargo's current guidance, so CI resolves what was tested.

## [v0.10.1-beta.1] - 2026-07-10

Continues the crates.io beta line (`0.9.0-beta.1` -> `0.10.1-beta.1`) with the fix below.

### Fixed
- **Public-key error message no longer mentions the retired `pk_` prefix.** The error surfaced when a public-key client attempts a secret operation now reads "cannot read or write secrets with a public key", completing the R12 prefix rebrand across user-facing strings.

## [v0.10.0] - 2026-07-05

First stable (non-beta) release of the Rust SDK, aligned with the Nexus SDK suite at v0.10.0.

### Added
- **`aws_iam` WIF provider (AWS IAM Caller Identity)** behind the new optional `aws-iam` cargo feature (off by default). Authenticates non-EKS AWS compute (ECS/Fargate, Lambda, plain EC2) that has IAM credentials but no OIDC token. The SDK resolves credentials + region through the standard AWS chain (`aws-config`, incl. the EC2 IMDS region fallback), SigV4-signs an STS `GetCallerIdentity` request (`aws-sigv4`) that is never sent to AWS, and posts the signed headers + body to `/v1/auth/token-exchange` for Nexus to replay. The signed `X-Nexus-Server-ID` is the SDK's own endpoint host, so a captured request is valid for that one service only. Each refresh signs a fresh request (SigV4 timestamp stays within STS's validity window). Selecting `aws_iam` without the feature returns an actionable error; it is never auto-detected. Optional `WifConfig.aws_region` pins the STS region.
- **Azure IMDS path with `api://<client-id>` audience.** The `azure` provider now supports both credential paths: it prefers the AKS Workload Identity projected file (`$AZURE_FEDERATED_TOKEN_FILE`) when set, and otherwise falls back to the IMDS managed-identity endpoint. The IMDS path refuses the generic default audience (`westyx-nexus`/empty) with guidance to set `WifConfig.audience` to the app registration's Application ID URI (`api://<client-id>`). New `WifConfig.audience` field (`Option<String>`).
- **WIF test suite** mirroring the Go reference: per-provider token-source tests against a local mock server, the Azure audience guard, https enforcement, 400/401/403 error mapping, the slug-`Host`-on-token-exchange assertion, `expires_in` guard, fail-closed refresh, the `aws_iam` payload shape, and SigV4 known-answer vectors (full-equality for both static and temporary credentials).

### Fixed / Security
- **https enforcement (finding B).** `NexusClient::create` now rejects a non-`https` endpoint (loopback/localhost excepted for development), since the API key, OIDC token, and session JWT travel on every request.
- **Fail-closed session refresh (finding C).** A failed WIF refresh no longer silently sends a stale bearer or falls back to an empty API-key header. It surfaces as an error; a static API-key fallback is used only when the user explicitly configured one alongside WIF. Concurrent refreshes are de-duplicated behind a dedicated lock so callers share a single in-flight exchange; read paths refresh too.
- **Error mapping.** The token exchange now maps HTTP 400 -> `BadRequest` and 403 -> `Forbidden` (previously only 401 was distinguished); no response body is ever embedded in an error.
- **Slug `Host` header on the token exchange.** `POST /v1/auth/token-exchange` now carries the endpoint's slug `Host` header, matching every other request (Double-Gate).
- **`expires_in` guard (finding E).** A missing/zero/negative `expires_in` is floored (comfortably above the refresh window to avoid a refresh storm) and an absurdly large value is capped at 24 h (avoids `Instant` overflow).
- **Bounded reads (finding F).** Metadata/IMDS response bodies are capped at 64 KiB and the token-exchange response at 1 MiB.
- **Metadata client hardening (finding G).** Metadata/IMDS calls use a dedicated agent with a short timeout, redirects disabled, and no environment proxy.

## [v0.8.0-beta.2] - 2026-07-01

### Fixed
- **WIF GCP now uses the GCE metadata server.** The `gcp` provider read `$GOOGLE_APPLICATION_CREDENTIALS` (a service-account key file, not an OIDC JWT), which the Nexus token exchange rejected. It now fetches a Google-signed OIDC identity token from the GCE metadata server (`http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=westyx-nexus`), matching the other SDKs.
- **WIF auto-detection aligned with the token sources.** `detect_wif_provider()` keyed on `AWS_ROLE_ARN` / `GOOGLE_APPLICATION_CREDENTIALS` / `AZURE_CLIENT_ID` while the token producers consume different sources. Detection now checks `AWS_WEB_IDENTITY_TOKEN_FILE`, probes the GCE metadata server for `gcp`, and checks `AZURE_FEDERATED_TOKEN_FILE`.

## [v0.8.0-beta.1] - 2026-06-16

### Changed
- Version bump to v0.8.0-beta.1 for alignment with the rest of the Nexus SDK suite.

### Deferred
- OpenFeature provider (`westyx-nexus-openfeature`): deferred pending `open-feature` crate availability on crates.io. Will ship once the upstream Rust OpenFeature SDK is published.

## [v0.5.1-beta.1] - 2026-06-03

### Security
- Response body no longer embedded in `WifTokenExchangeFailed` error on HTTP 401 token exchange rejection.
- `NexusError::SecretNotFound` message truncates key to 128 characters.
- File-type secret temp file paths now contain only an opaque hash; the key name is never visible on the filesystem.
- All WIF token sources (Kubernetes, AWS, GCP, Azure) now strip whitespace from token file contents, preventing silent auth failures from trailing newlines.

### Fixed
- `flag.toggled` SSE event type added to the handled event list; previously toggle events did not trigger a re-sync.
- SSE stream 429 now checks for quarantine body (`{"error":"quarantined"}`), sets `quarantine_until`, and waits out the quarantine period without counting the pause as a transport error.
- `parse_rfc3339_to_instant` now handles ISO 8601 timestamps with fractional seconds (e.g. `2026-06-01T10:00:00.000Z`).
- Background TTL refresh thread and `ensure_fresh` on-demand threads now hold `Weak<Inner>` instead of `Arc<Inner>`, allowing `Drop` file cleanup to fire correctly when the last client clone is released.

### Changed
- CI trigger regex hardened with `$` end anchor and support for pre-release suffixes (`-[\w.]+`).
- Merge-request pipeline trigger added.
- `publish:crates-io` job now verifies the tag commit is an ancestor of `origin/main` before publishing.
- `.gitignore` added (`/target/`, `Cargo.lock`).

## [v0.5.0-beta.1] - 2026-06-01

Initial Rust SDK release. See the [project page](https://gitlab.com/westyx/nexus/sdk/rust) for full details.
