# westyx-nexus-openfeature

[OpenFeature](https://openfeature.dev) provider for the [Westyx Nexus](https://westyx.dev) Rust SDK.

The provider wraps an existing `NexusClient`: it opens no second connection and keeps no second cache. An untargeted resolution is served from the client's in-memory snapshot, which the SDK keeps fresh through SSE live updates and TTL polling.

## Installation

```toml
[dependencies]
westyx-nexus = "0.18.0-beta.2"
westyx-nexus-openfeature = "0.18.0-beta.2"
open-feature = "0.3"
```

## Usage

```rust
use open_feature::OpenFeature;
use westyx_nexus::{NexusClient, NexusConfig};
use westyx_nexus_openfeature::NexusFeatureProvider;

let client = NexusClient::create(NexusConfig {
    api_key: std::env::var("NEXUS_API_KEY")?,
    // `endpoint` left empty: read from WESTYX_SERVICE_ENDPOINT
    ..Default::default()
})
.await?;
client.run_stream();

let mut api = OpenFeature::singleton_mut().await;
api.set_provider(NexusFeatureProvider::new(client)).await;

let flags = api.create_client();
let enabled = flags.get_bool_value("new-checkout", None, None).await.unwrap_or(false);
```

## Resolution mapping

| OpenFeature resolution | Nexus source |
|---|---|
| `resolve_bool_value` | feature flag, targeted per user when the context carries a targeting key; falls back to a boolean config of the same name |
| `resolve_string_value` | config value, must be a string |
| `resolve_int_value` | config value, must be a whole number |
| `resolve_float_value` | config value, must be a number |
| `resolve_struct_value` | config value, must be a JSON object |

A missing key resolves to `FlagNotFound` and a value of the wrong shape to `TypeMismatch`. In both cases the OpenFeature SDK returns the caller's default.

Three details of the value mapping are worth knowing:

- **Integers keep their precision.** A config value of `9007199254740993` arrives as an `i64`, not a rounded float.
- **A whole number is an integer however it is written.** JSON has one number type, so `5.0` resolves as `5`; a fractional value such as `3.14` is a `TypeMismatch` rather than a silent truncation to `3`.
- **A composite carrying a JSON null is a `TypeMismatch`.** The OpenFeature value model has no null, so such a value cannot be handed over faithfully - and dropping the null would shorten an array and shift every position after it. Read those values as raw JSON through `provider.client().get_config(..)`.

## Per-user targeting

A boolean evaluation whose context carries a targeting key is resolved through the Nexus AB Testing add-on:

```rust
use open_feature::EvaluationContext;

let context = EvaluationContext::default()
    .with_targeting_key("user-42")
    .with_custom_field("plan", "pro");

let enabled = flags.get_bool_value("new-checkout", Some(&context), None).await.unwrap_or(false);
```

What that costs and guarantees:

- **One request covers every flag in the snapshot**, and the results are memoised per targeting key for 30 seconds, so a request handler reading several flags for one user makes one round trip. Concurrent evaluations for the same user coalesce into a single call.
- **A targeted evaluation can reach the network.** An evaluation with no targeting key is a cache read, as before.
- **Only boolean resolutions are targeted.** String, integer, float and struct resolutions map to config values, and AB evaluation is a flag concept.
- **Attribute values are strings.** The service compares them with `eq`, `neq` and `in`. A context field of any other type is dropped and logged at debug level rather than converted: stringifying a large number or a nested structure produces a value no cohort rule can match. Numeric and boolean targeting would need typed operators in the cohort matcher.
- **Evaluation never throws and never reports an error resolution for a failed request.** If the targeted call fails, the snapshot value is returned with reason `STALE`; if the AB Testing add-on is not active, the snapshot value is returned with reason `STATIC` and the provider stops calling for five minutes - a throttle that lapses on its own and clears on any success.

Tune it with `NexusProviderOptions`:

```rust
use std::time::Duration;
use westyx_nexus_openfeature::{NexusFeatureProvider, NexusProviderOptions};

let provider = NexusFeatureProvider::with_options(
    client,
    NexusProviderOptions {
        targeting_ttl: Duration::from_secs(10),
        max_targeting_keys: 50_000,
        ..Default::default()
    },
)?;
```

For evaluations the OpenFeature API does not cover, `provider.client()` gives you the wrapped `NexusClient`.

## Minimum supported Rust version

Rust **1.91.1**.

## License

MIT
