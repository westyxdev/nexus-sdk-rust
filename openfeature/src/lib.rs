//! OpenFeature provider for the Westyx Nexus Rust SDK.
//!
//! The provider **wraps an existing [`NexusClient`]** - it opens no second
//! connection and holds no second cache. An untargeted resolution is served
//! from the client's in-memory snapshot: a lock and a clone, not a network
//! call.
//!
//! Mapping, matching the other Nexus OpenFeature bridges:
//!
//! | OpenFeature resolution | Nexus source |
//! |---|---|
//! | `resolve_bool_value` | feature flag (`find_flag`), targeted per user when the context carries one |
//! | `resolve_string_value` | config value, must be a string |
//! | `resolve_int_value` | config value, must be a whole number |
//! | `resolve_float_value` | config value, must be a number |
//! | `resolve_struct_value` | config value, must be a JSON object |
//!
//! A missing key resolves to `FlagNotFound` and a value of the wrong shape to
//! `TypeMismatch`; in both cases the OpenFeature SDK falls back to the caller's
//! default.
//!
//! # Per-user targeting
//!
//! A boolean evaluation whose [`EvaluationContext`] carries a targeting key is
//! resolved **per user** through the Nexus AB Testing add-on, so rollout
//! percentages and cohort rules apply. One request covers every flag in the
//! snapshot, results are memoised per targeting key for 30 seconds by default,
//! and concurrent evaluations for the same key coalesce into one call. See
//! [`NexusProviderOptions`] to tune it.
//!
//! Two consequences worth knowing:
//!
//! - **A targeted evaluation can reach the network.** An evaluation with no
//!   targeting key never does.
//! - **Only boolean resolutions are targeted.** String, integer, float and
//!   struct resolutions map to config values, and AB evaluation is a flag
//!   concept.
//!
//! Attribute values are strings, because the service compares them with `eq`,
//! `neq` and `in`. A context field of any other type is dropped and reported at
//! debug level rather than converted: stringifying `9007199254740993` or a
//! nested structure produces a value no cohort rule can match.
//!
//! ```no_run
//! use open_feature::OpenFeature;
//! use westyx_nexus::{NexusClient, NexusConfig};
//! use westyx_nexus_openfeature::NexusFeatureProvider;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let client = NexusClient::create(NexusConfig {
//!     api_key: std::env::var("NEXUS_API_KEY")?,
//!     // `endpoint` left empty: read from WESTYX_SERVICE_ENDPOINT
//!     ..Default::default()
//! })
//! .await?;
//! client.run_stream();
//!
//! let mut api = OpenFeature::singleton_mut().await;
//! api.set_provider(NexusFeatureProvider::new(client)).await;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod targeting;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use open_feature::provider::{
    FeatureProvider, ProviderMetadata, ProviderStatus, ResolutionDetails,
};
use open_feature::{
    EvaluationContext, EvaluationContextFieldValue, EvaluationError, EvaluationErrorCode,
    EvaluationReason, EvaluationResult, StructValue, Value,
};
use westyx_nexus::NexusClient;

use targeting::{CacheKey, FetchOutcome, MAX_MEMO_DURATION, TargetingMemo};
pub use targeting::{DEFAULT_ADDON_SUPPRESSION, DEFAULT_MAX_TARGETING_KEYS, DEFAULT_TARGETING_TTL};

/// Tuning for the per-user targeting memo.
///
/// Every field is validated by [`NexusFeatureProvider::with_options`], which
/// names the offending option and its value. A zero TTL accepted quietly would
/// mean a network call per evaluation.
#[derive(Clone, Debug)]
pub struct NexusProviderOptions {
    /// How long a targeted result is reused. Default 30 seconds; must be
    /// non-zero.
    pub targeting_ttl: Duration,
    /// How many targeting keys the memo holds before evicting. Default 10 000;
    /// must be non-zero.
    pub max_targeting_keys: usize,
    /// How long to stop calling the AB endpoint after the service reports the
    /// add-on is not active. Default 5 minutes; must be non-zero.
    pub addon_suppression: Duration,
}

impl Default for NexusProviderOptions {
    fn default() -> Self {
        NexusProviderOptions {
            targeting_ttl: DEFAULT_TARGETING_TTL,
            max_targeting_keys: DEFAULT_MAX_TARGETING_KEYS,
            addon_suppression: DEFAULT_ADDON_SUPPRESSION,
        }
    }
}

/// A rejected [`NexusProviderOptions`] field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid provider option: {0}")]
pub struct InvalidOption(String);

/// OpenFeature provider backed by a Nexus client.
#[derive(Debug)]
pub struct NexusFeatureProvider {
    client: NexusClient,
    metadata: ProviderMetadata,
    memo: Arc<TargetingMemo>,
    shut_down: AtomicBool,
}

impl NexusFeatureProvider {
    /// Wrap an existing, already-created Nexus client, with the default
    /// targeting options.
    pub fn new(client: NexusClient) -> Self {
        Self::build(client, NexusProviderOptions::default())
    }

    /// Wrap a client with explicit targeting options.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidOption`] naming the field if any option is zero or
    /// exceeds the allowed upper bound.
    pub fn with_options(
        client: NexusClient,
        options: NexusProviderOptions,
    ) -> Result<Self, InvalidOption> {
        if options.targeting_ttl.is_zero() {
            return Err(InvalidOption(
                "targeting_ttl must be greater than zero (a zero TTL is a request per evaluation)"
                    .to_string(),
            ));
        }
        if options.targeting_ttl > MAX_MEMO_DURATION {
            return Err(InvalidOption(format!(
                "targeting_ttl ({:?}) exceeds the {:?} maximum",
                options.targeting_ttl, MAX_MEMO_DURATION
            )));
        }
        if options.max_targeting_keys == 0 {
            return Err(InvalidOption(
                "max_targeting_keys must be greater than zero".to_string(),
            ));
        }
        if options.addon_suppression.is_zero() {
            return Err(InvalidOption(
                "addon_suppression must be greater than zero".to_string(),
            ));
        }
        if options.addon_suppression > MAX_MEMO_DURATION {
            return Err(InvalidOption(format!(
                "addon_suppression ({:?}) exceeds the {:?} maximum",
                options.addon_suppression, MAX_MEMO_DURATION
            )));
        }
        Ok(Self::build(client, options))
    }

    fn build(client: NexusClient, options: NexusProviderOptions) -> Self {
        NexusFeatureProvider {
            client,
            metadata: ProviderMetadata::new("Westyx Nexus"),
            memo: Arc::new(TargetingMemo::new(
                options.targeting_ttl,
                options.max_targeting_keys,
                options.addon_suppression,
            )),
            shut_down: AtomicBool::new(false),
        }
    }

    /// The wrapped client, for reads the OpenFeature API does not cover
    /// (secrets, direct AB evaluation, the raw JSON of a config value).
    #[must_use]
    pub fn client(&self) -> &NexusClient {
        &self.client
    }

    /// Mark the provider shut down and clear its targeting memo so
    /// [`FeatureProvider::status`] transitions to [`ProviderStatus::NotReady`].
    pub fn shutdown(&self) {
        self.shut_down.store(true, Ordering::Release);
        self.memo.clear();
    }

    fn config(&self, flag_key: &str) -> EvaluationResult<serde_json::Value> {
        self.client
            .get_config(flag_key)
            .ok_or_else(|| not_found(flag_key))
    }

    /// Resolve a boolean per the suite's six-step algorithm.
    async fn resolve_targeted_bool(
        &self,
        flag_key: &str,
        snapshot_value: bool,
        targeting_key: &str,
        attributes: HashMap<String, String>,
    ) -> ResolutionDetails<bool> {
        self.memo
            .sync_snapshot_version(self.client.snapshot_version());
        let cache_key = CacheKey::new(targeting_key, &attributes);
        if let Some(value) = self.memo.lookup(&cache_key, flag_key) {
            return bool_details(value, EvaluationReason::Cached);
        }
        if self.memo.addon_suppressed() {
            // A recent answer said the add-on is not active. For such a project
            // the snapshot is the authoritative value, not a stale one.
            return bool_details(snapshot_value, EvaluationReason::Static);
        }
        if self.memo.environment_held() || self.memo.service_locked_held() {
            // Every identity would be refused the same way until it is switched back on or unlocked.
            return bool_details(snapshot_value, stale());
        }

        let keys: Vec<String> = self.client.get_all_flags().into_keys().collect();
        if keys.is_empty() {
            return bool_details(snapshot_value, stale());
        }
        let client = self.client.clone();
        let user_id = targeting_key.to_string();
        let outcome = self
            .memo
            .fetch_once(cache_key, keys, move |chunk| {
                let attributes = attributes.clone();
                let client = client.clone();
                let user_id = user_id.clone();
                async move {
                    let borrowed: Vec<&str> = chunk.iter().map(String::as_str).collect();
                    client.evaluate_ab(&borrowed, &user_id, &attributes).await
                }
            })
            .await;

        match outcome {
            FetchOutcome::Evaluated(values) => match values.get(flag_key) {
                Some(value) => bool_details(*value, EvaluationReason::TargetingMatch),
                // The flag was in the snapshot a moment ago and is not in the
                // response. The snapshot value is the honest answer and it is
                // not authoritative for this user - which is what STALE means.
                None => bool_details(snapshot_value, stale()),
            },
            FetchOutcome::EnvironmentDisabled { first } => {
                if first {
                    tracing::warn!(
                        flag = flag_key,
                        "the environment is switched off in the Nexus console; serving the synced snapshot as stale"
                    );
                }
                bool_details(snapshot_value, stale())
            }
            FetchOutcome::ServiceLocked { first } => {
                if first {
                    tracing::warn!(
                        flag = flag_key,
                        "the service is locked in the Nexus console (HTTP 423); serving the synced snapshot as stale"
                    );
                }
                bool_details(snapshot_value, stale())
            }
            FetchOutcome::AddonMissing => {
                tracing::debug!(
                    flag = flag_key,
                    "AB Testing add-on is not active; serving the synced snapshot"
                );
                bool_details(snapshot_value, EvaluationReason::Static)
            }
            // Deliberately not an error resolution. The specification requires
            // that evaluation not throw and that an abnormal execution returns
            // the *default* value - so reporting an error here would hand back
            // the caller's default for a flag that is genuinely on, because of
            // one failed request. The snapshot value with STALE is honest and
            // strictly better.
            FetchOutcome::Failed(message) => {
                tracing::debug!(
                    flag = flag_key,
                    error = %message,
                    "targeted evaluation failed; serving the synced snapshot"
                );
                bool_details(snapshot_value, stale())
            }
        }
    }
}

/// `STALE` is not in this SDK's reason enum, but it is in the specification's
/// reason set.
fn stale() -> EvaluationReason {
    EvaluationReason::Other("STALE".to_string())
}

/// A successful boolean resolution.
///
/// Per the specification the error-message field must not be populated during
/// normal execution, so nothing here sets one - including the `STALE` path,
/// which is a success. `variant` is the lowercase string form of the value, the
/// spelling every Nexus bridge uses.
fn bool_details(value: bool, reason: EvaluationReason) -> ResolutionDetails<bool> {
    ResolutionDetails {
        value,
        variant: Some(value.to_string()),
        reason: Some(reason),
        flag_metadata: None,
    }
}

/// A successful non-boolean resolution, always `STATIC`: config values are not
/// targeted.
fn static_details<T>(value: T, variant: Option<String>) -> ResolutionDetails<T> {
    ResolutionDetails {
        value,
        variant,
        reason: Some(EvaluationReason::Static),
        flag_metadata: None,
    }
}

fn not_found(flag_key: &str) -> EvaluationError {
    EvaluationError {
        code: EvaluationErrorCode::FlagNotFound,
        message: Some(format!(
            "no config or flag named '{flag_key}' in the Nexus snapshot"
        )),
    }
}

fn type_mismatch(flag_key: &str, expected: &str) -> EvaluationError {
    EvaluationError {
        code: EvaluationErrorCode::TypeMismatch,
        message: Some(format!("config '{flag_key}' is not {expected}")),
    }
}

/// Split an evaluation context into its targeting key and the string
/// attributes to evaluate cohort rules against.
///
/// A non-string field is dropped and reported, never converted - see the module
/// documentation for why.
fn targeting_from(context: &EvaluationContext) -> (Option<String>, HashMap<String, String>) {
    let mut attributes = HashMap::with_capacity(context.custom_fields.len());
    for (key, field) in &context.custom_fields {
        match field {
            EvaluationContextFieldValue::String(value) => {
                attributes.insert(key.clone(), value.clone());
            }
            other => {
                tracing::debug!(
                    attribute = key.as_str(),
                    kind = field_kind(other),
                    "dropping a non-string evaluation context attribute; Nexus cohort rules compare strings"
                );
            }
        }
    }
    (
        context
            .targeting_key
            .as_ref()
            .filter(|key| !key.is_empty())
            .cloned(),
        attributes,
    )
}

fn field_kind(value: &EvaluationContextFieldValue) -> &'static str {
    match value {
        EvaluationContextFieldValue::Bool(_) => "bool",
        EvaluationContextFieldValue::Int(_) => "int",
        EvaluationContextFieldValue::Float(_) => "float",
        EvaluationContextFieldValue::String(_) => "string",
        EvaluationContextFieldValue::DateTime(_) => "datetime",
        EvaluationContextFieldValue::Struct(_) => "struct",
    }
}

/// Convert a JSON value into the OpenFeature value model.
///
/// `None` means the value cannot be represented. That happens for exactly one
/// input: a JSON `null`. The OpenFeature value model has no null - the
/// specification's structure values are boolean, string, number, structure and
/// array - so a composite carrying one cannot be handed over faithfully. The
/// callers turn that into a `TypeMismatch` rather than dropping the element,
/// which would silently shorten an array and shift every position after it.
fn to_open_feature_value(value: &serde_json::Value) -> Option<Value> {
    Some(match value {
        serde_json::Value::Null => return None,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else if n.is_u64() {
                // Unsigned integer above i64::MAX cannot be represented in
                // OpenFeature's i64 without silently degrading to a lossy float.
                return None;
            } else {
                Value::Float(n.as_f64()?)
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(to_open_feature_value(item)?);
            }
            Value::Array(out)
        }
        serde_json::Value::Object(_) => Value::Struct(to_struct_value(value)?),
    })
}

fn to_struct_value(value: &serde_json::Value) -> Option<StructValue> {
    let object = value.as_object()?;
    let mut out = StructValue::default();
    for (k, v) in object {
        out.fields.insert(k.clone(), to_open_feature_value(v)?);
    }
    Some(out)
}

/// Read a JSON number as a whole number.
///
/// JSON has one number type, so `5.0` is the integer 5 written with a decimal
/// point - every Nexus SDK resolves it as an integer. A fractional value is a
/// `TypeMismatch`, never a truncation: `3.14` resolving as `3` with a success
/// reason hands the caller a wrong number with nothing to indicate it.
///
/// `as_i64` stays the primary path because it is the exact one: `as_f64`
/// already rounds `9007199254740993` to `...92`, so routing every integer
/// through the float would lose precision the snapshot carried.
fn as_whole_number(value: &serde_json::Value) -> Option<i64> {
    if let Some(i) = value.as_i64() {
        return Some(i);
    }
    if value.is_u64() {
        // Unsigned integer > i64::MAX (e.g. 2^63): reject rather than letting
        // saturating `f64 as i64` silently clamp to `i64::MAX`.
        return None;
    }
    let float = value.as_f64()?;
    // 2^63 (9223372036854775808.0) is exact in f64 but out of range for i64;
    // casting it with `as i64` saturates to i64::MAX, which rounds back to 2^63.
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    if !float.is_finite()
        || float.fract() != 0.0
        || float < (i64::MIN as f64)
        || float >= TWO_POW_63
    {
        return None;
    }
    let candidate = float as i64;
    (candidate as f64 == float).then_some(candidate)
}

#[async_trait]
impl FeatureProvider for NexusFeatureProvider {
    fn metadata(&self) -> &ProviderMetadata {
        &self.metadata
    }

    fn status(&self) -> ProviderStatus {
        if self.shut_down.load(Ordering::Acquire) || self.client.is_closed() {
            ProviderStatus::NotReady
        } else {
            ProviderStatus::Ready
        }
    }

    async fn resolve_bool_value(
        &self,
        flag_key: &str,
        evaluation_context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<bool>> {
        // Step 1: an unknown key is answered locally. This is also what keeps
        // an unknown key out of the AB endpoint, where a missing key evaluates
        // to false - indistinguishable from "exists and off", which would
        // override the caller's default while reporting a successful targeted
        // evaluation.
        let snapshot_value = match self.client.find_flag(flag_key) {
            Some(value) => value,
            None => {
                // A boolean config of the same name is a reasonable fallback:
                // OpenFeature has one boolean resolution while Nexus separates
                // flags from configs. It is never targeted.
                return match self.client.get_config(flag_key) {
                    Some(serde_json::Value::Bool(b)) => Ok(static_details(b, Some(b.to_string()))),
                    Some(_) => Err(type_mismatch(flag_key, "a boolean")),
                    None => Err(not_found(flag_key)),
                };
            }
        };

        // Step 2: no identity, no network call, and no change from before.
        let (targeting_key, attributes) = targeting_from(evaluation_context);
        let Some(targeting_key) = targeting_key else {
            return Ok(bool_details(snapshot_value, EvaluationReason::Static));
        };

        Ok(self
            .resolve_targeted_bool(flag_key, snapshot_value, &targeting_key, attributes)
            .await)
    }

    async fn resolve_int_value(
        &self,
        flag_key: &str,
        _evaluation_context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<i64>> {
        let value = self.config(flag_key)?;
        as_whole_number(&value)
            .map(|i| static_details(i, Some(i.to_string())))
            .ok_or_else(|| type_mismatch(flag_key, "a whole number"))
    }

    async fn resolve_float_value(
        &self,
        flag_key: &str,
        _evaluation_context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<f64>> {
        let value = self.config(flag_key)?;
        value
            .as_f64()
            .map(|f| static_details(f, Some(f.to_string())))
            .ok_or_else(|| type_mismatch(flag_key, "a number"))
    }

    async fn resolve_string_value(
        &self,
        flag_key: &str,
        _evaluation_context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<String>> {
        let value = self.config(flag_key)?;
        value
            .as_str()
            .map(|s| static_details(s.to_string(), Some(s.to_string())))
            .ok_or_else(|| type_mismatch(flag_key, "a string"))
    }

    async fn resolve_struct_value(
        &self,
        flag_key: &str,
        _evaluation_context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<StructValue>> {
        let value = self.config(flag_key)?;
        if !value.is_object() {
            return Err(type_mismatch(flag_key, "a JSON object"));
        }
        // A composite resolution carries no variant: there is no short
        // identifier for one, and serialising it produces an unbounded string
        // nobody can use as a variant name.
        to_struct_value(&value)
            .map(|s| static_details(s, None))
            .ok_or_else(|| {
                type_mismatch(
                    flag_key,
                    "representable in the OpenFeature value model: it contains a JSON null, \
                     which has no equivalent there. Read it as raw JSON through the client",
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_scalars_convert_to_the_open_feature_model() {
        assert!(matches!(
            to_open_feature_value(&serde_json::json!(true)),
            Some(Value::Bool(true))
        ));
        assert!(matches!(
            to_open_feature_value(&serde_json::json!(42)),
            Some(Value::Int(42))
        ));
        assert!(matches!(
            to_open_feature_value(&serde_json::json!(1.5)),
            Some(Value::Float(f)) if (f - 1.5).abs() < f64::EPSILON
        ));
        assert!(matches!(
            to_open_feature_value(&serde_json::json!("s")),
            Some(Value::String(ref s)) if s == "s"
        ));
    }

    /// A JSON null has no equivalent in the OpenFeature value model, so it is
    /// not representable. What matters is what the callers do with that: they
    /// refuse the whole value rather than dropping the element - see the two
    /// tests below.
    #[test]
    fn a_json_null_is_not_representable() {
        assert!(to_open_feature_value(&serde_json::Value::Null).is_none());
    }

    /// The defect this guards: dropping the null shortened the array to two
    /// elements and shifted every position after it, so a consumer indexing the
    /// array read the wrong value with nothing to indicate it.
    #[test]
    fn an_array_containing_a_null_is_refused_rather_than_shortened() {
        assert!(to_open_feature_value(&serde_json::json!([1, null, 2])).is_none());
        // Arity is preserved for everything that is representable.
        assert!(matches!(
            to_open_feature_value(&serde_json::json!([1, 2, 3])),
            Some(Value::Array(items)) if items.len() == 3
        ));
    }

    /// The object case: a null-valued key makes the whole struct refused, not
    /// silently thinned.
    #[test]
    fn an_object_containing_a_null_is_refused_rather_than_thinned() {
        assert!(to_struct_value(&serde_json::json!({"a": 1, "b": null})).is_none());
        assert!(to_struct_value(&serde_json::json!({"outer": {"inner": null}})).is_none());
    }

    #[test]
    fn nested_objects_convert_recursively() {
        let value = serde_json::json!({
            "name": "checkout",
            "retries": 3,
            "nested": {"enabled": true},
            "list": [1, 2]
        });
        let converted = to_struct_value(&value).expect("object converts");
        assert!(matches!(converted.fields.get("name"), Some(Value::String(s)) if s == "checkout"));
        assert!(matches!(
            converted.fields.get("retries"),
            Some(Value::Int(3))
        ));
        match converted.fields.get("nested") {
            Some(Value::Struct(inner)) => {
                assert!(matches!(
                    inner.fields.get("enabled"),
                    Some(Value::Bool(true))
                ));
            }
            other => panic!("expected a nested struct, got {other:?}"),
        }
        match converted.fields.get("list") {
            Some(Value::Array(items)) => assert_eq!(items.len(), 2),
            other => panic!("expected an array, got {other:?}"),
        }
    }

    #[test]
    fn a_large_integer_stays_an_integer() {
        // 2^53 + 1 must not become a float on the way through the provider.
        assert!(matches!(
            to_open_feature_value(&serde_json::json!(9007199254740993i64)),
            Some(Value::Int(9007199254740993))
        ));
    }

    #[test]
    fn a_non_object_is_not_a_struct() {
        assert!(to_struct_value(&serde_json::json!("string")).is_none());
        assert!(to_struct_value(&serde_json::json!(7)).is_none());
    }

    /// JSON has one number type, so the spelling of a whole number is not the
    /// consumer's problem. A fractional value is refused rather than truncated.
    #[test]
    fn a_whole_number_reads_as_an_integer_however_it_is_written() {
        assert_eq!(as_whole_number(&serde_json::json!(5)), Some(5));
        assert_eq!(as_whole_number(&serde_json::json!(5.0)), Some(5));
        assert_eq!(as_whole_number(&serde_json::json!(-8.0)), Some(-8));
        assert_eq!(as_whole_number(&serde_json::json!(0.0)), Some(0));

        assert_eq!(as_whole_number(&serde_json::json!(2.75)), None);
        assert_eq!(as_whole_number(&serde_json::json!("5")), None);
        assert_eq!(as_whole_number(&serde_json::json!(true)), None);
    }

    /// `as_i64` stays the primary path because it is the exact one. Routing
    /// every integer through `as_f64` would round this value down by one.
    #[test]
    fn a_whole_number_beyond_the_float_range_keeps_its_exact_value() {
        assert_eq!(
            as_whole_number(&serde_json::json!(9007199254740993i64)),
            Some(9007199254740993)
        );
        // 2^63 (i64::MAX + 1) must be rejected rather than silently clamping to i64::MAX.
        assert_eq!(
            as_whole_number(&serde_json::json!(9223372036854775808u64)),
            None
        );
        assert_eq!(as_whole_number(&serde_json::json!(u64::MAX)), None);
        assert_eq!(
            as_whole_number(&serde_json::json!(9_223_372_036_854_775_808.0_f64)),
            None
        );
        // Composite path must also reject u64 > i64::MAX instead of degrading to lossy float.
        assert!(to_open_feature_value(&serde_json::json!(9223372036854775808u64)).is_none());
        assert!(to_struct_value(&serde_json::json!({"huge": 9223372036854775808u64})).is_none());
        // A float that cannot represent an exact integer is not a whole number
        // this function will vouch for.
        assert_eq!(as_whole_number(&serde_json::json!(1e300)), None);
    }

    #[test]
    fn openfeature_public_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NexusFeatureProvider>();
        assert_send_sync::<NexusProviderOptions>();
        assert_send_sync::<InvalidOption>();
    }

    #[test]
    fn only_string_attributes_survive_the_context() {
        let context = EvaluationContext::default()
            .with_targeting_key("user-1")
            .with_custom_field("plan", "pro")
            .with_custom_field("age", 30)
            .with_custom_field("beta", true);

        let (targeting_key, attributes) = targeting_from(&context);
        assert_eq!(targeting_key.as_deref(), Some("user-1"));
        assert_eq!(attributes.get("plan").map(String::as_str), Some("pro"));
        // Dropped, not stringified: "30" and "true" would be values no cohort
        // rule was written against.
        assert_eq!(attributes.len(), 1);
    }

    /// An empty targeting key is no targeting key: it would otherwise be sent
    /// as a user id the service cannot match, turning every evaluation into a
    /// network call that answers nothing.
    #[test]
    fn an_empty_targeting_key_is_treated_as_absent() {
        let context = EvaluationContext::default().with_targeting_key("");
        assert_eq!(targeting_from(&context).0, None);
    }
}
