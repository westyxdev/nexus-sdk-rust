//! Provider-level tests: every one of these drives a `resolve_*` method
//! against a real client backed by a mock service.

use std::collections::HashMap;

use mockito::{Matcher, Server, ServerGuard};
use open_feature::provider::FeatureProvider;
use open_feature::{
    EvaluationContext, EvaluationErrorCode, EvaluationReason, EvaluationResult, Value,
};
use westyx_nexus::{NexusClient, NexusConfig};
use westyx_nexus_openfeature::{NexusFeatureProvider, NexusProviderOptions};

/// One flag on, one off, and configs of every shape the bridge maps.
const SNAPSHOT: &str = r#"{
    "synced_at":"2026-06-01T10:00:00Z","key_type":"sk","service_kind":"backend","secrets":{},
    "configs":{
        "greeting":{"value":"hello","source":"service"},
        "retries":{"value":3,"source":"service"},
        "timeout":{"value":2.5,"source":"service"},
        "whole-float":{"value":5.0,"source":"service"},
        "fractional":{"value":2.75,"source":"service"},
        "huge":{"value":9007199254740993,"source":"service"},
        "limits":{"value":{"max":10,"tiers":[1,2]},"source":"service"},
        "with-null":{"value":{"max":10,"fallback":null},"source":"service"},
        "array-with-null":{"value":[1,null,2],"source":"service"},
        "boolean-config":{"value":true,"source":"service"}
    },
    "flags":{
        "checkout-v2":{"is_active":true,"source":"service"},
        "legacy-flow":{"is_active":false,"source":"service"}
    }
}"#;

async fn provider(server: &mut ServerGuard) -> NexusFeatureProvider {
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(SNAPSHOT)
        .expect_at_least(1)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: server.url(),
        ..Default::default()
    })
    .await
    .expect("create");

    NexusFeatureProvider::new(client)
}

fn user(id: &str) -> EvaluationContext {
    EvaluationContext::default().with_targeting_key(id)
}

fn error_code<T>(result: &EvaluationResult<T>) -> Option<EvaluationErrorCode> {
    result.as_ref().err().map(|e| e.code.clone())
}

// ── untargeted resolution ────────────────────────────────────────────────────

#[tokio::test]
async fn a_known_flag_resolves_from_the_snapshot_without_a_targeting_key() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;

    let on = provider
        .resolve_bool_value("checkout-v2", &EvaluationContext::default())
        .await
        .expect("resolves");
    assert!(on.value);
    assert_eq!(on.reason, Some(EvaluationReason::Static));
    assert_eq!(on.variant.as_deref(), Some("true"));

    let off = provider
        .resolve_bool_value("legacy-flow", &EvaluationContext::default())
        .await
        .expect("resolves");
    assert!(!off.value);
    assert_eq!(
        off.variant.as_deref(),
        Some("false"),
        "lowercase, as in every Nexus bridge"
    );
}

/// An unknown key is `FLAG_NOT_FOUND`, not a confident `false`. This is the
/// difference between "you typed the key wrong" and "the flag is off".
#[tokio::test]
async fn an_unknown_flag_is_flag_not_found() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;

    let result = provider
        .resolve_bool_value("no-such-flag", &EvaluationContext::default())
        .await;
    assert_eq!(error_code(&result), Some(EvaluationErrorCode::FlagNotFound));
}

/// OpenFeature has one boolean resolution while Nexus separates flags from
/// configs, so a boolean config of the same name answers a boolean evaluation.
#[tokio::test]
async fn a_boolean_config_answers_a_boolean_evaluation() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;

    let details = provider
        .resolve_bool_value("boolean-config", &EvaluationContext::default())
        .await
        .expect("resolves");
    assert!(details.value);
    assert_eq!(details.reason, Some(EvaluationReason::Static));
}

#[tokio::test]
async fn a_non_boolean_config_is_a_type_mismatch_on_the_boolean_path() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;

    let result = provider
        .resolve_bool_value("greeting", &EvaluationContext::default())
        .await;
    assert_eq!(error_code(&result), Some(EvaluationErrorCode::TypeMismatch));
}

// ── targeted resolution ──────────────────────────────────────────────────────

#[tokio::test]
async fn a_targeting_key_produces_a_targeted_evaluation() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ab = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"checkout-v2":false,"legacy-flow":true}}"#)
        .create_async()
        .await;

    let details = provider
        .resolve_bool_value("checkout-v2", &user("user-1"))
        .await
        .expect("resolves");

    // The snapshot says true; this user is not in the rollout.
    assert!(!details.value);
    assert_eq!(details.reason, Some(EvaluationReason::TargetingMatch));
    assert_eq!(details.variant.as_deref(), Some("false"));
    ab.assert_async().await;
}

/// One request covers the whole snapshot, so the second flag for the same user
/// is served from the memo - and a second evaluation makes no second call.
#[tokio::test]
async fn one_request_covers_every_flag_and_later_reads_are_cached() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ab = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .match_body(Matcher::PartialJson(serde_json::json!({
            "user_id": "user-1",
        })))
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"checkout-v2":true,"legacy-flow":true}}"#)
        .expect(1)
        .create_async()
        .await;

    let first = provider
        .resolve_bool_value("checkout-v2", &user("user-1"))
        .await
        .expect("resolves");
    assert_eq!(first.reason, Some(EvaluationReason::TargetingMatch));

    // A different flag, same user: the first call already evaluated it.
    let second = provider
        .resolve_bool_value("legacy-flow", &user("user-1"))
        .await
        .expect("resolves");
    assert!(second.value, "the snapshot says false; targeting says true");
    assert_eq!(second.reason, Some(EvaluationReason::Cached));

    // And the same flag again.
    let third = provider
        .resolve_bool_value("checkout-v2", &user("user-1"))
        .await
        .expect("resolves");
    assert_eq!(third.reason, Some(EvaluationReason::Cached));

    ab.assert_async().await;
}

/// String attributes reach the wire; anything else is dropped rather than
/// stringified into a value no cohort rule was written against.
#[tokio::test]
async fn only_string_attributes_reach_the_service() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ab = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .match_body(Matcher::PartialJson(serde_json::json!({
            "user_id": "user-1",
            "attributes": {"plan": "pro"},
        })))
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"checkout-v2":true}}"#)
        .create_async()
        .await;

    let context = user("user-1")
        .with_custom_field("plan", "pro")
        .with_custom_field("age", 30);

    provider
        .resolve_bool_value("checkout-v2", &context)
        .await
        .expect("resolves");
    ab.assert_async().await;
}

/// An unknown key never reaches the endpoint: there a missing key evaluates to
/// false, which is indistinguishable from "exists and off" and would override
/// the caller's default while reporting a successful targeted evaluation.
#[tokio::test]
async fn an_unknown_flag_never_reaches_the_service() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ab = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .expect(0)
        .create_async()
        .await;

    let result = provider
        .resolve_bool_value("no-such-flag", &user("user-1"))
        .await;
    assert_eq!(error_code(&result), Some(EvaluationErrorCode::FlagNotFound));
    ab.assert_async().await;
}

/// A 403 on this endpoint means the AB Testing add-on is not active. For such a
/// project the snapshot is authoritative, so the reason is STATIC, not STALE -
/// there is nothing stale about it.
#[tokio::test]
async fn an_inactive_addon_serves_the_snapshot_as_static() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ab = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(403)
        .with_body(r#"{"error":"ab_testing add-on not active"}"#)
        .expect(1)
        .create_async()
        .await;

    let first = provider
        .resolve_bool_value("checkout-v2", &user("user-1"))
        .await
        .expect("resolves");
    assert!(first.value, "the snapshot value");
    assert_eq!(first.reason, Some(EvaluationReason::Static));

    // Suppressed: the next evaluation does not call again.
    let second = provider
        .resolve_bool_value("checkout-v2", &user("user-2"))
        .await
        .expect("resolves");
    assert_eq!(second.reason, Some(EvaluationReason::Static));
    ab.assert_async().await;
}

/// While the environment is switched off every identity would be refused the
/// same way, so the provider serves the snapshot as STALE and stops calling.
#[tokio::test]
async fn a_switched_off_environment_serves_stale_and_stops_calling() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ab = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(403)
        .with_body(r#"{"error":"environment_disabled"}"#)
        .expect(1)
        .create_async()
        .await;

    for user_id in ["user-1", "user-2", "user-3"] {
        let details = provider
            .resolve_bool_value("checkout-v2", &user(user_id))
            .await
            .expect("never an error resolution");
        assert!(details.value, "the snapshot value");
        assert_eq!(
            details.reason,
            Some(EvaluationReason::Other("STALE".into()))
        );
    }
    ab.assert_async().await;
}

/// A transport failure is not an error resolution. Reporting one would hand the
/// caller their default for a flag that is genuinely on, because of a single
/// failed request; the snapshot value with STALE is honest and strictly better.
#[tokio::test]
async fn a_failed_request_falls_back_to_the_snapshot_as_stale() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(500)
        .create_async()
        .await;

    let details = provider
        .resolve_bool_value("checkout-v2", &user("user-1"))
        .await
        .expect("never an error resolution");

    assert!(
        details.value,
        "the snapshot value, not the caller's default"
    );
    assert_eq!(
        details.reason,
        Some(EvaluationReason::Other("STALE".to_string()))
    );
}

// ── config resolutions ───────────────────────────────────────────────────────

#[tokio::test]
async fn string_and_float_configs_resolve_with_a_variant() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ctx = EvaluationContext::default();

    let text = provider
        .resolve_string_value("greeting", &ctx)
        .await
        .expect("string");
    assert_eq!(text.value, "hello");
    assert_eq!(text.variant.as_deref(), Some("hello"));
    assert_eq!(text.reason, Some(EvaluationReason::Static));

    let number = provider
        .resolve_float_value("timeout", &ctx)
        .await
        .expect("float");
    assert!((number.value - 2.5).abs() < f64::EPSILON);
}

/// JSON has one number type, so `5.0` is the integer 5 written with a decimal
/// point - the rule the rest of the suite already follows.
#[tokio::test]
async fn a_whole_number_written_with_a_decimal_point_is_an_integer() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ctx = EvaluationContext::default();

    assert_eq!(
        provider
            .resolve_int_value("retries", &ctx)
            .await
            .expect("int")
            .value,
        3
    );
    assert_eq!(
        provider
            .resolve_int_value("whole-float", &ctx)
            .await
            .expect("int")
            .value,
        5
    );
    assert_eq!(
        provider
            .resolve_int_value("huge", &ctx)
            .await
            .expect("int")
            .value,
        9007199254740993,
        "exact beyond the float range"
    );

    // A fractional value is refused, never truncated to 3.
    let fractional = provider.resolve_int_value("fractional", &ctx).await;
    assert_eq!(
        error_code(&fractional),
        Some(EvaluationErrorCode::TypeMismatch)
    );
}

#[tokio::test]
async fn an_object_config_resolves_as_a_structure_with_no_variant() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;

    let details = provider
        .resolve_struct_value("limits", &EvaluationContext::default())
        .await
        .expect("struct");

    assert!(matches!(
        details.value.fields.get("max"),
        Some(Value::Int(10))
    ));
    match details.value.fields.get("tiers") {
        Some(Value::Array(items)) => assert_eq!(items.len(), 2),
        other => panic!("expected an array, got {other:?}"),
    }
    assert_eq!(
        details.variant, None,
        "a composite has no short identifier to use as a variant"
    );
}

/// The OpenFeature value model has no null, so a composite carrying one cannot
/// be handed over faithfully. It is refused rather than thinned: dropping the
/// element used to shorten an array and shift every position after it.
#[tokio::test]
async fn a_composite_containing_a_json_null_is_refused() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ctx = EvaluationContext::default();

    let object = provider.resolve_struct_value("with-null", &ctx).await;
    assert_eq!(error_code(&object), Some(EvaluationErrorCode::TypeMismatch));
    assert!(
        object
            .unwrap_err()
            .message
            .unwrap_or_default()
            .contains("JSON null"),
        "the message says what is wrong and where to read the value instead"
    );

    let array = provider.resolve_struct_value("array-with-null", &ctx).await;
    assert!(array.is_err());
}

#[tokio::test]
async fn an_unknown_config_is_flag_not_found_on_every_typed_path() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ctx = EvaluationContext::default();

    assert_eq!(
        error_code(&provider.resolve_string_value("nope", &ctx).await),
        Some(EvaluationErrorCode::FlagNotFound)
    );
    assert_eq!(
        error_code(&provider.resolve_int_value("nope", &ctx).await),
        Some(EvaluationErrorCode::FlagNotFound)
    );
    assert_eq!(
        error_code(&provider.resolve_float_value("nope", &ctx).await),
        Some(EvaluationErrorCode::FlagNotFound)
    );
    assert_eq!(
        error_code(&provider.resolve_struct_value("nope", &ctx).await),
        Some(EvaluationErrorCode::FlagNotFound)
    );
}

/// Config resolutions are never targeted - AB evaluation is a flag concept -
/// so a targeting key must not turn one into a network call.
#[tokio::test]
async fn a_config_resolution_is_never_targeted() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ab = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .expect(0)
        .create_async()
        .await;

    provider
        .resolve_string_value("greeting", &user("user-1"))
        .await
        .expect("string");
    ab.assert_async().await;
}

// ── options ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn zero_valued_options_are_rejected_by_name() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(SNAPSHOT)
        .expect_at_least(1)
        .create_async()
        .await;
    let client = NexusClient::create(NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: server.url(),
        ..Default::default()
    })
    .await
    .expect("create");

    // A zero TTL accepted quietly would mean a request per evaluation.
    let err = NexusFeatureProvider::with_options(
        client.clone(),
        NexusProviderOptions {
            targeting_ttl: std::time::Duration::ZERO,
            ..Default::default()
        },
    )
    .expect_err("rejected");
    assert!(err.to_string().contains("targeting_ttl"));

    let err = NexusFeatureProvider::with_options(
        client.clone(),
        NexusProviderOptions {
            max_targeting_keys: 0,
            ..Default::default()
        },
    )
    .expect_err("rejected");
    assert!(err.to_string().contains("max_targeting_keys"));

    assert!(NexusFeatureProvider::with_options(client, NexusProviderOptions::default()).is_ok());
}

/// The memo respects its bound, so a provider evaluating for many users does
/// not accumulate an entry per user for the process's life.
#[tokio::test]
async fn the_memo_bound_is_honoured_across_users() {
    let mut server = Server::new_async().await;
    server
        .mock("GET", "/v1/sync")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(SNAPSHOT)
        .expect_at_least(1)
        .create_async()
        .await;
    server
        .mock("POST", "/v1/flags/evaluate-ab")
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"checkout-v2":true,"legacy-flow":true}}"#)
        .expect_at_least(3)
        .create_async()
        .await;

    let client = NexusClient::create(NexusConfig {
        api_key: "wxs_test".into(),
        endpoint: server.url(),
        ..Default::default()
    })
    .await
    .expect("create");

    let provider = NexusFeatureProvider::with_options(
        client,
        NexusProviderOptions {
            max_targeting_keys: 1,
            ..Default::default()
        },
    )
    .expect("valid options");

    // Three users through a memo that holds one: the first is evicted, so
    // asking for it again is a fresh call rather than a cache hit.
    for id in ["user-1", "user-2", "user-3"] {
        provider
            .resolve_bool_value("checkout-v2", &user(id))
            .await
            .expect("resolves");
    }
    let again = provider
        .resolve_bool_value("checkout-v2", &user("user-1"))
        .await
        .expect("resolves");
    assert_eq!(again.reason, Some(EvaluationReason::TargetingMatch));
}

/// A HashMap import that the attribute assertions rely on; kept explicit so the
/// test file documents the wire shape it expects.
#[tokio::test]
async fn attributes_are_a_string_map_on_the_wire() {
    let mut server = Server::new_async().await;
    let provider = provider(&mut server).await;
    let ab = server
        .mock("POST", "/v1/flags/evaluate-ab")
        .match_body(Matcher::PartialJson(serde_json::json!({
            "attributes": {"plan": "pro", "region": "eu"},
        })))
        .with_status(200)
        .with_header("Content-Type", "application/json")
        .with_body(r#"{"results":{"checkout-v2":true}}"#)
        .create_async()
        .await;

    let expected: HashMap<String, String> = HashMap::from([
        ("plan".to_string(), "pro".to_string()),
        ("region".to_string(), "eu".to_string()),
    ]);
    let mut context = user("user-1");
    for (key, value) in &expected {
        context.add_custom_field(key.clone(), value.clone());
    }

    provider
        .resolve_bool_value("checkout-v2", &context)
        .await
        .expect("resolves");
    ab.assert_async().await;
}
