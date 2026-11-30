//! The `aws_iam` WIF provider (feature `aws-iam`).
//!
//! Implements the STS `GetCallerIdentity` "signed request" pattern: the SDK
//! builds and SigV4-signs a `GetCallerIdentity` request with the workload's
//! IAM credentials but never sends it to AWS. The signed headers + body are
//! posted to Nexus, which replays them against a pinned AWS STS endpoint; a
//! valid signature proves the caller's IAM role, which Nexus matches against
//! an `aws_iam` trust policy. This is the WIF path for AWS compute that has
//! IAM credentials but no OIDC token (ECS/Fargate, Lambda, plain EC2).
//!
//! `aws_iam` is NEVER auto-detected: resolvable AWS credentials alone (e.g. a
//! developer laptop with `~/.aws/credentials`) are too weak a signal. It must
//! be selected explicitly.
//!
//! The credential chain is awaited directly, on the caller's async runtime -
//! a nested runtime would panic when called from inside one.

use std::time::SystemTime;

use aws_config::BehaviorVersion;
use aws_credential_types::Credentials;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
use aws_sigv4::sign::v4;
use serde_json::{Value, json};

use crate::errors::NexusError;
use crate::wif::{AWS_IAM_SERVER_ID_HEADER, AWS_STS_BODY};

/// A resolved `aws_iam` credential source.
///
/// The credential provider and region are resolved once (the provider caches
/// and auto-refreshes rotating credentials); each session refresh signs a
/// FRESH request so the SigV4 timestamp stays within STS's ~15-minute
/// validity window.
pub(crate) struct AwsIamSource {
    credentials: SharedCredentialsProvider,
    region: String,
    server_id: String,
}

impl AwsIamSource {
    /// `base_host` is the SDK's own BaseURL host (the service slug host). It
    /// is signed into `X-Nexus-Server-ID`, so the backend can verify it
    /// against the exchange request's own Host and a captured signed request
    /// is valid for this ONE service only.
    pub(crate) async fn build(
        base_host: &str,
        region_override: Option<String>,
    ) -> Result<Self, NexusError> {
        let server_id = base_host.trim().to_string();
        if server_id.is_empty() {
            return Err(NexusError::WifNotConfigured);
        }

        let cfg = aws_config::defaults(BehaviorVersion::latest()).load().await;
        let credentials = cfg
            .credentials_provider()
            .ok_or(NexusError::WifNotConfigured)?;
        let resolved_region = cfg.region().map(|r| r.as_ref().to_string());

        let region = match region_override.map(|r| r.trim().to_string()) {
            Some(r) if !r.is_empty() => r,
            _ => resolved_region.unwrap_or_default(),
        };
        if region.is_empty() {
            return Err(NexusError::WifTokenExchangeFailed(
                "no AWS region configured - set WifConfig.aws_region or the standard AWS region \
                 configuration (AWS_REGION)"
                    .to_string(),
            ));
        }
        if !crate::config::is_valid_aws_region(&region) {
            return Err(NexusError::Config(format!(
                "AWS region {region:?} is not a valid AWS region (expected e.g. eu-central-1)"
            )));
        }

        Ok(AwsIamSource {
            credentials,
            region,
            server_id,
        })
    }

    /// Build a source from fixed credentials, so the payload shape can be
    /// asserted without an AWS account or ambient environment.
    #[cfg(test)]
    pub(crate) fn from_static(credentials: Credentials, region: &str, server_id: &str) -> Self {
        AwsIamSource {
            credentials: SharedCredentialsProvider::new(credentials),
            region: region.to_string(),
            server_id: server_id.to_string(),
        }
    }

    pub(crate) async fn payload(&self) -> Result<Value, NexusError> {
        let creds = self
            .credentials
            .provide_credentials()
            .await
            .map_err(|e| NexusError::WifTokenExchangeFailed(format!("AWS credentials: {e}")))?;
        sign_aws_iam_payload(&creds, &self.region, &self.server_id, SystemTime::now())
    }
}

/// SigV4-sign a `GetCallerIdentity` request bound to the Nexus server-id and
/// marshal the signed headers + body into the token-exchange payload. The
/// request is never sent to AWS from here - Nexus replays it.
///
/// The `time` parameter is injectable so the known-answer test can pin the
/// clock and assert full equality against the spec's SigV4 vectors.
pub(crate) fn sign_aws_iam_payload(
    creds: &Credentials,
    region: &str,
    server_id: &str,
    time: SystemTime,
) -> Result<Value, NexusError> {
    if !crate::config::is_valid_aws_region(region) {
        return Err(NexusError::Config(format!(
            "AWS region {region:?} is not a valid AWS region (expected e.g. eu-central-1)"
        )));
    }
    let host = format!("sts.{region}.amazonaws.com");
    let url = format!("https://{host}/");
    let content_length = AWS_STS_BODY.len().to_string();
    let server_id_header = AWS_IAM_SERVER_ID_HEADER.to_ascii_lowercase();

    // Headers present BEFORE signing become part of the signature. The
    // server-id header is signed so a captured request cannot be replayed
    // against a different Nexus deployment.
    let pre_signed: Vec<(&str, &str)> = vec![
        ("host", host.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", content_length.as_str()),
        (server_id_header.as_str(), server_id),
    ];

    let identity = creds.clone().into();
    let signing_params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name("sts")
        .time(time)
        .settings(SigningSettings::default())
        .build()
        .map_err(|e| NexusError::WifTokenExchangeFailed(format!("SigV4 params: {e}")))?
        .into();

    let signable = SignableRequest::new(
        "POST",
        url,
        pre_signed.iter().copied(),
        SignableBody::Bytes(AWS_STS_BODY.as_bytes()),
    )
    .map_err(|e| NexusError::WifTokenExchangeFailed(format!("signable request: {e}")))?;

    let (instructions, _signature) = sign(signable, &signing_params)
        .map_err(|e| NexusError::WifTokenExchangeFailed(format!("SigV4 signing: {e}")))?
        .into_parts();

    // Assemble the header map from the pre-signed headers plus the signer's
    // instruction headers (Authorization, X-Amz-Date, and, with temporary
    // credentials, X-Amz-Security-Token).
    let mut headers = serde_json::Map::new();
    headers.insert("Host".to_string(), json!(host));
    headers.insert(
        "Content-Type".to_string(),
        json!("application/x-www-form-urlencoded"),
    );
    headers.insert("Content-Length".to_string(), json!(content_length));
    headers.insert(AWS_IAM_SERVER_ID_HEADER.to_string(), json!(server_id));
    for (name, value) in instructions.headers() {
        headers.insert(canonical_header_name(name), json!(value));
    }

    Ok(json!({
        "provider": "aws_iam",
        "aws_sts_request": {
            "headers": Value::Object(headers),
            "body": AWS_STS_BODY,
        }
    }))
}

/// Map a signer instruction header (lowercase) back to canonical HTTP casing
/// for the JSON payload. The backend matches case-insensitively; canonical
/// casing just keeps the payload human-readable.
fn canonical_header_name(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "authorization" => "Authorization".to_string(),
        "x-amz-date" => "X-Amz-Date".to_string(),
        "x-amz-security-token" => "X-Amz-Security-Token".to_string(),
        "x-amz-content-sha256" => "X-Amz-Content-Sha256".to_string(),
        _ => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    // 2026-07-03T12:00:00Z
    fn fixed_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_783_080_000)
    }

    fn header<'a>(payload: &'a Value, name: &str) -> Option<&'a str> {
        payload["aws_sts_request"]["headers"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.as_str())
    }

    /// KAT vector 1 - static credentials. Full-equality against the spec's
    /// Authorization + X-Amz-Date (§2 vector 1).
    #[test]
    fn kat_static_credentials_full_equality() {
        let creds = Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            None,
            "test",
        );
        let payload = sign_aws_iam_payload(
            &creds,
            "eu-central-1",
            "ultra-mountain-sisrp.westyx.dev",
            fixed_time(),
        )
        .unwrap();

        assert_eq!(payload["provider"], "aws_iam");
        assert_eq!(
            payload["aws_sts_request"]["body"],
            "Action=GetCallerIdentity&Version=2011-06-15"
        );
        assert_eq!(
            header(&payload, "Authorization").unwrap(),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260703/eu-central-1/sts/aws4_request, \
             SignedHeaders=content-length;content-type;host;x-amz-date;x-nexus-server-id, \
             Signature=898a19dcc7c2529cd29fd1cc4434b6c2c94858c2783aa761cc5e23df257db719"
        );
        assert_eq!(header(&payload, "X-Amz-Date").unwrap(), "20260703T120000Z");
        assert_eq!(
            header(&payload, "Host").unwrap(),
            "sts.eu-central-1.amazonaws.com"
        );
        assert_eq!(
            header(&payload, "X-Nexus-Server-ID").unwrap(),
            "ultra-mountain-sisrp.westyx.dev"
        );
        // Static credentials carry no session token.
        assert!(header(&payload, "X-Amz-Security-Token").is_none());
    }

    /// A non-default port must survive into the signed `X-Nexus-Server-ID`: the
    /// backend validates it against `c.Request.Host`, which reqwest sends as the
    /// authority (host plus a non-default port). A bare host would fail to match
    /// on any deployment reachable at a port other than 443.
    #[test]
    fn a_non_default_port_survives_into_the_signed_server_id() {
        let creds = Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            None,
            "test",
        );
        let payload =
            sign_aws_iam_payload(&creds, "eu-central-1", "svc.westyx.dev:8443", fixed_time())
                .unwrap();
        assert_eq!(
            header(&payload, "X-Nexus-Server-ID").unwrap(),
            "svc.westyx.dev:8443"
        );
        // The header is in SignedHeaders, so a mismatch would break the signature
        // the backend replays, not merely the equality check.
        assert!(
            header(&payload, "Authorization")
                .unwrap()
                .contains("x-nexus-server-id")
        );
    }

    /// KAT vector 2 - temporary credentials. Full-equality against §2 vector 2
    /// (X-Amz-Security-Token must be signed).
    #[test]
    fn kat_temporary_credentials_full_equality() {
        let creds = Credentials::new(
            "ASIAEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            Some("IQoJb3JpZ2luX2VjEXAMPLETOKEN".to_string()),
            None,
            "test",
        );
        let payload = sign_aws_iam_payload(
            &creds,
            "eu-central-1",
            "ultra-mountain-sisrp.westyx.dev",
            fixed_time(),
        )
        .unwrap();

        assert_eq!(
            header(&payload, "Authorization").unwrap(),
            "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20260703/eu-central-1/sts/aws4_request, \
             SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-nexus-server-id, \
             Signature=5f908f741d88ec6f5c732ebe2c68a6b6096c505b2e348a3a3f23119c1003390d"
        );
        assert_eq!(
            header(&payload, "X-Amz-Security-Token").unwrap(),
            "IQoJb3JpZ2luX2VjEXAMPLETOKEN"
        );
    }

    /// The exchange payload the SDK posts, built end to end from a credential
    /// provider - not just from the signer.
    #[tokio::test]
    async fn payload_shape_from_static_credentials() {
        let source = AwsIamSource::from_static(
            Credentials::new(
                "AKIDEXAMPLE",
                "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                None,
                None,
                "test",
            ),
            "eu-central-1",
            "ultra-mountain-sisrp.westyx.dev",
        );
        let payload = source.payload().await.expect("payload");

        assert_eq!(payload["provider"], "aws_iam");
        assert_eq!(
            payload["aws_sts_request"]["body"],
            "Action=GetCallerIdentity&Version=2011-06-15"
        );
        assert_eq!(
            header(&payload, "X-Nexus-Server-ID").unwrap(),
            "ultra-mountain-sisrp.westyx.dev"
        );
        assert_eq!(
            header(&payload, "Host").unwrap(),
            "sts.eu-central-1.amazonaws.com"
        );
        assert!(
            header(&payload, "Authorization")
                .unwrap()
                .starts_with("AWS4-HMAC-SHA256 ")
        );
    }

    /// The signed header set must include the backend's required replay guard
    /// headers (host, x-amz-date, x-nexus-server-id, +x-amz-security-token).
    #[test]
    fn signed_headers_include_replay_guard_set() {
        let creds = Credentials::new(
            "ASIAEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            Some("token".to_string()),
            None,
            "test",
        );
        let payload =
            sign_aws_iam_payload(&creds, "eu-west-1", "svc.westyx.dev", fixed_time()).unwrap();
        let auth = header(&payload, "Authorization").unwrap();
        let signed = auth
            .split("SignedHeaders=")
            .nth(1)
            .and_then(|s| s.split(", ").next())
            .unwrap();
        for required in [
            "host",
            "x-amz-date",
            "x-nexus-server-id",
            "x-amz-security-token",
        ] {
            assert!(
                signed.split(';').any(|h| h == required),
                "{required} missing from SignedHeaders {signed}"
            );
        }
        // Host in the payload reflects the region.
        assert_eq!(
            header(&payload, "Host").unwrap(),
            "sts.eu-west-1.amazonaws.com"
        );
    }
}
