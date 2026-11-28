use crate::{config::Config, credentials::CachedCredentialsProvider};
use aws_sigv4::{
    http_request::{
        PayloadChecksumKind, PercentEncodingMode, SignableRequest, SigningInstructions, SigningSettings,
        UriPathNormalizationMode, sign,
    },
    sign::v4,
};
use http::uri::PathAndQuery;
use std::{
    borrow::Cow,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tracing::debug;

#[derive(Debug, Clone)]
pub struct ProxySigner {
    service: String,
    region: String,
    credentials_provider: Arc<CachedCredentialsProvider>,
    signing_settings: SigningSettings,
    /// Fixed signing time used by tests; production always uses `SystemTime::now()`.
    fixed_time: Option<SystemTime>,
}

impl ProxySigner {
    pub fn new(config: &Config, credentials_provider: CachedCredentialsProvider) -> Self {
        // Config resolution already canonicalizes DNS aliases; repeat it here
        // for signers constructed directly from a Config so the credential
        // scope stays consistent in every path.
        let service = crate::config::signing_service_from_endpoint(config.service.as_ref().unwrap()).to_owned();
        let region = config.region.as_ref().unwrap().clone();
        let signature_lifetime = Duration::from_secs(config.signature_lifetime.unwrap_or(config.request_timeout));

        let mut signing_settings = SigningSettings::default();
        signing_settings.expires_in = Some(signature_lifetime);
        signing_settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        if service == "s3" {
            // S3 signs the URI exactly as sent: no RFC 3986 normalization and
            // no second encoding pass over existing percent escapes.
            signing_settings.percent_encoding_mode = PercentEncodingMode::Single;
            signing_settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        }

        Self {
            service,
            region,
            credentials_provider: Arc::new(credentials_provider),
            signing_settings,
            fixed_time: None,
        }
    }

    /// Canonicalizes an already-parsed path and query before signing.
    ///
    /// `aws-sigv4` expects an encoded URI. S3 must encode raw bytes such as
    /// `=` once, while existing `%XX` escapes and `/` separators (including
    /// repeated ones) are preserved. Escape hex digits are normalized to
    /// uppercase because that is what S3 signs.
    pub(crate) fn canonicalize_path_and_query(&self, path_and_query: &PathAndQuery) -> anyhow::Result<PathAndQuery> {
        if self.service != "s3" {
            return Ok(path_and_query.clone());
        }

        let value = path_and_query.as_str();
        let (path, query) = match value.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (value, None),
        };
        let path = canonicalize_s3_path(path);
        let canonical = match query {
            Some(query) => format!("{path}?{query}"),
            None => path.into_owned(),
        };
        Ok(canonical.parse()?)
    }

    #[cfg(test)]
    fn with_fixed_time(mut self, time: SystemTime) -> Self {
        self.fixed_time = Some(time);
        self
    }

    pub async fn sign(&self, req: SignableRequest<'_>) -> anyhow::Result<SigningInstructions> {
        let identity = self.credentials_provider.resolve_identity().await?;
        debug!(expiry = ?identity.expiration(), "resolved signing identity");

        let time = self.fixed_time.unwrap_or_else(SystemTime::now);
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name(&self.service)
            .time(time)
            .settings(self.signing_settings.clone())
            .build()?
            .into();

        let (instructions, _) = sign(req, &params)?.into_parts();
        Ok(instructions)
    }
}

/// Percent-encodes raw bytes in an S3 URI path exactly once.
///
/// Existing `%XX` escapes are kept as escapes rather than double-encoded, and
/// `/` is copied unchanged so repeated slashes survive. All hex digits are
/// normalized to uppercase, which is what S3 signs.
fn canonicalize_s3_path(path: &str) -> Cow<'_, str> {
    let bytes = path.as_bytes();
    let mut encoded = String::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'/' || is_unreserved(byte) {
            encoded.push(byte as char);
            index += 1;
        } else if byte == b'%'
            && index + 2 < bytes.len()
            && bytes[index + 1].is_ascii_hexdigit()
            && bytes[index + 2].is_ascii_hexdigit()
        {
            encoded.push('%');
            encoded.push((bytes[index + 1] as char).to_ascii_uppercase());
            encoded.push((bytes[index + 2] as char).to_ascii_uppercase());
            index += 3;
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
            index += 1;
        }
    }

    Cow::Owned(encoded)
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, credentials::CachedCredentialsProvider};
    use aws_config::BehaviorVersion;
    use aws_credential_types::{
        Credentials, credential_fn::provide_credentials_fn, provider::SharedCredentialsProvider,
    };
    use aws_sigv4::http_request::{SignableBody, SignableRequest};
    use aws_smithy_async::{rt::sleep::TokioSleep, test_util::ManualTimeSource, time::SharedTimeSource};
    use aws_smithy_runtime::client::identity::IdentityCache;
    use aws_smithy_runtime_api::shared::IntoShared;
    use clap::Parser;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::SystemTime,
    };

    fn fixed_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    async fn aws_config_with_provider(
        provider: SharedCredentialsProvider,
        time_source: SharedTimeSource,
    ) -> aws_config::SdkConfig {
        aws_config::defaults(BehaviorVersion::latest())
            .credentials_provider(provider)
            .time_source(time_source)
            .sleep_impl(TokioSleep::new())
            .identity_cache(
                IdentityCache::lazy()
                    .buffer_time(Duration::from_secs(60))
                    .load_timeout(Duration::from_secs(30))
                    .build(),
            )
            .load()
            .await
    }

    async fn signer_with_static_credentials(
        service: &str,
        region: &str,
        signature_lifetime: Option<u64>,
    ) -> ProxySigner {
        let provider = SharedCredentialsProvider::new(Credentials::new(
            "AKIDEXAMPLE",
            "secret",
            None,
            Some(fixed_time() + Duration::from_secs(3600)),
            "test",
        ));
        let aws_config =
            aws_config_with_provider(provider.clone(), ManualTimeSource::new(fixed_time()).into_shared()).await;
        let mut config = Config::for_tests("https://s3.us-east-1.amazonaws.com", Some(service), Some(region));
        config.signature_lifetime = signature_lifetime;

        ProxySigner::new(&config, CachedCredentialsProvider::new(&aws_config, provider).unwrap())
            .with_fixed_time(fixed_time())
    }

    async fn signature_headers(signer: &ProxySigner) -> Vec<(String, String)> {
        let instructions = signer
            .sign(
                SignableRequest::new(
                    "PUT",
                    "https://s3.us-east-1.amazonaws.com/bucket/key?versionId=1",
                    [
                        ("content-type", "application/octet-stream"),
                        ("x-amz-meta-test", "value"),
                    ]
                    .into_iter(),
                    SignableBody::Bytes(b"payload"),
                )
                .unwrap(),
            )
            .await
            .unwrap();

        instructions
            .headers()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
            .collect()
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    async fn authorization_with_signer(signer: &ProxySigner, url: &str) -> String {
        let instructions = signer
            .sign(
                SignableRequest::new("GET", url, std::iter::empty::<(&str, &str)>(), SignableBody::Bytes(&[])).unwrap(),
            )
            .await
            .unwrap();
        let headers = instructions
            .headers()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
            .collect::<Vec<_>>();
        header(&headers, "authorization").unwrap().to_owned()
    }

    async fn authorization_for(service: &str, url: &str) -> String {
        let signer = signer_with_static_credentials(service, "us-east-1", None).await;
        authorization_with_signer(&signer, url).await
    }

    #[tokio::test]
    async fn canonicalizes_endpoint_aliases_before_signing() {
        let s3_url = "https://s3-fips.us-east-1.amazonaws.com/bucket/a%20b//c";
        let s3_alias = authorization_for("s3-fips", s3_url).await;
        assert_eq!(s3_alias, authorization_for("s3", s3_url).await);
        assert!(s3_alias.contains("/us-east-1/s3/aws4_request"), "{s3_alias}");

        let bedrock_url = "https://bedrock-runtime-fips.us-east-1.api.aws/model";
        let bedrock_alias = authorization_for("bedrock-runtime-fips", bedrock_url).await;
        assert_eq!(bedrock_alias, authorization_for("bedrock", bedrock_url).await);
        assert!(
            bedrock_alias.contains("/us-east-1/bedrock/aws4_request"),
            "{bedrock_alias}"
        );

        let sqs_url = "https://sqs-fips.us-east-1.api.aws/123456789012/queue";
        let sqs_alias = authorization_for("sqs-fips", sqs_url).await;
        assert_eq!(sqs_alias, authorization_for("sqs", sqs_url).await);
        assert!(sqs_alias.contains("/us-east-1/sqs/aws4_request"), "{sqs_alias}");

        let agent_url = "https://bedrock-agent-runtime.us-east-1.api.aws/agents";
        let agent_alias = authorization_for("bedrock-agent-runtime", agent_url).await;
        assert_eq!(agent_alias, authorization_for("bedrock", agent_url).await);
        assert!(agent_alias.contains("/us-east-1/bedrock/aws4_request"), "{agent_alias}");

        let agent_control_url = "https://bedrock-agent.us-east-1.api.aws/agents";
        let agent_control_alias = authorization_for("bedrock-agent", agent_control_url).await;
        assert_eq!(
            agent_control_alias,
            authorization_for("bedrock", agent_control_url).await
        );
        assert!(
            agent_control_alias.contains("/us-east-1/bedrock/aws4_request"),
            "{agent_control_alias}"
        );

        for (alias, scope_service) in [
            ("email", "ses"),
            ("appconfigdata", "appconfig"),
            ("streams-dynamodb", "dynamodb"),
        ] {
            let url = format!("https://{alias}.us-east-1.api.aws/resource");
            let alias_authorization = authorization_for(alias, &url).await;
            assert_eq!(alias_authorization, authorization_for(scope_service, &url).await);
            assert!(
                alias_authorization.contains(&format!("/us-east-1/{scope_service}/aws4_request")),
                "{alias_authorization}"
            );
        }
    }

    #[tokio::test]
    async fn inferred_email_endpoint_uses_ses_credential_scope() {
        let provider = SharedCredentialsProvider::new(Credentials::new(
            "AKIDEXAMPLE",
            "secret",
            None,
            Some(fixed_time() + Duration::from_secs(3600)),
            "test",
        ));
        let aws_config =
            aws_config_with_provider(provider.clone(), ManualTimeSource::new(fixed_time()).into_shared()).await;
        let config = Config::parse_from([
            "test",
            "--forward-to",
            "https://email.us-east-1.api.aws",
            "--region",
            "us-east-1",
        ]);
        let config = config.apply_aws_config(&aws_config).await.unwrap();
        assert_eq!(config.service.as_deref(), Some("ses"));

        let signer = ProxySigner::new(&config, CachedCredentialsProvider::new(&aws_config, provider).unwrap())
            .with_fixed_time(fixed_time());
        let authorization = authorization_with_signer(&signer, "https://email.us-east-1.api.aws/send").await;
        assert!(authorization.contains("/us-east-1/ses/aws4_request"), "{authorization}");
    }

    #[tokio::test]
    async fn produces_expected_sigv4_headers() {
        let signer = signer_with_static_credentials("s3", "us-east-1", None).await;
        let headers = signature_headers(&signer).await;

        assert_eq!(header(&headers, "x-amz-date"), Some("20231114T221320Z"));
        assert_eq!(
            header(&headers, "x-amz-content-sha256"),
            Some("239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5")
        );

        let authorization = header(&headers, "authorization").expect("authorization header is missing");
        assert!(
            authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20231114/us-east-1/s3/aws4_request,"),
            "{authorization}"
        );
        assert!(
            authorization.contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-meta-test,"),
            "{authorization}"
        );
        assert!(!authorization.to_ascii_lowercase().contains("authorization"));
        assert_eq!(
            authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20231114/us-east-1/s3/aws4_request, \
             SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-meta-test, \
             Signature=90903cad67778a3cc4d5f923c82c0acfdb1aaca08e6f4fbe6b3e88b63a334827"
        );

        // `expires_in` is only honored by presigning; header signing must not add X-Amz-Expires.
        assert!(header(&headers, "x-amz-expires").is_none());
    }

    #[tokio::test]
    async fn signs_s3_uris_without_normalizing_or_double_encoding() {
        let signer = signer_with_static_credentials("s3", "us-east-1", None).await;
        let instructions = signer
            .sign(
                SignableRequest::new(
                    "GET",
                    "https://s3.us-east-1.amazonaws.com/bucket/a%20b//c",
                    std::iter::empty::<(&str, &str)>(),
                    SignableBody::Bytes(&[]),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let headers = instructions
            .headers()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
            .collect::<Vec<_>>();

        // Independent SigV4 calculation for canonical URI `/bucket/a%20b//c`.
        assert_eq!(
            header(&headers, "authorization"),
            Some(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20231114/us-east-1/s3/aws4_request, \
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
                 Signature=effefddf4591300a6802612f84540512cfca8f9e6ec1c340d59bebd31eac45c7"
            )
        );
    }

    #[test]
    fn canonicalizes_raw_s3_path_once() {
        assert_eq!(
            canonicalize_s3_path("/bucket/a%20b//year=2026/file.parquet"),
            "/bucket/a%20b//year%3D2026/file.parquet"
        );
        assert_eq!(canonicalize_s3_path("/bucket/a+b"), "/bucket/a%2Bb");
        assert_eq!(canonicalize_s3_path("/bucket/%2f//key"), "/bucket/%2F//key");
    }

    #[tokio::test]
    async fn signs_literal_and_escaped_equals_in_s3_keys_identically() {
        let signer = signer_with_static_credentials("s3", "us-east-1", None).await;
        let expected = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20231114/us-east-1/s3/aws4_request, \
                        SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
                        Signature=140200eebd6bb213fa8a2bd8af03b871853b1cbc794c582f77a2c2b8dddf771a";

        for url in [
            "https://s3.us-east-1.amazonaws.com/bucket/year=2026/file.parquet",
            "https://s3.us-east-1.amazonaws.com/bucket/year%3D2026/file.parquet",
            "https://s3.us-east-1.amazonaws.com/bucket/year%3d2026/file.parquet",
        ] {
            let uri: http::Uri = url.parse().unwrap();
            let canonical = signer
                .canonicalize_path_and_query(uri.path_and_query().unwrap())
                .unwrap();
            let canonical_url = format!("https://s3.us-east-1.amazonaws.com{canonical}");
            assert_eq!(
                authorization_with_signer(&signer, &canonical_url).await,
                expected,
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn signature_lifetime_does_not_change_header_signing() {
        let without_lifetime = signature_headers(&signer_with_static_credentials("s3", "us-east-1", None).await).await;
        let with_lifetime =
            signature_headers(&signer_with_static_credentials("s3", "us-east-1", Some(120)).await).await;

        assert_eq!(
            header(&without_lifetime, "authorization"),
            header(&with_lifetime, "authorization")
        );
        assert!(header(&with_lifetime, "x-amz-expires").is_none());
    }

    #[tokio::test]
    async fn uses_configured_service_and_region_in_credential_scope() {
        let signer = signer_with_static_credentials("execute-api", "eu-west-1", None).await;
        let headers = signature_headers(&signer).await;
        let authorization = header(&headers, "authorization").unwrap();

        assert!(
            authorization.contains("/eu-west-1/execute-api/aws4_request"),
            "{authorization}"
        );
    }

    #[tokio::test]
    async fn signs_requests_through_the_identity_cache() {
        let time_source = ManualTimeSource::new(SystemTime::now());
        let shared_time_source: SharedTimeSource = time_source.clone().into_shared();
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = SharedCredentialsProvider::new(provide_credentials_fn({
            let calls = calls.clone();
            let time_source = shared_time_source.clone();

            move || {
                let calls = calls.clone();
                let time_source = time_source.clone();

                async move {
                    let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(Credentials::new(
                        format!("key-{call}"),
                        "secret",
                        None,
                        Some(time_source.now() + Duration::from_secs(600)),
                        "test",
                    ))
                }
            }
        }));
        let aws_config = aws_config_with_provider(provider.clone(), shared_time_source).await;
        let config = Config::for_tests("https://s3.us-east-1.amazonaws.com", Some("s3"), Some("us-east-1"));
        let signer = ProxySigner::new(&config, CachedCredentialsProvider::new(&aws_config, provider).unwrap());

        let sign = || {
            signer.sign(
                SignableRequest::new(
                    "GET",
                    "https://s3.us-east-1.amazonaws.com/test",
                    std::iter::empty::<(&str, &str)>(),
                    SignableBody::Bytes(&[]),
                )
                .unwrap(),
            )
        };

        sign().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        sign().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        time_source.advance(Duration::from_secs(580));
        sign().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
