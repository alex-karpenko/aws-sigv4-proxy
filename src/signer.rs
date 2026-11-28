use crate::{config::Config, credentials::CachedCredentialsProvider};
use aws_sigv4::{
    http_request::{
        PayloadChecksumKind, PercentEncodingMode, SignableRequest, SigningInstructions, SigningSettings,
        UriPathNormalizationMode, sign,
    },
    sign::v4,
};
use std::sync::Arc;
use tracing::debug;

#[derive(Debug, Clone)]
pub struct ProxySigner {
    service: String,
    region: String,
    credentials_provider: Arc<CachedCredentialsProvider>,
    signing_settings: SigningSettings,
}

impl ProxySigner {
    pub fn new(config: &Config, credentials_provider: CachedCredentialsProvider) -> anyhow::Result<Self> {
        let service = config
            .service
            .as_ref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("AWS signing service is not configured"))?
            .clone();
        let region = config
            .region
            .as_ref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("AWS signing region is not configured"))?
            .clone();

        let mut signing_settings = SigningSettings::default();
        signing_settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        if service == "s3" {
            signing_settings.percent_encoding_mode = PercentEncodingMode::Single;
            signing_settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        }

        Ok(Self {
            service,
            region,
            credentials_provider: Arc::new(credentials_provider),
            signing_settings,
        })
    }

    pub async fn sign(&self, req: SignableRequest<'_>) -> anyhow::Result<SigningInstructions> {
        let identity = self.credentials_provider.resolve_identity().await?;
        debug!(expiry = ?identity.expiration(), "resolved signing identity");

        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name(&self.service)
            .time(self.credentials_provider.now())
            .settings(self.signing_settings.clone())
            .build()?
            .into();

        let (instructions, _) = sign(req, &params)?.into_parts();
        Ok(instructions)
    }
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
        time::{Duration, SystemTime},
    };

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
                        Some(format!("token-{call}")),
                        Some(time_source.now() + Duration::from_secs(600)),
                        "test",
                    ))
                }
            }
        }));
        let aws_config = aws_config::defaults(BehaviorVersion::latest())
            .region(aws_config::Region::new("us-east-1"))
            .profile_files(
                aws_runtime::env_config::file::EnvConfigFiles::builder()
                    .with_contents(aws_runtime::env_config::file::EnvConfigFileKind::Config, "")
                    .build(),
            )
            .credentials_provider(provider.clone())
            .time_source(shared_time_source)
            .sleep_impl(TokioSleep::new())
            .identity_cache(
                IdentityCache::lazy()
                    .buffer_time(Duration::from_secs(60))
                    .load_timeout(Duration::from_secs(30))
                    .build(),
            )
            .load()
            .await;
        let config = Config::parse_from([
            "test",
            "--forward-to",
            "https://s3.us-east-1.amazonaws.com",
            "--service",
            "s3",
            "--region",
            "us-east-1",
        ]);
        let signer = ProxySigner::new(&config, CachedCredentialsProvider::new(&aws_config, provider).unwrap()).unwrap();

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

        let signed = sign().await.unwrap();
        let mut request = http::Request::new(());
        signed.apply_to_request_http1x(&mut request);
        assert!(
            request.headers()["authorization"]
                .to_str()
                .unwrap()
                .contains("Credential=key-1/")
        );
        assert_eq!(request.headers()["x-amz-security-token"], "token-1");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        sign().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        time_source.advance(Duration::from_secs(580));
        let signed = sign().await.unwrap();
        let mut request = http::Request::new(());
        signed.apply_to_request_http1x(&mut request);
        assert!(
            request.headers()["authorization"]
                .to_str()
                .unwrap()
                .contains("Credential=key-2/")
        );
        assert_eq!(request.headers()["x-amz-security-token"], "token-2");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}

#[cfg(test)]
mod signing_vectors {
    use super::*;
    use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
    use aws_sigv4::http_request::{SignableBody, SignableRequest};
    use aws_smithy_async::test_util::ManualTimeSource;
    use clap::Parser;
    use http_body_util::Full;
    use hyper::body::Bytes;
    use std::time::{Duration, UNIX_EPOCH};

    async fn signer(service: &str, token: Option<&str>, lifetime: Option<u64>) -> ProxySigner {
        let provider = SharedCredentialsProvider::new(Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            token.map(str::to_owned),
            None,
            "fixture",
        ));
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new("us-east-1"))
            .profile_files(
                aws_runtime::env_config::file::EnvConfigFiles::builder()
                    .with_contents(aws_runtime::env_config::file::EnvConfigFileKind::Config, "")
                    .build(),
            )
            .credentials_provider(provider.clone())
            .time_source(ManualTimeSource::new(UNIX_EPOCH + Duration::from_secs(1440938160)))
            .load()
            .await;
        let mut cfg = Config::parse_from([
            "test",
            "--forward-to",
            "https://localhost",
            "--service",
            service,
            "--region",
            "us-east-1",
        ]);
        cfg.signature_lifetime = lifetime;
        ProxySigner::new(&cfg, CachedCredentialsProvider::new(&config, provider).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn matches_independent_sigv4_reference_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/signing.json")).unwrap();
        for vector in vectors.as_array().unwrap() {
            let service = vector["service"].as_str().unwrap();
            let signer = signer(service, vector["token"].as_str(), None).await;
            let hex = vector["body_hex"].as_str().unwrap();
            let body = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>();
            let headers = vector["headers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pair| (pair[0].as_str().unwrap(), pair[1].as_str().unwrap()))
                .collect::<Vec<_>>();
            let uri = vector["uri"].as_str().unwrap();
            let method = vector["method"].as_str().unwrap();
            let instructions = signer
                .sign(SignableRequest::new(method, uri, headers.into_iter(), SignableBody::Bytes(&body)).unwrap())
                .await
                .unwrap();
            let mut request = http::Request::builder()
                .method(method)
                .uri(uri)
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            instructions.apply_to_request_http1x(&mut request);
            assert_eq!(
                request.headers()["authorization"],
                vector["expected_authorization"].as_str().unwrap(),
                "{}",
                vector["name"]
            );
            assert_eq!(
                request.headers()["x-amz-content-sha256"],
                vector["expected_hash"].as_str().unwrap()
            );
            assert_eq!(request.headers()["x-amz-date"], "20150830T123600Z");
            assert_eq!(
                request
                    .headers()
                    .get("x-amz-security-token")
                    .and_then(|v| v.to_str().ok()),
                vector["token"].as_str()
            );
        }
    }

    #[tokio::test]
    async fn legacy_signature_lifetime_does_not_add_presigning_parameters() {
        let mut signatures = Vec::new();
        for lifetime in [None, Some(1), Some(3600)] {
            let signer = signer("s3", None, lifetime).await;
            let instructions = signer
                .sign(
                    SignableRequest::new(
                        "GET",
                        "https://localhost/bucket/key",
                        std::iter::empty(),
                        SignableBody::Bytes(&[]),
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            let mut request = http::Request::builder()
                .uri("https://localhost/bucket/key")
                .body(())
                .unwrap();
            instructions.apply_to_request_http1x(&mut request);
            assert!(request.uri().query().is_none());
            signatures.push(request.headers()["authorization"].clone());
        }
        assert!(signatures.windows(2).all(|pair| pair[0] == pair[1]));
    }
}
