use crate::{config::Config, credentials::CachedCredentialsProvider};
use aws_sigv4::{
    http_request::{PayloadChecksumKind, SignableRequest, SigningInstructions, SigningSettings, sign},
    sign::v4,
};
use std::{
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
}

impl ProxySigner {
    pub fn new(config: &Config, credentials_provider: CachedCredentialsProvider) -> Self {
        let service = config.service.as_ref().unwrap().clone();
        let region = config.region.as_ref().unwrap().clone();
        let signature_lifetime = Duration::from_secs(config.signature_lifetime.unwrap_or(config.request_timeout));

        let mut signing_settings = SigningSettings::default();
        signing_settings.expires_in = Some(signature_lifetime);
        signing_settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;

        Self {
            service,
            region,
            credentials_provider: Arc::new(credentials_provider),
            signing_settings,
        }
    }

    pub async fn sign(&self, req: SignableRequest<'_>) -> anyhow::Result<SigningInstructions> {
        let identity = self.credentials_provider.resolve_identity().await?;
        debug!(expiry = ?identity.expiration(), "resolved signing identity");

        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name(&self.service)
            .time(SystemTime::now())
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
        time::SystemTime,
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
                        None,
                        Some(time_source.now() + Duration::from_secs(600)),
                        "test",
                    ))
                }
            }
        }));
        let aws_config = aws_config::defaults(BehaviorVersion::latest())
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
