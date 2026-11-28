use anyhow::{Error, Result};
use aws_config::SdkConfig;
use aws_credential_types::provider::SharedCredentialsProvider;
use aws_smithy_async::time::SharedTimeSource;
use aws_smithy_runtime::client::{
    auth::no_auth::{NO_AUTH_SCHEME_ID, NoAuthScheme},
    orchestrator::endpoints::StaticUriEndpointResolver,
    retries::strategy::NeverRetryStrategy,
};
use aws_smithy_runtime_api::client::{
    auth::static_resolver::StaticAuthSchemeOptionResolver,
    identity::{Identity, ResolveCachedIdentity, SharedIdentityCache, SharedIdentityResolver},
    runtime_components::{RuntimeComponents, RuntimeComponentsBuilder},
};
use aws_smithy_types::config_bag::ConfigBag;

/// Resolves credentials through the SDK identity cache.
///
/// The SDK cache is normally invoked by service clients during operation
/// orchestration. The proxy signs requests itself, so it has to invoke the
/// cache explicitly; otherwise every request resolves the raw provider and
/// temporary credentials are refreshed on every request.
#[derive(Debug)]
pub struct CachedCredentialsProvider {
    identity_cache: SharedIdentityCache,
    identity_resolver: SharedIdentityResolver,
    runtime_components: RuntimeComponents,
    config_bag: ConfigBag,
    time_source: SharedTimeSource,
}

impl CachedCredentialsProvider {
    pub fn new(aws_config: &SdkConfig, credentials_provider: SharedCredentialsProvider) -> Result<Self> {
        let identity_cache = aws_config
            .identity_cache()
            .ok_or_else(|| Error::msg("AWS identity cache is not configured"))?
            .clone();
        let time_source = aws_config
            .time_source()
            .ok_or_else(|| Error::msg("AWS time source is not configured"))?;
        let sleep_impl = aws_config
            .sleep_impl()
            .ok_or_else(|| Error::msg("AWS async sleep implementation is not configured"))?;
        let identity_resolver = SharedIdentityResolver::new(credentials_provider);

        // The identity cache derives its load timeout from retry and timeout
        // settings in the config bag. Without these, it falls back to SDK
        // defaults and can cancel an in-flight AssumeRole call too early.
        let mut config_bag = ConfigBag::base();
        if let Some(retry_config) = aws_config.retry_config() {
            config_bag.interceptor_state().store_put(retry_config.clone());
        }
        if let Some(timeout_config) = aws_config.timeout_config() {
            config_bag.interceptor_state().store_put(timeout_config.clone());
        }

        // The runtime components are only used to satisfy the identity cache
        // contract. No auth operation is performed by these placeholder schemes.
        let runtime_components = RuntimeComponentsBuilder::new("aws-sigv4-proxy")
            .with_auth_scheme_option_resolver(Some(StaticAuthSchemeOptionResolver::new(vec![NO_AUTH_SCHEME_ID])))
            .with_auth_scheme(NoAuthScheme::new())
            .with_endpoint_resolver(Some(StaticUriEndpointResolver::http_localhost(0)))
            .with_identity_cache(Some(identity_cache.clone()))
            .with_identity_resolver(NO_AUTH_SCHEME_ID, identity_resolver.clone())
            .with_retry_strategy(Some(NeverRetryStrategy::new()))
            .with_time_source(Some(time_source.clone()))
            .with_sleep_impl(Some(sleep_impl))
            .build()?;

        Ok(Self {
            identity_cache,
            identity_resolver,
            runtime_components,
            config_bag,
            time_source,
        })
    }

    pub async fn resolve_identity(&self) -> Result<Identity> {
        self.identity_cache
            .resolve_cached_identity(
                self.identity_resolver.clone(),
                &self.runtime_components,
                &self.config_bag,
            )
            .await
            .map_err(Error::from_boxed)
    }

    pub fn now(&self) -> std::time::SystemTime {
        self.time_source.now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_config::{BehaviorVersion, Region};
    use aws_credential_types::{Credentials, credential_fn::provide_credentials_fn, provider::error::CredentialsError};
    use aws_smithy_async::{
        test_util::controlled_time_and_sleep, test_util::tick_advance_sleep::tick_advance_time_and_sleep,
    };
    use aws_smithy_runtime::client::identity::IdentityCache;
    use aws_smithy_runtime_api::shared::IntoShared;
    use aws_smithy_types::{retry::RetryConfig, timeout::TimeoutConfig};
    use std::{
        fmt,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, SystemTime},
    };

    #[derive(Debug)]
    struct ProviderDetail;

    impl fmt::Display for ProviderDetail {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "provider detail")
        }
    }

    impl std::error::Error for ProviderDetail {}

    async fn counted_provider(
        calls: Arc<AtomicUsize>,
        time_source: aws_smithy_async::time::SharedTimeSource,
        lifetime: Duration,
    ) -> SharedCredentialsProvider {
        SharedCredentialsProvider::new(provide_credentials_fn(move || {
            let calls = calls.clone();
            let time_source = time_source.clone();

            async move {
                let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(Credentials::new(
                    format!("key-{call}"),
                    "secret",
                    None,
                    Some(time_source.now() + lifetime),
                    "test",
                ))
            }
        }))
    }

    async fn cached_provider(
        time_source: aws_smithy_async::time::SharedTimeSource,
        sleep_impl: aws_smithy_async::rt::sleep::SharedAsyncSleep,
        provider: SharedCredentialsProvider,
    ) -> CachedCredentialsProvider {
        let aws_config = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .profile_files(
                aws_runtime::env_config::file::EnvConfigFiles::builder()
                    .with_contents(aws_runtime::env_config::file::EnvConfigFileKind::Config, "")
                    .build(),
            )
            .credentials_provider(provider.clone())
            .time_source(time_source)
            .sleep_impl(sleep_impl)
            .identity_cache(IdentityCache::lazy().buffer_time(Duration::from_secs(60)).build())
            .load()
            .await;

        CachedCredentialsProvider::new(&aws_config, provider).unwrap()
    }

    #[tokio::test]
    async fn repeated_resolutions_reuse_cached_credentials() {
        let (time_source, sleep_impl) = tick_advance_time_and_sleep();
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = counted_provider(
            calls.clone(),
            time_source.clone().into_shared(),
            Duration::from_secs(600),
        )
        .await;
        let cached = cached_provider(time_source.clone().into_shared(), sleep_impl.into_shared(), provider).await;

        let first = cached.resolve_identity().await.unwrap();
        let second = cached.resolve_identity().await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            first.data::<Credentials>().unwrap().access_key_id(),
            second.data::<Credentials>().unwrap().access_key_id()
        );
    }

    #[tokio::test]
    async fn resolution_refreshes_credentials_before_expiry() {
        let (time_source, sleep_impl) = tick_advance_time_and_sleep();
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = counted_provider(
            calls.clone(),
            time_source.clone().into_shared(),
            Duration::from_secs(600),
        )
        .await;
        let cached = cached_provider(time_source.clone().into_shared(), sleep_impl.into_shared(), provider).await;

        let first = cached.resolve_identity().await.unwrap();
        time_source.tick(Duration::from_secs(580)).await;
        let second = cached.resolve_identity().await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_ne!(
            first.data::<Credentials>().unwrap().access_key_id(),
            second.data::<Credentials>().unwrap().access_key_id()
        );
    }

    #[tokio::test]
    async fn resolution_uses_sdk_retry_and_timeout_settings() {
        let (time_source, sleep_impl, mut gate) = controlled_time_and_sleep(SystemTime::now());
        let provider = SharedCredentialsProvider::new(provide_credentials_fn(|| async {
            std::future::pending::<aws_credential_types::provider::Result>().await
        }));
        let aws_config = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .profile_files(
                aws_runtime::env_config::file::EnvConfigFiles::builder()
                    .with_contents(aws_runtime::env_config::file::EnvConfigFileKind::Config, "")
                    .build(),
            )
            .credentials_provider(provider.clone())
            .time_source(time_source)
            .sleep_impl(sleep_impl)
            .retry_config(RetryConfig::standard().with_max_attempts(5))
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(Duration::from_secs(10))
                    .build(),
            )
            .identity_cache(IdentityCache::lazy().build())
            .load()
            .await;
        let cached = CachedCredentialsProvider::new(&aws_config, provider).unwrap();

        let task = tokio::spawn(async move { cached.resolve_identity().await });
        let timeout = gate.expect_sleep().await;
        assert!(
            timeout.duration() > Duration::from_secs(30),
            "unexpected identity cache timeout: {:?}",
            timeout.duration()
        );
        timeout.allow_progress();

        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn resolution_preserves_provider_error_chain() {
        let (time_source, sleep_impl) = tick_advance_time_and_sleep();
        let provider = SharedCredentialsProvider::new(provide_credentials_fn(|| async {
            Err::<Credentials, _>(CredentialsError::provider_error(ProviderDetail))
        }));
        let cached = cached_provider(time_source.into_shared(), sleep_impl.into_shared(), provider).await;

        let err = cached.resolve_identity().await.unwrap_err();
        let chain = err.chain().map(ToString::to_string).collect::<Vec<_>>();
        assert!(
            chain.iter().any(|message| message.contains("provider detail")),
            "{chain:?}"
        );
    }
}

#[cfg(test)]
mod concurrency_tests {
    use super::*;
    use aws_credential_types::{Credentials, credential_fn::provide_credentials_fn, provider::error::CredentialsError};
    use aws_smithy_async::{rt::sleep::TokioSleep, test_util::ManualTimeSource};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, SystemTime},
    };

    async fn cached(provider: SharedCredentialsProvider, clock: ManualTimeSource) -> Arc<CachedCredentialsProvider> {
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new("us-east-1"))
            .profile_files(
                aws_runtime::env_config::file::EnvConfigFiles::builder()
                    .with_contents(aws_runtime::env_config::file::EnvConfigFileKind::Config, "")
                    .build(),
            )
            .credentials_provider(provider.clone())
            .time_source(clock)
            .sleep_impl(TokioSleep::new())
            .identity_cache(
                aws_smithy_runtime::client::identity::IdentityCache::lazy()
                    .buffer_time(Duration::from_secs(60))
                    .build(),
            )
            .load()
            .await;
        Arc::new(CachedCredentialsProvider::new(&config, provider).unwrap())
    }

    async fn burst(cached: Arc<CachedCredentialsProvider>, expected_key: &str) {
        let mut tasks = tokio::task::JoinSet::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(32));
        for _ in 0..32 {
            let cached = cached.clone();
            let barrier = barrier.clone();
            tasks.spawn(async move {
                barrier.wait().await;
                cached
                    .resolve_identity()
                    .await
                    .unwrap()
                    .data::<Credentials>()
                    .unwrap()
                    .access_key_id()
                    .to_owned()
            });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap(), expected_key);
        }
    }

    #[tokio::test]
    async fn concurrent_cold_load_and_refresh_are_coalesced() {
        let clock = ManualTimeSource::new(SystemTime::now());
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = SharedCredentialsProvider::new(provide_credentials_fn({
            let clock = clock.clone();
            let calls = calls.clone();
            move || {
                let calls = calls.clone();
                let clock = clock.clone();
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::task::yield_now().await;
                    Ok(Credentials::new(
                        format!("key-{n}"),
                        "secret",
                        Some(format!("token-{n}")),
                        Some(aws_smithy_async::time::TimeSource::now(&clock) + Duration::from_secs(600)),
                        "test",
                    ))
                }
            }
        }));
        let cached = cached(provider, clock.clone()).await;
        burst(cached.clone(), "key-1").await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_secs(580));
        burst(cached, "key-2").await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn credentials_without_expiration_are_cached() {
        let clock = ManualTimeSource::new(SystemTime::now());
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = SharedCredentialsProvider::new(provide_credentials_fn({
            let calls = calls.clone();
            move || {
                let calls = calls.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(Credentials::new("static", "secret", None, None, "test"))
                }
            }
        }));
        let cached = cached(provider, clock.clone()).await;
        burst(cached.clone(), "static").await;
        clock.advance(Duration::from_secs(120));
        burst(cached, "static").await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_load_can_recover_and_expired_credentials_are_not_reused() {
        let clock = ManualTimeSource::new(SystemTime::now());
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = SharedCredentialsProvider::new(provide_credentials_fn({
            let clock = clock.clone();
            let calls = calls.clone();
            move || {
                let calls = calls.clone();
                let clock = clock.clone();
                async move {
                    match calls.fetch_add(1, Ordering::SeqCst) {
                        1 => Ok(Credentials::new(
                            "recovered",
                            "secret",
                            None,
                            Some(aws_smithy_async::time::TimeSource::now(&clock) + Duration::from_secs(600)),
                            "test",
                        )),
                        _ => Err(CredentialsError::not_loaded("provider unavailable")),
                    }
                }
            }
        }));
        let cached = cached(provider, clock.clone()).await;
        assert!(cached.resolve_identity().await.is_err());
        assert_eq!(
            cached
                .resolve_identity()
                .await
                .unwrap()
                .data::<Credentials>()
                .unwrap()
                .access_key_id(),
            "recovered"
        );
        clock.advance(Duration::from_secs(700));
        assert!(cached.resolve_identity().await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn incomplete_sdk_config_returns_an_error() {
        let provider = SharedCredentialsProvider::new(Credentials::new("test", "test", None, None, "test"));
        assert!(CachedCredentialsProvider::new(&SdkConfig::builder().build(), provider).is_err());
    }
}
