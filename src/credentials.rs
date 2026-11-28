use anyhow::{Error, Result};
use aws_config::SdkConfig;
use aws_credential_types::provider::SharedCredentialsProvider;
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

        // The runtime components are only used to satisfy the identity cache
        // contract. No auth operation is performed by these placeholder schemes.
        let runtime_components = RuntimeComponentsBuilder::new("aws-sigv4-proxy")
            .with_auth_scheme_option_resolver(Some(StaticAuthSchemeOptionResolver::new(vec![NO_AUTH_SCHEME_ID])))
            .with_auth_scheme(NoAuthScheme::new())
            .with_endpoint_resolver(Some(StaticUriEndpointResolver::http_localhost(0)))
            .with_identity_cache(Some(identity_cache.clone()))
            .with_identity_resolver(NO_AUTH_SCHEME_ID, identity_resolver.clone())
            .with_retry_strategy(Some(NeverRetryStrategy::new()))
            .with_time_source(Some(time_source))
            .with_sleep_impl(Some(sleep_impl))
            .build()?;

        Ok(Self {
            identity_cache,
            identity_resolver,
            runtime_components,
            config_bag: ConfigBag::base(),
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
            .map_err(|err| Error::msg(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_config::BehaviorVersion;
    use aws_credential_types::{Credentials, credential_fn::provide_credentials_fn};
    use aws_smithy_async::test_util::tick_advance_sleep::tick_advance_time_and_sleep;
    use aws_smithy_runtime::client::identity::IdentityCache;
    use aws_smithy_runtime_api::shared::IntoShared;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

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
}
