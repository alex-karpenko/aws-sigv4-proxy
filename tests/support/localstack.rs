use super::*;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_smithy_types::{retry::RetryConfig, timeout::TimeoutConfig};
use std::time::Duration;
use std::{env, time::Instant};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};

pub const IMAGE_TAG: &str = "2026.11.0";

pub struct LocalStack {
    // The fixture owns the container, so Testcontainers also cleans it up on panic.
    container: ContainerAsync<GenericImage>,
    pub endpoint: String,
    pub sdk: SdkConfig,
}

impl LocalStack {
    pub async fn start(services: &[&str]) -> Self {
        let tag = env::var("LOCALSTACK_IMAGE_TAG").unwrap_or_else(|_| IMAGE_TAG.to_owned());
        let mut image = GenericImage::new("localstack/localstack", &tag)
            .with_exposed_port(4566.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Ready."))
            // Publish only the gateway. Port zero lets Docker allocate it atomically.
            .with_mapped_port(0, 4566.tcp())
            .with_env_var("SERVICES", services.join(","))
            .with_env_var("S3_VALIDATE_SIGNATURES", "1")
            .with_env_var("S3_SKIP_SIGNATURE_VALIDATION", "0")
            .with_env_var("SQS_ENDPOINT_STRATEGY", "path")
            .with_env_var("OPENSEARCH_ENDPOINT_STRATEGY", "path")
            .with_startup_timeout(Duration::from_secs(180));
        let token = env::var("LOCALSTACK_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                env::var_os("LOCALSTACK_AUTH_TOKEN_FILE").map(|path| {
                    std::fs::read_to_string(path)
                        .expect("cannot read LocalStack token file")
                        .trim()
                        .to_owned()
                })
            });
        if let Some(token) = token {
            image = image.with_env_var("LOCALSTACK_AUTH_TOKEN", token);
        }
        // Never format the image/request: its environment may contain an auth token.
        let container = image.start().await.expect(
            "LocalStack startup failed; current releases require LOCALSTACK_AUTH_TOKEN or LOCALSTACK_AUTH_TOKEN_FILE",
        );
        let endpoint = format!(
            "http://{}:{}",
            container.get_host().await.unwrap(),
            container.get_host_port_ipv4(4566).await.unwrap()
        );
        let sdk = aws_config::defaults(BehaviorVersion::latest())
            .profile_files(
                aws_runtime::env_config::file::EnvConfigFiles::builder()
                    .with_contents(aws_runtime::env_config::file::EnvConfigFileKind::Config, "")
                    .build(),
            )
            .region(Region::new(REGION))
            .credentials_provider(credentials())
            .endpoint_url(&endpoint)
            .retry_config(RetryConfig::standard().with_max_attempts(1))
            .timeout_config(
                TimeoutConfig::builder()
                    .operation_timeout(Duration::from_secs(20))
                    .build(),
            )
            .load()
            .await;
        let stack = Self {
            container,
            endpoint,
            sdk,
        };
        let started = Instant::now();
        loop {
            let response = send(
                &client(),
                Request::builder()
                    .uri(format!("{}/_localstack/health", stack.endpoint))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await;
            let health: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
            if services
                .iter()
                .all(|service| matches!(health["services"][*service].as_str(), Some("available" | "running")))
            {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "LocalStack services not ready: {health}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        stack
    }

    pub async fn proxy(&self, service: &str) -> Server {
        start_proxy_with_provider(&config(&self.endpoint, service), &self.sdk, credentials()).await
    }

    pub async fn stop(self) {
        self.container.rm().await.unwrap();
    }
}

pub fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

pub async fn json_request(proxy: &Server, target: &str, input: serde_json::Value) -> BufferedResponse {
    request(
        proxy,
        "POST",
        "/",
        &[("content-type", "application/x-amz-json-1.0"), ("x-amz-target", target)],
        input.to_string(),
    )
    .await
}
