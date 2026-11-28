//! Explicit, opt-in AWS parity checks. Never run as part of ordinary PR tests.
mod support;

use aws_config::{BehaviorVersion, SdkConfig};
use aws_sdk_s3::config::RequestChecksumCalculation;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use support::*;

async fn unsigned(
    proxy: &Server,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Bytes,
) -> anyhow::Result<Response<Bytes>> {
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", proxy.endpoint()));
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = client().request(request.body(Full::new(body))?).await?;
        let (parts, body) = response.into_parts();
        Ok(Response::from_parts(parts, body.collect().await?.to_bytes()))
    })
    .await?
}

async fn sdk() -> SdkConfig {
    aws_config::defaults(BehaviorVersion::latest()).load().await
}

async fn real_proxy(sdk: &SdkConfig, service: &str) -> Server {
    let region = sdk.region().expect("set AWS_REGION for real AWS tests").as_ref();
    let endpoint = if service == "s3" {
        std::env::var("AWS_PROXY_TEST_S3_ENDPOINT").unwrap_or_else(|_| format!("https://s3.{region}.amazonaws.com"))
    } else {
        std::env::var("AWS_PROXY_TEST_STS_ENDPOINT").unwrap_or_else(|_| format!("https://sts.{region}.amazonaws.com"))
    };
    let mut cfg = config(endpoint, service);
    cfg.region = Some(region.to_owned());
    cfg.assume_role = std::env::var("AWS_PROXY_TEST_ROLE_ARN")
        .ok()
        .filter(|value| !value.is_empty());
    let provider = cfg.get_credentials_provider(sdk).await.unwrap();
    start_proxy_with_provider(&cfg, sdk, provider).await
}

#[tokio::test]
#[ignore = "requires explicitly configured AWS test credentials"]
async fn real_sts_accepts_proxy_signed_requests() {
    let sdk = sdk().await;
    let proxy = real_proxy(&sdk, "sts").await;
    let response = unsigned(
        &proxy,
        "POST",
        "/",
        Some("application/x-www-form-urlencoded"),
        Bytes::from_static(b"Action=GetCallerIdentity&Version=2011-06-15"),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 200, "{}", String::from_utf8_lossy(response.body()));
    let xml = String::from_utf8_lossy(response.body());
    assert!(xml.contains("<Account>") && xml.contains("<Arn>"));
    if std::env::var("AWS_PROXY_TEST_ROLE_ARN").is_ok_and(|value| !value.is_empty()) {
        assert!(xml.contains("assumed-role/"));
    }
    proxy.stop().await;
}

#[tokio::test]
#[ignore = "writes a temporary object to AWS_PROXY_TEST_BUCKET"]
async fn real_s3_accepts_binary_payloads_and_preserved_paths() {
    let bucket =
        std::env::var("AWS_PROXY_TEST_BUCKET").expect("set AWS_PROXY_TEST_BUCKET to an existing dedicated test bucket");
    let sdk = sdk().await;
    let direct = aws_sdk_s3::Client::from_conf(
        aws_sdk_s3::config::Builder::from(&sdk)
            .force_path_style(true)
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .build(),
    );
    let proxy = real_proxy(&sdk, "s3").await;
    let prefix = std::env::var("AWS_PROXY_TEST_PREFIX").unwrap_or_else(|_| "sigv4-proxy-tests".into());
    assert!(
        !prefix.is_empty() && !prefix.starts_with('/'),
        "use a relative AWS_PROXY_TEST_PREFIX"
    );
    let key = format!("{prefix}/{}/a//b/./c/../snowman ☃ + %", uuid::Uuid::new_v4());
    let encoded = key
        .replace('%', "%25")
        .replace(' ', "%20")
        .replace('+', "%2B")
        .replace('☃', "%E2%98%83");
    let body = Bytes::from((0..=255).collect::<Vec<u8>>());
    let result: anyhow::Result<()> = async {
        let response = unsigned(&proxy, "PUT", &format!("/{bucket}/{encoded}"), None, body.clone()).await?;
        anyhow::ensure!(
            response.status() == 200,
            "S3 PUT rejected: {}",
            String::from_utf8_lossy(response.body())
        );
        let stored = direct.get_object().bucket(&bucket).key(&key).send().await?;
        anyhow::ensure!(stored.body.collect().await?.into_bytes() == body, "S3 body differs");
        let response = unsigned(&proxy, "GET", &format!("/{bucket}/{encoded}"), None, Bytes::new()).await?;
        anyhow::ensure!(response.status() == 200 && response.body() == &body, "S3 GET differs");
        Ok(())
    }
    .await;
    // Clean up even when an assertion about the proxied request fails.
    let cleanup = direct.delete_object().bucket(&bucket).key(&key).send().await;
    proxy.stop().await;
    cleanup.expect("could not clean up the AWS smoke-test object");
    result.unwrap();
}
