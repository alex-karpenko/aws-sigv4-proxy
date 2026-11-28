mod common;

use aws_config::SdkConfig;
use aws_credential_types::{Credentials, provider::SharedCredentialsProvider};
use aws_sdk_dynamodb::types::{
    AttributeDefinition, AttributeValue, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
};
use aws_sdk_opensearch::types::{ClusterConfig, OpenSearchPartitionInstanceType};
use aws_sdk_s3::primitives::ByteStream;
use aws_sigv4_proxy::config::Config;
use clap::Parser;
use common::{free_addr, localstack::LocalStack, start_proxy_with_provider};
use std::{net::SocketAddr, time::Duration};
use tokio::{sync::watch, task::JoinHandle, time};
use uuid::Uuid;

struct RunningProxy {
    addr: SocketAddr,
    _shutdown: watch::Sender<bool>,
    handle: JoinHandle<anyhow::Result<()>>,
}

impl RunningProxy {
    async fn start(stack: &LocalStack, service: &str) -> Self {
        Self::start_with_credentials(stack, service, Credentials::new("proxy", "test", None, None, "test")).await
    }

    async fn start_with_credentials(stack: &LocalStack, service: &str, credentials: Credentials) -> Self {
        let forward_to = stack.endpoint().await.unwrap();
        let mut config = Config::parse_from([
            "test",
            "--forward-to",
            forward_to.as_str(),
            "--service",
            service,
            "--region",
            "us-east-1",
        ]);
        config.listen_on = free_addr();

        let provider = SharedCredentialsProvider::new(credentials);
        let (shutdown, handle) = start_proxy_with_provider(&config, provider).await;
        Self {
            addr: config.listen_on,
            _shutdown: shutdown,
            handle,
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn config_via(stack: &LocalStack, proxy: &RunningProxy) -> SdkConfig {
    stack.config_via_proxy(proxy.addr).await
}

fn unique_name(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

#[tokio::test]
async fn s3_objects_round_trip_through_proxy() {
    let stack = LocalStack::start().await.unwrap();
    let proxy = RunningProxy::start(&stack, "s3").await;
    let config = config_via(&stack, &proxy).await;

    let s3_config = aws_sdk_s3::Config::from(&config)
        .to_builder()
        .force_path_style(true)
        .build();
    let client = aws_sdk_s3::Client::from_conf(s3_config);
    let bucket = unique_name("proxy-bucket");
    let key = "nested/object.txt";
    let payload = b"hello from the proxy";

    client.create_bucket().bucket(&bucket).send().await.unwrap();
    client
        .put_object()
        .bucket(&bucket)
        .key(key)
        .body(ByteStream::from_static(payload))
        .send()
        .await
        .unwrap();

    let output = client.get_object().bucket(&bucket).key(key).send().await.unwrap();
    assert_eq!(output.body.collect().await.unwrap().into_bytes().as_ref(), payload);
}

#[tokio::test]
async fn sqs_messages_round_trip_through_proxy() {
    let stack = LocalStack::start().await.unwrap();
    let proxy = RunningProxy::start(&stack, "sqs").await;
    let client = aws_sdk_sqs::Client::new(&config_via(&stack, &proxy).await);
    let queue_name = unique_name("proxy-queue");

    let queue_url = client
        .create_queue()
        .queue_name(&queue_name)
        .send()
        .await
        .unwrap()
        .queue_url()
        .unwrap()
        .to_owned();
    client
        .send_message()
        .queue_url(&queue_url)
        .message_body("hello sqs")
        .send()
        .await
        .unwrap();

    let received = client
        .receive_message()
        .queue_url(&queue_url)
        .max_number_of_messages(1)
        .send()
        .await
        .unwrap();
    let messages = received.messages();
    assert_eq!(messages.len(), 1, "{received:?}");
    assert_eq!(messages[0].body(), Some("hello sqs"));
}

#[tokio::test]
async fn dynamodb_items_round_trip_through_proxy() {
    let stack = LocalStack::start().await.unwrap();
    let proxy = RunningProxy::start(&stack, "dynamodb").await;
    let client = aws_sdk_dynamodb::Client::new(&config_via(&stack, &proxy).await);
    let table = unique_name("proxy-table");

    client
        .create_table()
        .table_name(&table)
        .attribute_definitions(
            AttributeDefinition::builder()
                .attribute_name("pk")
                .attribute_type(ScalarAttributeType::S)
                .build()
                .unwrap(),
        )
        .key_schema(
            KeySchemaElement::builder()
                .attribute_name("pk")
                .key_type(KeyType::Hash)
                .build()
                .unwrap(),
        )
        .billing_mode(BillingMode::PayPerRequest)
        .send()
        .await
        .unwrap();

    for _ in 0..80 {
        let status = client
            .describe_table()
            .table_name(&table)
            .send()
            .await
            .unwrap()
            .table()
            .and_then(|table| table.table_status())
            .map(|status| status.as_str().to_owned());
        if status.as_deref() == Some("ACTIVE") {
            break;
        }
        time::sleep(Duration::from_millis(250)).await;
    }

    client
        .put_item()
        .table_name(&table)
        .item("pk", AttributeValue::S("item-1".into()))
        .item("payload", AttributeValue::S("hello dynamodb".into()))
        .send()
        .await
        .unwrap();

    let output = client
        .get_item()
        .table_name(&table)
        .key("pk", AttributeValue::S("item-1".into()))
        .consistent_read(true)
        .send()
        .await
        .unwrap();
    assert_eq!(
        output
            .item()
            .and_then(|item| item.get("payload"))
            .and_then(|value| value.as_s().ok())
            .map(String::as_str),
        Some("hello dynamodb")
    );
}

#[tokio::test]
async fn sts_caller_identity_uses_proxy_credentials() {
    const CLIENT_ACCOUNT: &str = "222222222222";
    const PROXY_ACCOUNT: &str = "111111111111";

    let stack = LocalStack::start().await.unwrap();
    let credentials = Credentials::new(PROXY_ACCOUNT, "proxy-secret", None, None, "test");
    let proxy = RunningProxy::start_with_credentials(&stack, "sts", credentials).await;
    let config = stack
        .config_via_proxy_with_credentials(proxy.addr, CLIENT_ACCOUNT)
        .await;
    let client = aws_sdk_sts::Client::new(&config);

    let identity = client.get_caller_identity().send().await.unwrap();
    // LocalStack derives the account from the SigV4 access key ID. If the
    // client's original identity were forwarded, this would be CLIENT_ACCOUNT.
    assert_eq!(identity.account(), Some(PROXY_ACCOUNT));
    let expected_arn = format!("arn:aws:iam::{PROXY_ACCOUNT}:root");
    assert_eq!(identity.arn(), Some(expected_arn.as_str()));
    assert!(identity.user_id().is_some());
}

#[tokio::test]
async fn secrets_manager_secrets_round_trip_through_proxy() {
    let stack = LocalStack::start().await.unwrap();
    let proxy = RunningProxy::start(&stack, "secretsmanager").await;
    let client = aws_sdk_secretsmanager::Client::new(&config_via(&stack, &proxy).await);
    let name = unique_name("proxy-secret");

    client
        .create_secret()
        .name(&name)
        .secret_string("hunter2")
        .send()
        .await
        .unwrap();

    let output = client.get_secret_value().secret_id(&name).send().await.unwrap();
    assert_eq!(output.secret_string(), Some("hunter2"));

    client
        .delete_secret()
        .secret_id(&name)
        .force_delete_without_recovery(true)
        .send()
        .await
        .unwrap();
}

#[tokio::test]
async fn opensearch_domains_work_through_proxy() {
    let stack = LocalStack::start().await.unwrap();
    let proxy = RunningProxy::start(&stack, "es").await;
    let client = aws_sdk_opensearch::Client::new(&config_via(&stack, &proxy).await);
    let domain_name = format!("proxy-{}", &unique_name("d")[..20]);

    client
        .create_domain()
        .domain_name(&domain_name)
        .engine_version("OpenSearch_2.11")
        .cluster_config(
            ClusterConfig::builder()
                .instance_type(OpenSearchPartitionInstanceType::T3SmallSearch)
                .instance_count(1)
                .build(),
        )
        .send()
        .await
        .unwrap();

    let output = client.list_domain_names().send().await.unwrap();
    assert!(
        output
            .domain_names()
            .iter()
            .any(|domain| domain.domain_name() == Some(domain_name.as_str())),
        "{output:?}"
    );
}
