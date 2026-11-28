//! Run explicitly: cargo test --features localstack-tests --test localstack
#[path = "support/localstack.rs"]
mod localstack;
mod support;

use aws_sdk_dynamodb::client::Waiters;
use aws_sdk_s3::{config::RequestChecksumCalculation, primitives::ByteStream};
use http::Request;
use http_body_util::Full;
use hyper::body::Bytes;
use localstack::*;
use serde_json::{Value, json};
use support::*;

fn s3_client(stack: &LocalStack) -> aws_sdk_s3::Client {
    aws_sdk_s3::Client::from_conf(
        aws_sdk_s3::config::Builder::from(&stack.sdk)
            .force_path_style(true)
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .build(),
    )
}

#[tokio::test]
async fn s3_binary_objects_queries_ranges_errors_and_signature_negative_controls() {
    let stack = LocalStack::start(&["s3"]).await;
    let direct = s3_client(&stack);
    let bucket = unique("proxy-s3");
    direct.create_bucket().bucket(&bucket).send().await.unwrap();
    let proxy = stack.proxy("s3").await;
    let binary = Bytes::from((0..=255).cycle().take(65536).collect::<Vec<u8>>());
    let cases = [
        ("simple", "simple"),
        ("a//b/./c/../d", "a//b/./c/../d"),
        (
            "space + percent % snowman ☃",
            "space%20%2B%20percent%20%25%20snowman%20%E2%98%83",
        ),
    ];
    for (key, encoded) in cases {
        let path = format!("/{bucket}/{encoded}");
        assert_eq!(
            request(
                &proxy,
                "PUT",
                &path,
                &[("content-type", "application/octet-stream")],
                binary.clone()
            )
            .await
            .status(),
            200
        );
        let stored = direct.get_object().bucket(&bucket).key(key).send().await.unwrap();
        assert_eq!(stored.body.collect().await.unwrap().into_bytes(), binary);
        assert_eq!(request(&proxy, "GET", &path, &[], Bytes::new()).await.body(), &binary);
        let head = request(&proxy, "HEAD", &path, &[], Bytes::new()).await;
        assert_eq!(head.status(), 200);
        assert!(head.body().is_empty());
        assert_eq!(head.headers()["content-length"], binary.len().to_string());
        let range = request(&proxy, "GET", &path, &[("range", "bytes=3-12")], Bytes::new()).await;
        assert_eq!(range.status(), 206);
        assert_eq!(range.body().as_ref(), &binary[3..13]);
    }
    let list = request(
        &proxy,
        "GET",
        &format!("/{bucket}?list-type=2&prefix=space%20%2B%20percent%20%25&max-keys=10"),
        &[],
        Bytes::new(),
    )
    .await;
    assert_eq!(list.status(), 200);
    assert!(String::from_utf8_lossy(list.body()).contains("snowman"));
    let missing = request(&proxy, "GET", &format!("/{bucket}/missing"), &[], Bytes::new()).await;
    assert_eq!(missing.status(), 404);
    assert!(String::from_utf8_lossy(missing.body()).contains("NoSuchKey"));
    assert!(missing.headers().contains_key("x-amz-request-id"));
    assert!(missing.headers().contains_key("x-request-id"));

    if std::env::var("LOCALSTACK_VERIFY_SIGNATURES").as_deref() != Ok("0") {
        // A passing positive request is insufficient: prove that invalid signatures fail.
        let wrong = aws_sdk_s3::Client::from_conf(
            aws_sdk_s3::config::Builder::from(&stack.sdk)
                .force_path_style(true)
                .credentials_provider(aws_credential_types::Credentials::new(
                    "test",
                    "wrong-secret",
                    None,
                    None,
                    "negative-control",
                ))
                .build(),
        );
        let err = wrong
            .get_object()
            .bucket(&bucket)
            .key("simple")
            .send()
            .await
            .expect_err("LocalStack accepted a bad signature; verification is not active");
        assert_eq!(err.raw_response().unwrap().status().as_u16(), 403);
        assert_eq!(
            err.as_service_error().unwrap().meta().code(),
            Some("SignatureDoesNotMatch")
        );

        let signer = aws_sigv4_proxy::signer::ProxySigner::new(
            &config(&stack.endpoint, "s3"),
            aws_sigv4_proxy::credentials::CachedCredentialsProvider::new(&stack.sdk, credentials()).unwrap(),
        )
        .unwrap();
        let uri = format!("{}/{bucket}/tampered", stack.endpoint);
        let instructions = signer
            .sign(
                aws_sigv4::http_request::SignableRequest::new(
                    "PUT",
                    &uri,
                    std::iter::empty(),
                    aws_sigv4::http_request::SignableBody::Bytes(b"original"),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let mut request = Request::builder()
            .method("PUT")
            .uri(&uri)
            .body(Full::new(Bytes::from_static(b"tampered")))
            .unwrap();
        instructions.apply_to_request_http1x(&mut request);
        let response = send(&client(), request).await;
        assert!(
            response.status().is_client_error(),
            "tampered payload was accepted: {response:?}"
        );
        assert!(String::from_utf8_lossy(response.body()).contains("XAmzContentSHA256Mismatch"));
        assert_eq!(
            direct
                .get_object()
                .bucket(&bucket)
                .key("simple")
                .send()
                .await
                .unwrap()
                .body
                .collect()
                .await
                .unwrap()
                .into_bytes(),
            binary
        );
    }
    direct
        .delete_object()
        .bucket(&bucket)
        .key("tampered")
        .send()
        .await
        .unwrap();
    for (key, _) in cases {
        direct.delete_object().bucket(&bucket).key(key).send().await.unwrap();
    }
    direct.delete_bucket().bucket(&bucket).send().await.unwrap();
    proxy.stop().await;
    stack.stop().await;
}

#[tokio::test]
async fn dynamodb_json_target_headers_round_trip_and_conditional_errors() {
    let stack = LocalStack::start(&["dynamodb"]).await;
    let direct = aws_sdk_dynamodb::Client::new(&stack.sdk);
    let table = unique("proxy-ddb");
    use aws_sdk_dynamodb::types::{
        AttributeDefinition, AttributeValue, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
    };
    direct
        .create_table()
        .table_name(&table)
        .billing_mode(BillingMode::PayPerRequest)
        .attribute_definitions(
            AttributeDefinition::builder()
                .attribute_name("id")
                .attribute_type(ScalarAttributeType::S)
                .build()
                .unwrap(),
        )
        .key_schema(
            KeySchemaElement::builder()
                .attribute_name("id")
                .key_type(KeyType::Hash)
                .build()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    direct
        .wait_until_table_exists()
        .table_name(&table)
        .wait(std::time::Duration::from_secs(30))
        .await
        .unwrap();
    let proxy = stack.proxy("dynamodb").await;
    let item = json!({"id":{"S":"record-1"}, "value":{"S":"Unicode ☃ + %"}, "binary":{"B":"AP8="}});
    let response = json_request(
        &proxy,
        "DynamoDB_20120810.PutItem",
        json!({"TableName":table,"Item":item}),
    )
    .await;
    assert_eq!(response.status(), 200, "{response:?}");
    let stored = direct
        .get_item()
        .table_name(&table)
        .key("id", AttributeValue::S("record-1".into()))
        .consistent_read(true)
        .send()
        .await
        .unwrap();
    assert_eq!(stored.item().unwrap()["value"].as_s().unwrap(), "Unicode ☃ + %");
    let response = json_request(
        &proxy,
        "DynamoDB_20120810.GetItem",
        json!({"TableName":table,"Key":{"id":{"S":"record-1"}},"ConsistentRead":true}),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(serde_json::from_slice::<Value>(response.body()).unwrap()["Item"], item);
    let failed = json_request(
        &proxy,
        "DynamoDB_20120810.PutItem",
        json!({"TableName":table,"Item":item,"ConditionExpression":"attribute_not_exists(id)"}),
    )
    .await;
    assert_eq!(failed.status(), 400);
    assert!(String::from_utf8_lossy(failed.body()).contains("ConditionalCheckFailedException"));
    assert!(failed.headers().contains_key("x-amzn-requestid"));
    let missing = json_request(
        &proxy,
        "DynamoDB_20120810.GetItem",
        json!({"TableName":unique("missing"),"Key":{"id":{"S":"record-1"}}}),
    )
    .await;
    assert_eq!(missing.status(), 400);
    assert!(String::from_utf8_lossy(missing.body()).contains("ResourceNotFoundException"));
    direct.delete_table().table_name(&table).send().await.unwrap();
    proxy.stop().await;
    stack.stop().await;
}

#[tokio::test]
async fn sqs_message_attributes_unicode_queue_routing_and_deletion() {
    let stack = LocalStack::start(&["sqs"]).await;
    let direct = aws_sdk_sqs::Client::new(&stack.sdk);
    let queue = direct
        .create_queue()
        .queue_name(unique("proxy-sqs"))
        .send()
        .await
        .unwrap()
        .queue_url
        .unwrap();
    let proxy = stack.proxy("sqs").await;
    // QueueUrl remains data in the unsigned JSON request; the transport always calls the proxy.
    let body = "Unicode ☃ + percent % and newline\nsecond line";
    let send_message = request(&proxy, "POST", "/", &[("content-type", "application/x-amz-json-1.0"), ("x-amz-target", "AmazonSQS.SendMessage")],
        json!({"QueueUrl":queue,"MessageBody":body,"MessageAttributes":{"kind":{"DataType":"String","StringValue":"test"}}}).to_string()).await;
    assert_eq!(send_message.status(), 200, "{send_message:?}");
    let received = direct
        .receive_message()
        .queue_url(&queue)
        .message_attribute_names("All")
        .send()
        .await
        .unwrap();
    let message = &received.messages()[0];
    assert_eq!(message.body(), Some(body));
    assert_eq!(
        message.message_attributes().unwrap()["kind"].string_value(),
        Some("test")
    );
    let receipt = message.receipt_handle().unwrap();
    let deleted = json_request(
        &proxy,
        "AmazonSQS.DeleteMessage",
        json!({"QueueUrl":queue,"ReceiptHandle":receipt}),
    )
    .await;
    assert_eq!(deleted.status(), 200, "{deleted:?}");
    assert!(
        direct
            .receive_message()
            .queue_url(&queue)
            .send()
            .await
            .unwrap()
            .messages()
            .is_empty()
    );
    direct
        .send_message()
        .queue_url(&queue)
        .message_body("direct-to-proxy")
        .send()
        .await
        .unwrap();
    let received = json_request(
        &proxy,
        "AmazonSQS.ReceiveMessage",
        json!({"QueueUrl":queue,"MaxNumberOfMessages":1}),
    )
    .await;
    assert_eq!(received.status(), 200);
    assert_eq!(
        serde_json::from_slice::<Value>(received.body()).unwrap()["Messages"][0]["Body"],
        "direct-to-proxy"
    );
    let missing = json_request(
        &proxy,
        "AmazonSQS.SendMessage",
        json!({"QueueUrl":format!("{queue}-missing"),"MessageBody":"missing"}),
    )
    .await;
    assert_eq!(missing.status(), 400);
    assert!(String::from_utf8_lossy(missing.body()).contains("QueueDoesNotExist"));
    direct.delete_queue().queue_url(&queue).send().await.unwrap();
    proxy.stop().await;
    stack.stop().await;
}

#[tokio::test]
async fn sts_query_protocol_and_assume_role_credentials_reach_the_signer() {
    let stack = LocalStack::start(&["sts", "iam", "s3"]).await;
    let proxy = stack.proxy("sts").await;
    let identity = request(
        &proxy,
        "POST",
        "/",
        &[("content-type", "application/x-www-form-urlencoded")],
        "Action=GetCallerIdentity&Version=2011-06-15",
    )
    .await;
    assert_eq!(identity.status(), 200, "{identity:?}");
    let direct = aws_sdk_sts::Client::new(&stack.sdk)
        .get_caller_identity()
        .send()
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(identity.body()).contains(direct.account().unwrap()));
    proxy.stop().await;

    let iam = aws_sdk_iam::Client::new(&stack.sdk);
    let role_name = unique("proxy-role");
    let role = iam.create_role().role_name(&role_name).assume_role_policy_document(
        json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"sts:AssumeRole"}]}).to_string()
    ).send().await.unwrap().role.unwrap();
    let bucket = unique("proxy-role-s3");
    let s3 = s3_client(&stack);
    s3.create_bucket().bucket(&bucket).send().await.unwrap();
    s3.put_object()
        .bucket(&bucket)
        .key("key")
        .body(ByteStream::from_static(b"role-body"))
        .send()
        .await
        .unwrap();
    let mut cfg = config(&stack.endpoint, "s3");
    cfg.assume_role = Some(role.arn().to_owned());
    let provider = cfg.get_credentials_provider(&stack.sdk).await.unwrap();
    let proxy = start_proxy_with_provider(&cfg, &stack.sdk, provider).await;
    for _ in 0..2 {
        let response = request(&proxy, "GET", &format!("/{bucket}/key"), &[], Bytes::new()).await;
        assert_eq!(response.status(), 200, "{response:?}");
        assert_eq!(response.body(), "role-body");
    }
    proxy.stop().await;

    // Inspect the exact access key and session token the role provider supplies to signing.
    let mut capture = Upstream::echo().await;
    let mut cfg = config(capture.server.endpoint(), "sts");
    cfg.assume_role = Some(role.arn().to_owned());
    let provider = cfg.get_credentials_provider(&stack.sdk).await.unwrap();
    let cached = aws_sigv4_proxy::credentials::CachedCredentialsProvider::new(&stack.sdk, provider.clone()).unwrap();
    let identity = cached.resolve_identity().await.unwrap();
    let issued = identity.data::<aws_credential_types::Credentials>().unwrap();
    assert_ne!(issued.access_key_id(), "test");
    assert!(issued.session_token().is_some());
    let role_identity = aws_sdk_sts::Client::from_conf(
        aws_sdk_sts::config::Builder::from(&stack.sdk)
            .credentials_provider(issued.clone())
            .build(),
    )
    .get_caller_identity()
    .send()
    .await
    .unwrap();
    assert!(
        role_identity
            .arn()
            .unwrap()
            .contains(&format!("assumed-role/{role_name}/"))
    );
    let proxy = start_proxy_with_provider(&cfg, &stack.sdk, provider).await;
    request(&proxy, "GET", "/", &[], Bytes::new()).await;
    let first = capture.next_request().await;
    assert!(
        first.headers()["authorization"]
            .to_str()
            .unwrap()
            .contains(&format!("Credential={}/", issued.access_key_id()))
    );
    assert_eq!(first.headers()["x-amz-security-token"], issued.session_token().unwrap());
    request(&proxy, "GET", "/", &[], Bytes::new()).await;
    let second = capture.next_request().await;
    assert_eq!(
        first.headers()["x-amz-security-token"],
        second.headers()["x-amz-security-token"]
    );
    proxy.stop().await;
    capture.stop().await;
    s3.delete_object().bucket(&bucket).key("key").send().await.unwrap();
    s3.delete_bucket().bucket(&bucket).send().await.unwrap();
    iam.delete_role().role_name(&role_name).send().await.unwrap();
    stack.stop().await;
}

#[tokio::test]
async fn secrets_manager_json_namespace_and_binary_secret() {
    let stack = LocalStack::start(&["secretsmanager"]).await;
    let direct = aws_sdk_secretsmanager::Client::new(&stack.sdk);
    let name = unique("proxy-secret");
    let binary = vec![0, 255, 1, 128, 42];
    direct
        .create_secret()
        .name(&name)
        .secret_binary(aws_smithy_types::Blob::new(binary.clone()))
        .send()
        .await
        .unwrap();
    let proxy = stack.proxy("secretsmanager").await;
    let response = request(
        &proxy,
        "POST",
        "/",
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "secretsmanager.GetSecretValue"),
        ],
        json!({"SecretId":name}).to_string(),
    )
    .await;
    assert_eq!(response.status(), 200, "{response:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(response.body()).unwrap()["SecretBinary"],
        "AP8BgCo="
    );
    let stored = direct.get_secret_value().secret_id(&name).send().await.unwrap();
    assert_eq!(stored.secret_binary().unwrap().as_ref(), binary);
    let missing = request(
        &proxy,
        "POST",
        "/",
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "secretsmanager.GetSecretValue"),
        ],
        json!({"SecretId":unique("missing")}).to_string(),
    )
    .await;
    assert_eq!(missing.status(), 400);
    assert!(String::from_utf8_lossy(missing.body()).contains("ResourceNotFoundException"));
    direct
        .delete_secret()
        .secret_id(&name)
        .force_delete_without_recovery(true)
        .send()
        .await
        .unwrap();
    proxy.stop().await;
    stack.stop().await;
}

#[tokio::test]
#[ignore = "OpenSearch downloads and starts a search engine; run explicitly or in scheduled CI"]
async fn opensearch_index_search_and_bulk_ndjson() {
    let stack = LocalStack::start(&["opensearch"]).await;
    let direct = aws_sdk_opensearch::Client::new(&stack.sdk);
    let domain = format!("proxy-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    direct
        .create_domain()
        .domain_name(&domain)
        .engine_version("OpenSearch_2.17")
        .send()
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(240);
    loop {
        let domain_status = direct
            .describe_domain()
            .domain_name(&domain)
            .send()
            .await
            .unwrap()
            .domain_status
            .unwrap();
        if domain_status.processing() == Some(false) && domain_status.endpoint().is_some() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "OpenSearch domain did not become ready"
        );
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let proxy = stack.proxy("es").await;
    // Path routing avoids DNS and published-port assumptions on Docker Desktop and CI.
    let root = format!("/opensearch/{REGION}/{domain}");
    let indexed = request(
        &proxy,
        "PUT",
        &format!("{root}/documents/_doc/1?refresh=true"),
        &[("content-type", "application/json")],
        json!({"message":"first"}).to_string(),
    )
    .await;
    assert_eq!(indexed.status(), 201, "{indexed:?}");
    let ndjson = "{\"index\":{\"_index\":\"documents\",\"_id\":\"2\"}}\n{\"message\":\"second ☃\"}\n";
    let bulk = request(
        &proxy,
        "POST",
        &format!("{root}/_bulk?refresh=true"),
        &[("content-type", "application/x-ndjson")],
        ndjson,
    )
    .await;
    assert_eq!(bulk.status(), 200, "{bulk:?}");
    assert_eq!(serde_json::from_slice::<Value>(bulk.body()).unwrap()["errors"], false);
    let found = request(
        &proxy,
        "POST",
        &format!("{root}/documents/_search"),
        &[("content-type", "application/json")],
        "{\"query\":{\"match_all\":{}}}",
    )
    .await;
    assert_eq!(found.status(), 200);
    assert_eq!(
        serde_json::from_slice::<Value>(found.body()).unwrap()["hits"]["total"]["value"],
        2
    );
    let read = send(
        &client(),
        Request::builder()
            .uri(format!("{}{root}/documents/_doc/2", stack.endpoint))
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(read.body()).unwrap()["_source"]["message"],
        "second ☃"
    );
    direct.delete_domain().domain_name(&domain).send().await.unwrap();
    proxy.stop().await;
    stack.stop().await;
}
