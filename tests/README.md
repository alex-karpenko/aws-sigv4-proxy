# Testing

The default suite needs no Docker, AWS account, or AWS credentials:

```sh
cargo test --offline --all-targets
cargo fmt --all -- --check
cargo clippy --offline --all-targets --all-features -- -D warnings
```

It covers fixed SigV4 reference vectors, configuration, credential-cache concurrency
and recovery, captured HTTP requests, binary bodies, timeout and error handling,
TLS trust and hostname validation, graceful shutdown, utility routes, and binary
startup/SIGTERM. HTTP fixtures retain their bound sockets on OS-assigned ports.
Certificates are generated in temporary directories; no checked-in private keys
or certificate regeneration scripts are required.

`fixtures/signing.json` contains independently generated canonical requests and
expected signatures. To review or regenerate them, run
`python3 tests/scripts/generate-signing-fixtures.py`; Rust tests only read the
committed vectors. The generator uses Python's standard library, explicit
canonical paths/queries, and the [AWS signing procedure](https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html).

## LocalStack

Automated tests own isolated containers with unique resources and random host
ports. Provisioning and independent state verification use SDK clients pointed
directly at LocalStack; operations under test use unsigned HTTP through the proxy
listener. Fixture ownership cleans up containers on failure as well as success.
There is no global container, fixed name, Docker socket mount, or startup sleep.

The default image is **localstack/localstack:2026.11.0**. It requires a LocalStack
auth token. Supply `LOCALSTACK_AUTH_TOKEN`, or point `LOCALSTACK_AUTH_TOKEN_FILE`
at a file containing only the token (the file is read, never sourced or logged):

```sh
LOCALSTACK_AUTH_TOKEN_FILE="$HOME/.aws/.localstack-auth" \
  cargo test --offline --features localstack-tests --test localstack -- --test-threads=2
```

Keep the token outside the repository. For CI, configure the repository secret
`LOCALSTACK_AUTH_TOKEN`. Fork PRs do not receive that secret; the separate
compatibility job remains available to them.

The fixture enables both `S3_VALIDATE_SIGNATURES=1` and
`S3_SKIP_SIGNATURE_VALIDATION=0`. The first controls regular header signatures;
the second controls presigned URLs. Wrong-secret and modified-payload requests
must fail, so an ignored configuration flag cannot produce a false passing
signature test. These controls verify S3; other service tests establish protocol
compatibility rather than general IAM enforcement.

| Test | Coverage |
| --- | --- |
| S3 | Binary PUT/GET, unusual keys, HEAD, byte ranges, encoded list prefix, XML errors, invalid signature and payload |
| DynamoDB | JSON target header, PutItem/GetItem, binary attribute, conditional failure, missing table |
| STS/IAM | Query protocol, GetCallerIdentity, AssumeRole, accepted temporary credentials, exact outgoing access key/session token, cache reuse |
| SQS | Send/receive/delete, Unicode and message attributes, explicit QueueUrl routing, missing queue |
| Secrets Manager | JSON 1.1 namespace, binary secret retrieval, missing secret |
| OpenSearch | Index/read/search, NDJSON bulk upload with trailing newline |

OpenSearch downloads and starts a search engine. Run its isolated test explicitly:

```sh
LOCALSTACK_AUTH_TOKEN_FILE="$HOME/.aws/.localstack-auth" \
  cargo test --offline --features localstack-tests --test localstack \
  opensearch_index_search_and_bulk_ndjson -- --ignored
```

CI runs it on scheduled/manual runs when the token secret is available. Path-based
OpenSearch and SQS routing avoid LocalStack wildcard DNS assumptions.

For token-free compatibility testing against the last pinned Community version:

```sh
LOCALSTACK_IMAGE_TAG=4.14.0 LOCALSTACK_VERIFY_SIGNATURES=0 \
  cargo test --offline --features localstack-tests --test localstack -- --test-threads=2
```

This explicitly disables the signature negative controls because that release
does not implement regular S3 header-signature validation. It is not a substitute
for the default validation-enabled run. `LOCALSTACK_IMAGE_TAG` is an explicit
version override; tests never silently downgrade an image or disable validation.

`docker-compose.yaml` is only for manual exploration. It uses a fixed local port;
the automated suite starts its own containers and does not use Compose.

## Optional real AWS smoke tests

These tests are ignored and feature-gated. They are never executed by default
or on pull requests. They verify STS and S3 against AWS's actual signature
validation. Use an existing dedicated, non-versioned test bucket and a test identity with
`s3:PutObject`, `s3:GetObject`, and `s3:DeleteObject` for the
`sigv4-proxy-tests/*` prefix. The object is uniquely named and deleted even when
response validation fails. No buckets or IAM roles are created.

```sh
AWS_REGION=us-east-1 AWS_PROXY_TEST_BUCKET=my-dedicated-test-bucket \
  cargo test --offline --features real-aws-tests --test aws_smoke -- --ignored
```

Normal AWS credential resolution applies only to this explicit suite.
`AWS_PROXY_TEST_ROLE_ARN` optionally exercises the proxy's AssumeRole provider;
that role needs access to the test prefix and the source identity needs
`sts:AssumeRole`. `AWS_PROXY_TEST_PREFIX` overrides the default object prefix.
`AWS_PROXY_TEST_S3_ENDPOINT` and `AWS_PROXY_TEST_STS_ENDPOINT` support other AWS
partitions. Temporary source credentials also exercise session-token signing.

The `aws-smoke.yaml` workflow uses GitHub OIDC and is disabled until repository
variable `AWS_SMOKE_ENABLED` is `true`. Configure `AWS_SMOKE_ROLE_ARN`,
`AWS_SMOKE_REGION`, and `AWS_SMOKE_BUCKET`. Optionally configure
`AWS_SMOKE_SIGNING_ROLE_ARN` for the proxy's separate signing role. It runs only
on trusted scheduled/manual events; no AWS credentials are exposed to PR code.
