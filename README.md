# aws-sigv4-proxy

<p>
<a href="https://github.com/alex-karpenko/aws-sigv4-proxy/actions/workflows/ci.yaml" rel="nofollow"><img src="https://img.shields.io/github/actions/workflow/status/alex-karpenko/aws-sigv4-proxy/ci.yaml?label=ci" alt="CI status"></a>
<a href="https://github.com/alex-karpenko/aws-sigv4-proxy/actions/workflows/audit.yaml" rel="nofollow"><img src="https://img.shields.io/github/actions/workflow/status/alex-karpenko/aws-sigv4-proxy/audit.yaml?label=audit" alt="Audit status"></a>
<a href="https://github.com/alex-karpenko/aws-sigv4-proxy/actions/workflows/publish-image.yaml" rel="nofollow"><img src="https://img.shields.io/github/actions/workflow/status/alex-karpenko/aws-sigv4-proxy/publish-image.yaml?label=publish" alt="Docker image publishing status"></a>
<a href="https://app.codecov.io/github/alex-karpenko/aws-sigv4-proxy" rel="nofollow"><img src="https://img.shields.io/codecov/c/github/alex-karpenko/aws-sigv4-proxy" alt="License"></a>
<a href="https://github.com/alex-karpenko/aws-sigv4-proxy/blob/HEAD/LICENSE" rel="nofollow"><img src="https://img.shields.io/github/license/alex-karpenko/aws-sigv4-proxy" alt="License"></a>
</p>

**aws-sigv4-proxy** is a tiny proxy service that signs each request using [AWS SigV4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html)
and makes possible accessing AWS services with authentication from callers (services)
which are unable to authenticate themselves against AWS.

For now, this is just a pet project in development. It's not thoroughly tested yet, so patches will be here soon.

## How to use

The easiest way to run `aws-sigv4-proxy` is to use [Docker image](#docker-image).
If you use Kubernetes to run workload, you can use [Helm chart](#helm-chart) to configure and deploy `aws-sigv4-proxy`.
The third way to run `aws-sigv4-proxy` is to [build native Rust binary](#build-your-own-binary) using Cargo utility and
run it.

### Docker image

Use the following command to get usage help, the same as running it with `--help` command line option:

```bash
docker run --rm alexkarpenko/aws-sigv4-proxy:latest
```

Typical output is:

```console
Proxy to apply AWS SigV4 to requests

Usage: aws-sigv4-proxy [OPTIONS] --forward-to <FORWARD_TO>

Options:
  -f, --forward-to <FORWARD_TO>
          URL of the AWS service to forward requests to
  -s, --service <SERVICE>
          AWS signing service name (default is detected from the URL)
  -r, --region <REGION>
          Override signing region (default is detected from the AWS config)
  -a, --assume-role <ASSUME_ROLE>
          Assume role ARN to use for signing requests
  -l, --listen-on <LISTEN_ON>
          Port and optional IP address to listen on [default: 0.0.0.0:8080]
  -u, --utility-port <UTILITY_PORT>
          Port to respond on health checks and metrics requests [default: 9090]
      --connect-timeout <CONNECT_TIMEOUT>
          Proxy connect timeout in seconds [default: 10]
      --request-timeout <REQUEST_TIMEOUT>
          Proxy request timeout in seconds [default: 30]
      --signature-lifetime <SIGNATURE_LIFETIME>
          Credential refresh look-ahead in seconds (legacy name; does not expire header signatures)
      --ca <CA>
          Path to a custom root CA bundle file (use system bundle by default)
      --no-verify-ssl
          Skip SSL verification for outgoing connections
  -c, --cert <CERT>
          Path to a server certificates file bundle (enables TLS, disabled by default)
  -k, --key <KEY>
          Path to certificate's private key file (enables TLS, disabled by default)
      --request-id-header <REQUEST_ID_HEADER>
          Header to read and echo the request ID from [default: x-request-id]
  -h, --help
          Print help
  -V, --version
          Print version
```

#### `--forward-to`
The only mandatory parameter is the HTTP or HTTPS origin of the AWS service to
forward signed requests to, for example an OpenSearch VPC endpoint or an S3
endpoint. Supply only the scheme, hostname, and optional port. Paths and queries
come from the caller; a base path, query, or user information is rejected.

#### `--service`, `--region`

By parsing forward-to URL, `aws-sigv4-proxy` tris to resolve service to sign requests for.
In case it's impossible to detect service, it should be implicitly specified using `--service` option.

The same is about service's region: `aws-sigv4-proxy` tries to determine a region from the current AWS config,
but it may be specified (or overridden) implicitly using `--region` option.

#### `--assume-role`

It's possible to specify an IAM role ARN to use for signing requests.
In such a case current AWS IAM entity has to have permission to assume that role.

Another way to achieve this is to specify a role to assume in AWS config.

#### `--listen-on`, `--utility-port`

By default, proxy accepts requests on all host's IP addresses and port 8080.
This may be overridden using `--listen-on`. Port `0` asks the OS to assign an
available port; both listener addresses are written to the startup log. This also
applies to `--utility-port`. IPv6 listen addresses use `[::1]:8080` syntax.

Utility port is used to response on health checks on `/health` path
and to provide Prometheus metrics on `/metrics` path (isn't implemented yet).

#### `--connect-timeout`, `--request-timeout`

Connect timeout (in seconds) defines maximum time from opening connection to the target service endpoint up to accepting it by remote.

Request timeout bounds reading the incoming request body and, separately,
resolving credentials, signing, and receiving the complete upstream response.
Incomplete request bodies return 408; upstream/signing timeouts return 504.

#### `--signature-lifetime`

This legacy option adjusts the credential refresh look-ahead. It does not set an
expiration on the Authorization header: the proxy uses header-based SigV4, and
the SDK's `expires_in` setting applies only to presigned URLs. AWS enforces its
own signature-age and credential-expiration rules.

#### `--ca`, `--no-verify-ssl`

By default, to verify target's SSL certificates `aws-sigv4-proxy` uses a system trusted root CA bundle
or Mozilla WebPKI bundle if system one is unavailable.
You may specify a path to file in PEM format with a custom root CA bundle.
It's useful when you operate in some kind of isolated environment with TLS inspecting firewall for outgoing connections.

Or you can use the second **_dangerous_** option to disable SSL verification completely.

#### `--cert`, `--key`

By default, `aws-sigv4-proxy` accepts non-encrypted connection (without TLS).
To force using SSL for incoming connections, you should specify a path to valid SSL certificate and its private key,
both are in the PEM format.

File with SSL certificate may contain intermediate certificates (chain) as well.

### Request ID

Every request handled by `aws-sigv4-proxy` gets a request ID which is included in its debug log records and returned in
the `X-Request-Id` response header. To correlate proxy logs with a specific caller request, send the `X-Request-Id`
header yourself — its value will be reused. Otherwise, a random UUID v4 is generated for the request. The header is
also forwarded to the upstream service. Use `--request-id-header` to read and echo a different header (for example,
`X-Correlation-Id`).

### Helm chart

To add Helm repository:

```bash
helm repo add alex-karpenko https://alex-karpenko.github.io/helm-charts
helm repo update
```

To deploy Helm release,
create your own values file with overrides of the default values (or provide values via `--set` command line parameters)
and deploy it to your K8s cluster:

```bash
helm install aws-sigv4-proxy alex-karpenko/aws-sigv4-proxy -f my-values.yaml
```

Please explore the default chart's [`values.yaml`](https://github.com/alex-karpenko/helm-charts/blob/main/charts/aws-sigv4-proxy/values.yaml) file to get known about all possible parameters.

### Build your own binary

Since `aws-sigv4-proxy` is written in Rust, you can use standard Rust tools to build binary for any platform you need.
Of course, you have to have [Rust](https://rust-lang.org) tool-chain installed.

```bash
cargo build --release
```

And run it:

```bash
target/release/aws-sigv4-proxy --help
```

### AWS Credentials

AWS credentials should be provided in any acceptable way [as AWS recommends](https://docs.aws.amazon.com/sdkref/latest/guide/creds-config-files.html):
- using shared config and credentials files in `~/.aws/` folder;
- via environment variables;
- IAM roles assumed using WebIdentity (EKS case);
- EC2 instance metadata;
- any other supported way.

Anyway, with security reason, there is no way to provide credentials directly to `aws-sigv4-proxy`.

## Testing

See [the testing guide](tests/README.md) for the Docker-free suite, LocalStack
service matrix with S3 signature verification, OpenSearch tests, and optional
real-AWS smoke tests.

The proxy buffers request and response bodies. It accepts ordinary HTTP chunked
transfer encoding but rejects incoming `aws-chunked` payloads with 400 because
re-signing embedded AWS chunk signatures is not supported. HTTP trailers are not
forwarded. Header values that cannot be represented as UTF-8 return 400.

## TODO

- [ ] Improve errors handling.
- [x] Expand unit, HTTP/TLS, and AWS service integration tests.
- [ ] More and hard testing with real load in real environments.
- [ ] Add metrics.

## Credits

There are at least two other projects with the similar functionality, but unfortunately, with some minor issues:
- [aws-es-proxy](https://github.com/abutaha/aws-es-proxy) by [abutaha](https://github.com/abutaha) - isn't supported for more than 2 years;
- [aws-sigv4-proxy](https://github.com/awslabs/aws-sigv4-proxy) by [awslabs](https://github.com/awslabs) - has at least [one unresolved issue](https://github.com/awslabs/aws-sigv4-proxy/issues/67) which makes it unusable in some circumstances I encountered with.

## License

This project is licensed under the [MIT license](LICENSE).
