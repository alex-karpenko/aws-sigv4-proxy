use anyhow::Error;
use aws_config::{AppName, BehaviorVersion, Region, SdkConfig};
use aws_credential_types::provider::SharedCredentialsProvider;
use aws_smithy_runtime::client::identity::IdentityCache;
use clap::Parser;
use http::{HeaderName, Uri};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

pub const DEFAULT_CONNECT_TIMEOUT: u64 = 10;
pub const DEFAULT_REQUEST_TIMEOUT: u64 = 30;
pub const DEFAULT_LISTEN_ON: &str = "0.0.0.0:8080";
pub const DEFAULT_UTILITY_PORT: u16 = 9090;

const DEFAULT_IDENTITY_CACHE_BUFFER_TIME: Duration = Duration::from_secs(60);
// Keep the buffer below the SDK's 15-minute default expiration so credentials
// without an explicit expiry are still cached instead of expiring immediately.
const MAX_IDENTITY_CACHE_BUFFER_TIME: Duration = Duration::from_secs(300);
const MIN_IDENTITY_CACHE_DEFAULT_EXPIRATION: Duration = Duration::from_secs(15 * 60);

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Config {
    /// URL of the AWS service to forward requests to
    #[arg(long, short = 'f')]
    pub forward_to: Uri,

    /// AWS signing service name (default is detected from the URL)
    #[arg(long, short = 's')]
    pub service: Option<String>,

    /// Override signing region (default is detected from the AWS config)
    #[arg(long, short = 'r')]
    pub region: Option<String>,

    /// Assume role ARN to use for signing requests
    #[arg(long, short = 'a')]
    pub assume_role: Option<String>,

    /// Port and optional IP address to listen on
    #[arg(long, short = 'l', default_value = DEFAULT_LISTEN_ON, value_parser = Config::parse_listen_on)]
    pub listen_on: SocketAddr,

    /// Port to respond on health checks and metrics requests
    #[arg(long, short = 'u', default_value_t = DEFAULT_UTILITY_PORT, value_parser = clap::value_parser!(u16).range(1..=65535))]
    pub utility_port: u16,

    /// Header to read and echo the request ID from
    #[arg(long, default_value = crate::request_id::REQUEST_ID_HEADER, value_parser = crate::request_id::parse_header_name)]
    pub request_id_header: HeaderName,

    /// Proxy connect timeout in seconds
    #[arg(long, default_value_t = DEFAULT_CONNECT_TIMEOUT, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub connect_timeout: u64,

    /// Proxy request timeout in seconds
    #[arg(long, default_value_t = DEFAULT_REQUEST_TIMEOUT, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub request_timeout: u64,

    /// Signature expiration timeout in seconds
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub signature_lifetime: Option<u64>,

    /// Path to a custom root CA bundle file (use a system bundle by default)
    #[arg(long)]
    pub ca: Option<PathBuf>,

    /// Skip SSL verification for outgoing connections
    #[arg(long, default_value = "false")]
    pub no_verify_ssl: bool,

    /// Path to a server certificates file bundle (enables TLS, disabled by default)
    #[arg(long, short = 'c', requires = "key")]
    pub cert: Option<PathBuf>,

    /// Path to certificate's private key file (enables TLS, disabled by default)
    #[arg(long, short = 'k', requires = "cert")]
    pub key: Option<PathBuf>,
}

impl Config {
    pub async fn load_default_aws_config(&self) -> anyhow::Result<SdkConfig> {
        let buffer_time = self.identity_cache_buffer_time();
        let default_expiration = (buffer_time + Duration::from_secs(60)).max(MIN_IDENTITY_CACHE_DEFAULT_EXPIRATION);
        let identity_cache = IdentityCache::lazy()
            .buffer_time(buffer_time)
            .default_expiration(default_expiration)
            .build();
        let aws_config = aws_config::defaults(BehaviorVersion::latest()).identity_cache(identity_cache);

        // Set region if provided
        let aws_config = if let Some(region) = &self.region {
            aws_config.region(Region::new(region.clone()))
        } else {
            aws_config
        };

        // Finish config
        Ok(aws_config.app_name(AppName::new(env!("CARGO_PKG_NAME"))?).load().await)
    }

    fn identity_cache_buffer_time(&self) -> Duration {
        self.signature_lifetime
            .map(Duration::from_secs)
            .unwrap_or(Duration::ZERO)
            .saturating_add(DEFAULT_IDENTITY_CACHE_BUFFER_TIME)
            .min(MAX_IDENTITY_CACHE_BUFFER_TIME)
    }

    pub async fn get_credentials_provider(&self, aws_config: &SdkConfig) -> SharedCredentialsProvider {
        if let Some(role_arn) = self.assume_role.as_ref() {
            let provider = aws_config::sts::AssumeRoleProvider::builder(role_arn)
                .session_name(format!("{}-v{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")))
                .configure(aws_config)
                .build()
                .await;
            SharedCredentialsProvider::new(provider)
        } else {
            aws_config
                .credentials_provider()
                .expect("AWS credentials provider is not configured")
                .clone()
        }
    }

    pub async fn apply_aws_config(self, aws_config: &SdkConfig) -> anyhow::Result<Self> {
        let region = match &self.region {
            Some(region) => region.clone(),
            None => aws_config
                .region()
                .ok_or_else(|| Error::msg("unable to determine region from AWS config"))?
                .to_string(),
        };
        let service = self.get_service(&region)?;
        // Shared Location endpoints need the request path to finish inference.
        let fixed_scope = self.legacy_location_prefix(&service).is_none();
        Ok(Self {
            service: fixed_scope.then_some(service),
            region: Some(region),
            ..self
        })
    }

    pub(crate) fn get_service(&self, region: &str) -> anyhow::Result<String> {
        if let Some(service) = &self.service {
            Ok(signing_service_from_endpoint(service).to_owned())
        } else if let Some(service) = self.resolve_service_from_url(region) {
            Ok(service)
        } else {
            Err(Error::msg("unable to determine service"))
        }
    }

    pub(crate) fn legacy_location_prefix(&self, service: &str) -> Option<&'static str> {
        match (self.service.as_deref(), service) {
            (None, "geo-maps") => Some("/maps/v0/"),
            (None, "geo-places") => Some("/places/v0/"),
            (None, "geo-routes") => Some("/routes/v0/"),
            _ => None,
        }
    }

    /// Resolves the signing service name from an AWS endpoint hostname.
    ///
    /// Supported forms include `service.region.amazonaws.com`,
    /// `region.service.amazonaws.com`, dualstack endpoints, VPC endpoint
    /// hostnames and the China `amazonaws.com.cn` partition.
    fn resolve_service_from_url(&self, region: &str) -> Option<String> {
        let host = self.forward_to.host()?;
        let parts = host.split('.').collect::<Vec<&str>>();

        // Longest suffixes must be checked first: `vpce.amazonaws.com.cn`
        // also ends with `amazonaws.com.cn`, and `vpce.amazonaws.com` also
        // ends with `amazonaws.com`.
        let labels = match parts.as_slice() {
            [.., "api", "amazonwebservices", "com", "cn"] | [.., "vpce", "amazonaws", "com", "cn"] => {
                &parts[..parts.len() - 4]
            }
            [.., "amazonaws", "com", "cn"] | [.., "vpce", "amazonaws", "com"] => &parts[..parts.len() - 3],
            [.., "amazonaws", "com"] | [.., "api", "aws"] => &parts[..parts.len() - 2],
            _ => return None,
        };

        // Dualstack endpoints carry an extra `dualstack` label before the region.
        let mut labels = labels
            .iter()
            .copied()
            .filter(|label| *label != "dualstack")
            .collect::<Vec<_>>();

        let region_index = if labels.last() == Some(&region) {
            labels.len() - 1
        } else if labels.len() >= 2 && labels[labels.len() - 2] == region {
            labels.len() - 2
        } else {
            return None;
        };
        labels.remove(region_index);

        // Match the longest known service suffix. A bucket, account, resource
        // type or VPC endpoint ID may precede it, including in combination.
        let last = labels.last().filter(|label| !label.starts_with("vpce-"))?;
        let endpoint = labels
            .iter()
            .map(|label| normalize_endpoint_label(label))
            .collect::<Vec<_>>()
            .join(".");
        let mut suffix = endpoint.as_str();
        while let Some((_, shorter)) = suffix.split_once('.') {
            if let Some(service) = crate::aws_signing_names::signing_name_for_endpoint(suffix) {
                return Some(service.to_owned());
            }
            suffix = shorter;
        }
        Some(signing_service_from_endpoint(last).to_owned())
    }

    fn parse_listen_on(s: &str) -> Result<SocketAddr, String> {
        let splitted = s.split(':').collect::<Vec<&str>>();
        if splitted.len() != 2 {
            return Err("invalid listen address".to_string());
        }
        let ip: IpAddr = if splitted[0].is_empty() {
            IpAddr::from([0, 0, 0, 0])
        } else {
            splitted[0].parse().map_err(|_| String::from("invalid IP address"))?
        };
        let port: u16 = splitted[1].parse().map_err(|_| String::from("invalid port"))?;

        if port == 0 {
            return Err("invalid port".to_string());
        }

        Ok(SocketAddr::new(ip, port))
    }

    #[cfg(test)]
    pub(crate) fn for_tests(forward_to: impl Into<String>, service: Option<&str>, region: Option<&str>) -> Self {
        Self {
            forward_to: forward_to.into().parse().unwrap(),
            service: service.map(str::to_owned),
            region: region.map(str::to_owned),
            assume_role: None,
            listen_on: "127.0.0.1:8080".parse().unwrap(),
            utility_port: DEFAULT_UTILITY_PORT,
            request_id_header: crate::request_id::parse_header_name(crate::request_id::REQUEST_ID_HEADER).unwrap(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            signature_lifetime: None,
            ca: None,
            no_verify_ssl: false,
            cert: None,
            key: None,
        }
    }
}

/// Removes the DNS-only `-fips` suffix from an endpoint label.
fn normalize_endpoint_label(label: &str) -> &str {
    label.strip_suffix("-fips").unwrap_or(label)
}

/// Maps an endpoint hostname label to the SigV4 signing service name.
///
/// FIPS endpoints keep `-fips` in DNS but sign with the base service name.
/// DNS codes that differ from the credential-scope name are resolved from the
/// generated AWS model table. Endpoint inference and explicit `--service`
/// values are both canonicalized through this mapping.
pub(crate) fn signing_service_from_endpoint(service: &str) -> &str {
    let service = normalize_endpoint_label(service);
    // Composite endpoint labels are not standalone AWS models, so they are not
    // present in the generated table.
    match service {
        "s3-control" | "s3-accesspoint" => return "s3",
        "ddb" | "streams-ddb" => return "dynamodb",
        "bedrock-runtime" | "bedrock-agent-runtime" | "bedrock-agent" => return "bedrock",
        _ => {}
    }
    crate::aws_signing_names::signing_name_for_endpoint(&service.to_ascii_lowercase()).unwrap_or(service)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[test]
    fn test_parse_listen_on() {
        assert_eq!(
            Config::parse_listen_on("127.0.0.1:8080"),
            Ok(SocketAddr::new("127.0.0.1".parse().unwrap(), 8080))
        );
        assert_eq!(
            Config::parse_listen_on("0.0.0.0:8080"),
            Ok(SocketAddr::new("0.0.0.0".parse().unwrap(), 8080))
        );
        assert_eq!(
            Config::parse_listen_on(":12345"),
            Ok(SocketAddr::new("0.0.0.0".parse().unwrap(), 12345))
        );
        assert_eq!(
            Config::parse_listen_on("127.0.0.1:0"),
            Err(String::from("invalid port"))
        );
        assert_eq!(Config::parse_listen_on("127.0.0.1:"), Err(String::from("invalid port")));
        assert_eq!(
            Config::parse_listen_on("127.0.0.1"),
            Err(String::from("invalid listen address"))
        );
        assert_eq!(
            Config::parse_listen_on("192.168.256.321.0.0.1:8080"),
            Err(String::from("invalid IP address"))
        );
        assert_eq!(
            Config::parse_listen_on("127.0.0.1:65536"),
            Err(String::from("invalid port"))
        );
        assert_eq!(
            Config::parse_listen_on("12345:12345"),
            Err(String::from("invalid IP address"))
        );
    }

    #[rstest]
    #[case(None, 60)]
    #[case(Some(120), 180)]
    #[case(Some(3600), 300)]
    fn test_identity_cache_buffer_time(#[case] signature_lifetime: Option<u64>, #[case] expected_secs: u64) {
        let lifetime = signature_lifetime.map(|value| value.to_string());
        let mut args = vec!["test", "--forward-to", "http://localhost"];
        if let Some(lifetime) = &lifetime {
            args.extend(["--signature-lifetime", lifetime]);
        }

        let config = Config::parse_from(args);
        assert_eq!(config.identity_cache_buffer_time(), Duration::from_secs(expected_secs));
    }

    #[test]
    fn test_request_id_header_option() {
        let config = Config::parse_from([
            "test",
            "--forward-to",
            "http://localhost",
            "--request-id-header",
            "X-Correlation-Id",
        ]);
        assert_eq!(config.request_id_header, "x-correlation-id");

        let config = Config::parse_from(["test", "--forward-to", "http://localhost"]);
        assert_eq!(config.request_id_header, crate::request_id::REQUEST_ID_HEADER);
    }

    #[rstest]
    #[case("https://qqq.www.com", "eu-west-1", None, None)]
    #[case("https://ec2.eu-west-1.www.com", "eu-west-1", None, None)]
    #[case("https://ec2.eu-west-1.amazonaws.com", "eu-west-1", None, Some("ec2"))]
    #[case("https://eu-west-1.ec2.amazonaws.com", "eu-west-1", None, Some("ec2"))]
    #[case("https://ec2.eu-central-1.amazonaws.com", "eu-west-1", None, None)]
    #[case(
        "https://execute-api.eu-west-1.amazonaws.com",
        "eu-west-1",
        None,
        Some("execute-api")
    )]
    #[case("https://s3.dualstack.eu-west-1.amazonaws.com", "eu-west-1", None, Some("s3"))]
    #[case("https://s3.cn-north-1.amazonaws.com.cn", "cn-north-1", None, Some("s3"))]
    #[case("https://s3.us-east-1.api.aws", "us-east-1", None, Some("s3"))]
    #[case(
        "https://123456789012.s3-control.dualstack.us-east-1.amazonaws.com",
        "us-east-1",
        None,
        Some("s3")
    )]
    #[case(
        "https://123456789012.s3-control-fips.dualstack.us-east-1.amazonaws.com",
        "us-east-1",
        None,
        Some("s3")
    )]
    #[case(
        "https://my-ap-123456789012.s3-accesspoint.dualstack.us-east-1.amazonaws.com",
        "us-east-1",
        None,
        Some("s3")
    )]
    #[case(
        "https://my-ap-123456789012.s3-accesspoint-fips.dualstack.us-east-1.amazonaws.com",
        "us-east-1",
        None,
        Some("s3")
    )]
    #[case("https://s3-control.us-east-1.amazonaws.com", "us-east-1", None, Some("s3"))]
    #[case("https://s3-fips.dualstack.us-east-1.amazonaws.com", "us-east-1", None, Some("s3"))]
    #[case("https://bedrock-runtime.us-east-1.api.aws", "us-east-1", None, Some("bedrock"))]
    #[case("https://bedrock-runtime-fips.us-east-1.api.aws", "us-east-1", None, Some("bedrock"))]
    #[case("https://sqs-fips.us-east-1.api.aws", "us-east-1", None, Some("sqs"))]
    #[case("https://sts-fips.us-east-1.api.aws", "us-east-1", None, Some("sts"))]
    #[case(
        "https://secretsmanager-fips.us-east-1.api.aws",
        "us-east-1",
        None,
        Some("secretsmanager")
    )]
    #[case(
        "https://bedrock-runtime.us-east-1.amazonaws.com",
        "us-east-1",
        None,
        Some("bedrock")
    )]
    #[case(
        "https://bedrock-agent-runtime.us-east-1.api.aws",
        "us-east-1",
        None,
        Some("bedrock")
    )]
    #[case("https://bedrock-agent.us-east-1.api.aws", "us-east-1", None, Some("bedrock"))]
    #[case("https://email.us-east-1.api.aws", "us-east-1", None, Some("ses"))]
    #[case("https://appconfigdata.us-east-1.api.aws", "us-east-1", None, Some("appconfig"))]
    #[case("https://streams-dynamodb.us-east-1.api.aws", "us-east-1", None, Some("dynamodb"))]
    #[case("https://routes.geo.us-east-1.api.aws", "us-east-1", None, Some("geo-routes"))]
    #[case("https://places.geo.us-east-1.api.aws", "us-east-1", None, Some("geo-places"))]
    #[case("https://maps.geo.us-east-1.api.aws", "us-east-1", None, Some("geo-maps"))]
    #[case("https://routes.geo-fips.us-east-1.api.aws", "us-east-1", None, Some("geo-routes"))]
    #[case("https://sms-voice.pinpoint.us-east-1.api.aws", "us-east-1", None, Some("sms-voice"))]
    #[case(
        "https://sts.cn-north-1.api.amazonwebservices.com.cn",
        "cn-north-1",
        None,
        Some("sts")
    )]
    #[case(
        "https://vpce-0123456789abcdef0-01234567.s3.us-east-1.vpce.amazonaws.com",
        "us-east-1",
        None,
        Some("s3")
    )]
    #[case(
        "https://my-bucket.s3.cn-northwest-1.vpce.amazonaws.com.cn",
        "cn-northwest-1",
        None,
        Some("s3")
    )]
    #[case(
        "https://bucket.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com",
        "us-east-1",
        None,
        Some("s3")
    )]
    #[case(
        "https://accesspoint.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com",
        "us-east-1",
        None,
        Some("s3")
    )]
    #[case(
        "https://control.vpce-1a2b3c4d-5e6f.s3-fips.us-east-1.vpce.amazonaws.com",
        "us-east-1",
        None,
        Some("s3")
    )]
    #[case("https://vpce-archive.s3.us-east-1.amazonaws.com", "us-east-1", None, Some("s3"))]
    #[case("https://vpce-1a2b3c4d-5e6f.us-east-1.vpce.amazonaws.com", "us-east-1", None, None)]
    #[case("https://s3.dualstack.eu-west-1.amazonaws.com", "us-east-1", None, None)]
    #[case("https://qqq.www.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://ec2.eu-west-1.www.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://ec2.eu-west-1.amazonaws.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://eu-west-1.ec2.amazonaws.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://ec2.eu-central-1.amazonaws.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://s3-fips.us-east-1.amazonaws.com", "us-east-1", Some("s3-fips"), Some("s3"))]
    #[case("https://sqs-fips.us-east-1.api.aws", "us-east-1", Some("sqs-fips"), Some("sqs"))]
    #[case(
        "https://bedrock-runtime-fips.us-east-1.api.aws",
        "us-east-1",
        Some("bedrock-runtime-fips"),
        Some("bedrock")
    )]
    #[case(
        "https://bedrock-agent-runtime.us-east-1.api.aws",
        "us-east-1",
        Some("bedrock-agent-runtime"),
        Some("bedrock")
    )]
    #[case("https://qqq.www.com", "us-east-1", Some("email"), Some("ses"))]
    #[case("https://qqq.www.com", "us-east-1", Some("appconfigdata"), Some("appconfig"))]
    #[case("https://qqq.www.com", "us-east-1", Some("streams-dynamodb"), Some("dynamodb"))]
    #[case(
        "https://sts.cn-north-1.amazonaws.com.cn",
        "cn-north-1",
        Some("sts-fips"),
        Some("sts")
    )]
    #[case(
        "https://123456789012.s3-control.dualstack.us-east-1.amazonaws.com",
        "us-east-1",
        Some("custom-signing-name"),
        Some("custom-signing-name")
    )]
    fn test_get_service(
        #[case] forward_to: String,
        #[case] region: String,
        #[case] service: Option<&str>,
        #[case] expected: Option<&str>,
    ) {
        let config = Config::for_tests(forward_to, service, Some(&region));

        let resolved = config.get_service(&region);
        if let Some(expected) = expected {
            assert_eq!(resolved.unwrap(), expected);
        } else {
            assert!(resolved.is_err());
        }
    }

    #[test]
    fn resolver_matches_botocore_us_east_1_dualstack_models() {
        let fixture = include_str!("../tests/data/botocore-1.44.13-us-east-1-dualstack.tsv");
        let mut cases = 0;

        for line in fixture.lines() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (host, expected) = line.split_once('\t').unwrap();
            let config = Config::for_tests(format!("https://{host}"), None, Some("us-east-1"));
            assert_eq!(
                config.resolve_service_from_url("us-east-1").as_deref(),
                Some(expected),
                "{host}"
            );
            cases += 1;
        }

        assert_eq!(cases, 321);
    }

    #[rstest]
    #[case(vec!["test", "--forward-to", "http://localhost", "--listen-on", "127.0.0.1:0"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--listen-on", "[::1]:8080"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--utility-port", "0"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--utility-port", "65536"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--connect-timeout", "0"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--request-timeout", "3601"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--signature-lifetime", "0"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--request-id-header", "invalid header"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--cert", "cert.pem"])]
    #[case(vec!["test", "--forward-to", "http://localhost", "--key", "key.pem"])]
    #[case(vec!["test", "--forward-to", "http://"])]
    fn test_invalid_cli_options(#[case] args: Vec<&str>) {
        assert!(Config::try_parse_from(args).is_err());
    }

    #[tokio::test]
    async fn apply_aws_config_reports_missing_region() {
        let config = Config::for_tests("http://localhost", Some("s3"), None);
        let aws_config = SdkConfig::builder().build();

        let err = config.apply_aws_config(&aws_config).await.unwrap_err();
        assert!(err.to_string().contains("region"), "{err:#}");
    }

    #[tokio::test]
    async fn apply_aws_config_fills_region_and_service() {
        let config = Config::for_tests("https://s3.eu-west-1.amazonaws.com", None, None);
        let aws_config = SdkConfig::builder().region(Region::new("eu-west-1")).build();

        let config = config.apply_aws_config(&aws_config).await.unwrap();
        assert_eq!(config.region.as_deref(), Some("eu-west-1"));
        assert_eq!(config.service.as_deref(), Some("s3"));
    }

    #[tokio::test]
    async fn apply_aws_config_canonicalizes_explicit_service() {
        let config = Config::for_tests("http://localhost", Some("s3-fips"), None);
        let aws_config = SdkConfig::builder().region(Region::new("us-east-1")).build();

        let config = config.apply_aws_config(&aws_config).await.unwrap();
        assert_eq!(config.service.as_deref(), Some("s3"));
    }
}
