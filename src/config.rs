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
    #[arg(long, short = 'f', value_parser = Self::parse_forward_to)]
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
    #[arg(long, short = 'u', default_value_t = DEFAULT_UTILITY_PORT, value_parser = clap::value_parser!(u16))]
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

    /// Credential refresh look-ahead in seconds (legacy name; does not expire header signatures)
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

    pub async fn get_credentials_provider(&self, aws_config: &SdkConfig) -> anyhow::Result<SharedCredentialsProvider> {
        if let Some(role_arn) = self.assume_role.as_ref() {
            let provider = aws_config::sts::AssumeRoleProvider::builder(role_arn)
                .session_name(format!("{}-v{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")))
                .configure(aws_config)
                .build()
                .await;
            Ok(SharedCredentialsProvider::new(provider))
        } else {
            aws_config
                .credentials_provider()
                .ok_or_else(|| Error::msg("AWS credentials provider is not configured"))
        }
    }

    pub async fn apply_aws_config(self, aws_config: &SdkConfig) -> anyhow::Result<Self> {
        let region = self
            .region
            .clone()
            .or_else(|| aws_config.region().map(ToString::to_string))
            .filter(|region| !region.is_empty())
            .ok_or_else(|| Error::msg("AWS region is not configured; set --region or AWS_REGION"))?;
        Ok(Self {
            service: Some(self.get_service(&region)?),
            region: Some(region),
            ..self
        })
    }

    fn get_service(&self, region: &str) -> anyhow::Result<String> {
        if let Some(service) = &self.service {
            if service.is_empty() {
                Err(Error::msg("AWS signing service must not be empty"))
            } else {
                Ok(service.clone())
            }
        } else if let Some(service) = self.resolve_service_from_url(region) {
            Ok(service)
        } else {
            Err(Error::msg("unable to determine service"))
        }
    }

    fn resolve_service_from_url(&self, region: &str) -> Option<String> {
        let host = self.forward_to.host()?;
        let prefix = host
            .strip_suffix(".amazonaws.com")
            .or_else(|| host.strip_suffix(".amazonaws.com.cn"))
            .or_else(|| host.strip_suffix(".api.aws"))?;
        let parts = prefix.split('.').collect::<Vec<_>>();
        // Global endpoints need an explicit signing region, but use the same service name.
        let service = if parts.len() == 1 && ["s3", "sts", "iam"].contains(&parts[0]) {
            parts[0]
        } else if parts.last() == Some(&region) {
            let index = parts.len().checked_sub(2)?;
            if parts[index] == "dualstack" {
                *parts.get(index.checked_sub(1)?)?
            } else {
                parts[index]
            }
        } else if parts.len() >= 2 && parts[parts.len() - 2] == region {
            parts[parts.len() - 1]
        } else {
            return None;
        };
        let service = service
            .strip_suffix("-fips")
            .or_else(|| service.strip_prefix("fips-"))
            .unwrap_or(service);
        Some(
            match service {
                "email" => "ses",
                _ => service,
            }
            .to_owned(),
        )
    }

    pub fn parse_forward_to(value: &str) -> Result<Uri, String> {
        let uri: Uri = value.parse().map_err(|err: http::uri::InvalidUri| err.to_string())?;
        if !matches!(uri.scheme_str(), Some("http" | "https"))
            || uri.authority().is_none()
            || uri.host().is_none_or(str::is_empty)
        {
            return Err("forward-to must be an absolute http:// or https:// URL".into());
        }
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) || uri.path() != "/" || uri.query().is_some() {
            return Err(
                "forward-to must contain only a scheme and authority; request paths come from the caller".into(),
            );
        }
        Ok(uri)
    }

    fn parse_listen_on(s: &str) -> Result<SocketAddr, String> {
        if let Ok(addr) = s.parse::<SocketAddr>() {
            return Ok(addr);
        }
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

        Ok(SocketAddr::new(ip, port))
    }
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
            Ok("127.0.0.1:0".parse().unwrap())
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
    #[case("https://qqq.www.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://ec2.eu-west-1.www.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://ec2.eu-west-1.amazonaws.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://eu-west-1.ec2.amazonaws.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[case("https://ec2.eu-central-1.amazonaws.com", "eu-west-1", Some("ecr"), Some("ecr"))]
    #[tokio::test]
    async fn test_get_service(
        #[case] forward_to: String,
        #[case] region: String,
        #[case] service: Option<&str>,
        #[case] expected: Option<&str>,
    ) {
        let config = Config {
            forward_to: forward_to.parse().unwrap(),
            service: service.map(|s| s.to_string()),
            region: Some(region.clone()),
            assume_role: None,
            listen_on: "127.0.0.1:8080".parse().unwrap(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            signature_lifetime: None,
            no_verify_ssl: false,
            ca: None,
            cert: None,
            key: None,
            utility_port: 9090,
            request_id_header: crate::request_id::parse_header_name(crate::request_id::REQUEST_ID_HEADER).unwrap(),
        };

        let service = config.get_service(&region);
        if let Some(expected) = expected {
            assert_eq!(service.unwrap(), expected);
        } else {
            assert!(service.is_err());
        }
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    use rstest::rstest;

    fn config(args: &[&str]) -> Result<Config, clap::Error> {
        Config::try_parse_from(
            ["test", "--forward-to", "https://s3.us-east-1.amazonaws.com"]
                .into_iter()
                .chain(args.iter().copied()),
        )
    }

    #[rstest]
    #[case("--connect-timeout")]
    #[case("--request-timeout")]
    #[case("--signature-lifetime")]
    fn timeout_boundaries(#[case] option: &str) {
        for value in ["0", "3601", "-1", "oops"] {
            assert!(config(&[option, value]).is_err());
        }
        for value in ["1", "3600"] {
            assert!(config(&[option, value]).is_ok());
        }
    }

    #[test]
    fn certificate_and_key_are_required_together() {
        assert!(config(&["--cert", "cert.pem"]).is_err());
        assert!(config(&["--key", "key.pem"]).is_err());
        assert!(config(&["--cert", "cert.pem", "--key", "key.pem"]).is_ok());
        assert!(config(&["--request-id-header", "bad header"]).is_err());
        assert!(config(&["--service", ""]).unwrap().get_service("us-east-1").is_err());
    }

    #[test]
    fn forwarding_url_must_be_an_absolute_http_origin() {
        for url in [
            "localhost",
            "/path",
            "ftp://localhost",
            "https://user:pass@localhost",
            "http://localhost/prefix",
            "http://localhost/?query=1",
        ] {
            assert!(Config::parse_forward_to(url).is_err(), "{url}");
            assert!(Config::try_parse_from(["test", "--forward-to", url]).is_err(), "{url}");
        }
        for url in [
            "http://localhost:4566",
            "https://s3.us-east-1.amazonaws.com/",
            "http://[::1]:8080",
        ] {
            assert!(Config::parse_forward_to(url).is_ok(), "{url}");
        }
        assert_eq!(
            Config::parse_listen_on("[::1]:8080").unwrap(),
            "[::1]:8080".parse().unwrap()
        );
    }

    #[tokio::test]
    async fn explicit_region_does_not_require_sdk_region() {
        let cfg = config(&["--region", "eu-west-1", "--service", "s3"]).unwrap();
        let applied = cfg.apply_aws_config(&SdkConfig::builder().build()).await.unwrap();
        assert_eq!(applied.region.as_deref(), Some("eu-west-1"));
        assert!(
            config(&[])
                .unwrap()
                .apply_aws_config(&SdkConfig::builder().build())
                .await
                .is_err()
        );
        let sdk = SdkConfig::builder().region(Region::new("us-east-1")).build();
        assert_eq!(
            config(&[])
                .unwrap()
                .apply_aws_config(&sdk)
                .await
                .unwrap()
                .region
                .as_deref(),
            Some("us-east-1")
        );
    }

    #[rstest]
    #[case("https://bucket.s3.us-east-1.amazonaws.com", "us-east-1", Some("s3"))]
    #[case("https://bucket.s3.dualstack.us-east-1.amazonaws.com", "us-east-1", Some("s3"))]
    #[case("https://s3-fips.us-east-1.amazonaws.com", "us-east-1", Some("s3"))]
    #[case("https://fips-dynamodb.us-east-1.amazonaws.com", "us-east-1", Some("dynamodb"))]
    #[case("https://dynamodb.cn-north-1.amazonaws.com.cn", "cn-north-1", Some("dynamodb"))]
    #[case("https://sqs.us-east-1.api.aws", "us-east-1", Some("sqs"))]
    #[case("https://s3.amazonaws.com", "us-east-1", Some("s3"))]
    #[case("https://sts.amazonaws.com", "us-east-1", Some("sts"))]
    #[case("https://iam.amazonaws.com", "us-east-1", Some("iam"))]
    #[case("https://email.us-east-1.amazonaws.com", "us-east-1", Some("ses"))]
    #[case("https://search-domain.us-east-1.es.amazonaws.com", "us-east-1", Some("es"))]
    #[case("https://vpc-domain-id.us-east-1.es.amazonaws.com", "us-east-1", Some("es"))]
    #[case("https://s3.us-east-1.amazonaws.com.example.org", "us-east-1", None)]
    #[case("https://s3.us-west-2.amazonaws.com", "us-east-1", None)]
    fn endpoint_variants(#[case] url: &str, #[case] region: &str, #[case] expected: Option<&str>) {
        let mut cfg = config(&[]).unwrap();
        cfg.forward_to = url.parse().unwrap();
        assert_eq!(cfg.resolve_service_from_url(region).as_deref(), expected);
    }
}

#[cfg(test)]
mod provider_validation_tests {
    use super::*;

    #[tokio::test]
    async fn missing_credentials_provider_returns_an_error() {
        let config = Config::parse_from(["test", "--forward-to", "https://localhost"]);
        let error = config
            .get_credentials_provider(&SdkConfig::builder().build())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("credentials provider"));
    }
}
