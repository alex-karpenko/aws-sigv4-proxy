use anyhow::Result;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_credential_types::Credentials;
use dtor::dtor;
use std::{env, net::SocketAddr, thread};
use testcontainers::{
    ContainerAsync, Image, ImageExt,
    core::{ContainerPort, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};
use tokio::{
    runtime::Runtime,
    sync::{Mutex, OnceCell, RwLock},
};

const DISABLE_CONTAINER_DESTRUCTORS_ENV_NAME: &str = "DISABLE_CONTAINER_DESTRUCTORS";
const LOCALSTACK_IMAGE_NAME: &str = "localstack/localstack";
const LOCALSTACK_IMAGE_TAG: &str = "4.6";
const LOCALSTACK_PORT: u16 = 4566;
const LOCALSTACK_REGION: &str = "us-east-1";
const SERVICES: &[&str] = &["s3", "sqs", "dynamodb", "sts", "iam", "secretsmanager", "es"];

static CONTAINER: OnceCell<RwLock<Option<ContainerAsync<LocalStackImage>>>> = OnceCell::const_new();
static AWS_CONFIG: OnceCell<SdkConfig> = OnceCell::const_new();

#[derive(Default, Debug, Clone)]
struct LocalStackImage;

impl Image for LocalStackImage {
    fn name(&self) -> &str {
        LOCALSTACK_IMAGE_NAME
    }

    fn tag(&self) -> &str {
        LOCALSTACK_IMAGE_TAG
    }

    fn expose_ports(&self) -> &[ContainerPort] {
        static PORTS: &[ContainerPort] = &[ContainerPort::Tcp(LOCALSTACK_PORT)];
        PORTS
    }

    fn ready_conditions(&self) -> Vec<WaitFor> {
        vec![
            WaitFor::message_on_stdout("Ready."),
            WaitFor::http(
                HttpWaitStrategy::new("/_localstack/health")
                    .with_port(ContainerPort::Tcp(LOCALSTACK_PORT))
                    .with_response_matcher_async(|response| async move {
                        let body = response.text().await.unwrap_or_default();
                        SERVICES
                            .iter()
                            .all(|service| body.contains(&format!("\"{service}\": \"available\"")))
                    }),
            ),
        ]
    }
}

#[derive(Debug)]
pub struct LocalStack;

impl LocalStack {
    pub async fn start() -> Result<Self> {
        CONTAINER
            .get_or_try_init(|| async {
                let image = LocalStackImage
                    .with_env_var("SERVICES", SERVICES.join(","))
                    .with_env_var("DEBUG", "0");
                let container = image.start().await?;
                Ok::<_, anyhow::Error>(RwLock::new(Some(container)))
            })
            .await?;
        Ok(Self)
    }

    async fn container(&self) -> Result<tokio::sync::RwLockReadGuard<'_, Option<ContainerAsync<LocalStackImage>>>> {
        Ok(CONTAINER
            .get()
            .expect("LocalStack container has not been initialized")
            .read()
            .await)
    }

    pub async fn endpoint(&self) -> Result<String> {
        let guard = self.container().await?;
        let container = guard.as_ref().expect("LocalStack container has been removed");
        let host = container.get_host().await?;
        let port = container.get_host_port_ipv4(LOCALSTACK_PORT).await?;
        Ok(format!("http://{host}:{port}"))
    }

    pub async fn sdk_config(&self) -> SdkConfig {
        AWS_CONFIG
            .get_or_init(async || {
                let credentials = Credentials::new("localstack", "localstack", None, None, "test");
                aws_config::defaults(BehaviorVersion::latest())
                    .region(Region::new(LOCALSTACK_REGION))
                    .credentials_provider(credentials)
                    .endpoint_url(self.endpoint().await.unwrap())
                    .load()
                    .await
            })
            .await
            .clone()
    }

    /// SDK config that routes requests through the proxy instead of directly to LocalStack.
    pub async fn config_via_proxy(&self, proxy_addr: SocketAddr) -> SdkConfig {
        self.config_via_proxy_with_credentials(proxy_addr, "client").await
    }

    /// SDK config with a caller identity distinct from the proxy's signer.
    pub async fn config_via_proxy_with_credentials(&self, proxy_addr: SocketAddr, access_key_id: &str) -> SdkConfig {
        let credentials = Credentials::new(access_key_id, "client-secret", None, None, "test");
        aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(LOCALSTACK_REGION))
            .credentials_provider(credentials)
            .endpoint_url(format!("http://{proxy_addr}"))
            .load()
            .await
    }
}

#[dtor(unsafe)]
fn shutdown_test_containers() {
    static LOCK: Mutex<()> = Mutex::const_new(());

    if env::var(DISABLE_CONTAINER_DESTRUCTORS_ENV_NAME).is_err() {
        let _ = thread::spawn(|| {
            Runtime::new().unwrap().block_on(async {
                let _guard = LOCK.lock().await;
                if let Some(container) = CONTAINER.get() {
                    let mut container = container.write().await;
                    if let Some(old) = container.take() {
                        let _ = old.stop().await;
                        let _ = old.rm().await;
                    }
                }
            });
        })
        .join();
    }
}
