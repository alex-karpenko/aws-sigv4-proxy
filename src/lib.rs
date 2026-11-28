pub mod client;
pub mod config;
pub mod credentials;
pub mod proxy;
pub mod request_id;
pub mod signals;
pub mod signer;
pub mod utils;

#[cfg(test)]
mod tests {
    use aws_config::{BehaviorVersion, SdkConfig, meta::region::RegionProviderChain};
    use aws_credential_types::Credentials;
    use dtor::dtor;
    use std::{env, thread};
    use testcontainers::{
        ContainerAsync, Image, ImageExt,
        core::{Mount, WaitFor},
        runners::AsyncRunner,
    };
    use tokio::{
        runtime::Runtime,
        sync::{Mutex, OnceCell, RwLock},
    };

    const DISABLE_CONTAINER_DESTRUCTORS_ENV_NAME: &str = "DISABLE_CONTAINER_DESTRUCTORS";
    const LOCALSTACK_IMAGE_NAME: &str = "localstack/localstack";
    const LOCALSTACK_IMAGE_TAG: &str = "4.6";
    const LOCALSTACK_IMAGE_DEFAULT_WAIT: u64 = 3000;
    const LOCALSTACK_DEFAULT_PORT: u16 = 4566;

    static LOCALSTACK_CONTAINER: OnceCell<RwLock<Option<ContainerAsync<LocalStackImage>>>> = OnceCell::const_new();

    #[derive(Default, Debug, Clone)]
    pub struct LocalStackImage {}

    impl Image for LocalStackImage {
        fn name(&self) -> &str {
            LOCALSTACK_IMAGE_NAME
        }

        fn tag(&self) -> &str {
            LOCALSTACK_IMAGE_TAG
        }

        fn ready_conditions(&self) -> Vec<WaitFor> {
            vec![
                WaitFor::message_on_stdout("Ready."),
                WaitFor::millis(LOCALSTACK_IMAGE_DEFAULT_WAIT),
            ]
        }
    }

    #[derive(Debug)]
    pub struct LocalStack;

    fn localstack_container() -> &'static RwLock<Option<ContainerAsync<LocalStackImage>>> {
        LOCALSTACK_CONTAINER
            .get()
            .expect("LocalStack container has not been initialized")
    }

    impl LocalStack {
        pub async fn new(name: &str, services: &[&str]) -> anyhow::Result<Self> {
            let with_lambda = services.contains(&"lambda");
            let services = services.join(",");

            LOCALSTACK_CONTAINER
                .get_or_try_init(|| async {
                    let container = LocalStackImage::default()
                        .with_env_var("SERVICES", services)
                        .with_container_name(name);
                    let container = if with_lambda {
                        container.with_mount(Mount::bind_mount("/var/run/docker.sock", "/var/run/docker.sock"))
                    } else {
                        container
                    };

                    let container = container.start().await?;
                    Ok::<_, anyhow::Error>(RwLock::new(Some(container)))
                })
                .await?;

            Ok(Self)
        }

        pub async fn get_port(&self) -> anyhow::Result<u16> {
            let guard = localstack_container().read().await;
            let container = guard.as_ref().expect("LocalStack container has been removed");
            Ok(container.get_host_port_ipv4(LOCALSTACK_DEFAULT_PORT).await?)
        }

        pub async fn get_host(&self) -> anyhow::Result<String> {
            let guard = localstack_container().read().await;
            let container = guard.as_ref().expect("LocalStack container has been removed");
            Ok(container.get_host().await?.to_string())
        }

        pub async fn get_aws_config(&self) -> SdkConfig {
            static INITED: OnceCell<SdkConfig> = OnceCell::const_new();

            let config = INITED
                .get_or_init(async || {
                    let credentials = Credentials::new("localstack", "localstack", None, None, "test");
                    let region_provider = RegionProviderChain::default_provider().or_else("us-east-1");

                    aws_config::defaults(BehaviorVersion::latest())
                        .region(region_provider)
                        .credentials_provider(credentials)
                        .endpoint_url(format!(
                            "http://{}:{}",
                            self.get_host().await.unwrap(),
                            self.get_port().await.unwrap()
                        ))
                        .load()
                        .await
                })
                .await;

            config.clone()
        }
    }

    #[dtor(unsafe)]
    fn shutdown_test_containers() {
        static LOCK: Mutex<()> = Mutex::const_new(());

        if env::var(DISABLE_CONTAINER_DESTRUCTORS_ENV_NAME).is_err() {
            let _ = thread::spawn(|| {
                Runtime::new().unwrap().block_on(async {
                    let _guard = LOCK.lock().await;

                    if let Some(container) = LOCALSTACK_CONTAINER.get() {
                        let mut container = container.write().await;
                        if container.is_some() {
                            let old = container.take().unwrap();
                            old.stop().await.unwrap();
                            old.rm().await.unwrap();
                            *container = None;
                        }
                    }
                });
            })
            .join();
        }
    }
}
