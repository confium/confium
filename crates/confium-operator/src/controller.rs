//! Controller loop — watches for ConfiumSigningCeremony CRs and
//! reconciles them.
//!
//! The controller talks to the Kubernetes API through `kube-rs`. Each
//! reconciliation pass lists the `ConfiumSigningCeremony` objects in
//! scope, picks the ones still in `pending` (or without a status), runs
//! the in-process threshold ceremony, stores the signature in the
//! referenced Secret, and reports progress through the resource status.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, anyhow};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta as KubeObjectMeta;
use kube::api::{Api, ApiResource, DynamicObject, ListParams, Patch, PatchParams, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::{Client, Config};

use crate::crd::{CeremonyPhase, SigningCeremonySpec, SigningCeremonyStatus};

const CEREMONY_GROUP: &str = "confium.org";
const CEREMONY_VERSION: &str = "v1alpha1";
const CEREMONY_KIND: &str = "ConfiumSigningCeremony";
const CEREMONY_PLURAL: &str = "confiumsigningceremonies";
const SIGNATURE_KEY: &str = "signature";

/// Drives the lifecycle of `ConfiumSigningCeremony` custom resources.
pub struct CeremonyController {
    namespace: Option<String>,
    kubeconfig: Option<String>,
}

impl CeremonyController {
    /// Create a controller watching `namespace` (all namespaces when
    /// `None`), using the default Kubernetes configuration.
    pub fn new(namespace: Option<String>) -> Self {
        Self {
            namespace,
            kubeconfig: None,
        }
    }

    /// Use an explicit kubeconfig file instead of the default
    /// in-cluster / `~/.kube/config` resolution.
    pub fn with_kubeconfig(mut self, kubeconfig: Option<String>) -> Self {
        self.kubeconfig = kubeconfig;
        self
    }

    /// Run the reconciliation loop indefinitely.
    ///
    /// A failed pass is logged and retried after the poll interval so a
    /// transient API error never stops the operator.
    pub async fn run(&self) -> anyhow::Result<()> {
        loop {
            if let Err(err) = self.reconcile_once().await {
                tracing::error!(error = %err, "reconciliation pass failed");
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    }

    /// One reconciliation pass: list every ceremony in scope and drive
    /// the pending ones through the ceremony lifecycle.
    pub async fn reconcile_once(&self) -> anyhow::Result<()> {
        tracing::debug!(namespace = ?self.namespace, "reconciliation pass");
        let client = self.client().await?;
        let resource = ceremony_api_resource();
        let api: Api<DynamicObject> = match &self.namespace {
            Some(namespace) => Api::namespaced_with(client.clone(), namespace, &resource),
            None => Api::all_with(client.clone(), &resource),
        };
        let list = api
            .list(&ListParams::default())
            .await
            .context("listing ConfiumSigningCeremony resources")?;
        for object in &list.items {
            if let Err(err) = self.reconcile_one(&client, &api, object).await {
                tracing::warn!(error = %err, "ceremony reconciliation failed");
            }
        }
        Ok(())
    }

    async fn client(&self) -> anyhow::Result<Client> {
        match &self.kubeconfig {
            Some(path) => {
                let kubeconfig = Kubeconfig::read_from(path)
                    .with_context(|| format!("reading kubeconfig {path}"))?;
                let config =
                    Config::from_custom_kubeconfig(kubeconfig, &KubeConfigOptions::default())
                        .await?;
                Ok(Client::try_from(config)?)
            }
            None => Ok(Client::try_default().await?),
        }
    }

    async fn reconcile_one(
        &self,
        client: &Client,
        api: &Api<DynamicObject>,
        object: &DynamicObject,
    ) -> anyhow::Result<()> {
        let name = object
            .metadata
            .name
            .clone()
            .ok_or_else(|| anyhow!("ceremony resource has no name"))?;
        let namespace = object
            .metadata
            .namespace
            .clone()
            .ok_or_else(|| anyhow!("ceremony {name} has no namespace"))?;
        let spec: SigningCeremonySpec = serde_json::from_value(
            object
                .data
                .get("spec")
                .cloned()
                .ok_or_else(|| anyhow!("ceremony {name} has no spec"))?,
        )
        .with_context(|| format!("decoding spec of ceremony {name}"))?;
        let status: Option<SigningCeremonyStatus> = match object.data.get("status") {
            Some(value) if !value.is_null() => Some(
                serde_json::from_value(value.clone())
                    .with_context(|| format!("decoding status of ceremony {name}"))?,
            ),
            _ => None,
        };
        if let Some(status) = &status
            && status.phase != CeremonyPhase::Pending
        {
            tracing::debug!(ceremony = %name, phase = ?status.phase, "skipping ceremony");
            return Ok(());
        }

        let started_at = jiff::Timestamp::now().to_string();
        patch_status(
            api,
            &name,
            &SigningCeremonyStatus {
                phase: CeremonyPhase::KeygenRunning,
                started_at: Some(started_at.clone()),
                completed_at: None,
                signature_secret: None,
                error: None,
            },
        )
        .await?;

        match self.execute_from_refs(client, &namespace, &spec).await {
            Ok(secret_name) => {
                patch_status(
                    api,
                    &name,
                    &SigningCeremonyStatus {
                        phase: CeremonyPhase::Completed,
                        started_at: Some(started_at),
                        completed_at: Some(jiff::Timestamp::now().to_string()),
                        signature_secret: Some(secret_name),
                        error: None,
                    },
                )
                .await?;
                tracing::info!(ceremony = %name, "ceremony completed");
                Ok(())
            }
            Err(err) => {
                patch_status(
                    api,
                    &name,
                    &SigningCeremonyStatus {
                        phase: CeremonyPhase::Failed,
                        started_at: Some(started_at),
                        completed_at: Some(jiff::Timestamp::now().to_string()),
                        signature_secret: None,
                        error: Some(err.to_string()),
                    },
                )
                .await?;
                Err(err)
            }
        }
    }

    async fn execute_from_refs(
        &self,
        client: &Client,
        namespace: &str,
        spec: &SigningCeremonySpec,
    ) -> anyhow::Result<String> {
        let config_maps: Api<ConfigMap> = Api::namespaced(client.clone(), namespace);
        let config_map = config_maps
            .get(&spec.message_ref.config_map)
            .await
            .with_context(|| format!("reading ConfigMap {}", spec.message_ref.config_map))?;
        let data = config_map
            .data
            .as_ref()
            .and_then(|data| data.get(&spec.message_ref.key))
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "ConfigMap {} has no key {}",
                    spec.message_ref.config_map,
                    spec.message_ref.key
                )
            })?;
        let message = data.into_bytes();

        let scheme = spec.scheme.clone();
        let threshold = spec.threshold;
        let party_count = spec.party_count;
        let signature = tokio::task::spawn_blocking(move || {
            Self::execute_ceremony(&scheme, threshold, party_count, &message)
        })
        .await??;

        let secret_name = spec.output_ref.secret.clone();
        let secret = Secret {
            metadata: KubeObjectMeta {
                name: Some(secret_name.clone()),
                namespace: Some(namespace.to_string()),
                ..KubeObjectMeta::default()
            },
            data: Some(BTreeMap::from([(
                SIGNATURE_KEY.to_string(),
                ByteString(signature),
            )])),
            ..Secret::default()
        };
        let secrets: Api<Secret> = Api::namespaced(client.clone(), namespace);
        match secrets.create(&PostParams::default(), &secret).await {
            Ok(_) => {}
            Err(kube::Error::Api(err)) if err.code == 409 => {
                secrets
                    .replace(&secret_name, &PostParams::default(), &secret)
                    .await
                    .with_context(|| format!("replacing Secret {secret_name}"))?;
            }
            Err(err) => {
                return Err(err).with_context(|| format!("creating Secret {secret_name}"));
            }
        }
        Ok(secret_name)
    }

    /// Execute a threshold signing ceremony (the core logic, separate
    /// from Kubernetes plumbing so it's testable in isolation).
    pub fn execute_ceremony(
        scheme: &str,
        threshold: u32,
        party_count: u32,
        message: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        tracing::info!(
            scheme,
            threshold,
            party_count,
            msg_len = message.len(),
            "executing ceremony"
        );

        let (public_key, shares) = match scheme {
            "cmp20" => {
                let kg = confium_tc_cmp20::inprocess::keygen(threshold, party_count as usize)?;
                (kg.public_key, kg.shares)
            }
            "gg18" => {
                let kg = confium_tc_gg18::inprocess::keygen(threshold, party_count as usize)?;
                (kg.public_key, kg.shares)
            }
            other => anyhow::bail!("unknown scheme: {other}"),
        };

        let sig = match scheme {
            "cmp20" => confium_tc_cmp20::inprocess::sign(&shares, threshold, message)?,
            "gg18" => confium_tc_gg18::inprocess::sign(&shares, threshold, message)?,
            _ => unreachable!(),
        };

        tracing::info!(
            pk_len = public_key.len(),
            sig_len = sig.len(),
            "ceremony completed"
        );

        Ok(sig)
    }
}

fn ceremony_api_resource() -> ApiResource {
    ApiResource {
        group: CEREMONY_GROUP.to_string(),
        version: CEREMONY_VERSION.to_string(),
        api_version: format!("{CEREMONY_GROUP}/{CEREMONY_VERSION}"),
        kind: CEREMONY_KIND.to_string(),
        plural: CEREMONY_PLURAL.to_string(),
    }
}

async fn patch_status(
    api: &Api<DynamicObject>,
    name: &str,
    status: &SigningCeremonyStatus,
) -> anyhow::Result<()> {
    let patch = serde_json::json!({ "status": status });
    api.patch(name, &PatchParams::default(), &Patch::Merge(patch))
        .await
        .with_context(|| format!("patching status of ceremony {name}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_ceremony_cmp20() {
        let sig = CeremonyController::execute_ceremony("cmp20", 2, 3, b"release artifact").unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn execute_ceremony_gg18() {
        let sig = CeremonyController::execute_ceremony("gg18", 2, 3, b"release artifact").unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn execute_ceremony_rejects_unknown_scheme() {
        assert!(CeremonyController::execute_ceremony("bogus", 2, 3, b"msg").is_err());
    }

    #[test]
    fn api_resource_matches_crd() {
        let resource = ceremony_api_resource();
        assert_eq!(resource.group, "confium.org");
        assert_eq!(resource.version, "v1alpha1");
        assert_eq!(resource.kind, "ConfiumSigningCeremony");
        assert_eq!(resource.plural, "confiumsigningceremonies");
        assert_eq!(resource.api_version, "confium.org/v1alpha1");
    }
}
