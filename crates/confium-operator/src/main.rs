//! `confium-operator` — Kubernetes operator for Confium threshold
//! signing ceremonies.
//!
//! Watches for `ConfiumSigningCeremony` Custom Resources and
//! orchestrates the threshold DKG + sign lifecycle. The operator
//! runs as a Kubernetes Deployment; each ceremony is a CRD instance.
//!
//! ## CRD shape
//!
//! ```yaml
//! apiVersion: confium.org/v1alpha1
//! kind: ConfiumSigningCeremony
//! metadata:
//!   name: release-v2-signing
//! spec:
//!   scheme: cmp20
//!   threshold: 3
//!   partyCount: 5
//!   messageRef:
//!     configMap: release-artifact
//!     key: release.tar.gz
//!   outputRef:
//!     secret: release-signature
//! ```
//!
//! ## Status
//!
//! The controller watches `ConfiumSigningCeremony` objects through
//! `kube-rs`, reads the message from the referenced ConfigMap, runs the
//! in-process threshold ceremony (CMP20 or GG18), writes the resulting
//! signature to the referenced Secret, and updates the resource status
//! (`keygenrunning` → `completed` / `failed`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(dead_code)] // CRD/controller types not yet wired into the reconcile loop

mod controller;
mod crd;

use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "confium-operator",
    version,
    about = "Kubernetes operator for Confium threshold signing"
)]
/// Command-line arguments for the operator.
pub struct Args {
    /// Path to the kubeconfig file. Defaults to in-cluster config.
    #[arg(long)]
    pub kubeconfig: Option<String>,

    /// Namespace to watch. Defaults to all namespaces.
    #[arg(long)]
    pub namespace: Option<String>,

    /// Run once and exit (don't reconcile loop).
    #[arg(long)]
    pub once: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "confium_operator=info".into()),
        )
        .init();

    let args = Args::parse();
    tracing::info!("starting confium-operator");

    let controller = controller::CeremonyController::new(args.namespace.clone())
        .with_kubeconfig(args.kubeconfig.clone());

    if args.once {
        controller.reconcile_once().await?;
    } else {
        controller.run().await?;
    }

    Ok(())
}
