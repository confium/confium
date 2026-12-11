//! Registry kind for `noise://` URLs.

use confium_net::registry::TransportKind;
use url::Url;

use confium_net::Listener;
use confium_net::Result;
use confium_net::Transport;

use crate::transport::NoiseListener;
use crate::transport::NoiseTransport;
use crate::transport::parse_url;

/// Owns the `noise` scheme: Noise_XX over TCP with optional key
/// provisioning (`key=`) and peer pinning (`pinned=`).
pub struct NoiseTransportKind;

impl TransportKind for NoiseTransportKind {
    fn schemes(&self) -> &'static [&'static str] {
        &["noise"]
    }

    fn connect(&self, url: &Url) -> Result<Box<dyn Transport>> {
        let params = parse_url(url)?;
        NoiseTransport::connect(&params).map(|t| Box::new(t) as Box<dyn Transport>)
    }

    fn listen(&self, url: &Url) -> Result<Box<dyn Listener>> {
        let params = parse_url(url)?;
        NoiseListener::new(params).map(|l| Box::new(l) as Box<dyn Listener>)
    }
}

/// Owns the `hybrid` scheme: Noise_XX authentication with a
/// post-quantum ML-KEM-768 outer confidentiality layer (issue #389).
pub struct HybridTransportKind;

impl TransportKind for HybridTransportKind {
    fn schemes(&self) -> &'static [&'static str] {
        &["hybrid"]
    }

    fn connect(&self, url: &Url) -> Result<Box<dyn Transport>> {
        let params = crate::hybrid::parse_hybrid_url(url)?;
        crate::hybrid::HybridTransport::connect(&params).map(|t| Box::new(t) as Box<dyn Transport>)
    }

    fn listen(&self, url: &Url) -> Result<Box<dyn Listener>> {
        let params = crate::hybrid::parse_hybrid_url(url)?;
        crate::hybrid::HybridListener::new(params).map(|l| Box::new(l) as Box<dyn Listener>)
    }
}
