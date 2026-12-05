//! A public, keyless Koios service as the source of a network's chain.
//!
//! One source serves everything the commands read: the history of a mint and the tip for `verify`,
//! and the outputs to spend, the output that holds the policy and the protocol parameters for
//! `publish-policy` and `mint`. The network of the service is read from its genesis before any other
//! answer is used, and a service of another network is refused.

pub mod service;
pub mod transport;

pub use service::Koios;
pub use transport::{Http, HttpError, Transport};
