//! hushdns Core Engine
//! High-performance filtering, caching, and upstream forwarding.

pub mod arp;
pub mod bypass;
pub mod cache;
pub mod domain;
pub mod filter;
pub mod local_dns;
pub mod metrics;
pub mod server;
pub mod upstream;
mod wire;

#[cfg(test)]
pub(crate) mod test_support;
