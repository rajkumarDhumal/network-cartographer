//! Active discovery primitives (Phase 3). All functions are blocking; callers run them on blocking threads.
//!
//! Safety contract (plan section 14): every function takes a [`Scope`] or an explicit target list that the
//! caller has already validated against the network authorization, and a shared [`RateLimiter`].

pub mod rate;
pub mod scope;

pub mod announce;

#[cfg(windows)]
pub mod arp;
#[cfg(windows)]
pub mod icmp;
pub mod rtt;
pub mod tcp;

pub use rate::RateLimiter;
pub use scope::Scope;
