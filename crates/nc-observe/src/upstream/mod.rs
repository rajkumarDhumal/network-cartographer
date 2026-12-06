//! Upstream probes (Phase 5). Blocking; run on blocking threads.
//!
//! - `trace`: unprivileged ICMP-echo TTL traceroute (core engineer)
//! - `stun`, `upnp`, `dns`, `asn`: external/infra clients and offline ASN database (agent)
//!
//! All network calls to the public internet happen only when the user has enabled
//! "internet diagnostics" (external lookups) in Settings — callers enforce that.

pub mod asn;
pub mod dns;
pub mod l3probe;
pub mod stun;
#[cfg(windows)]
pub mod trace;
pub mod upnp;
