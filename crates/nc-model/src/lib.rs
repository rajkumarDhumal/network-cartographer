//! Platform-independent domain model.
//!
//! Invariant: nothing here performs I/O or depends on a platform. Observers on any platform
//! (Windows agent, simulator, future Android client) produce [`ObservationEnvelope`]s.

pub mod capabilities;
pub mod coverage;
pub mod discovery;
pub mod enterprise;
pub mod epistemic;
pub mod findings;
pub mod fingerprint;
pub mod graph;
pub mod host;
pub mod inference;
pub mod inventory;
pub mod lab;
pub mod lan;
pub mod observation;
pub mod presence;
pub mod session;
pub mod survey;
pub mod timeseries;
pub mod traffic;
pub mod upstream;
pub mod wifi;

pub use capabilities::*;
pub use coverage::*;
pub use discovery::*;
pub use enterprise::*;
pub use epistemic::*;
pub use findings::*;
pub use fingerprint::*;
pub use graph::*;
pub use host::*;
pub use inference::*;
pub use inventory::*;
pub use lab::*;
pub use lan::*;
pub use observation::*;
pub use presence::*;
pub use session::*;
pub use survey::*;
pub use timeseries::*;
pub use traffic::*;
pub use upstream::*;
pub use wifi::*;
