//! Synthetic research lab (plan §8). Generators → ground truth → observation simulator → the real engine →
//! evaluation against truth. Runs are bit-reproducible from the manifest (seed + simulated clock).
//!
//! Everything this crate produces is **Simulated** (see `nc_model::LAB_DISCLAIMER`).
pub mod change_lab;
pub mod experiments;
pub mod export;
pub mod generate;
pub mod identity_lab;
pub mod inference_lab;
pub mod l3_lab;
pub mod l3_sim;
pub mod medium_lab;
pub mod metrics;
pub mod nat_lab;
pub mod presence_lab;
pub mod rng;
pub mod sim;
pub mod survey_lab;
pub mod truth;
