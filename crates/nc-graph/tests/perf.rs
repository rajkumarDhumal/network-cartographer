//! Performance budget (plan.md §15). Run with:
//! `cargo test -p nc-graph --release -- --ignored --nocapture`

use std::time::{Duration, Instant};

use nc_graph::{Graph, betweenness_centrality};

/// SplitMix64 — tiny deterministic PRNG so the benchmark graph is reproducible.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
#[ignore = "perf budget; run in release with --ignored"]
fn betweenness_5k_nodes_20k_edges_under_5s() {
    const N: usize = 5_000;
    const M: usize = 20_000;
    let mut rng = SplitMix(20_261_205);
    let mut g = Graph::new(N, false);
    while g.edge_count() < M {
        let (u, v) = (rng.below(N), rng.below(N));
        g.add_edge(u, v, 1.0);
    }
    let t = Instant::now();
    let bc = betweenness_centrality(&g, true);
    let elapsed = t.elapsed();
    println!("betweenness on n={N}, m={M}: {elapsed:?} (max {:.6})", bc.iter().cloned().fold(0.0, f64::max));
    assert!(elapsed < Duration::from_secs(5), "betweenness took {elapsed:?}, budget is 5 s (did you run with --release?)");
}
