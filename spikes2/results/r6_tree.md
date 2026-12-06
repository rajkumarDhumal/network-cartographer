# R6: tree inference from shared-path metrics (Phase 12)

Date: 2026-12-06. **Purely synthetic. No network traffic was sent.** The only input file is R1's measured RTT CSVs (`results/r1_raw/{gw,lo}_host.csv`), which drive the observer-noise model.

- Tool: `src/bin/r6_tree.rs`. Run it with `cargo run --release --offline --bin r6_tree`; `--quick` gives a 20 s smoke run.
- Full run: 218 s on 8 threads, with deterministic seeds.
- Aggregated results: `results/r6_tree.json`.
- Full stdout tables: `results/r6_tree_stdout.md`.

## Verdict

**NO-GO for the Wi-Fi observer (the product's default vantage point). Conditional GO only for a wired observer, and only with sandwich dispersion.**

- **The literal gate is meaningless.**
  - The gate asks for normalised RF better than a random-tree baseline.
  - Every method passes it in 24/24 trees, and so does the trivial **star** tree (no hidden structure): mean nRF 0.126 against 0.619 for a random binary tree.
  - Home and SOHO trees are shallow: on average 3.3 non-trivial splits over 16.5 devices.
  - So we judged against the **star** baseline and by **split recall**, the fraction of true hidden nodes found.
- **R1 Wi-Fi noise, delay covariance**, at a realistic common-noise fraction ρ = 0.5:
  - Medium cross-traffic: indistinguishable from the star (Δ nRF +0.004 ± 0.004 at 5,000 stripes; split recall 0.13).
  - Heavy cross-traffic: only a marginal gain (Δ −0.021 ± 0.007, recall 0.28).
  - Idle network: nothing, because covariance needs queues and an idle network has none.
- **Sandwich dispersion on R1 Wi-Fi:** nothing usable up to 5,000 sandwiches per pair (32 h of probing).
  - The 11.5 µs-per-gigabit-hop signal sits under about 2 ms of per-reply noise.
  - Resolving one hidden edge needs a median of about 6.6·10⁵ sandwiches per pair.
- **Loss correlation** works on Wi-Fi (Δ −0.03 to −0.05), but only because the simulator was given percent-level congestion drops on internal links (medium/high traffic).
  - At idle and low load, real home networks have essentially no internal loss, so the signal is absent.
  - We judged that it is not a dependable product signal.
- **Wired observer** (Npcap host timestamps; loopback-like or wired noise):
  - **Sandwich + ALT works even on an idle network.**
    - nRF 0.053 vs star 0.126; recall 0.51, precision 1.0.
    - Same-parent F1 0.81 vs star 0.48 at 5,000 per pair.
    - At 1,000 per pair: nRF 0.074, 18 wins and 0 losses vs star over 24 trees.
    - SOHO (mostly wired) trees: recall 0.73, nRF 0.050 vs 0.172.
  - The cost is quadratic: all pairs × 3 packets × n gives ≈ 6.4 h at 20 pps for 1,000 per pair (mean 16.5 devices).
  - That only works as an opt-in overnight survey, or with adaptive pair selection (R7).
  - Covariance works on wired only when cross-traffic is medium or high (recall 0.48 at 5,000 stripes ≈ 1.2 h).

## 1. Simulator

**Topologies.** 32 random trees: 24 evaluation and 8 for calibrating κ. Even ids are "home", odd ids are "SOHO"; each has 6–30 devices.
- Root: AP0 (the router), with a virtual **radio** node (its BSS) and 4 wired ports.
- Home:
  - 0–2 mesh satellites (75 % wireless backhaul, 30 % daisy-chained), each with its own radio and 2 ports;
  - 0–2 unmanaged 5-port switches (20 % 100 Mb/s);
  - 65 % of devices on Wi-Fi.
- SOHO:
  - 2–5 eight-port switches, cascaded up to depth 3 (15 % 100 Mb/s);
  - 0–1 satellite;
  - 30 % of devices on Wi-Fi.
- The truth is normalised:
  - empty subtrees are pruned;
  - degree-2 nodes are spliced out (they are unobservable);
  - the observer is an extra leaf at the root.

**Links.** Each direction of each link is a fluid queue fed by compound-Poisson cross-traffic bursts (exponential, mean 30 KB).
- Drain rates: 1 Gb/s 125 B/µs; 100 Mb/s 12.5; wireless backhaul 50; AP radio downlink 25.
- Per-link utilisation:
  - 30 % of links are idle;
  - the rest have level × lognormal(σ 0.8), doubled on wireless links;
  - levels: idle 0, low 0.01, med 0.05, high 0.20.
- Tail drop when the backlog exceeds the buffer: switch ports 64–128 KB; Wi-Fi 1–2 MB.

**Wireless:**
- client hop: access delay Exp(400 µs) down and Exp(300 µs) up;
- 3 % power-save hits of U(0, 100 ms);
- 0.2–0.3 % residual loss;
- backhaul: forward access Exp(150 µs), shared by the whole stripe (A-MPDU);
- the AP radio serves a stripe's frames one TXOP at a time (Exp(100 µs) each, cumulative).
  - This creates covariance between clients of the same radio even with no cross-traffic.
  - It is a modelling assumption; 11ax OFDMA may weaken it.

**Devices.** ICMP response Exp(40 µs), plus a 2 % chance of U(0, 3 ms). The gateway responds in Exp(80 µs).

**Observer access noise.** Each probe draws the noise from an **empirical inverse CDF** through a Gaussian copula: z = √ρ·z_stripe + √(1−ρ)·z_probe. A slow OU floor drift (τ 30 s) is added on top. Measured profile statistics (µs above the minimum):

| profile | source | SD | winsorised SD | p50 | p95 | drift SD |
|---|---|---|---|---|---|---|
| loopback | R1 `lo_host.csv` Npcap 64 B | 12 | 10 | 36 | 62 | 5 |
| wired | the same + Exp(25 µs) NIC interrupt moderation (assumed) | 28 | 25 | 57 | 117 | 10 |
| wifi_r1 | R1 `gw_host.csv` Npcap 64 B | 2,589 | 2,038 | 1,849 | 6,904 | 185 |
| wifi_bad | wifi_r1 × 3 | 7,766 | 6,115 | 5,546 | 20,711 | 550 |

- ρ, the fraction of Wi-Fi noise common to one back-to-back stripe, was **not measured in R1** (R1 has no back-to-back pairs).
- We swept ρ = 0, 0.5 (default) and 0.9.

**Measurement model (what one observer can do; ≤ 20 pps average):**
- **Stripes** (for covariance and loss):
  - one back-to-back burst of 64 B probes to the gateway plus every device, in random order;
  - one stripe every (N+1)/20 s;
  - one stripe gives a joint sample for every pair, so n stripes cost n·(N+1) probes.
  - Pair-only probing ({gw, i, j} triples) gives the same per-pair estimator variance for the same n, but costs 3·N(N−1)/2 per round: about 1.5·N times more (≈ 45× at N = 30). We therefore model stripes only.
- **Sandwich** (Coates et al. 2002):
  - small→i, large (1,500 B)→j, small→i;
  - Δ = RTT(small₂) − RTT(small₁);
  - alternating orientation, one sandwich per 150 ms; cost 3·n per pair, over all pairs;
  - spacing grows by L/C_k − s/C_{k−1} on each shared store-and-forward link; a shared wireless hop (aggregation) resets it;
  - if i's own branch has a wireless hop, the spacing is erased with 60 % probability (both small frames in one A-MPDU), and otherwise jittered by access noise.

## 2. Algorithms

**Shared-path metric estimators** (pair similarity S_ij = "length" of the shared path; additive along the tree):
- **cov_gw** (Duffield/Presti/Paxson/Towsley delay covariance; Coates–Nowak unicast back-to-back pairs):
  - y_i = d_i − d_gw for each stripe. Differencing against the gateway probe of the same stripe removes the common Wi-Fi component as far as it is truly common (ρ);
  - each column is winsorised at 2.5–97.5 %;
  - S_ij = cov(y_i, y_j);
  - SE_ij = SD(y_i·y_j)/√n.
- **cov_raw**: the same without the gateway differencing.
- **loss**: S_ij = ln P(i∧j) − ln P(i) − ln P(j), the −log success of the shared path (Coates–Nowak / Duffield multicast-loss analogue); delta-method SE.
- **sandwich**: per orientation, a 5 % trimmed mean of Δ, combined across orientations by inverse variance.

**Tree builders.** Both are z-test aware: per-pair SEs differ about 100× between wired and Wi-Fi leaves, and a single global threshold produced many false splits in a first version.
- **RNJ**, Rooted Neighbor-Joining with threshold (Ni, Xie, Tatikonda & Yang, ToN 2011):
  - merge the pair with the largest lower confidence bound S − κ·SE;
  - also merge every k with S_ab − ½(S_ak + S_bk) ≤ κ·SE_diff as a sibling;
  - the new node's similarity is the inverse-variance mean.
- **ALT**: binary average-linkage (the DBT/ALT family of Duffield et al. 2002), the same merging rule without siblings.
- Both then collapse every internal edge with depth difference ≤ κ·√(var_child + var_parent).
- **κ** is chosen per (metric, algorithm, noise class) on the 8 calibration trees by minimum mean nRF, from {1, 1.5, 2, 3, 4, 6, 8}.
  - Chosen values: cov 4–8, sandwich 3–4 (wired) / 4–6 (Wi-Fi), loss 1–1.5.
  - The optimum is flat at 3–8: a product can use κ = 3–4.
- A likelihood/MCMC refinement was not attempted. With no signal on Wi-Fi it cannot help; on wired the threshold builders are already close to the oracle.

**Oracles** (identifiability ceiling with no measurement noise):
- covariance from 20,000 signal-only stripes (shared queues plus shared access only);
- exact expected sandwich spacing.
- Oracle nRF 0.053–0.083 (cov) and 0.058–0.062 (sandwich), against 0.126 for the star.
- Even perfect data leaves some edges invisible:
  - covariance cannot see idle switches: 56 % of hidden edges have zero signal at idle, 9 % under load;
  - sandwich cannot see wireless hops (radios, backhaul): 42 % of edges.

## 3. Metrics and baselines

- **nRF**: Robinson–Foulds distance divided by 2(n − 3), with n = devices + observer. This is the same convention as `crates/nc-lab/src/metrics/trees.rs`.
- **Split recall / precision**: the share of true hidden nodes found, and the share of claimed nodes that are true.
- **Same-parent decisions**: accuracy and F1 over device pairs of "same switch / same AP radio" after degree-2 collapse.
- Baselines:
  - **random binary** (mean of 50 per tree): nRF 0.619, same-parent accuracy 0.64;
  - **star**: nRF 0.126, same-parent accuracy 0.35, F1 0.48.
- Because the star's nRF is already < 0.3 on 22/24 trees, "nRF < 0.3" is **not** a useful bar here. Use recall, F1 and Δ vs the star instead.

## 4. Results (24 evaluation trees; ρ = 0.5 unless stated)

**nRF, RNJ (ALT in brackets where better), at n = 1,000 / 5,000 samples per pair.** Star 0.126; oracle cov 0.068–0.077, sandwich 0.058.

| noise | traffic | cov_gw | loss | sandwich |
|---|---|---|---|---|
| loopback | idle | 0.128 / 0.128 | 0.126 / 0.126 | 0.073 / 0.062 (ALT 0.058 / 0.053) |
| loopback | med | 0.132 / 0.112 (ALT 0.101 / 0.089) | 0.114 / 0.109 | 0.100 / 0.067 |
| loopback | high | 0.126 / 0.105 (ALT 0.098 / 0.095) | 0.079 / 0.085 | 0.127 / 0.102 (ALT 0.102 / 0.085) |
| wired | idle | 0.131 / 0.131 | 0.126 / 0.126 | 0.090 / 0.065 (ALT 0.074 / 0.053) |
| wired | med | 0.128 / 0.116 (ALT 0.126 / 0.079) | 0.112 / 0.105 | 0.104 / 0.080 (ALT 0.075 / 0.064) |
| wired | high | 0.119 / 0.100 (ALT 0.106 / 0.079) | 0.090 / 0.081 | 0.132 / 0.100 (ALT 0.095 / 0.083) |
| **wifi_r1** | idle | 0.126 / 0.126 | 0.126 / 0.126 | 0.127 / 0.130 |
| **wifi_r1** | low | 0.126 / 0.127 | 0.123 / 0.120 | 0.127 / 0.127 |
| **wifi_r1** | med | 0.124 / 0.130 (ALT 0.125 / 0.116) | 0.110 / 0.102 | 0.126 / 0.127 (ALT 0.127 / 0.118) |
| **wifi_r1** | high | 0.109 / 0.117 (ALT 0.107 / 0.105) | 0.085 / 0.085 | 0.126 / 0.125 |
| wifi_bad | any | ≈ 0.126 (star) | as wifi_r1 | 0.126 (star) |

**R1 Wi-Fi, medium traffic, RNJ: the common-noise fraction ρ** (Δ = nRF − star, ± SE over trees):

| metric | ρ | n = 1,000 | n = 5,000 | recall @5k | same-parent F1 @5k |
|---|---|---|---|---|---|
| cov_gw | 0.0 | −0.000 ± 0.002 | +0.002 ± 0.004 | 0.11 | 0.51 |
| cov_gw | 0.5 | −0.002 ± 0.002 | +0.004 ± 0.004 | 0.13 | 0.55 |
| cov_gw | 0.9 | −0.004 ± 0.004 | −0.006 ± 0.006 | 0.27 | 0.62 |
| cov_raw | 0.5 | +0.001 ± 0.001 | −0.001 ± 0.003 | 0.10 | 0.51 |
| loss | 0.5 | −0.016 ± 0.005 | −0.024 ± 0.009 | 0.22 | 0.63 |
| sandwich | 0.5 | +0.000 | +0.001 ± 0.002 | 0.05 | 0.49 |
| sandwich | 0.9 | −0.001 ± 0.001 | −0.007 ± 0.004 | 0.09 | 0.52 |

Cost at these n (mean N = 16.5): stripes 17,500 / 87,500 probes (0.24 / 1.2 h at 20 pps); sandwich 0.46 M / 2.3 M probes (6.4 / 32 h).

**Family split** (RNJ, n = 5,000):
- Home on wired, cov_gw:
  - medium traffic: recall 0.51, same-parent F1 0.83 vs 0.65;
  - high traffic: recall 0.57, F1 0.86.
- Home on Wi-Fi, high traffic: recall 0.51, F1 0.85. Mostly "same AP radio" from radio queues plus TXOP serialisation.
- SOHO on Wi-Fi:
  - nothing at idle or medium;
  - high traffic: recall 0.19 at precision 0.47, i.e. more wrong splits than right.
- SOHO with a wired observer, sandwich: recall 0.73, precision 0.96, F1 0.88 vs 0.31 (idle).

## 5. The realism question: Wi-Fi access noise is common to all pairs

- Covariance is additive: cov(d_i, d_j) = Var(common Wi-Fi) + Σ_shared Var(queue). The common term is a constant, equivalent to lengthening the root edge, so it **does not bias** the topology.
- It does destroy precision: the estimator's per-sample SD is about σ_i·σ_j.
  - With R1's 2 ms access noise this is ≈ 10⁷ µs².
  - A wired gigabit switch link under medium load contributes ≈ 10⁴ µs² of shared variance, a 3·10⁻³ signal-to-noise ratio per stripe.
- Gateway differencing cancels only the truly common part (ρ):
  - at ρ = 0.5 it is no better than the raw covariance (σ/sample 9.3·10⁶ vs 8.3·10⁶ µs²);
  - at ρ = 0.9 it cuts σ about 3× (3.2·10⁶).
- Probes needed per true hidden edge (z = 3), extrapolated from the per-sample σ measured at 5,000 stripes:

| metric | observer | ρ | traffic | median samples per pair | median hours @ 20 pps | edges resolvable ≤ 8 h |
|---|---|---|---|---|---|---|
| cov_gw | wifi_r1 | 0.5 | idle | ∞ (56 % of edges have no signal) | ∞ | 0 % |
| cov_gw | wifi_r1 | 0.5 | low | 3.3·10⁸ | 5.9·10⁴ | 4 % |
| cov_gw | wifi_r1 | 0.5 | med | 1.2·10⁷ | 3.3·10³ | 22 % |
| cov_gw | wifi_r1 | 0.9 | med | 1.7·10⁶ | 500 | 28 % |
| cov_gw | wifi_r1 | 0.5 | high | 4.1·10⁶ | 640 | 27 % |
| sandwich | wifi_r1 | 0.5 | any | 6.6·10⁵ | 7.9·10³ | 0 % |
| sandwich | wifi_r1 | 0.9 | any | 1.8·10⁵ | 1.9·10³ | 4 % |
| cov_gw | wired | 0.5 | med | 5.4·10⁴ | 18 | 44 % |
| sandwich | wired | 0.5 | idle | 1.5·10³ | 14 | 34 % |
| sandwich | loopback | 0.5 | idle | 1.1·10³ | 9.6 | 39 % |

- The ≤ 8 h fractions on Wi-Fi are the few high-signal edges: AP radio queues and mesh backhauls under load.
- Wired switches stay out of reach. A home network would need **thousands of hours** at 20 pps to resolve a typical hidden switch from Wi-Fi.
- Faster probing does not rescue it: even 200 pps leaves weeks of probing, and the networks are not stationary over that time.

## 6. Product implications

- **No Wi-Fi feature.**
  - Do not add a covariance or sandwich probe mode to the default (Wi-Fi) observer.
  - A passive, opportunistic variant (piggy-back covariance on existing presence probes) would still need > 10⁶ stripes per edge: not worth the code.
- **Wired-observer option (conditional GO, lab validation required before entering the product):**
  - an opt-in "deep wired survey";
  - sandwich probes (64/1,500/64 B ICMP or UDP) with Npcap `host` timestamps;
  - ALT/RNJ with κ ≈ 3–4.
- What it would output:
  - "likely same switch" pair hypotheses;
  - an inferred wired sub-tree;
  - both fed to `nc-engine::hypotheses` as an extra likelihood term ("shared-path"): a split supported at z ≥ 3 raises LAN shapes with a wired segment and fixes switch membership.
- Cost:
  - ≈ 1,000 sandwiches per pair, 3·N(N−1)/2·1,000 packets: 6 h for 16 devices, 24 h for 30;
  - this must be cut with adaptive pair selection (R7: probe only pairs whose split is still uncertain, about N log N instead of N²) before it is shippable.
- Prerequisites:
  - verify that NIC interrupt moderation does not smear the ~11.5 µs gigabit steps (R1 risk);
  - verify that real unmanaged switches are store-and-forward (cut-through erases the signal).
- **Same-radio grouping on Wi-Fi under load** (home, high traffic: F1 0.85) is real in the simulator. But it depends on the assumed per-TXOP serialisation and on heavy AP queues, and R4 (BSS Load / BSSID hopping) answers "which AP" more cheaply. Do not build on it.

## 7. Caveats

- ρ is unmeasured. A one-minute R1-style capture of back-to-back gateway pairs (2 probes 50 µs apart, ≤ 20 pps) would pin it down. Even ρ = 0.9 does not change the verdict.
- The cross-traffic model is fluid and burst-Poisson, not TCP. Loss results in particular depend on the assumed buffer sizes, so we treated loss as **not** a product signal.
- The wired noise profile (Exp 25 µs moderation) is assumed, not measured. The loopback profile is the optimistic bound.
- Neither switch cut-through nor 11ax OFDMA (both reduce the signal) is modelled.
