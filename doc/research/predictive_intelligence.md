# Network Cartographer — Predictive Intelligence (pattern-based prediction)

Research note, 2026-12-05. Companion to `feasibility_research.md` and `novel_techniques.md`.
Question: beyond observing and inferring the present, can the system **predict** things from patterns?

**Answer: yes — but prediction is only honest if it is (a) uncertain by construction, (b) backtested against reality, and (c) beats a dumb baseline.** Otherwise it is guessing with a chart.

---

## 0. Design principle: a fourth epistemic category

| Category | Meaning | Example |
|---|---|---|
| **Observed** | measured directly | "10.2.3.7 answered ARP at 09:14" |
| **Inferred** | estimated about the *present* from evidence | "10.2.3.7 is probably a printer (0.82)" |
| **Predicted** *(new)* | estimated about the *future* or about *unexplored parts* from learned patterns | "Laptop X will be present tomorrow 09:00–18:00 (0.87)"; "subnet 10.4.12.0/24 probably exists (0.74)" |
| **Unknown** | no basis | — |

Every prediction carries: target, horizon, probability distribution or interval, model and version, training window, **backtest score**, issue time, expiry. When reality arrives, the prediction is **automatically scored** (self-grading). The UI shows each model's track record, so the user can see whether its predictions deserve trust.

---

## 1. What can be predicted — four families

### A. Temporal patterns (needs history: ≥ 2–4 weeks)

| Target | Pattern exploited | Model (explainable first) | Validation |
|---|---|---|---|
| **Device presence schedule** (arrives 9:00, leaves 18:00, weekends absent) | weekly periodicity | hour-of-week logistic regression with Fourier terms; 2-state **hidden Markov model** with time-varying rates; occupancy correction for "asleep but present" | Brier / log score, calibration curve |
| **Latency / loss forecast** (congestion every weekday 12:30–13:30) | daily/weekly seasonality | hour-of-week quantile profiles → ETS / Holt–Winters → quantile regression | CRPS / pinball loss vs seasonal-naive baseline |
| **Own traffic volume** | seasonality | same as above | same |
| **IP address changes** (DHCP) | renewal intervals reveal lease time T; reassignment after expiry | lease-time estimation from observed renewals; survival model for "IP still bound to device" | prevents wrong identity merges |
| **MAC rotation events** | iOS "rotating" ≈ every 2 weeks; Android/Windows daily options | renewal-process model per device | pre-link identities before rotation (with names/UUIDs/clock skew) |
| **Infrastructure maintenance windows** | APs/switches reboot or change channel at night | event-time histograms, Poisson process with time-of-week intensity | detect "expected" vs anomalous outages |
| **Device count growth** | new devices over weeks | Good–Turing / species-accumulation curves | predicted vs actual new devices |

### B. Structural patterns — predicting **unexplored** network regions (no long history needed!)
Enterprises are built from templates. Learn the template from a part you mapped and predict the rest, then **confirm with a few targeted probes** ("predict-then-verify").

1. **Address-plan grammar induction**
   - Observed subnets like `10.12.31.0/24, 10.12.32.0/24, 10.14.31.0/24` → hypothesize the structure `10.<site>.<floor·10+vlan>.0/24`.
   - Maths: hierarchical hypothesis space scored by **minimum description length (MDL)** or a Bayesian prior favouring simple rules; posterior predictive → **probability that each unseen prefix exists**.
   - Conventions as priors: gateway at `.1` or `.254`, servers in low addresses, DHCP pools in upper ranges.
   - Payoff: scan *predicted* subnets first → huge efficiency gain on /8 and /16 enterprise spaces.
2. **Naming-convention induction** (reverse-DNS, AD, LLDP, AP names)
   - Tokenize `SW-B2-F3-ACC-07`, `AP-B2-F3-12`, `PRN-B2-F3-04` → induce templates (role-building-floor-index) by regex/grammar induction.
   - Predict: role and location of every named device; **gaps in sequences** (`PRN-B2-F3-01, 02, 04` ⇒ `03` likely exists or was decommissioned → targeted lookup).
3. **Template replication across floors/sites**
   - Once floor 3 is mapped (access switch per floor, AP count, VLAN set, printer subnet), predict floor 4's structure.
   - Maths: graph similarity (Weisfeiler–Lehman graph kernels), motif counting; a hierarchical Bayesian model where each floor is a draw from a site-level template with variation.
4. **Topology priors from network-design practice**
   - Core/distribution/access hierarchies, redundant uplinks (pairs), standard VLAN roles (data/voice/printer/guest/mgmt).
   - These are used as **priors** for the inference engine, never as observations.

### C. Behavioural patterns of devices (role prediction)

| Prediction | Pattern | Method |
|---|---|---|
| **Role from activity rhythm** | servers 24/7; workstations office hours; phones mobile/intermittent; IoT strictly periodic | features from presence + IP-ID activity series (novel_techniques §4.1): duty cycle, periodicity, burstiness → calibrated classifier |
| **IoT heartbeat detection** | fixed-period beacons (e.g., every 30 s / 60 s) | **periodogram / FFT / autocorrelation** of activity or multicast announcements → sharp spectral peaks = machine, not human |
| **Co-presence groups** (phone + laptop + watch of one person; devices in one meeting room) | appear/disappear together | Jaccard / correlation of presence series, hierarchical clustering → "probably one owner" (⚠ privacy, see §4) |
| **Firmware/OS update waves** | fingerprint changes cascade across a device family | change-point detection across a cohort |

### D. Predicting problems (be careful)
- **Precursor signals**: rising RTT variance, loss bursts, retry growth, BSS-Load saturation before an AP degrades.
- Maths: survival / hazard models (Cox, Weibull), or simply **risk scores** from change-point features.
- **Honest limit**: failures are rare. On one network you'll see few events → true *failure prediction* is weak for months. Start with **change-point and anomaly detection** (they need no failure history) and **capacity forecasts** ("channel utilization reaches 80% in about 3 weeks at the current trend"). Add hazard models only once enough events have accumulated.

### E. Predicting what to measure next
Already in the design (expected information gain). Predictions plug in as **priors**: a predicted subnet with P = 0.74 gets probed before one with 0.05.

---

## 2. Method ladder (climb only when the lower rung is beaten in backtests)

1. **Baselines** (mandatory, always reported): last value, seasonal-naive (same hour last week), hour-of-week median/quantiles.
2. **Classical statistics**: ETS / Holt–Winters, GLMs (logistic, Poisson) with Fourier seasonal terms, HMMs for presence, renewal / survival models.
3. **Bayesian hierarchical models**: **partial pooling** across devices of the same class — essential because each single device has little data ("new laptop behaves like other laptops until it proves otherwise"). Solves cold start.
4. **Gaussian processes** for smooth seasonal fields (small data, built-in uncertainty).
5. **Gradient-boosted trees**, only if they beat (2)–(3) in backtests and remain explainable via feature attributions.
6. **Deep learning: not planned.** The data per network is small and the explainability requirement is strict. The RTX 3050 isn't needed.

Implementation home:
- Python research environment for model discovery and backtesting.
- The production Rust engine implements only the models that win (most are closed-form or small iterative fits: ETS, logistic regression, HMM forward–backward, renewal estimators).

---

## 3. Validation protocol (non-negotiable)

- **Rolling-origin backtesting**: train on weeks 1–k, predict week k+1, slide forward. Never evaluate on training data.
- **Proper scoring rules**: log score / Brier for events, CRPS / pinball loss for distributions; calibration with PIT histograms and reliability diagrams.
- **Skill score vs baseline**: a model ships only if it beats seasonal-naive with a confidence interval excluding zero.
- **Synthetic environment extension**: the generator gets **time dynamics** (schedules, lease times, MAC rotation, maintenance windows, template-built enterprise sites) so prediction algorithms can be tested against known futures.
- **Structural predictions**: hold out part of a mapped network (e.g., one floor), predict it from the rest, and score subnet-existence precision/recall and naming-gap hits.

---

## 4. Limits and risks

| Risk | Mitigation |
|---|---|
| **Non-stationarity** (holidays, policy changes, re-addressing) | change-point detection resets/reweights models; predictions expire |
| **Cold start** (new network: no history) | structural predictions (§1B) work immediately; temporal ones are labelled "insufficient history" until about 2 weeks |
| **Feedback loops** (our probing changes behaviour, e.g. waking phones) | log probe schedule as a covariate; exclude self-induced effects |
| **Overconfidence** | proper scoring + calibration + skill-vs-baseline gate |
| **Privacy — presence patterns reveal people's schedules** | In an enterprise this becomes **employee monitoring**, which is legally/HR-sensitive even with network-owner permission. Defaults: per-device presence prediction **off**, aggregate (subnet/floor-level) predictions on; co-presence grouping opt-in; short retention; hashed identifiers; a clear statement in the UI. Recommend the owner confirms with HR/legal before enabling person-level patterns. |

---

## 5. Data model & UI additions

- New entity **`prediction`**: id, target_type, target_id, horizon_start/end, distribution (JSONB: probabilities / quantiles), model (algorithm_version_id), training_window, issued_at, expires_at, resolved_at, outcome, score.
- New entity **`model_track_record`**: rolling skill scores per model, per network.
- UI:
  - a **"Predicted" layer** on the map (dotted, outlined nodes for predicted-but-unverified subnets and devices);
  - forecast bands on time-series charts;
  - a "predictions scoreboard" (how often each model was right);
  - one-click **verify** that schedules the cheapest confirming probe.

---

## 6. Impact on the roadmap

| When | What |
|---|---|
| **MVP (no history needed)** | address-plan inference + naming-convention parsing + gap prediction; DHCP lease-time estimation; hour-of-week baselines once ≥ 1 week of data |
| **After history accumulates (~Phase 9)** | presence HMMs with hierarchical pooling, latency/loss quantile forecasts, IoT periodicity detection, capacity trend forecasts |
| **Later / research** | template replication with graph kernels, co-presence grouping (opt-in), hazard-based failure risk |
| **Synthetic lab** | add temporal dynamics + template-built enterprise generator to make all of the above testable |

### References (well-established; verify specifics when implementing)
- Hyndman & Athanasopoulos, *Forecasting: Principles and Practice* (free online, otexts.com/fpp3) — ETS, backtesting, scoring.
- Gneiting & Raftery (2007), "Strictly Proper Scoring Rules, Prediction, and Estimation", JASA.
- Rabiner (1989), HMM tutorial, Proc. IEEE.
- Gelman et al., *Bayesian Data Analysis* 3e (hierarchical models) — free PDF.
- Rasmussen & Williams, *Gaussian Processes for Machine Learning* (free online).
- Shervashidze et al. (2011), Weisfeiler–Lehman graph kernels, JMLR.
- Grünwald, *The Minimum Description Length Principle* (MIT Press, 2007).
- Adams & MacKay (2007), Bayesian online changepoint detection (arXiv:0710.3742).
