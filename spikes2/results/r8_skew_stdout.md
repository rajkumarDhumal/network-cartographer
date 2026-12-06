R8 skew / IP-ID — synthetic only, no network traffic.
A: 120 devices × 3 days × 18 configs → 233141 estimates in 30.5s
A analysis done at 31.9s
B: 106 devices simulated at 32.8s
- noise `wifi`: R1 gw_host.csv Npcap 64 B RTT excess / 2 ; one-way base 500 µs, OU drift σ 150 µs τ 30 s, loss 0.03; excess p50 920 µs p95 3447 µs
- noise `wired`: R1 lo_host.csv Npcap 64 B RTT excess / 2 + U(0,30) µs NIC moderation (assumed) ; one-way base 60 µs, OU drift σ 5 µs τ 30 s, loss 0.005; excess p50 18 µs p95 31 µs

### A1. Skew measurement error |ŝ − true window skew| (ppm, p50 / p90), raw crystal clock, Wi-Fi observer

| Hz | rate | estimator | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|---|
| 10 | 1 pps | LP | 1.88 / 4.82 | 0.14 / 0.38 | 0.04 / 0.21 | 0.11 / 0.48 |
| 10 | 1 pps | LS | 4.34 / 11.37 | 0.31 / 0.78 | 0.04 / 0.16 | 0.13 / 0.34 |
| 10 | 0.1 pps | LP | 7.87 / 32.67 | 0.37 / 1.16 | 0.06 / 0.23 | 0.11 / 0.47 |
| 10 | 0.1 pps | LS | 14.17 / 35.71 | 1.09 / 2.64 | 0.08 / 0.23 | 0.13 / 0.35 |
| 10 | 1/min | LP | 41.86 / 145.41 | 1.48 / 5.15 | 0.10 / 0.33 | 0.12 / 0.47 |
| 10 | 1/min | LS | 40.19 / 88.88 | 2.53 / 5.52 | 0.18 / 0.45 | 0.14 / 0.35 |
| 100 | 1 pps | LP | 0.64 / 1.64 | 0.07 / 0.21 | 0.02 / 0.21 | 0.10 / 0.49 |
| 100 | 1 pps | LS | 0.54 / 1.29 | 0.04 / 0.10 | 0.03 / 0.17 | 0.13 / 0.34 |
| 100 | 0.1 pps | LP | 1.85 / 4.73 | 0.12 / 0.40 | 0.03 / 0.21 | 0.11 / 0.48 |
| 100 | 0.1 pps | LS | 1.50 / 4.04 | 0.12 / 0.29 | 0.03 / 0.17 | 0.14 / 0.34 |
| 100 | 1/min | LP | 4.70 / 14.62 | 0.27 / 0.87 | 0.05 / 0.23 | 0.11 / 0.48 |
| 100 | 1/min | LS | 4.15 / 10.10 | 0.26 / 0.64 | 0.03 / 0.17 | 0.13 / 0.34 |
| 1000 | 1 pps | LP | 0.36 / 1.02 | 0.06 / 0.16 | 0.02 / 0.21 | 0.10 / 0.49 |
| 1000 | 1 pps | LS | 0.30 / 0.67 | 0.02 / 0.07 | 0.02 / 0.16 | 0.13 / 0.34 |
| 1000 | 0.1 pps | LP | 0.66 / 1.65 | 0.08 / 0.24 | 0.02 / 0.19 | 0.10 / 0.48 |
| 1000 | 0.1 pps | LS | 0.68 / 1.84 | 0.06 / 0.15 | 0.02 / 0.16 | 0.13 / 0.34 |
| 1000 | 1/min | LP | 1.02 / 3.17 | 0.11 / 0.31 | 0.03 / 0.19 | 0.11 / 0.47 |
| 1000 | 1/min | LS | 1.44 / 4.48 | 0.12 / 0.31 | 0.03 / 0.16 | 0.13 / 0.34 |

Wired observer (raw, LP):

| Hz | rate | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|
| 10 | 1 pps | 0.90 / 3.01 | 0.03 / 0.14 | 0.02 / 0.18 | 0.10 / 0.48 |
| 10 | 0.1 pps | 8.34 / 29.00 | 0.24 / 0.82 | 0.05 / 0.20 | 0.11 / 0.49 |
| 10 | 1/min | 36.88 / 124.41 | 1.44 / 5.04 | 0.08 / 0.34 | 0.13 / 0.47 |
| 100 | 1 pps | 0.09 / 0.35 | 0.01 / 0.05 | 0.02 / 0.20 | 0.11 / 0.48 |
| 100 | 0.1 pps | 0.72 / 2.98 | 0.03 / 0.14 | 0.02 / 0.21 | 0.11 / 0.48 |
| 100 | 1/min | 3.38 / 12.06 | 0.14 / 0.60 | 0.04 / 0.22 | 0.11 / 0.49 |
| 1000 | 1 pps | 0.03 / 0.08 | 0.00 / 0.03 | 0.02 / 0.18 | 0.10 / 0.47 |
| 1000 | 0.1 pps | 0.09 / 0.29 | 0.01 / 0.04 | 0.02 / 0.18 | 0.11 / 0.48 |
| 1000 | 1/min | 0.40 / 1.28 | 0.02 / 0.09 | 0.02 / 0.19 | 0.11 / 0.49 |

### A2. Day-to-day stability of the same device: |ŝ_day_a − ŝ_day_b| p50 / p90 (ppm) and share ≤ 1 ppm; 1000 Hz, Wi-Fi, LP-seg, observer clock perfect. β = identity gain (slope of ŝ on the crystal skew; 1 = skew carries identity, 0 = none)

| mode | rate | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|
| raw | 1 pps | 1.11 / 2.87 (46 %), β 0.99 | 0.92 / 2.87 (56 %), β 1.00 | 0.89 / 2.78 (56 %), β 1.00 | 0.67 / 2.28 (64 %), β 1.00 |
| raw | 0.1 pps | 1.36 / 3.54 (38 %), β 0.99 | 0.91 / 2.95 (56 %), β 1.00 | 0.90 / 2.72 (55 %), β 1.00 | 0.68 / 2.23 (64 %), β 1.00 |
| raw | 1/min | 1.91 / 5.69 (28 %), β 1.00 | 0.92 / 3.02 (54 %), β 1.00 | 0.90 / 2.60 (55 %), β 1.00 | 0.71 / 2.17 (63 %), β 1.00 |
| ntp_freq | 1 pps | 0.75 / 1.99 (61 %), β 0.00 | 0.36 / 1.39 (84 %), β 0.00 | 0.23 / 0.80 (94 %), β -0.00 | 0.08 / 0.33 (100 %), β -0.00 |
| ntp_freq | 0.1 pps | 0.98 / 2.59 (51 %), β -0.00 | 0.36 / 1.35 (82 %), β 0.00 | 0.23 / 0.79 (93 %), β -0.00 | 0.09 / 0.34 (100 %), β -0.00 |
| ntp_freq | 1/min | 1.68 / 4.78 (31 %), β -0.00 | 0.35 / 1.32 (83 %), β 0.00 | 0.24 / 0.85 (93 %), β -0.00 | 0.09 / 0.36 (100 %), β -0.00 |
| sntp_step_1h | 1 pps | 1.20 / 3.07 (43 %), β 0.99 | 0.91 / 2.90 (54 %), β 1.00 | 0.88 / 2.59 (57 %), β 1.00 | 0.67 / 2.16 (64 %), β 1.00 |
| sntp_step_1h | 0.1 pps | 1.39 / 3.76 (37 %), β 0.99 | 0.95 / 2.97 (52 %), β 1.00 | 0.89 / 2.74 (56 %), β 1.00 | 0.69 / 2.15 (63 %), β 1.00 |
| sntp_step_1h | 1/min | 2.30 / 54.37 (25 %), β 0.28 | 1.10 / 3.19 (47 %), β 1.00 | 0.83 / 2.67 (57 %), β 1.00 | 0.67 / 2.10 (64 %), β 1.00 |
| sntp_step_24h | 1 pps | 1.10 / 3.18 (45 %), β 0.99 | 0.89 / 2.94 (55 %), β 1.00 | 0.89 / 2.70 (55 %), β 1.00 | 0.69 / 2.30 (65 %), β 1.00 |
| sntp_step_24h | 0.1 pps | 1.41 / 3.34 (39 %), β 0.99 | 0.90 / 2.93 (54 %), β 1.00 | 0.88 / 2.64 (54 %), β 1.00 | 0.68 / 2.28 (65 %), β 1.00 |
| sntp_step_24h | 1/min | 2.20 / 4.77 (26 %), β -4.63 | 0.94 / 3.07 (52 %), β 1.00 | 0.90 / 2.62 (54 %), β 1.00 | 0.67 / 2.20 (64 %), β 1.00 |
| sntp_slew_1h | 1 pps | 1.17 / 3.42 (46 %), β 0.99 | 0.94 / 2.89 (53 %), β 1.00 | 0.85 / 2.55 (57 %), β 1.00 | 0.63 / 2.29 (65 %), β 1.00 |
| sntp_slew_1h | 0.1 pps | 1.43 / 4.17 (37 %), β 0.99 | 0.90 / 2.90 (55 %), β 0.99 | 0.86 / 2.60 (56 %), β 1.00 | 0.65 / 2.26 (64 %), β 1.00 |
| sntp_slew_1h | 1/min | 2.74 / 78.57 (19 %), β 0.39 | 1.06 / 3.22 (47 %), β 0.99 | 0.88 / 2.72 (54 %), β 1.00 | 0.64 / 2.31 (64 %), β 0.99 |

Same, with an uncalibrated observer clock (per-day observer skew N(0, 0.5 ppm)): p90 (share ≤ 1 ppm), 1 pps

| mode | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|
| raw | 3.27 (40 %) | 3.12 (49 %) | 2.83 (49 %) | 2.37 (55 %) |
| ntp_freq | 2.36 (55 %) | 1.73 (68 %) | 1.50 (75 %) | 1.20 (81 %) |
| sntp_step_1h | 3.27 (41 %) | 3.28 (51 %) | 2.87 (47 %) | 2.56 (57 %) |
| sntp_step_24h | 3.45 (42 %) | 3.11 (49 %) | 3.00 (50 %) | 2.44 (53 %) |
| sntp_slew_1h | 3.72 (44 %) | 3.14 (45 %) | 2.92 (51 %) | 2.53 (54 %) |

Estimator comparison (1000 Hz, 1 pps, 6 h): measurement error p50 / p90, identity gain β, day-to-day p90

| mode | LP | LS | LP-seg |
|---|---|---|---|
| raw | 0.02 / 0.21; β 1.00; d2d 2.78 | 0.02 / 0.16; β 1.00; d2d 2.65 | 0.02 / 0.21; β 1.00; d2d 2.78 |
| ntp_freq | 0.04 / 0.38; β -0.00; d2d 0.91 | 0.04 / 0.38; β -0.00; d2d 0.92 | 0.03 / 0.28; β -0.00; d2d 0.80 |
| sntp_step_1h | 14.20 / 39.90; β -0.00; d2d 0.88 | 14.26 / 39.59; β -0.00; d2d 0.80 | 0.03 / 0.21; β 1.00; d2d 2.59 |
| sntp_step_24h | 0.04 / 8.27; β 0.29; d2d 77.85 | 0.05 / 60.65; β 0.15; d2d 101.72 | 0.03 / 0.19; β 1.00; d2d 2.70 |
| sntp_slew_1h | 14.29 / 40.24; β -0.00; d2d 0.95 | 14.40 / 39.93; β -0.00; d2d 0.87 | 0.04 / 0.25; β 1.00; d2d 2.55 |

### A3. What drives day-to-day instability (raw, 1000 Hz, 1 pps, LP-seg): p90 |Δ| ppm

| group | n | 1 h | 6 h | 24 h |
|---|---|---|---|---|
| phones (heating episodes) | 60 | 3.40 (49 % ≤ 1) | 2.83 (52 % ≤ 1) | 2.53 (62 % ≤ 1) |
| fixed devices | 60 | 2.66 (63 % ≤ 1) | 2.45 (60 % ≤ 1) | 1.89 (66 % ≤ 1) |
| |kT| < 0.3 ppm/°C | 22 | 1.06 (86 % ≤ 1) | 1.23 (82 % ≤ 1) | 0.91 (92 % ≤ 1) |
| 0.3 ≤ |kT| ≤ 0.7 | 57 | 2.20 (58 % ≤ 1) | 2.36 (57 % ≤ 1) | 1.92 (65 % ≤ 1) |
| |kT| > 0.7 ppm/°C | 41 | 3.67 (37 % ≤ 1) | 3.65 (41 % ≤ 1) | 2.58 (47 % ≤ 1) |

### A4. Distinguishing power: AUC of |Δŝ| for same device (different days) vs different devices (observer residual 0.2 ppm/day)

Same model: crystal SD between units σ_dev = 3 ppm. Household mix: 20 % same-model pairs, 80 % different models (model SD 20 ppm). LP-seg.

| mode | Hz | rate | dur | β | AUC same-model | AUC household |
|---|---|---|---|---|---|---|
| raw | 1000 | 1 pps | 10 min | 0.99 | 0.786 | 0.928 |
| raw | 1000 | 1 pps | 1 h | 1.00 | 0.794 | 0.931 |
| raw | 1000 | 0.1 pps | 1 h | 1.00 | 0.794 | 0.933 |
| raw | 1000 | 1 pps | 6 h | 1.00 | 0.802 | 0.936 |
| raw | 1000 | 0.1 pps | 6 h | 1.00 | 0.806 | 0.933 |
| raw | 10 | 1 pps | 1 h | 1.00 | 0.792 | 0.926 |
| raw | 10 | 0.1 pps | 6 h | 1.00 | 0.801 | 0.934 |
| ntp_freq | 1000 | 1 pps | 10 min | 0.00 | 0.499 | 0.494 |
| ntp_freq | 1000 | 1 pps | 1 h | 0.00 | 0.521 | 0.528 |
| ntp_freq | 1000 | 0.1 pps | 1 h | 0.00 | 0.517 | 0.516 |
| ntp_freq | 1000 | 1 pps | 6 h | -0.00 | 0.536 | 0.519 |
| ntp_freq | 1000 | 0.1 pps | 6 h | -0.00 | 0.511 | 0.513 |
| ntp_freq | 10 | 1 pps | 1 h | 0.00 | 0.505 | 0.506 |
| ntp_freq | 10 | 0.1 pps | 6 h | -0.00 | 0.527 | 0.527 |
| sntp_step_1h | 1000 | 1 pps | 10 min | 0.99 | 0.776 | 0.924 |
| sntp_step_1h | 1000 | 1 pps | 1 h | 1.00 | 0.793 | 0.932 |
| sntp_step_1h | 1000 | 0.1 pps | 1 h | 1.00 | 0.791 | 0.937 |
| sntp_step_1h | 1000 | 1 pps | 6 h | 1.00 | 0.810 | 0.937 |
| sntp_step_1h | 1000 | 0.1 pps | 6 h | 1.00 | 0.822 | 0.933 |
| sntp_step_1h | 10 | 1 pps | 1 h | 0.28 | 0.648 | 0.653 |
| sntp_step_1h | 10 | 0.1 pps | 6 h | -0.00 | 0.524 | 0.530 |
| sntp_step_24h | 1000 | 1 pps | 10 min | 0.99 | 0.780 | 0.924 |
| sntp_step_24h | 1000 | 1 pps | 1 h | 1.00 | 0.805 | 0.937 |
| sntp_step_24h | 1000 | 0.1 pps | 1 h | 1.00 | 0.792 | 0.924 |
| sntp_step_24h | 1000 | 1 pps | 6 h | 1.00 | 0.801 | 0.933 |
| sntp_step_24h | 1000 | 0.1 pps | 6 h | 1.00 | 0.805 | 0.933 |
| sntp_step_24h | 10 | 1 pps | 1 h | 0.99 | 0.771 | 0.917 |
| sntp_step_24h | 10 | 0.1 pps | 6 h | 1.00 | 0.799 | 0.934 |
| sntp_slew_1h | 1000 | 1 pps | 10 min | 0.99 | 0.775 | 0.915 |
| sntp_slew_1h | 1000 | 1 pps | 1 h | 1.00 | 0.792 | 0.931 |
| sntp_slew_1h | 1000 | 0.1 pps | 1 h | 0.99 | 0.798 | 0.936 |
| sntp_slew_1h | 1000 | 1 pps | 6 h | 1.00 | 0.814 | 0.942 |
| sntp_slew_1h | 1000 | 0.1 pps | 6 h | 1.00 | 0.806 | 0.936 |
| sntp_slew_1h | 10 | 1 pps | 1 h | 0.21 | 0.632 | 0.645 |
| sntp_slew_1h | 10 | 0.1 pps | 6 h | -0.00 | 0.508 | 0.516 |

σ_dev sweep (raw, 1000 Hz, 1 pps, 1 h, LP-seg; same-model pairs):

| σ_dev ppm | AUC |
|---|---|
| 0.5 | 0.636 |
| 1 | 0.677 |
| 3 | 0.802 |
| 10 | 0.925 |

### A5. Fellegi–Sunter skew field and F1 uplift on a Phase 9b-calibrated linker model

Baseline model calibrated to Phase 9b rotation (P 0.99, R 0.59): named-match share 0.577, non-match tail share 0.0036, link threshold 7.42 bits (P(match) ≥ 0.9 at prevalence 0.05). Simulated baseline: P 0.989 R 0.584 F1 **0.734**, recall on unnamed matches 0.053.

| skew source / window | FS weights per |Δ| bin <0.25,<0.5,<1,<2,<4,<8,≥8 ppm (bits) | all records measurable | 50 % of records | unnamed phones 25 %, others 50 % | unnamed phones 10 %, others 25 % | unnamed phones 0 % (no open TCP port, no ICMP ts) |
|---|---|---|---|---|---|---|
| raw TCP-TS 1 kHz, 1 h @ 1 pps | +3.2, +3.4, +3.3, +2.2, +0.7, -1.6, -6.6 | F1 0.796 (P 0.991, R 0.665, unnamed R 0.21) | F1 0.770 (P 0.993, R 0.629, unnamed R 0.14) | F1 0.751 (P 0.990, R 0.605, unnamed R 0.09) | F1 0.745 (P 0.990, R 0.598, unnamed R 0.07) | F1 0.742 (P 0.990, R 0.593, unnamed R 0.05) |
| raw TCP-TS 1 kHz, 6 h @ 0.1 pps | +3.7, +3.2, +3.0, +2.4, +0.7, -1.8, -8.9 | F1 0.798 (P 0.992, R 0.668, unnamed R 0.21) | F1 0.770 (P 0.992, R 0.630, unnamed R 0.14) | F1 0.752 (P 0.990, R 0.606, unnamed R 0.09) | F1 0.746 (P 0.990, R 0.598, unnamed R 0.07) | F1 0.742 (P 0.990, R 0.594, unnamed R 0.05) |
| raw 1 kHz, 10 min @ 1 pps | +3.4, +2.9, +2.8, +2.5, +1.2, -1.6, -7.3 | F1 0.791 (P 0.990, R 0.659, unnamed R 0.20) | F1 0.767 (P 0.991, R 0.626, unnamed R 0.13) | F1 0.750 (P 0.990, R 0.604, unnamed R 0.09) | F1 0.744 (P 0.990, R 0.597, unnamed R 0.07) | F1 0.742 (P 0.990, R 0.593, unnamed R 0.05) |
| SNTP-step 24 h (Android-like ICMP ts?), 1 h @ 1 pps | +3.0, +3.3, +3.3, +2.3, +0.7, -1.8, -6.5 | F1 0.795 (P 0.991, R 0.664, unnamed R 0.21) | F1 0.768 (P 0.990, R 0.628, unnamed R 0.14) | F1 0.751 (P 0.990, R 0.605, unnamed R 0.09) | F1 0.746 (P 0.990, R 0.598, unnamed R 0.07) | F1 0.742 (P 0.990, R 0.593, unnamed R 0.05) |
| SNTP-step 1 h (IoT SNTP), 1 h @ 1 pps | +3.3, +3.4, +3.1, +2.3, +0.6, -1.5, -6.6 | F1 0.796 (P 0.991, R 0.665, unnamed R 0.21) | F1 0.770 (P 0.993, R 0.629, unnamed R 0.14) | F1 0.751 (P 0.991, R 0.605, unnamed R 0.09) | F1 0.745 (P 0.990, R 0.598, unnamed R 0.07) | F1 0.742 (P 0.990, R 0.593, unnamed R 0.05) |
| NTP-frequency-disciplined, 1 h @ 1 pps | +0.1, -0.1, +0.1, -0.4, +0.2, +0.4, +5.8 | F1 0.741 (P 0.988, R 0.593, unnamed R 0.05) | F1 0.739 (P 0.992, R 0.589, unnamed R 0.05) | F1 0.737 (P 0.990, R 0.587, unnamed R 0.05) | F1 0.739 (P 0.990, R 0.589, unnamed R 0.05) | F1 0.741 (P 0.990, R 0.592, unnamed R 0.05) |

### B1. Counter classification from the first 30 min of probes (rows = true counter, columns = classified)


Probe interval 10 s (0.1 pps):

| true \ classified | Global | PerDest | LinuxRand | Random | Zero | Unknown |
|---|---|---|---|---|---|---|
| global (n=48) | 46 | 0 | 0 | 2 | 0 | 0 |
| global_nondf (n=16) | 16 | 0 | 0 | 0 | 0 | 0 |
| per_dest (n=6) | 0 | 6 | 0 | 0 | 0 | 0 |
| linux_hashed (HZ 100/250/300/1000) (n=24) | 1 | 0 | 23 | 0 | 0 | 0 |
| random (n=6) | 0 | 0 | 0 | 6 | 0 | 0 |
| zero (n=6) | 0 | 0 | 0 | 0 | 6 | 0 |

Probe interval 5 s (0.2 pps):

| true \ classified | Global | PerDest | LinuxRand | Random | Zero | Unknown |
|---|---|---|---|---|---|---|
| global (n=48) | 47 | 0 | 0 | 1 | 0 | 0 |
| global_nondf (n=16) | 16 | 0 | 0 | 0 | 0 | 0 |
| per_dest (n=6) | 0 | 6 | 0 | 0 | 0 | 0 |
| linux_hashed (HZ 100/250/300/1000) (n=24) | 1 | 0 | 23 | 0 | 0 | 0 |
| random (n=6) | 0 | 0 | 0 | 6 | 0 | 0 |
| zero (n=6) | 0 | 0 | 0 | 0 | 6 | 0 |

Probe interval 2 s (0.5 pps):

| true \ classified | Global | PerDest | LinuxRand | Random | Zero | Unknown |
|---|---|---|---|---|---|---|
| global (n=48) | 48 | 0 | 0 | 0 | 0 | 0 |
| global_nondf (n=16) | 16 | 0 | 0 | 0 | 0 | 0 |
| per_dest (n=6) | 0 | 6 | 0 | 0 | 0 | 0 |
| linux_hashed (HZ 100/250/300/1000) (n=24) | 0 | 0 | 24 | 0 | 0 | 0 |
| random (n=6) | 0 | 0 | 0 | 6 | 0 | 0 |
| zero (n=6) | 0 | 0 | 0 | 0 | 6 | 0 |

Probe interval 1 s (1 pps):

| true \ classified | Global | PerDest | LinuxRand | Random | Zero | Unknown |
|---|---|---|---|---|---|---|
| global (n=48) | 48 | 0 | 0 | 0 | 0 | 0 |
| global_nondf (n=16) | 16 | 0 | 0 | 0 | 0 | 0 |
| per_dest (n=6) | 0 | 6 | 0 | 0 | 0 | 0 |
| linux_hashed (HZ 100/250/300/1000) (n=24) | 1 | 0 | 23 | 0 | 0 | 0 |
| random (n=6) | 0 | 0 | 0 | 6 | 0 | 0 |
| zero (n=6) | 0 | 0 | 0 | 0 | 6 | 0 |

### B2. Activity estimate on devices with a true global counter (classified Global), Spearman vs true packets sent (all IPv4+IPv6) and 3-state accuracy (idle < 1.5 pps ≤ light < 50 pps ≤ heavy)

| probe rate | window | n dev | per-device Spearman median (p10) | pooled Spearman | pooled Spearman vs state label | 3-state acc vs label | 3-state acc vs true-rate class | `global` (lwIP-like) only: pooled ρ / acc |
|---|---|---|---|---|---|---|---|---|
| 0.1 pps | 60 s | 62 | 0.974 (0.818) | 0.914 | 0.677 | 0.918 | 0.922 | 0.932 / 0.917 |
| 0.1 pps | 300 s | 62 | 0.983 (0.781) | 0.919 | 0.673 | 0.915 | 0.927 | 0.941 / 0.915 |
| 0.2 pps | 60 s | 63 | 0.982 (0.905) | 0.960 | 0.744 | 0.953 | 0.958 | 0.990 / 0.964 |
| 0.2 pps | 300 s | 63 | 0.987 (0.889) | 0.959 | 0.738 | 0.950 | 0.962 | 0.992 / 0.962 |
| 0.5 pps | 60 s | 64 | 0.987 (0.909) | 0.962 | 0.741 | 0.953 | 0.959 | 0.991 / 0.964 |
| 0.5 pps | 300 s | 64 | 0.988 (0.890) | 0.959 | 0.735 | 0.951 | 0.962 | 0.992 / 0.963 |
| 1 pps | 60 s | 64 | 0.987 (0.910) | 0.962 | 0.741 | 0.953 | 0.959 | 0.992 / 0.964 |
| 1 pps | 300 s | 64 | 0.988 (0.891) | 0.959 | 0.735 | 0.951 | 0.962 | 0.992 / 0.963 |

Per archetype (true `global`, 300 s windows): per-device Spearman median vs all packets / vs IPv4-counted packets (the counter's own truth), at 0.1 pps and 1 pps

| archetype | n | 0.1 pps: ρ all / ρ counted | 1 pps: ρ all / ρ counted |
|---|---|---|---|
| iot_plug | 8 | 0.998 / 0.998 | 1.000 / 1.000 |
| printer | 8 | 0.967 / 0.995 | 0.971 / 1.000 |
| console | 8 | 0.985 / 1.000 | 0.985 / 1.000 |
| old_pc | 8 | 1.000 / 1.000 | 1.000 / 1.000 |
| phone_like | 8 | 1.000 / 1.000 | 1.000 / 1.000 |
| nas_bulk | 8 | 0.414 / 0.443 | 0.978 / 1.000 |

Wrap handling (nas_bulk 4–9 kpps bursts, true `global`, heavy 300 s windows): median relative error |est − counted| / counted

| base probe rate | naive mod 2^16 | predictive unwrap | adaptive rate + predictive | adaptive mean probe rate |
|---|---|---|---|---|
| 0.1 pps | 0.002 | 1.377 | 0.000 | 0.165 pps |
| 0.2 pps | 0.000 | 0.000 | 0.000 | 0.245 pps |
| 0.5 pps | 0.000 | 0.000 | 0.000 | 0.509 pps |
| 1 pps | 0.000 | 0.000 | 0.000 | 1.000 pps |

Non-global counters classified Global (false activity): 3 of 168 device×rate cases: linux_hashed_hz100 iot_plug @5s; linux_hashed_hz250 old_pc @1s; linux_hashed_hz300 old_pc @10s
Without the Linux random-increment test, all 24 Linux hashed-bucket devices would read as busy global counters (mean apparent rate ≈ HZ/2 = 50–500 pps, independent of use).

### B3. Share of a modern home's devices exposing a usable global IP-ID counter (assumption table; sources in r8_skew.md)

| device class | count | P(answers echo) | P(global) low / central / high |
|---|---|---|---|
| iPhone/iPad (XNU: random / zero) | 3 | 0.9 | 0 / 0 / 0 |
| Android phone/tablet (Linux hashed + random increment) | 2 | 0.8 | 0 / 0 / 0 |
| Windows 10/11 PC (per-bucket/per-dest; firewall drops echo by default) | 1.5 | 0.3 | 0 / 0 / 0.05 |
| Mac (XNU) | 1 | 0.9 | 0 / 0 / 0 |
| TV / streaming stick (Linux, Android TV, Tizen, webOS, Roku) | 2 | 0.9 | 0 / 0.02 / 0.1 |
| Smart speaker / display (Linux, Fuchsia) | 2 | 0.9 | 0 / 0 / 0.1 |
| Cheap Wi-Fi plug/bulb (ESP8266/ESP32/BK72xx, lwIP) | 4 | 0.9 | 0.5 / 0.8 / 0.95 |
| IP camera / doorbell (mostly embedded Linux) | 1 | 0.8 | 0 / 0.15 / 0.4 |
| Printer (embedded stacks, mixed) | 0.5 | 0.95 | 0.2 / 0.5 / 0.8 |
| Game console (PlayStation: FreeBSD-derived; Xbox: Windows; Switch: proprietary) | 0.7 | 0.7 | 0 / 0.35 / 0.7 |
| Old Windows ≤ 7 PC / legacy device | 0.2 | 0.5 | 0.8 / 1 / 1 |
| Thermostat / hub / appliance (mixed RTOS + Linux) | 1.5 | 0.8 | 0.2 / 0.4 / 0.7 |
| NAS / router extras (Linux) | 0.6 | 0.9 | 0 / 0 / 0.05 |

Household of 20 devices: devices with a usable global counter ≈ **4.0 central (20 %)**, range 2.2–5.8 (11–29 %). Of the central figure, 72 % are cheap lwIP plugs/bulbs. Phones, tablets, laptops and TVs: ≈ 0.

total 33.0s
wrote C:\Users\Rajkumar\code\p\spikes2/results/r8_skew.json
