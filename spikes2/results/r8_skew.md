# R8 (lab): IP-ID activity and clock-skew identity (Phase 12)

Date: 2026-12-06.
- Tool: `src/bin/r8_skew.rs`. Full run 33 s (8 threads); `--quick` takes ≈ 10 s. Seeds are deterministic.
- Data:
  - `results/r8_skew.json`: every cell, plus the markdown tables.
  - `results/r8_skew_stdout.md`: full table dump of the run quoted here.

**Purely synthetic.** No packet was sent to any device. The only input file is R1's measured RTTs (`results/r1_raw/gw_host.csv`, `lo_host.csv`), used as the observer-noise model. Live measurement needs the owner's probe authorization, which has not been granted.

## Verdict

| | Gate | Result | Decision |
|---|---|---|---|
| **A. Clock-skew identity** | skew stable within ±1 ppm at ≤ 1 pps and feasible duration | **Measurement: met.** 1 kHz clock, 1 pps, ≥ 1 h: error p90 ≤ 0.2 ppm. **Day-to-day stability: not met.** For clocks that carry the crystal skew, only 55–65 % of same-device day pairs agree within 1 ppm (p90 2.2–3.0 ppm); temperature dominates. NTP frequency-disciplined clocks are stable (p90 0.3–0.8 ppm) but carry **no identity** (β = 0, AUC 0.50). | **NO-GO** as a Phase 9b identity field for phones. At best a weak, conditional field for IoT/embedded devices that expose a raw TCP-timestamp clock. Live 24 h validation is optional. |
| **B. IP-ID activity** | Spearman ≥ 0.7 on devices with a global counter, plus the share of devices it applies to | **Met on applicable devices:** per-device Spearman median 0.97–0.99 (p10 0.78–0.91); 3-state accuracy 0.92 at 0.1 pps and 0.95 at ≥ 0.2 pps. **Applicability is small:** ≈ 20 % of a modern home's devices (range 11–29 %), 72 % of them cheap lwIP plugs/bulbs. Phones, laptops, TVs and speakers: ≈ 0. | **Technical GO, narrow product scope.** Opt-in, owner-only, aggregated "IoT/legacy device activity" only. Counter classification is still worth having (alias resolution, and a guard against Linux false positives). |

## A. Clock-skew identity

### Method
- **Devices:** 120 simulated devices, 3 days each.
  - Crystal skew s0 ~ N(0, 20 ppm), clipped to ±100 ppm.
  - Linear temperature coefficient |kT| ~ U(0.1, 1.0) ppm/°C, random sign.
- **Temperature per day** (per-minute values):
  - day mean N(23, 1.5) °C;
  - diurnal amplitude 0.5–2.5 °C;
  - heating episodes with a 10-min thermal lag: "phones" Poisson(4)/day at +3–10 °C; fixed devices Poisson(1) at +1–3 °C.
- **Five clock-discipline modes**, all on the same temperature trace:
  - `raw`: free-running crystal, e.g. an RTOS TCP-timestamp counter or older jiffies-based TCP timestamps.
  - `ntp_freq`: frequency-disciplined NTP. Loop τ = 2 h tracks the crystal; residual OU σ 0.05 ppm; ~2 phase slews/day of ~5 ms. This models modern Linux TCP timestamps (derived from CLOCK_MONOTONIC, which adjtimex frequency-corrects) and the ICMP timestamps of ntpd/chrony/timesyncd hosts.
  - `sntp_step_1h` / `sntp_step_24h`: the crystal rate, plus a step correction (residual 3 ms) every 1 h (IoT SNTP) or 24 h (assumed Android system-clock behaviour).
  - `sntp_slew_1h`: the same correction every hour, applied as a 500 ppm slew.
- **Remote timestamp clock rates:** 10 / 100 / 1000 Hz. ICMP timestamp = 1000 Hz, ms since midnight.
- **Observation:** one probe per second with a randomised phase, thinned to 0.1 pps and 1/min. Reply timestamp = floor(clock·Hz).
  - One-way delay = 500 µs + OU floor drift (σ 150 µs, τ 30 s; R1's "±250 µs/min") + half of an R1 Wi-Fi RTT-excess sample (p50 0.92 ms, p95 3.4 ms). 3 % loss.
  - Local receive time quantised to 100 ns (Npcap `host` timestamps, R1).
  - "Wired" variant: R1 loopback excess + U(0, 30) µs.
- **Estimators:**
  - **LP**: Kohno et al. 2005 upper bound. Minimise Σ(δx+φ−y) subject to the line lying above every point; solved exactly as the upper-convex-hull edge spanning mean x.
  - **LS**: least squares.
  - **LP-seg**: LP per segment. Jumps or slews are detected on 60 s block maxima of the offset (robustly detrended threshold max(4 ms, 2.5 ticks)). Segments ≥ 900 s (300 s for 10-min windows) are combined with T² weights.
- **Metrics:**
  - measurement error vs the window's true nominal skew;
  - day-to-day |Δŝ| for the same device across 3 day pairs, in a random window per day;
  - **identity gain β**: LS slope of ŝ on s0 across devices. 1 means the estimate carries the crystal skew, 0 means it was disciplined away;
  - AUC "same device on another day" vs "different device", with a synthetic population: same-model σ_dev = 3 ppm; household mix 20 % same model, 80 % different models (model SD 20 ppm); 0.2 ppm/day observer residual;
  - Fellegi–Sunter m/u in 7 |Δ| bins, and the F1 uplift on a linker model calibrated to Phase 9b.

### A1. Measurement is not the problem
Raw clock, Wi-Fi observer, LP. |ŝ − true window skew| in ppm, p50 / p90.

| Hz | rate | 10 min | 1 h | 6 h | 24 h |
|---|---|---|---|---|---|
| 10 | 1 pps | 1.88 / 4.82 | 0.14 / 0.38 | 0.04 / 0.21 | 0.11 / 0.48 |
| 10 | 0.1 pps | 7.87 / 32.7 | 0.37 / 1.16 | 0.06 / 0.23 | 0.11 / 0.47 |
| 10 | 1/min | 41.9 / 145 | 1.48 / 5.15 | 0.10 / 0.33 | 0.12 / 0.47 |
| 100 | 1 pps | 0.64 / 1.64 | 0.07 / 0.21 | 0.02 / 0.21 | 0.10 / 0.49 |
| 100 | 0.1 pps | 1.85 / 4.73 | 0.12 / 0.40 | 0.03 / 0.21 | 0.11 / 0.48 |
| 1000 | 1 pps | 0.36 / 1.02 | 0.06 / 0.16 | 0.02 / 0.21 | 0.10 / 0.49 |
| 1000 | 0.1 pps | 0.66 / 1.65 | 0.08 / 0.24 | 0.02 / 0.19 | 0.10 / 0.48 |
| 1000 | 1/min | 1.02 / 3.17 | 0.11 / 0.31 | 0.03 / 0.19 | 0.11 / 0.47 |

- From a wired observer at 1 kHz and 1 pps: 0.03 / 0.08 ppm in 10 min.
- **At ≥ 1 h, Wi-Fi noise and the probe rate barely matter.** The LP upper envelope only needs the few fastest replies, and R1's ms-scale delay tail is irrelevant.
- **Coarse clocks need long windows.** At 10 Hz the floor quantisation (100 ms) dominates: 10 min at 0.1 pps gives a p90 of 33 ppm.
- **LS vs LP:**
  - LS is fine at 1 kHz.
  - LS is 2× worse than LP at 10 Hz in short windows.
  - LS is unusable on stepped clocks: p90 61 ppm at 24 h steps.
- The 24 h error (p90 ≈ 0.5 ppm) is not noise. Skew varies with temperature within the day, so a single line is not the average rate.
- **Probe phase must be randomised.** A probe period that is a multiple of the remote tick phase-locks the quantisation.

### A2. Day-to-day stability (the gate)
1000 Hz, Wi-Fi, LP-seg, perfect observer clock. |Δŝ| p50 / p90 (share ≤ 1 ppm). β = identity gain.

| mode | rate | 10 min | 1 h | 6 h | 24 h | β |
|---|---|---|---|---|---|---|
| raw | 1 pps | 1.11 / 2.87 (46 %) | 0.92 / 2.87 (56 %) | 0.89 / 2.78 (56 %) | 0.67 / 2.28 (64 %) | 1.00 |
| raw | 0.1 pps | 1.36 / 3.54 (38 %) | 0.91 / 2.95 (56 %) | 0.90 / 2.72 (55 %) | 0.68 / 2.23 (64 %) | 1.00 |
| ntp_freq | 1 pps | 0.75 / 1.99 (61 %) | 0.36 / 1.39 (84 %) | 0.23 / 0.80 (94 %) | 0.08 / 0.33 (100 %) | **0.00** |
| sntp_step_1h | 1 pps | 1.20 / 3.07 (43 %) | 0.91 / 2.90 (54 %) | 0.88 / 2.59 (57 %) | 0.67 / 2.16 (64 %) | 1.00 |
| sntp_step_24h | 1 pps | 1.10 / 3.18 (45 %) | 0.89 / 2.94 (55 %) | 0.89 / 2.70 (55 %) | 0.69 / 2.30 (65 %) | 1.00 |
| sntp_slew_1h | 1 pps | 1.17 / 3.42 (46 %) | 0.94 / 2.89 (53 %) | 0.85 / 2.55 (57 %) | 0.63 / 2.29 (65 %) | 1.00 |

- **Uncalibrated observer clock** (laptop QPC/system time off by N(0, 0.5 ppm) per day): raw p90 rises to 2.4–3.3 ppm.
  - The observer must calibrate its own rate against a reference each session, e.g. the gateway's or an NTP server's timestamps.
- **Estimator on corrupting modes** (6 h, 1 pps):

  | mode | LP / LS | LP-seg |
  |---|---|---|
  | sntp_step_1h, sntp_slew_1h | error p50 14 ppm, β = 0: steps and slews erase the skew | error 0.03 / 0.21 ppm, β = 1.00 |
  | sntp_step_24h | day-to-day p90 78–102 ppm | 2.7 ppm |

  So **NTP corrections that step or slew the clock corrupt naive fits, but segmentation recovers the crystal skew.** Frequency discipline cannot be undone: the skew is simply gone.
- At 10 Hz, hourly steps (~±70 ms) hide below the quantisation and segmentation fails (β 0.2–0.3 at 1 h). In practice that case does not exist: SNTP-stepped clocks are exposed through 1 kHz ICMP timestamps.

### A3. What drives instability: the temperature coefficient
Raw clock, 1 kHz, 1 pps, LP-seg. p90 |Δ| (share ≤ 1 ppm).

| group | n | 1 h | 6 h | 24 h |
|---|---|---|---|---|
| phones (heating episodes) | 60 | 3.40 (49 %) | 2.83 (52 %) | 2.53 (62 %) |
| fixed devices | 60 | 2.66 (63 %) | 2.45 (60 %) | 1.89 (66 %) |
| \|kT\| < 0.3 ppm/°C | 22 | 1.06 (86 %) | 1.23 (82 %) | 0.91 (92 %) |
| 0.3–0.7 | 57 | 2.20 (58 %) | 2.36 (57 %) | 1.92 (65 %) |
| \|kT\| > 0.7 ppm/°C | 41 | 3.67 (37 %) | 3.65 (41 %) | 2.58 (47 %) |

- **The ±1 ppm gate is met only if real devices have |kT| ≲ 0.3 ppm/°C and stable temperatures.** That is the dominant assumption, and it is unmeasured.
- AT-cut MHz crystals near room temperature are often flatter than our U(0.1, 1) draw; 32 kHz tuning-fork crystals are parabolic (−0.034 ppm/°C²). Phones heat by 5–15 °C under load or while charging.
- Kohno et al. reported per-host skew estimates stable over time, but on desktops and servers in steady environments. A live test must settle this.

### A4. Distinguishing power
LP-seg, 0.2 ppm/day observer residual.

| mode | Hz / rate / window | β | AUC same model (σ_dev 3 ppm) | AUC household mix |
|---|---|---|---|---|
| raw | 1 kHz / 1 pps / 10 min | 0.99 | 0.786 | 0.928 |
| raw | 1 kHz / 1 pps / 1 h | 1.00 | 0.794 | 0.931 |
| raw | 1 kHz / 0.1 pps / 6 h | 1.00 | 0.806 | 0.933 |
| raw | 10 Hz / 0.1 pps / 6 h | 1.00 | 0.801 | 0.934 |
| sntp_step_24h | 1 kHz / 1 pps / 1 h | 1.00 | 0.805 | 0.937 |
| ntp_freq | 1 kHz / 1 pps / 1 h | 0.00 | 0.521 | 0.528 |

Same-model AUC against the unit-to-unit spread σ_dev (raw, 1 h, 1 pps):

| σ_dev | 0.5 ppm | 1 ppm | 3 ppm | 10 ppm |
|---|---|---|---|---|
| AUC | 0.64 | 0.68 | 0.80 | 0.93 |

- Separating two phones of the same model depends on the unknown production spread of their crystals.
- Kohno-style separation works across models (AUC ≈ 0.93), where the linker already has the device-class/DHCP fields.

### A5. F1 uplift on the Phase 9b linker
**Model:**
- Prevalence 0.05; link threshold 7.42 bits (P ≥ 0.9).
- Matches: a named share 0.577 with weight N(14, 3), plus unnamed matches with weight N(2.5, 3).
- Non-matches: N(−6, 3.5), plus a 0.36 % tail at N(3, 3).
- Calibrated to Phase 9b rotation, P 0.99 / R 0.59. Simulated baseline: **F1 0.734**, unnamed-match recall 0.05.

The skew field is added with binned Fellegi–Sunter weights from the A simulation: e.g. raw 1 kHz 1 h gives +3.2, +3.4, +3.3, +2.2, +0.7, −1.6, −6.6 bits for |Δ| < 0.25 / 0.5 / 1 / 2 / 4 / 8 / ≥ 8 ppm.

F1 by the share of records with a usable skew:

| skew source | all records | 50 % | unnamed phones 25 % (others 50 %) | unnamed phones 10 % (others 25 %) | unnamed phones 0 % |
|---|---|---|---|---|---|
| raw 1 kHz, 1 h @ 1 pps | 0.796 | 0.770 | 0.751 | 0.745 | 0.742 |
| raw 1 kHz, 6 h @ 0.1 pps | 0.798 | 0.770 | 0.752 | 0.746 | 0.742 |
| raw 1 kHz, 10 min @ 1 pps | 0.791 | 0.767 | 0.750 | 0.744 | 0.742 |
| SNTP-step 24 h (Android ICMP ts hypothesis), 1 h @ 1 pps | 0.795 | 0.768 | 0.751 | 0.746 | 0.742 |
| NTP frequency-disciplined | 0.741 | 0.739 | 0.737 | 0.739 | 0.741 |

- **Even if every record had a skew, F1 rises only from 0.734 to ≈ 0.80, short of the 0.9 gate.**
  - The field is worth at most ~3.3 bits.
  - The unnamed (weak) matches sit at ≈ 2.5 bits and need ~5 more, so only about a fifth of them cross the threshold.
- **Realistically, unnamed phones have no usable skew source** (see the availability table below). The uplift is then ≈ +0.01 (0.742).

### Who exposes a usable remote clock? (availability is the real blocker)

| Source | Who answers | Clock behind it | Skew identity? |
|---|---|---|---|
| TCP timestamps (needs an open TCP port, or traffic we can see) | Linux, Android, macOS/iOS, BSD; **Windows has RFC 1323 timestamps disabled by default** (commonly reported `netsh` default) | Linux ≥ 4.13: CLOCK_MONOTONIC-based, which NTP frequency-corrects (our reading of the kernel source; unverified live). The offset is randomised per address pair since 4.10/4.11, which breaks continuity across IP changes but not the skew. macOS: per-connection behaviour unverified | Linux with NTP: **no** (β ≈ 0). RTOS stacks without NTP frequency correction: yes |
| ICMP timestamp (type 13) | Linux answers by default; many firewalls drop it; Windows: no; iOS/macOS: unverified | System realtime clock | ntpd/chrony/timesyncd hosts: **no**. Clocks that are only stepped (assumed for Android's NITZ/NTP time setting; ESP-IDF SNTP default "immediate" mode): **yes, with LP-seg** |
| Phones (the Phase 9b failure class) | no listening TCP ports, so no TCP timestamps from a passive Wi-Fi client; ICMP timestamp is uncertain | Android: possibly a stepped realtime clock (hypothesis); iOS: timed-disciplined (assumed) | **Mostly unavailable.** The single open hypothesis: Android answers ICMP timestamp from a stepped clock |

## B. IP-ID activity

### Method
- **Counter types:**
  - `global`: lwIP-like; every IPv4 packet increments it.
  - `global_nondf`: FreeBSD-like; only non-atomic packets increment it, so 20–100 % of IPv4 traffic per state.
  - `per_dest`: Windows ≥ 8-like; only our replies increment it.
  - `linux_hashed`: per-bucket counter + U[0, elapsed jiffies) random increment, HZ 100/250/300/1000 (Linux since 3.16).
  - `random` (XNU, OpenBSD-like) and `zero`.
- **Usage archetypes** (24 h each), states idle / light / heavy with per-minute lognormal rates and bursts:
  - iot_plug (0.03–0.3 pps idle);
  - printer (jobs 60–300 pps);
  - console (gaming 60–120, downloads 0.8–3 kpps);
  - old_pc (browsing bursts, streaming 150–600);
  - phone_like;
  - nas_bulk (4–9 kpps).
- **IPv6:** 50 % of households have IPv6, which carries 0–80 % of traffic; IPv6 packets don't touch the IPv4 counter.
- **Probing:** ICMP echo at 0.1 / 0.2 / 0.5 / 1 pps, ±20 % jitter, 3 % reply loss. Each reply consumes one ID, so known own increments are subtracted.
- **Classifier**, on the first 30 min:
  - all IDs zero → zero;
  - > 20 % of steps go backwards → random;
  - ≥ 99 % of steps are exactly our own → per-dest;
  - **Linux test**: increments / (Δt·HZ) uniform on [0, 1] (KS at 99 %) for some HZ → linux_hashed;
  - otherwise → global.
- **Rate estimate:** unwrapped increments spread into 60 s / 300 s windows. Three unwrap variants: naive mod 2¹⁶; predictive (choose the wrap count closest to the previous rate); **adaptive** (halve the probe interval when a step exceeds 16,384, relax below 4,096).
- **Truth:** all packets sent (IPv4 + IPv6) per window, and the generator's state label.
- **Population:** 106 simulated devices.

### Results
**Classification** (rows = true counter type; diagonal = correct):

| true type | 0.1 pps | ≥ 0.2 pps |
|---|---|---|
| global | 46/48 (2 → random: bulk device aliasing) | 47–48/48 |
| global_nondf | 16/16 | 16/16 |
| per_dest, random, zero | all correct | all correct |
| linux_hashed | 23/24 | 23–24/24 |

**Linux false positives:** 3 of 96 Linux device×rate cases were called global. Without the random-increment test, **all** Linux devices would read as busy (apparent rate ≈ HZ/2 = 50–500 pps, independent of use). A naive "monotone and moving faster than our probes" rule would hallucinate activity on every Android phone, TV and speaker.

**Activity** (true global counter, classified global):

| probe rate | window | per-device Spearman median (p10) | pooled Spearman | 3-state acc vs state label |
|---|---|---|---|---|
| 0.1 pps | 300 s | 0.983 (0.781) | 0.919 | 0.915 |
| 0.2 pps | 300 s | 0.987 (0.889) | 0.959 | 0.950 |
| 1 pps | 60 s | 0.987 (0.910) | 0.962 | 0.953 |

- **Per archetype** (1 pps): ρ ≈ 0.97–1.00.
- **IPv6 / non-DF dilution:** printer ρ 0.97 vs 1.00 against IPv4-counted packets, so the counter tracks only the IPv4 (or non-DF) share of traffic.
- **Bulk-traffic wrap:** nas_bulk at 0.1 pps reaches ρ 0.41 because 4–9 kpps × 10 s exceeds 2¹⁶.
  - Predictive unwrap is **harmful**: median relative error 1.38 vs 0.002 naive, because it locks onto the wrong wrap count.
  - **Adaptive probing fixes it:** error 0.000 at a mean 0.165 pps.

**Share of a modern home's devices** with a usable global counter (assumption table, 20 devices): **≈ 4.0 devices, 20 %** (range 2.2–5.8, 11–29 %). 72 % of the central figure are cheap lwIP plugs/bulbs, whose activity is the least interesting. Phones, tablets, Macs, Windows 10/11, TVs, speakers and routers contribute ≈ 0.

### IP-ID behaviour per OS: what is documented (and how sure we are)

| OS / stack | Behaviour | Source / confidence |
|---|---|---|
| Linux (and Android, most TVs, speakers, cameras, routers) | Established sockets: per-connection counters. Atomic (DF) packets and RSTs: ID 0. Everything else (incl. ICMP echo replies): per-bucket hashed counters (2,048–262,144 buckets, SipHash). The bucket advances by a **random amount up to the elapsed jiffies** (since 3.16, 2014) | Taxonomy paper (arXiv 2406.06483) for v6.9; Klein & Pinkas 2019. **High** |
| Windows | Global counter until Windows 8 (2012). Windows 8/10: Toeplitz-hashed per-bucket counters (Klein 2019 reverse-engineered RS4); a 2019 change; Server 1903: per-destination "PathSet" table. Echo is dropped by the default firewall on most home profiles | Taxonomy paper, Klein 2019 (arXiv 1906.10478). **Medium-high**; exact current Windows 11 behaviour unverified |
| macOS / iOS (XNU) | Atomic packets: 0; non-atomic: PRNG | Taxonomy paper. **High** for macOS; iOS assumed identical (same XNU) |
| FreeBSD (PlayStation is FreeBSD-derived) | Atomic packets: 0; non-atomic: **global increment** by default | Taxonomy paper (v14.0). Whether console firmware keeps the default: **unknown** |
| OpenBSD | Random (Knuth shuffle) | Taxonomy paper. **High** |
| lwIP (ESP8266/ESP32/ESP-IDF, many Wi-Fi SoCs) | Single static `ip_id` incremented per packet = **global** | lwIP source (`ip4.c`), from memory, not re-checked here. **Medium-high** |
| Other embedded (printers, FreeRTOS+TCP, Treck, VxWorks) | Mostly global; varies | **Low**: no per-vendor census found |
| Internet-wide census (servers/routers, 2017) | Global 18 %, per-destination ("local") and constant ~34–39 % each (sources disagree on which), random 2 %, odd ~7 % | Salutari, Cicalese, Rossi, PAM 2018. A home-device census does not exist, so our home share is an assumption table |

## Privacy and product recommendation
- **IP-ID velocity is behaviour inference.** It shows when a device is in use, streaming or idle, and when people are home. The project rule applies: household-behaviour features are **opt-in, aggregated and owner-only**.
- Recommended scope:
  - Off by default.
  - Owner opt-in per network.
  - Output only coarse state (idle / light / heavy) per device class, or "device alive / chattering abnormally" health signals.
  - No per-person timelines; short retention for the coarse states.
  - Never probe devices that do not belong to the owner's network.
  - Probe at ≤ 0.2 pps (adaptive up to 1 pps only during bulk transfers).
- The useful, low-risk part is the **IoT health/anomaly** angle: a smart plug that suddenly sends 100× its normal packet rate. It applies to exactly the devices that expose global counters.
- **Clock skew** is a device-identity feature, so it needs the same owner-only handling. It is not worth shipping now.

## What a live 24 h validation needs
- **Owner probe authorization** (not granted now) covering ICMP echo and ICMP timestamp, and TCP SYNs to already-open ports, for named LAN devices only.
- **Clock skew:** devices to cover:
  - 1 Linux box with chrony (expect β ≈ 0);
  - 1 lwIP/ESP device (TCP timestamps are usually off in lwIP; check ICMP timestamp);
  - the router;
  - 1 Android phone (ICMP timestamp: does it answer, and is the clock only stepped?);
  - 1 iPhone (does it answer at all?);
  - a printer.
- **Clock-skew probing:** 1 pps per device for 24 h, then 0.1 pps over 3 more days. That is ≈ 86 k probes per device per day at 1 pps. The laptop must stay plugged in; log its own temperature and NTP state, and calibrate its clock against the router or an NTP server.
- **Measure:**
  - the day-to-day |Δŝ| distribution: the real gate, which is dominated by kT;
  - correlation with the device's temperature/charging state where it can be read;
  - whether Android's skew survives across MAC rotations.
- **IP-ID:** 0.2 pps per device for 24 h, with a usage diary for 2–3 global-counter devices (a smart plug toggled on schedule; a printer job; a console download). This checks ρ ≥ 0.7 against known usage, the classifier on real Linux/Android/iOS devices, and the false-global rate.
- **Probe budget:** ≈ 17 k ICMP echoes per device per day; negligible load.

## Honesty notes (where the assumptions dominate)
- The **A gate outcome is set by the temperature-coefficient distribution and the clock-discipline mix**, not by the measurement. Measurement noise is solved (A1).
- If real |kT| is ≲ 0.3 ppm/°C, raw-clock stability would pass (≈ 86–92 % within 1 ppm). Even then, identity is only available where clocks are not frequency-disciplined, and phones rarely expose any clock.
- The **F1 uplift model is a stylised two-component reconstruction** of Phase 9b's weight distributions, not a re-run of `identity-fs`. Treat its numbers as ±0.02.
- **B's high correlations are close to tautological.** A global counter counts packets exactly. The realistic losses are modelled: IPv6 share, non-DF subsets, wrap, loss and misclassification. Not modelled: other hosts probing the same device, and fragmented packets.
- **The home-share table is an expert-judgement assumption table**, not a census.

## Sources
- Kohno, Broido, claffy, "Remote physical device fingerprinting", IEEE S&P 2005: https://www.caida.org/catalog/papers/2005_fingerprinting/KohnoBroidoClaffy05-devicefingerprinting.pdf
- Mixon et al., "A Taxonomy and Comparative Analysis of IPv4 Identifier Selection Correctness, Security, and Performance" (2024): https://arxiv.org/html/2406.06483v2
- Salutari, Cicalese, Rossi, "A closer look at IP-ID behavior in the Wild", PAM 2018: https://nonsns.github.io/paper/rossi17ipid.pdf ; summary: https://blog.apnic.net/2018/06/18/a-closer-look-at-ip-headers/
- Klein, Pinkas, "From IP ID to Device ID and KASLR Bypass" (2019): https://arxiv.org/pdf/1906.10478
- Chen et al., IP-ID side channel (2004): https://www.cs.purdue.edu/homes/ribeirob/pdf/Chen04_IPID.pdf
- Red Hat RHEL 10 docs, "Benefits of TCP Timestamps" (per-connection random offsets, uptime leakage): https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/network_troubleshooting_and_performance_tuning/benefits-of-tcp-timestamps
