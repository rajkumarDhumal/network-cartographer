# R1: timing substrate (Phase 12)

Date: 2026-12-06. Setup: Windows 11 25H2 (build 26200) laptop, **Wi-Fi only** (Realtek RTL8852BE, 802.11ax, link 866.7 Mbit/s). The single home AP is the default gateway. The built-in Realtek PCIe GbE port has no cable, so nothing was measured on wired. Process **not elevated**. Npcap 1.90 (libpcap 1.10.7), `AdminOnly=0`, loopback capture enabled.
Tool: `src/bin/r1_timing.rs` (subcommands `qpc`, `caps`, `sio`, `rtt`, `analyze`). Raw per-probe CSVs and run metadata are in `results/r1_raw/`. The full statistics are in `results/r1_timing.json`.

Safety: the only targets were 127.0.0.1 and the default gateway, at ≤ 20 probes/s. The BPF filter was `icmp and host <target>` with snaplen 128. We kept only timestamps and our own 2-byte probe index. No MAC or BSSID is recorded. Probe totals: 1,440 to the gateway (1,400 ICMP + 40 tiny UDP datagrams to udp/9), plus 600 ICMP and 400 UDP datagrams on loopback.

## Verdict

- **Timestamp resolution: fine.** QPC and Npcap's default `host` timestamps both have a 100 ns quantum.
- **Noise floor on Wi-Fi: hundreds of µs, so R2 on Wi-Fi is NO-GO.** On loopback the host-side floor is about 5–10 µs, but only with Npcap timestamps.
- **SIO_TIMESTAMPING is unavailable** on every interface of this laptop.

## 1. Clocks (QPC)

| Quantity | Value |
|---|---|
| QueryPerformanceFrequency | 10,000,000 Hz → **100 ns tick** |
| QPC read cost | 25 ns (back-to-back reads: 79 % return the same tick, every non-zero step = 100 ns) |
| QPC gaps > 10 µs in 1e6 back-to-back reads | 64 (max 446 µs: preemption/interrupts) |
| GetSystemTimePreciseAsFileTime | 32 ns per read, 100 ns steps (QPC-derived) |
| `std::time::Instant::now()` | 35 ns |
| `sleep(1 ms)` overshoot | median 558 µs, p95 1.07 ms (pacing only; not used for timing) |

## 2. Npcap timestamps

- Available `pcap_list_tstamp_types`, the same on the Wi-Fi adapter and `NPF_Loopback`:
  - `host` (0, default);
  - `host_lowprec` (1);
  - `host_hiprec_unsynced` (5).
- There is **no `adapter` / `adapter_unsynced` type**, so no NIC hardware timestamps.
- `pcap_set_tstamp_precision(NANO)` returns 0, and the handle reports nano precision after activation.

| tstamp type | gcd of all packet timestamps | Smallest RTT seen | Usable? |
|---|---|---|---|
| host (default) | **100 ns** | 1,021 µs (gw) / 45.5 µs (lo) | yes: QPC-based, 100 ns quantum |
| host_hiprec_unsynced | 100 ns | 1,217 µs (gw) | yes: same quantum, not synced to wall time |
| host_lowprec | 100 ns grid, but RTTs collapse to ≈ 0 or ≈ 1,000 µs | 0 µs / 1,000 µs | **no**: system-tick (≈ 1 ms) clock |

- Npcap stamps the outgoing echo when the NDIS filter sees the send, not when it goes on air. It stamps the reply when the filter receives it.
- So Npcap RTT = radio and AP time, plus driver/DPC time on both sides.
- Capture loss: `ps_drop` = 0 in every run. Both timestamps were matched for 100 % of probes.

## 3. Winsock SIO_TIMESTAMPING (Windows 10 2004+ API)

| Test | Result |
|---|---|
| `GetInterface{Active,Supported}TimestampCapabilities`, Wi-Fi (RTL8852BE) | rc **23**: no capability struct (driver does not implement the timestamp OIDs) |
| Same, Realtek GbE (disconnected) | rc **50** ERROR_NOT_SUPPORTED (hardware query also 50) |
| Same, loopback | rc 2 |
| `WSAIoctl(SIO_TIMESTAMPING, RX\|TX)` on UDP sockets (loopback, Wi-Fi) | returns 0 (accepted) |
| RX: `SO_TIMESTAMP` control message via WSARecvMsg, 200 loopback datagrams | the cmsg is present but **always 0** (no timestamp) |
| TX: `SO_TIMESTAMP_ID` set/get → `SIO_GET_TX_TIMESTAMP` (loopback 200, Wi-Fi 20 to gw udp/9) | `SO_TIMESTAMP_ID` fails with **WSAEINVAL (10022)**; no TX timestamp ever |

⇒ **Unsupported** on this hardware/driver. RX on Wi-Fi was not exchanged with a UDP responder, because the router has no safe UDP echo service. The capability query already rules it out.

## 4. RTT jitter floor (ICMP echo; three methods on the same probes)

Each probe is timed three ways:
- **API**: IcmpSendEcho2's `RoundTripTime`, in ms.
- **QPC**: QPC read around the synchronous IcmpSendEcho2 call.
- **Npcap**: reply timestamp minus request timestamp, `host` type, nano precision.

Probe sizes are 64 B and 1,400 B IP packets, interleaved and alternating, at 20/s.
- Gateway: 12 batches × 50 per size (1,200 probes).
- Loopback: 6 batches × 50 per size (600 probes).

All values in µs.

| Target / size / method | min | p1 | p5 | p50 | p95 | batch-min SD (range), 50/batch |
|---|---|---|---|---|---|---|
| gw 64 B, API | 1000 | 1000 | 1000 | 3000 | 8000 | (1 ms resolution) |
| gw 64 B, QPC | 1347 | 1606 | 1941 | 3401 | 9142 | 190 (624) |
| gw 64 B, **Npcap** | **1021** | 1214 | 1571 | 2869 | 7912 | **185 (552)** |
| gw 1400 B, QPC | 1414 | 1807 | 2119 | 3901 | 10275 | 192 (624) |
| gw 1400 B, **Npcap** | **1050** | 1434 | 1736 | 3368 | 8527 | **170 (543)** |
| lo 64 B, API | 0 | 0 | 0 | 0 | 0 | (always 0 ms) |
| lo 64 B, QPC | 202 | 240 | 398 | 502 | 2234 | 78 (173) |
| lo 64 B, **Npcap** | **45.5** | 52.1 | 70.2 | 81.9 | 107.9 | **9.7 (23)** |
| lo 1400 B, QPC | 220 | 294 | 409 | 506 | 3074 | 63 (155) |
| lo 1400 B, **Npcap** | **49.1** | 62.5 | 71.4 | 84.1 | 113.2 | **7.4 (21)** |

- Host overhead (QPC minus Npcap) on the gateway path: min 268 µs, p50 431 µs, p95 1.4–1.8 ms. That is the user-mode IcmpSendEcho2 path plus thread wake-up.
- The QPC-around-API method cannot reach a µs floor, even on loopback: its min-RTT SD is 60–80 µs.

**Min-RTT estimator stability.** For the gateway, these numbers are the SD of min-of-k over resampled pooled data, a stationary (optimistic) assumption:

| k probes | gw 64 B Npcap | gw 1400 B Npcap | lo 64 B Npcap | lo 1400 B Npcap |
|---|---|---|---|---|
| 10 | 325 | 360 | 8.8 | 6.6 |
| 50 | 179 | 227 | 9.4 | 7.2 |
| 100 | 121 | 188 | 7.0 | 6.9 |
| 200 | 68 | 140 | 3.7 | 5.9 |
| 400 | 38 | 84 | n/a | n/a |

- The gateway floor is also **non-stationary**. The 12 consecutive 5-second batch minima (64 B, Npcap) wander between 1,021 and 1,573 µs. A larger k does not remove that drift.

## 5. Packet-size slope (R2's signal), 64 B → 1,400 B (Δ = 1,336 B)

| | Pooled Δmin | Slope (RTT) | Median Δ | Per-batch Δmin (50/size): SD | Δ-of-mins SD at 50 / 200 / 400 per size |
|---|---|---|---|---|---|
| gw, Npcap | +28.6 µs | 21 ns/B | +499 µs | **221 µs** (range −138 … +517) | 283 / 161 / **90 µs** |
| gw, QPC | +66.9 µs | 50 ns/B | +500 µs | 205 µs | 295 / 201 / 136 µs |
| lo, Npcap | +3.6 µs | 2.7 ns/B (memcpy) | +2.2 µs | **8.0 µs** | 11.9 / 7.0 / n/a |
| lo, QPC | +17.7 µs | 13 ns/B | +4.7 µs | 51 µs | 102 / 49 / n/a |

- Expected Wi-Fi airtime for 1,336 B at 866.7 Mbit/s PHY: ≈ 12.3 µs per direction (≈ 25 µs RTT).
- The pooled Δmin (+28.6 µs) agrees with that, but its uncertainty (±90 µs at 400/size, ±220 µs per batch) is 4–10× the value. The agreement is coincidence-level evidence, not a measurement.
- The median Δ of +500 µs shows that large frames mostly pay extra contention, aggregation or power-save delay, not just airtime.

## 6. What this means for R2

- R2 needs to resolve a step of ≈ 11.3 µs per direction, ≈ 22.5 µs per RTT, per hidden 1 Gb/s switch.
- That takes a Δ-of-mins SD of about 7.5 µs (3σ).
- **Wi-Fi (measured): NO-GO.**
  - The best Δ-of-mins SD, with 800 probes (400/size), is **90 µs**: 12× too large.
  - Extrapolating needs ≈ 10⁴ to ≈ 10⁵ probes: 1/k scaling gives ≈ 10⁴, 1/√k gives ≈ 10⁵. The gate is < 2,000.
  - The floor also drifts by about 500 µs within a minute, so more probes do not converge to it.
  - Probable causes:
    - 802.11 contention and backoff;
    - the AP's (and the client's) power-save and aggregation scheduling;
    - DPC latency in the Wi-Fi driver.
  - None of these can be controlled from an unprivileged client.
- **Wired (not measurable here).** No cable or port is available, and the GbE controller reports no timestamp capability. The loopback Npcap numbers bound the host's own contribution:
  - a min of about 45 µs;
  - a min-of-50 SD of 7–10 µs;
  - a Δ-of-mins SD of 7–12 µs at 25–200 per size.
- So with **Npcap `host` timestamps** on a wired port, a 22.5 µs RTT step is plausibly resolvable with a few hundred probes per size, under the 2,000 gate.
  - This is not yet demonstrated.
  - The real wired NIC adds interrupt moderation (often 20–200 µs on Realtek GbE), which loopback does not exercise. It would have to be disabled, or shown to leave the minimum intact.
  - IcmpSendEcho2's own RTT (1 ms) and QPC around the API call (60–80 µs SD on loopback) are unusable for R2 on any medium. Npcap timestamps are required.
