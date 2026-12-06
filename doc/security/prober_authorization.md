# Prober authorization: test matrix

Phase 13, security category, task 6 (2026-12-06). Each active prober must refuse to send packets to a device
unless an owner-granted `Authorization` is in force, its tier covers the method, and the target lies inside its
`scope_cidrs`. Plan §14 has the rules.

## Shared helpers

The helpers live in `crates/nc-server/src/discovery.rs` and every server prober uses them:

- `authorization_in_force(a, now)`: false when `revoked_at <= now` or `expires_at <= now`. The store query
  (`active_authorization`) already filters on this. The helper repeats the check in Rust so that a stale row can
  never authorize probing.
- `authorized_cidrs(a)`: parses `scope_cidrs` and keeps only private, CGNAT and link-local ranges. It drops public
  space and unparseable entries.

The decision logic that used to sit inline in async handlers is now in pure functions next to each handler, and
behaviour is unchanged except for the fixes listed below:

| Prober | File | Pure function(s) |
|---|---|---|
| Discovery jobs (ARP, mDNS/SSDP/WSD/NBNS, ICMP sweep, TCP connect) | `nc-server/src/discovery.rs` | `authorize_job`, `check_methods_for_tier` |
| Inference RTT profiles (ICMP to device + gateway) | `nc-server/src/inference.rs` | `plan_rtt_probes` |
| Security service checks (TCP/TLS/HTTP/SMB banner reads) | `nc-server/src/assess.rs` | `check_scope`, `check_targets` |
| Enterprise L3 mapping (TTL-limited ICMP, PTR lookups) | `nc-server/src/enterprise.rs` | `require_probe_auth`, `resolve_scope`, `in_scope` |
| Rate limiter / scope primitives | `nc-observe/src/discovery/rate.rs`, `scope.rs` | `RateLimiter`, `Scope`, `Cidr`, `is_private_range` |

## Matrix (prober × check → test)

The module paths are relative to each crate.

| Prober | No authorization → refused | Expired / revoked → refused | Target outside `scope_cidrs` → refused | Tier too low for the method → refused |
|---|---|---|---|---|
| Discovery jobs | `discovery::tests::no_authorization_refuses_active_methods` | `discovery::tests::expired_or_revoked_refused` | `discovery::tests::scope_is_authorized_private_cidrs_only` | `discovery::tests::tier_lower_than_method_refused` |
| Inference RTT profiles | `inference::rtt_auth_tests::no_authorization_refused` | `inference::rtt_auth_tests::expired_or_revoked_refused` | `inference::rtt_auth_tests::out_of_scope_targets_and_gateway_refused` | `inference::rtt_auth_tests::discover_tier_refused` |
| Security service checks | `assess::check_auth_tests::no_authorization_refused` | `assess::check_auth_tests::expired_or_revoked_refused` | `assess::check_auth_tests::out_of_scope_targets_and_uncurated_ports_refused` | `assess::check_auth_tests::discover_tier_refused` |
| Enterprise mapping | `enterprise::tests::no_authorization_is_forbidden` | `enterprise::tests::expired_or_revoked_is_forbidden` | `enterprise::tests::target_outside_authorization_is_forbidden`, `enterprise::tests::prober_destination_guard`, `enterprise::tests::public_and_cgnat_ranges_are_refused_even_if_authorized` | `enterprise::tests::discover_tier_is_forbidden` |
| `RateLimiter` (nc-observe) | n/a: the server functions above make the auth decision | `discovery::rate::tests::cancelled_before_start_refuses`, `discovery::rate::tests::cancel_stops_immediately` (kill switch / revocation stop) | n/a | `discovery::rate::tests::zero_budget_refuses_everything`, `discovery::rate::tests::respects_budget`, `discovery::rate::tests::rate_is_clamped`, `discovery::rate::tests::clones_share_budget_and_cancel` (budget and rate) |
| `Scope` / `Cidr` (nc-observe) | `discovery::scope::tests::empty_scope_contains_nothing` | n/a | `discovery::scope::tests::parse_and_contains`, `discovery::scope::tests::scope_excludes_self` | `discovery::scope::tests::public_and_oversized_ranges_are_not_private`, `discovery::scope::tests::rejects_malformed_cidrs` (public/garbage scope) |

## Gaps fixed while writing the tests

1. **Discovery: no private-range filter on the scope.** Before the fix, the discovery engine probed whatever
   `scope_cidrs` the authorization held. The grant endpoint validates scopes, but the engine itself did not.
   It now keeps only private, CGNAT and link-local CIDRs (`authorized_cidrs`).
2. **Inference: the gateway was pinged without a scope check.** `rtt::profile` echoes the gateway as a reference,
   but only the device was checked against the scope. `plan_rtt_probes` now refuses when the gateway is outside
   the authorized scope (`RttRefusal::GatewayOutOfScope`, with a note in the report) and also drops public CIDRs.
3. **All four probers re-check expiry and revocation in Rust.** Previously they relied only on the SQL filter.
4. **Discovery: authorization tier vs method.** The authorization's own tier must now also allow every method
   (`a.tier.allows(m)`). This was already implied by the check that the authorization's rank is at least the
   session's, but it is now explicit.
5. **Assess: public scope entries are dropped.** The service-check scope now uses `authorized_cidrs`.

## Active senders that are NOT authorization-gated (for review; owned by other agents)

These send packets to LAN or upstream devices without an `Authorization`. Each one is narrow by design. They are
listed here so that the owner can decide whether to gate them.

| Sender | Where | What it sends | Note |
|---|---|---|---|
| Presence load probe | `nc-server/src/presence.rs` → `nc_observe::load::LoadProbe`, `load::first_hop` | 4 ICMP echoes per second to the default gateway and the first ISP hop, plus a TTL 1–2 trace towards 8.8.8.8 | Owned by the reliability agent; not edited. Suggestion: gate on the Probe tier, or document it as an "own gateway" exception in plan §14. |
| Walk-survey gateway pings | `nc-server/src/survey.rs` (`icmp::echo(gw, …)`) | A few ICMP echoes to the default gateway per spot | User-initiated. Same suggestion. |
| Upstream analysis | `nc-server/src/infra.rs` | Traceroute to 8.8.8.8 and 1.1.1.1 (20 pps, budget 400); UPnP SSDP/HTTP to the gateway inside the connected subnet; STUN and DNS to public servers | Plan §14 allows upstream checks to chosen destinations. UPnP is scoped to the connected /24 with a limiter. |
| Lab experiments | `nc-lab` | none (simulated) | — |

## How to run

```
cargo test -p nc-observe discovery::
cargo test -p nc-server discovery:: inference:: assess:: enterprise::
```

## Verification (2026-12-06)

All the tests in the matrix pass: nc-server 24 targeted tests, nc-observe 13 rate/scope tests, 174 in total. The nc-server binary could not be built in the shared tree at the time, because `main.rs` lacked `mod netwatch`/`mod supervisor` and the reliability agent was mid-edit. So the nc-server tests ran in a scratch copy, with only those wiring lines patched.
