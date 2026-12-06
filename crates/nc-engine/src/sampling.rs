//! Phase 11: adaptive, budgeted sampling of a large address space (plan v1.1, enterprise arithmetic).
//!
//! # Blocks
//! The scope (any CIDRs, overlaps removed) is cut into blocks: prefixes shorter than /24 become /24 blocks,
//! prefixes of /24 or longer are one block of their own size. Blocks are **lazy**: the scope is kept as a
//! short list of segments, and per-block state ([`Blk`], ≈ 150 bytes) exists only for blocks that were
//! touched (probed, boosted, queued). A /8 (65,536 blocks) costs a few hundred bytes until it is probed.
//!
//! # Model (per block)
//! - `L` = "the block holds live hosts". Prior Beta(α0, β0) with α0 = `prior_alpha` + hint boosts
//!   (`hint_weight` × confidence for each hint whose range intersects the block) + neighbour boosts, and
//!   β0 = `prior_beta`. Evidence is applied as an exact Bayes likelihood ratio on the odds: a missed gateway
//!   candidate of rank r multiplies the odds by `1 − gw_answer_p[r]`; a missed sampled address multiplies them
//!   by the predictive miss probability `b/(a+b)` of the density posterior. The posterior is therefore
//!   Beta(α0, β0·e^{−log LR}) — same mean as the exact two-point posterior. Any answer makes `L` certain.
//! - Density `d` (share of usable non-gateway addresses that answer, given `L`): Beta(`density_alpha`,
//!   `density_beta`), updated Beta-Binomially by non-gateway probes (gateway candidates are biased towards
//!   answering, so they never feed the density). With `pool_density` (default) the prior keeps its strength
//!   but its mean is the shrunken average answer rate of live blocks with ≥ 8 regular samples (empirical
//!   Bayes), so untouched and lightly sampled blocks follow the network actually observed.
//!
//! # Ordering (likeliest first; deterministic per seed)
//! 1. gateway candidates (.1, .254, then .129/.65/.193/.126): first for hinted and live-neighbour blocks
//!    (queued as they appear), then a blind round 0 (.1/.254) over every block in a seeded Feistel shuffle
//!    (sites interleave), then round 1 (the other candidates) for blocks still not known live;
//! 2. hinted blocks (remaining gateways + one sampled round of `per_block_round` addresses);
//! 3. neighbours (±1, ±2 /24) of blocks found live (same);
//! 4. SubnetExpand addresses queued by [`Sampler::add_subnet`] (explicit TraceNET evidence; placed ahead of
//!    open-ended sweeps so it is not starved);
//! 5. sampled sweeps of live or still-plausible blocks, highest `p_live × E[d] × round` first; a live block
//!    whose density mean exceeds `full_sweep_density` is swept completely. Addresses inside a block are
//!    drawn uniformly at random, so the density estimate stays unbiased;
//! 6. an `explore_share` of every batch: uniform random addresses in still-Pending blocks.
//!
//! Blocks whose `p_live` falls below `skip_below` once all their gateway candidates were recorded are
//! Skipped (derived, so a later neighbour boost can revive them).
//!
//! # Focus mode (large scopes)
//! A blind gateway pass over a /8 would spend 131,072 probes before anything else. Once the caller
//! [`Sampler::focus`]es the regions its evidence points to (the L3 pipeline uses a route survey: the
//! observer's own /16 and /16s with a route of their own), the order becomes locality-first:
//! 1. gateway candidates of hinted and live-neighbour blocks (neighbours outside focus regions only);
//! 2. round 0 (.1/.254) of every focused block, round-robin across regions (per-router ICMP rate limits);
//! 3. the address-plan template: third octets live in several focused /16s get one sampled round in the
//!    focused /16s where that block's gateway stayed silent (shared site VLAN plans; anonymous routers);
//! 4. hinted, neighbour, SubnetExpand (subnets of ≤ 64 addresses only) and sweep tiers as above. Blocks
//!    with a known subnet ([`Sampler::add_subnet`], [`Sampler::set_covered`]) are swept at a small fraction
//!    of their yield, so every live block gets a pivot host first;
//! 5. the blind rounds over the rest of the scope come last. Meanwhile the exploration share probes the .1
//!    of untouched blocks in the seeded shuffle: a uniform sample of the space outside the evidence.
//!
//! With `empirical_prior` (default) the model learns from that data instead of the site-sized prior:
//! - focused blocks: Beta(α, β) updated by the round-0 hit rate of their /16 (hierarchical prior);
//! - untouched and blind blocks: Beta(0.5, β) updated by the blind sample, with a miss counting as
//!   `gw_answer_p[0]` of a trial (a live block may hide its gateway); the uncertainty of this shared rate is
//!   added to the estimate as a fully correlated term;
//! - gateway answer rates: learned from live blocks, shrunk towards `gw_answer_p` (20 pseudo-observations).
//!   They lean high (blocks are mostly found through their gateway), so they are used for focused blocks
//!   only, never for the unexplored space;
//! - no density pseudo-answers for subnets (they would bias the estimate).
//!
//! Without any focus region, the behaviour above (blind rounds first, configured priors) is unchanged.
//!
//! # Budget
//! One shared counter. Each address handed out by [`Sampler::next_batch`] costs 1 when handed out;
//! [`Sampler::record`] of an address the sampler handed out costs nothing more, and of any other in-scope
//! address costs 1 (an echo probed elsewhere). [`Sampler::charge`] adds external costs. `next_batch` never
//! hands out more than [`Sampler::remaining`]. Spending the caller does past the budget (charge or external
//! record with nothing left) is clamped and reported via [`Sampler::overrun`]; `within_budget` is false only
//! then.
//!
//! # Live-host estimate
//! For each block: H = found + X, where X counts answers among the not-yet-recorded usable addresses. Given
//! `L`, X = Σ Bernoulli(gw_answer_p[r]) over unrecorded gateway candidates + BetaBinomial(n_reg, a, b) over
//! unrecorded regular addresses (mean μ, variance v). Without any answer yet, H is the mixture
//! π·(X | L) + (1−π)·0, so mean πμ and variance π(v + μ²) − (πμ)². Blocks are summed as independent; the 90%
//! interval is mean ± 1.645·sd (normal approximation), the lower end clamped to the hosts already found.
//! Untouched blocks contribute their prior (π0 × density prior), computed in closed form per segment.
//!
//! # Jobs
//! Everything handed out is cut into chained [`JobSlice`]s of ≤ `max_targets_per_job` targets in hand-out
//! order. A job's state is Pending (nothing recorded yet), Sampled (partly recorded) or Exhausted (all
//! recorded).
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;

use nc_model::{
    BlockState, InferredSubnet, Ipv4Cidr, JobSlice, MAX_TARGETS_PER_JOB, NameHint, SamplingBudget, SamplingStats, TargetBlock, TargetReason,
};

/// Conventional gateway last octets, likeliest first (/24, then /25 and /26 boundaries).
const GW_OCTETS: [u8; 6] = [1, 254, 129, 65, 193, 126];
/// Gateway ranks probed in the blind round 0 (.1 and .254).
const GW_ROUND0: usize = 2;
/// z for a two-sided 90% interval.
const Z90: f64 = 1.644_853_626_951_472;
/// Cap on blocks enumerated for the Hinted tier and on blocks touched by one `add_subnet`.
const MAX_ENUM_BLOCKS: usize = 65_536;
/// Live blocks need this many regular samples before they feed the pooled density prior.
const POOL_MIN_SAMPLES: u32 = 8;
/// Pseudo-blocks of the configured density prior mean in the pooled estimate.
const POOL_K0: f64 = 5.0;
/// Subnets up to this many addresses are expanded address by address by `add_subnet`.
const SUBNET_EXPAND_MAX: u64 = 64;
/// Sweep priority multiplier for blocks already covered by a known subnet.
const COVERED_SWEEP_WEIGHT: f64 = 0.02;
/// Pseudo-observations of the configured gateway answer rates when learning them (focus mode).
const GW_LEARN_K: f64 = 20.0;
/// α of the blind-sample block prior in focus mode (Jeffreys-like).
const BLIND_PRIOR_ALPHA: f64 = 0.5;
/// Gateway candidates per blind exploration block in focus mode (.1 only: twice the blocks per probe).
const BLIND_GW_RANKS: usize = 1;
/// Template tier: a third octet counts when live in at least this many focused /16s (and a quarter of them).
const TEMPLATE_MIN_SITES: u32 = 2;
/// Template tier: at most this many third octets.
const TEMPLATE_MAX_OCTETS: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub struct SamplerConfig {
    /// Share of targets reserved for uniform exploration.
    pub explore_share: f64,
    /// Beta prior for "block holds live hosts".
    pub prior_alpha: f64,
    pub prior_beta: f64,
    /// Skip a block whose P(live) falls below this after its gateway candidates were probed.
    pub skip_below: f64,
    /// Probes per block per round after the first (sampled sweep).
    pub per_block_round: u32,
    /// Fully sweep a block once its estimated density exceeds this.
    pub full_sweep_density: f64,
    /// Beta prior on the density of live addresses in a live block (non-gateway addresses).
    pub density_alpha: f64,
    pub density_beta: f64,
    /// P(answer | block live) for gateway candidate rank 0 (.1), rank 1 (.254) and every later rank.
    pub gw_answer_p: [f64; 3],
    /// α added to the ±1 neighbours of a block found live (half of it to the ±2 neighbours).
    pub neighbour_boost: f64,
    /// α added per hint: `hint_weight × confidence`.
    pub hint_weight: f64,
    /// Hints spanning more blocks than this only raise priors; they are not enumerated in the Hinted tier.
    pub hint_max_blocks: u32,
    /// Sweeps stop for a block once its expected yield per probe (p_live × E[density]) drops below this.
    pub min_yield: f64,
    /// Centre the density prior on the (shrunken) mean answer rate of live blocks seen so far
    /// (empirical Bayes); the prior strength stays `density_alpha + density_beta`.
    pub pool_density: bool,
    /// Empirical-Bayes block prior: P(live) of a focused block is fitted to the gateway hit rate of its /16,
    /// and P(live) of an untouched block to the hit rate of blind (explore) gateway probes.
    pub empirical_prior: bool,
}

impl Default for SamplerConfig {
    fn default() -> Self {
        Self {
            explore_share: 0.1,
            prior_alpha: 1.0,
            prior_beta: 3.0,
            skip_below: 0.05,
            per_block_round: 16,
            full_sweep_density: 0.2,
            density_alpha: 1.0,
            density_beta: 9.0,
            gw_answer_p: [0.7, 0.3, 0.1],
            neighbour_boost: 1.0,
            hint_weight: 2.0,
            hint_max_blocks: 1024,
            min_yield: 0.002,
            pool_density: true,
            empirical_prior: true,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------------------

fn mix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// splitmix64 generator.
#[derive(Debug, Clone)]
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix64(self.0)
    }
    fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next_u64()) * u128::from(n)) >> 64) as u64
    }
}

/// Bijection on 0..n: a 4-round Feistel network on the next even power of two, with cycle walking.
#[derive(Debug, Clone)]
struct Perm {
    n: u32,
    half: u32,
    mask: u32,
    keys: [u64; 4],
}

impl Perm {
    fn new(n: u32, seed: u64) -> Self {
        let bits = 32 - n.saturating_sub(1).leading_zeros();
        let half = bits.div_ceil(2).max(1);
        let keys = [mix64(seed ^ 0x11), mix64(seed ^ 0x22), mix64(seed ^ 0x33), mix64(seed ^ 0x44)];
        Self { n, half, mask: (1u32 << half) - 1, keys }
    }
    fn enc(&self, x: u32) -> u32 {
        let (mut l, mut r) = (x >> self.half, x & self.mask);
        for k in self.keys {
            let f = (mix64(u64::from(r) ^ k) as u32) & self.mask;
            (l, r) = (r, l ^ f);
        }
        (l << self.half) | r
    }
    fn apply(&self, i: u32) -> u32 {
        if self.n <= 1 {
            return i;
        }
        let mut x = self.enc(i);
        while x >= self.n {
            x = self.enc(x);
        }
        x
    }
}

/// One scope segment: a CIDR of /24 or longer (one block) or a run of /24 blocks.
#[derive(Debug, Clone, Copy)]
struct Seg {
    start: u32,
    base: u32,
    prefix: u8,
    count: u32,
}

/// Geometry of one block (prefix ≥ 24).
#[derive(Debug, Clone, Copy)]
struct Geo {
    base: u32,
    prefix: u8,
}

#[derive(Debug, Clone, Copy, Default)]
struct GwList {
    offs: [u8; 8],
    len: u8,
}

impl GwList {
    fn push(&mut self, o: u8) {
        if !self.as_slice().contains(&o) && (self.len as usize) < self.offs.len() {
            self.offs[self.len as usize] = o;
            self.len += 1;
        }
    }
    fn as_slice(&self) -> &[u8] {
        &self.offs[..self.len as usize]
    }
    fn rank(&self, o: u8) -> Option<usize> {
        self.as_slice().iter().position(|&x| x == o)
    }
}

impl Geo {
    fn size(&self) -> u32 {
        1u32 << (32 - u32::from(self.prefix))
    }
    /// Skips network/broadcast-style addresses (.0 and .255) except in /31 and /32 blocks.
    fn usable(&self, off: u32) -> bool {
        if off >= self.size() {
            return false;
        }
        if self.prefix >= 31 {
            return true;
        }
        let o = (self.base + off) & 0xff;
        o != 0 && o != 255
    }
    fn n_usable(&self) -> u32 {
        if self.prefix == 24 { 254 } else { (0..self.size()).filter(|&o| self.usable(o)).count() as u32 }
    }
    fn gw(&self) -> GwList {
        let mut l = GwList::default();
        let size = self.size();
        if size <= 4 {
            for off in 0..size {
                if self.usable(off) {
                    l.push(off as u8);
                }
            }
            return l;
        }
        for o in GW_OCTETS {
            let a = (self.base & !0xff) | u32::from(o);
            if a >= self.base && a - self.base < size && self.usable(a - self.base) {
                l.push((a - self.base) as u8);
            }
        }
        for off in [1, size - 2] {
            if self.usable(off) {
                l.push(off as u8);
            }
        }
        l
    }
    fn cidr(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.base), self.prefix)
    }
}

fn bit(bits: &[u64; 4], off: u8) -> bool {
    bits[usize::from(off >> 6)] >> (off & 63) & 1 == 1
}
fn set_bit(bits: &mut [u64; 4], off: u8) {
    bits[usize::from(off >> 6)] |= 1u64 << (off & 63);
}
fn popcount(bits: &[u64; 4]) -> u32 {
    bits.iter().map(|w| w.count_ones()).sum()
}

fn reason_rank(r: TargetReason) -> u8 {
    match r {
        TargetReason::GatewayCandidate | TargetReason::Explore => 0,
        TargetReason::DenseNeighbour => 1,
        TargetReason::Hinted => 2,
        TargetReason::SubnetExpand => 3,
    }
}

/// Per-block state (only for touched blocks).
#[derive(Debug, Clone)]
struct Blk {
    /// Handed out or recorded.
    handed: [u64; 4],
    recorded: [u64; 4],
    n_handed: u16,
    n_recorded: u16,
    hosts: u16,
    /// Bit r set = gateway candidate of rank r recorded.
    gw_recorded: u8,
    live: bool,
    /// Neighbour / subnet α boosts (hint boosts are looked up from the hint pieces).
    boost: f64,
    /// Log likelihood ratio (live vs dead) of the misses seen while not known live.
    log_lr: f64,
    /// Non-gateway answers / misses recorded (density data).
    reg_hits: u16,
    reg_miss: u16,
    /// Extra density pseudo-answers (subnet marked dense).
    dense: f64,
    /// The block was discovered by a regular (non-gateway) answer: that answer is left out of the pooled
    /// density (it was found because it answered, so it would bias the rate upwards).
    found_by_reg: bool,
    reason: TargetReason,
    in_heap: bool,
    neigh_queued: bool,
    gw_queued: bool,
    /// Inside a focus region (see [`Sampler::focus`]).
    focus: bool,
    /// First touched by a blind exploration probe (feeds the untouched-block prior).
    blind: bool,
    /// Already counted in the empirical-Bayes block statistics (live / probed).
    eb_n: bool,
    eb_live: bool,
    /// A subnet covering the block is known (its sweeps lose priority to blocks still without one).
    covered: bool,
    /// Gateway ranks that answered, and ranks already counted in the learned gateway answer rates.
    gw_hit: u8,
    gw_counted: u8,
    /// Sampled once as a template candidate (its third octet is live in other focused /16s).
    tmpl_done: bool,
}

/// Mean and variance of the live hosts in one block, plus p_live.
#[derive(Debug, Clone, Copy)]
struct Moments {
    mean: f64,
    var: f64,
    p_live: f64,
}

#[derive(Debug, Clone, Copy)]
struct HeapEnt {
    score: f64,
    idx: u32,
}
impl PartialEq for HeapEnt {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o) == Ordering::Equal
    }
}
impl Eq for HeapEnt {}
impl PartialOrd for HeapEnt {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for HeapEnt {
    fn cmp(&self, o: &Self) -> Ordering {
        self.score.total_cmp(&o.score).then_with(|| o.idx.cmp(&self.idx))
    }
}

#[derive(Debug, Clone)]
struct Task {
    idx: u32,
    items: VecDeque<(u8, TargetReason)>,
}

#[derive(Debug, Clone)]
struct Job {
    targets: u32,
    recorded: u32,
    blocks: Vec<u32>,
}

pub struct Sampler {
    cfg: SamplerConfig,
    budget: SamplingBudget,
    job_cap: u32,
    segs: Vec<Seg>,
    n_blocks: u32,
    /// Disjoint (start, end-exclusive, α boost) runs of block indices raised by hints.
    hint_pieces: Vec<(u32, u32, f64)>,
    perm: Perm,
    blocks: BTreeMap<u32, Blk>,
    spent: u64,
    overrun: u64,
    hosts_found: u32,
    rng: Rng,
    explore_credit: f64,
    gw_prio: VecDeque<u32>,
    gw_round: u8,
    gw_pos: u32,
    hint_q: Vec<u32>,
    hint_pos: usize,
    neigh_q: VecDeque<u32>,
    subnet_q: VecDeque<(u32, u8, u8)>,
    heap: BinaryHeap<HeapEnt>,
    task: Option<Task>,
    jobs: Vec<Job>,
    cur_job_blocks: HashSet<u32>,
    outstanding: HashMap<u32, u32>,
    drained: bool,
    pool_sum: f64,
    pool_n: u32,
    /// Focus regions: queue of blocks for their round-0 gateway candidates.
    focus_q: VecDeque<VecDeque<u32>>,
    focus_used: bool,
    focused: u32,
    /// Empirical-Bayes counts: per focused /16 (key = base >> 16) and for blind blocks: (probed, live).
    eb16: HashMap<u32, (u32, u32)>,
    eb_blind: (u32, u32),
    /// Blind exploration: position in the block permutation, and the pending second candidate.
    explore_pos: u32,
    explore_pend: Option<(u32, u8)>,
    /// Learned P(gateway rank answers | block live), per rank bucket (.1, .254, others): (answered, recorded).
    gw_live: [(u32, u32); 3],
    /// Live focused blocks per third octet (site address-plan template), focused /16 keys, template queue.
    tmpl_live: HashMap<u8, u32>,
    focus16: BTreeSet<u32>,
    tmpl_q: VecDeque<u32>,
    tmpl_built: bool,
}

impl Sampler {
    /// `scope` holds authorized CIDRs, of any size, split into /24 blocks internally (very large scopes are
    /// fine, because blocks are created lazily). Hints raise the prior of the blocks they name.
    ///
    /// IPv6 entries (containing ':') are ignored; any other unparsable entry, or an empty IPv4 scope, is an
    /// error.
    pub fn new(scope: &[String], hints: &[NameHint], budget: SamplingBudget, cfg: SamplerConfig, seed: u64) -> Result<Self, String> {
        let mut cidrs = Vec::new();
        for s in scope {
            let t = s.trim();
            if t.is_empty() || t.contains(':') {
                continue;
            }
            cidrs.push(Ipv4Cidr::parse(t).ok_or_else(|| format!("invalid scope CIDR: {t}"))?);
        }
        cidrs.sort_by_key(|c| (u32::from(c.base), c.prefix));
        let mut kept: Vec<Ipv4Cidr> = Vec::new();
        for c in cidrs {
            if kept.last().is_some_and(|l| l.covers(&c)) {
                continue;
            }
            kept.push(c);
        }
        if kept.is_empty() {
            return Err("empty IPv4 scope".into());
        }
        let mut segs = Vec::with_capacity(kept.len());
        let mut start = 0u64;
        for c in &kept {
            let count = if c.prefix >= 24 { 1u32 } else { 1u32 << (24 - u32::from(c.prefix)) };
            segs.push(Seg { start: start as u32, base: u32::from(c.base), prefix: c.prefix, count });
            start += u64::from(count);
        }
        let n_blocks = u32::try_from(start).map_err(|_| "scope too large".to_string())?;
        let job_cap = if budget.max_targets_per_job == 0 { MAX_TARGETS_PER_JOB } else { budget.max_targets_per_job };
        let mut s = Self {
            perm: Perm::new(n_blocks, seed),
            rng: Rng(mix64(seed ^ 0x5A5A_5A5A)),
            cfg,
            budget,
            job_cap,
            segs,
            n_blocks,
            hint_pieces: Vec::new(),
            blocks: BTreeMap::new(),
            spent: 0,
            overrun: 0,
            hosts_found: 0,
            explore_credit: 0.0,
            gw_prio: VecDeque::new(),
            gw_round: 0,
            gw_pos: 0,
            hint_q: Vec::new(),
            hint_pos: 0,
            neigh_q: VecDeque::new(),
            subnet_q: VecDeque::new(),
            heap: BinaryHeap::new(),
            task: None,
            jobs: Vec::new(),
            cur_job_blocks: HashSet::new(),
            outstanding: HashMap::new(),
            drained: false,
            pool_sum: 0.0,
            pool_n: 0,
            focus_q: VecDeque::new(),
            focus_used: false,
            focused: 0,
            eb16: HashMap::new(),
            eb_blind: (0, 0),
            explore_pos: 0,
            explore_pend: None,
            gw_live: [(0, 0); 3],
            tmpl_live: HashMap::new(),
            focus16: BTreeSet::new(),
            tmpl_q: VecDeque::new(),
            tmpl_built: false,
        };
        s.build_hints(hints);
        Ok(s)
    }

    fn build_hints(&mut self, hints: &[NameHint]) {
        let mut intervals: Vec<(u32, u32, f64)> = Vec::new();
        for h in hints {
            let c = h.cidr.as_deref().and_then(Ipv4Cidr::parse).or_else(|| h.ip.as_deref().and_then(Ipv4Cidr::parse));
            let Some(c) = c else { continue };
            let boost = self.cfg.hint_weight * h.confidence.clamp(0.0, 1.0);
            if boost <= 0.0 {
                continue;
            }
            let (lo, hi) = (u64::from(u32::from(c.first())), u64::from(u32::from(c.last())));
            for seg in &self.segs {
                let slo = u64::from(seg.base);
                let shi = slo + (1u64 << (32 - u32::from(seg.prefix))) - 1;
                if hi < slo || lo > shi {
                    continue;
                }
                let (a, b) = (lo.max(slo) as u32, hi.min(shi) as u32);
                let (ia, ib) =
                    if seg.prefix >= 24 { (seg.start, seg.start) } else { (seg.start + ((a - seg.base) >> 8), seg.start + ((b - seg.base) >> 8)) };
                intervals.push((ia, ib + 1, boost));
            }
        }
        if intervals.is_empty() {
            return;
        }
        // Sweep the interval end points into disjoint pieces with summed boosts.
        let mut ev: Vec<(u32, f64)> = Vec::with_capacity(intervals.len() * 2);
        for &(a, b, w) in &intervals {
            ev.push((a, w));
            ev.push((b, -w));
        }
        ev.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.total_cmp(&y.1)));
        let mut cur = 0.0f64;
        let mut i = 0;
        while i < ev.len() {
            let at = ev[i].0;
            while i < ev.len() && ev[i].0 == at {
                cur += ev[i].1;
                i += 1;
            }
            if i < ev.len() && cur > 1e-12 {
                self.hint_pieces.push((at, ev[i].0, cur));
            }
        }
        // Hinted tier: blocks of narrow hints, strongest first.
        let mut q: Vec<u32> = Vec::new();
        let mut seen = HashSet::new();
        for &(a, b, _) in &intervals {
            if b - a > self.cfg.hint_max_blocks {
                continue;
            }
            for idx in a..b {
                if q.len() >= MAX_ENUM_BLOCKS {
                    break;
                }
                if seen.insert(idx) {
                    q.push(idx);
                }
            }
        }
        let boosts: HashMap<u32, f64> = q.iter().map(|&i| (i, self.hint_boost(i))).collect();
        q.sort_by(|x, y| boosts[y].total_cmp(&boosts[x]).then(x.cmp(y)));
        for &idx in &q {
            self.blk_mut(idx).gw_queued = true;
            self.gw_prio.push_back(idx);
        }
        self.hint_q = q;
    }

    // ----- geometry -----------------------------------------------------------------------------------------

    fn seg_of_idx(&self, idx: u32) -> &Seg {
        &self.segs[self.segs.partition_point(|s| s.start <= idx) - 1]
    }
    fn geo(&self, idx: u32) -> Geo {
        let s = self.seg_of_idx(idx);
        if s.prefix >= 24 { Geo { base: s.base, prefix: s.prefix } } else { Geo { base: s.base + ((idx - s.start) << 8), prefix: 24 } }
    }
    fn idx_of(&self, a: u32) -> Option<u32> {
        let i = self.segs.partition_point(|s| s.base <= a);
        if i == 0 {
            return None;
        }
        let s = &self.segs[i - 1];
        let last = u64::from(s.base) + (1u64 << (32 - u32::from(s.prefix))) - 1;
        if u64::from(a) > last {
            return None;
        }
        Some(if s.prefix >= 24 { s.start } else { s.start + ((a - s.base) >> 8) })
    }
    fn hint_boost(&self, idx: u32) -> f64 {
        let i = self.hint_pieces.partition_point(|p| p.0 <= idx);
        if i > 0 && idx < self.hint_pieces[i - 1].1 { self.hint_pieces[i - 1].2 } else { 0.0 }
    }

    fn blk_mut(&mut self, idx: u32) -> &mut Blk {
        if !self.blocks.contains_key(&idx) {
            let reason = if self.hint_boost(idx) > 0.0 { TargetReason::Hinted } else { TargetReason::GatewayCandidate };
            let b = Blk {
                handed: [0; 4],
                recorded: [0; 4],
                n_handed: 0,
                n_recorded: 0,
                hosts: 0,
                gw_recorded: 0,
                live: false,
                boost: 0.0,
                log_lr: 0.0,
                reg_hits: 0,
                reg_miss: 0,
                dense: 0.0,
                found_by_reg: false,
                reason,
                in_heap: false,
                neigh_queued: false,
                gw_queued: false,
                focus: false,
                blind: false,
                eb_n: false,
                eb_live: false,
                covered: false,
                gw_hit: 0,
                gw_counted: 0,
                tmpl_done: false,
            };
            self.blocks.insert(idx, b);
        }
        self.blocks.get_mut(&idx).expect("inserted above")
    }

    // ----- model --------------------------------------------------------------------------------------------

    fn gw_p(&self, rank: usize) -> f64 {
        let p0 = self.cfg.gw_answer_p[rank.min(2)].clamp(0.0, 0.999_999);
        if !(self.cfg.empirical_prior && self.focus_used) {
            return p0;
        }
        // Learned from live blocks, shrunk towards the configured value. Blocks found live through the very
        // candidate are included, so the rate leans high (the bias is bounded by the shrinkage).
        let (ans, rec) = self.gw_live[rank.min(2)];
        ((f64::from(ans) + GW_LEARN_K * p0) / (f64::from(rec) + GW_LEARN_K)).clamp(0.0, 0.999)
    }
    /// Likelihood ratio (live vs dead) of a block not known live: its gateway misses (from the current
    /// gateway answer rates) times its regular misses (stored as they came).
    fn miss_lr(&self, b: &Blk) -> f64 {
        let mut lr = b.log_lr.exp();
        for r in 0..8 {
            if b.gw_recorded & (1u8 << r) != 0 {
                lr *= 1.0 - self.gw_p(r as usize);
            }
        }
        lr
    }
    /// P(a live block shows a live round-0 gateway candidate).
    fn round0_detect(&self) -> f64 {
        let miss: f64 = (0..GW_ROUND0).map(|r| 1.0 - self.gw_p(r)).product();
        (1.0 - miss).clamp(0.05, 1.0)
    }
    /// Beta prior for "live" from (probed, live) block counts when a live block shows itself with probability
    /// `detect`: a miss rules a block out only with that probability, so the counts enter as `live` hits in
    /// `n · detect` effective trials (mean ≈ live / (n · detect), with the matching uncertainty).
    fn eb_ab(&self, alpha: f64, n: u32, live: u32, detect: f64) -> (f64, f64) {
        let n_eff = f64::from(n) * detect.clamp(0.05, 1.0);
        let h = f64::from(live).min(n_eff);
        (alpha + h, self.cfg.prior_beta + n_eff - h)
    }
    /// Base Beta(α, β) of a block before boosts and evidence: the configured prior, or (with
    /// `empirical_prior`) the prior updated by the gateway hit rate of the block's focused /16, or of the blind
    /// exploration sample for blocks outside focus regions.
    fn base_ab(&self, blk: Option<&Blk>, base: u32) -> (f64, f64) {
        if !self.cfg.empirical_prior {
            return (self.cfg.prior_alpha, self.cfg.prior_beta);
        }
        if blk.is_some_and(|b| b.focus) {
            if let Some(&(n, l)) = self.eb16.get(&(base >> 16))
                && n >= 8
            {
                return self.eb_ab(self.cfg.prior_alpha, n, l, self.round0_detect());
            }
            return (self.cfg.prior_alpha, self.cfg.prior_beta);
        }
        // Outside focus regions the blind sample (one .1 probe per block) sets the base rate, from a
        // Jeffreys-like α = 0.5: the regions outside the evidence of a large scope are mostly empty, and the
        // configured block prior (meant for a site-sized scope) would dominate a sample with no hits. Without
        // focus regions the configured prior stands (the blind rounds then cover the whole scope anyway).
        let (n, l) = self.eb_blind;
        if self.focus_used && n >= 8 {
            // The .1 answer rate learned from live blocks leans high (they were mostly found through .1); for
            // space outside all evidence the configured rate is the honest one.
            self.eb_ab(BLIND_PRIOR_ALPHA, n, l, self.cfg.gw_answer_p[0])
        } else {
            (self.cfg.prior_alpha, self.cfg.prior_beta)
        }
    }
    fn alpha0(&self, idx: u32, blk: Option<&Blk>) -> f64 {
        self.base_ab(blk, self.geo(idx).base).0 + self.hint_boost(idx) + blk.map_or(0.0, |b| b.boost)
    }
    fn p_live(&self, idx: u32, blk: Option<&Blk>) -> f64 {
        if let Some(b) = blk
            && b.live
        {
            return 1.0;
        }
        let beta = self.base_ab(blk, self.geo(idx).base).1;
        let a = self.alpha0(idx, blk) * blk.map_or(1.0, |b| self.miss_lr(b));
        let d = a + beta;
        if d > 0.0 { a / d } else { 0.0 }
    }
    /// Variance of the untouched-block P(live) (correlated across all untouched blocks).
    fn untouched_p_var(&self) -> f64 {
        let (a, b) = self.base_ab(None, 0);
        let s = a + b;
        if s > 0.0 { a * b / (s * s * (s + 1.0)) } else { 0.0 }
    }
    /// Mixture moments of the live hosts of one block (see the module docs).
    fn moments(&self, idx: u32, geo: &Geo, gw: &GwList, blk: Option<&Blk>, sh: f64) -> Moments {
        let (mu, var) = self.live_moments(geo, gw, blk, sh);
        let found = f64::from(blk.map_or(0, |b| b.hosts));
        if blk.is_some_and(|b| b.live) {
            return Moments { mean: found + mu, var, p_live: 1.0 };
        }
        Self::mixture(self.p_live(idx, blk), mu, var)
    }
    fn mixture(p: f64, mu: f64, var: f64) -> Moments {
        Moments { mean: p * mu, var: (p * (var + mu * mu) - (p * mu) * (p * mu)).max(0.0), p_live: p }
    }
    /// Moments of an untouched /24 with a given hint boost.
    fn untouched24(&self, boost: f64, sh: f64) -> Moments {
        let g = Geo { base: 0, prefix: 24 };
        let (mu, var) = self.live_moments(&g, &g.gw(), None, sh);
        let (ab, bb) = self.base_ab(None, 0);
        let a0 = ab + boost;
        let d = a0 + bb;
        Self::mixture(if d > 0.0 { a0 / d } else { 0.0 }, mu, var)
    }
    /// Mean and variance of answers among the unrecorded usable addresses, given the block is live.
    fn live_moments(&self, geo: &Geo, gw: &GwList, blk: Option<&Blk>, sh: f64) -> (f64, f64) {
        let (mut mu, mut var) = (0.0, 0.0);
        let mut gw_rec = 0u32;
        for (r, &off) in gw.as_slice().iter().enumerate() {
            if blk.is_some_and(|b| bit(&b.recorded, off)) {
                gw_rec += 1;
            } else {
                let p = self.gw_p(r);
                mu += p;
                var += p * (1.0 - p);
            }
        }
        let rec = blk.map_or(0, |b| popcount(&b.recorded));
        let n_reg = f64::from(geo.n_usable().saturating_sub(u32::from(gw.len)).saturating_sub(rec - gw_rec));
        let (a, b) = self.dens_ab_s(blk, sh);
        let s = a + b;
        if s > 0.0 && n_reg > 0.0 {
            mu += n_reg * a / s;
            var += n_reg * a * b * (s + n_reg) / (s * s * (s + 1.0));
        }
        (mu, var)
    }
    /// Pooled prior mean and its sampling variance (None without pooling).
    fn pool_mean(&self) -> Option<(f64, f64)> {
        let (a0, b0) = (self.cfg.density_alpha, self.cfg.density_beta);
        let k = a0 + b0;
        if !self.cfg.pool_density || k <= 0.0 {
            return None;
        }
        let n = f64::from(self.pool_n) + POOL_K0;
        let m = (self.pool_sum + POOL_K0 * a0 / k) / n;
        // The configured mean is taken as known; the data part varies with the per-block rates, whose variance
        // is the between-block variance of d plus binomial noise (≥ 8 samples each).
        let pn = f64::from(self.pool_n);
        let var_r = m * (1.0 - m) * (1.0 / (k + 1.0) + 1.0 / f64::from(POOL_MIN_SAMPLES));
        Some((m, pn * var_r / (n * n)))
    }
    /// Density prior: the configured Beta, or (with `pool_density`) the same strength centred on the
    /// shrunken mean of the per-block answer rates of live blocks with at least 8 regular samples. `shift`
    /// moves the mean (used to propagate the pooled mean's uncertainty).
    fn dens_prior_s(&self, shift: f64) -> (f64, f64) {
        let (a0, b0) = (self.cfg.density_alpha, self.cfg.density_beta);
        let k = a0 + b0;
        let m = self.pool_mean().map_or(if k > 0.0 { a0 / k } else { 0.0 }, |p| p.0);
        let m = (m + shift).clamp(1e-6, 1.0 - 1e-6);
        if k <= 0.0 { (a0, b0) } else { (m * k, (1.0 - m) * k) }
    }
    /// Density posterior Beta(a, b) of a block.
    fn dens_ab(&self, blk: Option<&Blk>) -> (f64, f64) {
        self.dens_ab_s(blk, 0.0)
    }
    fn dens_ab_s(&self, blk: Option<&Blk>, shift: f64) -> (f64, f64) {
        let (a0, b0) = self.dens_prior_s(shift);
        blk.map_or((a0, b0), |b| (a0 + f64::from(b.reg_hits) + b.dense, b0 + f64::from(b.reg_miss)))
    }
    fn pool_contrib(b: &Blk) -> Option<f64> {
        let skip = u32::from(b.found_by_reg);
        let h = u32::from(b.reg_hits).saturating_sub(skip);
        let n = (u32::from(b.reg_hits) + u32::from(b.reg_miss)).saturating_sub(skip);
        (b.live && n >= POOL_MIN_SAMPLES).then(|| f64::from(h) / f64::from(n))
    }
    fn pool_swap(&mut self, before: Option<f64>, after: Option<f64>) {
        if let Some(x) = before {
            self.pool_sum -= x;
            self.pool_n -= 1;
        }
        if let Some(x) = after {
            self.pool_sum += x;
            self.pool_n += 1;
        }
    }
    fn density_mean(&self, blk: Option<&Blk>) -> f64 {
        let (a, b) = self.dens_ab(blk);
        if a + b > 0.0 { a / (a + b) } else { 0.0 }
    }
    fn state_of(&self, idx: u32, blk: Option<&Blk>) -> BlockState {
        let Some(b) = blk else { return BlockState::Pending };
        let geo = self.geo(idx);
        let gw = geo.gw();
        if u32::from(b.n_handed) >= geo.n_usable() {
            return BlockState::Exhausted;
        }
        let gw_done = u32::from(b.gw_recorded).count_ones() >= u32::from(gw.len);
        if !b.live && gw_done && self.p_live(idx, blk) < self.cfg.skip_below {
            return BlockState::Skipped;
        }
        let non_gw_handed = u32::from(b.n_handed) > gw.as_slice().iter().filter(|&&o| bit(&b.handed, o)).count() as u32;
        if b.live || non_gw_handed { BlockState::Sampled } else { BlockState::Pending }
    }

    /// Push a block onto the sweep heap if it is worth sweeping and has no outstanding probes.
    fn maybe_heap(&mut self, idx: u32) {
        if self.blocks.get(&idx).is_none_or(|b| b.in_heap) {
            return;
        }
        if let Some(score) = self.sweep_score(idx) {
            self.heap.push(HeapEnt { score, idx });
            self.blk_mut(idx).in_heap = true;
        }
    }

    /// Sweep priority (p_live × E[density] × next round size), or None when the block is not worth sweeping
    /// now (skipped, exhausted, gateways not all answered for a non-live block, results outstanding, or yield
    /// below `min_yield`).
    fn sweep_score(&self, idx: u32) -> Option<f64> {
        let b = self.blocks.get(&idx)?;
        if b.n_handed != b.n_recorded {
            return None;
        }
        let geo = self.geo(idx);
        let gw = geo.gw();
        let gw_done = u32::from(b.gw_recorded).count_ones() >= u32::from(gw.len);
        if !(b.live || gw_done) || matches!(self.state_of(idx, Some(b)), BlockState::Skipped | BlockState::Exhausted) {
            return None;
        }
        let y = self.p_live(idx, Some(b)) * self.density_mean(Some(b));
        if y < self.cfg.min_yield {
            return None;
        }
        let left = geo.n_usable().saturating_sub(u32::from(b.n_handed));
        // Blocks that still lack a subnet come first: one live host there is worth more than another host in a
        // block already mapped.
        let w = if b.covered { COVERED_SWEEP_WEIGHT } else { 1.0 };
        Some(w * y * f64::from(left.min(self.cfg.per_block_round.max(1))))
    }

    fn on_live(&mut self, idx: u32) {
        let base = i64::from(self.geo(idx).base);
        for d in [-1i64, 1, -2, 2] {
            let a = base + d * 256;
            if !(0..=i64::from(u32::MAX)).contains(&a) {
                continue;
            }
            let Some(nb) = self.idx_of(a as u32) else { continue };
            if nb == idx || self.geo(nb).prefix != 24 {
                continue;
            }
            let w = if d.abs() == 1 { self.cfg.neighbour_boost } else { 0.5 * self.cfg.neighbour_boost };
            let b = self.blk_mut(nb);
            b.boost += w;
            if b.reason == TargetReason::GatewayCandidate {
                b.reason = TargetReason::DenseNeighbour;
            }
            // Focused blocks get their gateway candidates from the focus round already.
            if !b.live && !b.focus {
                let (gq, nq) = (b.gw_queued, b.neigh_queued);
                b.gw_queued = true;
                b.neigh_queued = true;
                if !gq {
                    self.gw_prio.push_back(nb);
                }
                if !nq {
                    self.neigh_q.push_back(nb);
                }
            }
            self.maybe_heap(nb);
        }
    }

    // ----- task building ------------------------------------------------------------------------------------

    fn handed(&self, idx: u32, off: u8) -> bool {
        self.blocks.get(&idx).is_some_and(|b| bit(&b.handed, off))
    }

    fn gw_items(&self, idx: u32, ranks: std::ops::Range<usize>, reason: TargetReason) -> VecDeque<(u8, TargetReason)> {
        let gw = self.geo(idx).gw();
        gw.as_slice().iter().enumerate().filter(|(r, o)| ranks.contains(r) && !self.handed(idx, **o)).map(|(_, &o)| (o, reason)).collect()
    }

    /// `round` random unhanded regular addresses of a block (uniform, without replacement).
    fn random_items(&mut self, idx: u32, round: u32, reason: TargetReason) -> Vec<(u8, TargetReason)> {
        let geo = self.geo(idx);
        let gw = geo.gw();
        let mut pool: Vec<u8> =
            (0..geo.size()).filter(|&o| geo.usable(o)).map(|o| o as u8).filter(|&o| gw.rank(o).is_none() && !self.handed(idx, o)).collect();
        let k = (round as usize).min(pool.len());
        for i in 0..k {
            let j = i + self.rng.below((pool.len() - i) as u64) as usize;
            pool.swap(i, j);
        }
        pool.truncate(k);
        pool.into_iter().map(|o| (o, reason)).collect()
    }

    fn round_task(&mut self, idx: u32, reason: TargetReason) -> Task {
        let mut items = self.gw_items(idx, 0..8, reason);
        let round = self.cfg.per_block_round;
        items.extend(self.random_items(idx, round, reason));
        Task { idx, items }
    }

    fn next_task(&mut self) -> Option<Task> {
        // 1a. Gateway candidates of hinted / live-neighbour blocks.
        while let Some(idx) = self.gw_prio.pop_front() {
            if self.blocks.get(&idx).is_some_and(|b| b.live) {
                continue;
            }
            let items = self.gw_items(idx, 0..8, TargetReason::GatewayCandidate);
            if !items.is_empty() {
                return Some(Task { idx, items });
            }
        }
        // 1a'. Round-0 gateway candidates of focus regions, round-robin across regions (consecutive probes
        // then hit different routers, which keeps per-router ICMP rate limits from swallowing answers).
        while let Some(mut region) = self.focus_q.pop_front() {
            let Some(idx) = region.pop_front() else { continue };
            if !region.is_empty() {
                self.focus_q.push_back(region);
            }
            if self.blocks.get(&idx).is_some_and(|b| b.live) {
                continue;
            }
            let items = self.gw_items(idx, 0..GW_ROUND0, TargetReason::GatewayCandidate);
            if !items.is_empty() {
                return Some(Task { idx, items });
            }
        }
        // 1b. Blind gateway rounds over the shuffled blocks. With focus regions they come last (the
        // exploration share keeps sampling blind blocks meanwhile).
        if !self.focus_used
            && let Some(t) = self.blind_task()
        {
            return Some(t);
        }
        // 1c. Address-plan template: once the focus round is done, third octets that are live in several focused
        // /16s get one sampled round in the focused /16s where their gateway stayed silent (sites often share
        // one VLAN plan; a silent gateway may be an anonymous router with live hosts behind it).
        if self.focus_used && self.focus_q.is_empty() {
            if !self.tmpl_built {
                self.build_template();
            }
            while let Some(idx) = self.tmpl_q.pop_front() {
                if self.blocks.get(&idx).is_some_and(|b| b.live || b.tmpl_done) {
                    continue;
                }
                self.blk_mut(idx).tmpl_done = true;
                let round = self.cfg.per_block_round;
                let items: VecDeque<_> = self.random_items(idx, round, TargetReason::DenseNeighbour).into_iter().collect();
                if !items.is_empty() {
                    return Some(Task { idx, items });
                }
            }
        }
        // 2. Hinted blocks: one sampled round each.
        while self.hint_pos < self.hint_q.len() {
            let idx = self.hint_q[self.hint_pos];
            self.hint_pos += 1;
            let blk = self.blocks.get(&idx);
            if blk.is_some_and(|b| b.live) || matches!(self.state_of(idx, blk), BlockState::Exhausted) {
                continue;
            }
            let t = self.round_task(idx, TargetReason::Hinted);
            if !t.items.is_empty() {
                return Some(t);
            }
        }
        // 3. Neighbours of live blocks: one sampled round each (not when their first gateway candidate already
        // missed and the block became implausible).
        while let Some(idx) = self.neigh_q.pop_front() {
            let blk = self.blocks.get(&idx);
            if blk.is_some_and(|b| b.live) || matches!(self.state_of(idx, blk), BlockState::Exhausted) {
                continue;
            }
            if blk.is_some_and(|b| b.gw_recorded & 1 != 0) && self.p_live(idx, blk) < self.cfg.skip_below {
                continue;
            }
            let t = self.round_task(idx, TargetReason::DenseNeighbour);
            if !t.items.is_empty() {
                return Some(t);
            }
        }
        // 4. SubnetExpand.
        while let Some((idx, lo, hi)) = self.subnet_q.pop_front() {
            let geo = self.geo(idx);
            let items: VecDeque<_> =
                (lo..=hi).filter(|&o| geo.usable(u32::from(o)) && !self.handed(idx, o)).map(|o| (o, TargetReason::SubnetExpand)).collect();
            if !items.is_empty() {
                return Some(Task { idx, items });
            }
        }
        // 5. Sweeps, highest expected yield first (lazy re-scoring).
        while let Some(top) = self.heap.pop() {
            let idx = top.idx;
            let Some(b) = self.blocks.get_mut(&idx) else { continue };
            b.in_heap = false;
            let Some(score) = self.sweep_score(idx) else { continue };
            if score < top.score - 1e-12 {
                // Stale entry: re-queue with the fresh score.
                self.heap.push(HeapEnt { score, idx });
                self.blk_mut(idx).in_heap = true;
                continue;
            }
            let b = &self.blocks[&idx];
            let reason = b.reason;
            let full = b.live && self.density_mean(Some(b)) > self.cfg.full_sweep_density;
            let round = if full { 256 } else { self.cfg.per_block_round.max(1) };
            let mut items = self.gw_items(idx, 0..8, reason);
            items.extend(self.random_items(idx, round, reason));
            if !items.is_empty() {
                return Some(Task { idx, items });
            }
        }
        // 6. With focus regions: the blind rounds, last.
        if self.focus_used {
            return self.blind_task();
        }
        None
    }

    /// Queue the template candidates (see tier 1c of `next_task`).
    fn build_template(&mut self) {
        self.tmpl_built = true;
        let regions_live = self.eb16.values().filter(|(_, l)| *l > 0).count() as u32;
        let thresh = TEMPLATE_MIN_SITES.max(regions_live.div_ceil(4));
        let mut offs: Vec<(u32, u8)> = self.tmpl_live.iter().filter(|(_, c)| **c >= thresh).map(|(o, c)| (*c, *o)).collect();
        offs.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        offs.truncate(TEMPLATE_MAX_OCTETS);
        let keys: Vec<u32> = self.focus16.iter().copied().collect();
        for key in keys {
            for &(_, o) in &offs {
                let a = (key << 16) | (u32::from(o) << 8);
                let Some(idx) = self.idx_of(a) else { continue };
                if self.geo(idx).prefix != 24 || !self.blocks.get(&idx).is_some_and(|b| b.focus && !b.live) {
                    continue;
                }
                self.tmpl_q.push_back(idx);
            }
        }
    }

    fn blind_task(&mut self) -> Option<Task> {
        while self.gw_round < 2 {
            if self.gw_pos >= self.n_blocks {
                self.gw_round += 1;
                self.gw_pos = 0;
                continue;
            }
            let idx = self.perm.apply(self.gw_pos);
            self.gw_pos += 1;
            let blk = self.blocks.get(&idx);
            let ranks = if self.gw_round == 0 {
                0..GW_ROUND0
            } else {
                if blk.is_some_and(|b| b.live) || matches!(self.state_of(idx, blk), BlockState::Skipped | BlockState::Exhausted) {
                    continue;
                }
                GW_ROUND0..8
            };
            let items = self.gw_items(idx, ranks, TargetReason::GatewayCandidate);
            if !items.is_empty() {
                return Some(Task { idx, items });
            }
        }
        None
    }

    fn next_main(&mut self) -> Option<(u32, u8, TargetReason)> {
        loop {
            if let Some(t) = &mut self.task {
                let idx = t.idx;
                while let Some((off, reason)) = t.items.pop_front() {
                    if !self.blocks.get(&idx).is_some_and(|b| bit(&b.handed, off)) {
                        return Some((idx, off, reason));
                    }
                }
                self.task = None;
            }
            self.task = Some(self.next_task()?);
        }
    }

    fn next_explore(&mut self) -> Option<(u32, u8)> {
        if self.focus_used {
            return self.next_blind_gateway();
        }
        for _ in 0..32 {
            let idx = self.rng.below(u64::from(self.n_blocks)) as u32;
            if self.state_of(idx, self.blocks.get(&idx)) != BlockState::Pending {
                continue;
            }
            let geo = self.geo(idx);
            let size = geo.size();
            for _ in 0..8 {
                let off = self.rng.below(u64::from(size)) as u32;
                if geo.usable(off) && !self.handed(idx, off as u8) {
                    return Some((idx, off as u8));
                }
            }
            let start = self.rng.below(u64::from(size)) as u32;
            for k in 0..size {
                let off = (start + k) % size;
                if geo.usable(off) && !self.handed(idx, off as u8) {
                    return Some((idx, off as u8));
                }
            }
        }
        None
    }

    /// Exploration with focus regions: the round-0 gateway candidates of untouched blocks, in the seeded
    /// block permutation (a uniform sample of blocks outside the evidence), feeding the untouched prior.
    fn next_blind_gateway(&mut self) -> Option<(u32, u8)> {
        if let Some((idx, off)) = self.explore_pend.take()
            && !self.handed(idx, off)
            && !self.blocks.get(&idx).is_some_and(|b| b.live)
        {
            return Some((idx, off));
        }
        while self.explore_pos < self.n_blocks {
            let idx = self.perm.apply(self.explore_pos);
            self.explore_pos += 1;
            if self.blocks.contains_key(&idx) {
                continue;
            }
            let gw = self.geo(idx).gw();
            let offs: Vec<u8> = gw.as_slice().iter().take(BLIND_GW_RANKS).copied().collect();
            let Some(&first) = offs.first() else { continue };
            self.blk_mut(idx).blind = true;
            self.explore_pend = offs.get(1).map(|&o| (idx, o));
            return Some((idx, first));
        }
        None
    }

    fn hand(&mut self, idx: u32, off: u8, reason: TargetReason) -> Ipv4Addr {
        let ip = self.geo(idx).base + u32::from(off);
        if !self.blocks.contains_key(&idx) && !self.focus_used && self.hint_boost(idx) == 0.0 && self.geo(idx).gw().rank(off).is_some() {
            // Without focus regions, the blind gateway rounds are the uniform sample.
            self.blk_mut(idx).blind = true;
        }
        let b = self.blk_mut(idx);
        set_bit(&mut b.handed, off);
        b.n_handed += 1;
        if reason_rank(reason) > reason_rank(b.reason) {
            b.reason = reason;
        }
        self.spent += 1;
        if self.jobs.last().is_none_or(|j| j.targets >= self.job_cap) {
            self.jobs.push(Job { targets: 0, recorded: 0, blocks: Vec::new() });
            self.cur_job_blocks.clear();
        }
        let j = self.jobs.len() - 1;
        let job = &mut self.jobs[j];
        job.targets += 1;
        if self.cur_job_blocks.insert(idx) {
            job.blocks.push(idx);
        }
        self.outstanding.insert(ip, j as u32);
        Ipv4Addr::from(ip)
    }

    // ----- contract -----------------------------------------------------------------------------------------

    /// Next targets, likeliest first. Returns at most `max` targets, never more than the remaining budget, and
    /// never an address already probed. Empty = done.
    pub fn next_batch(&mut self, max: usize) -> Vec<(Ipv4Addr, TargetReason)> {
        let n = (max as u64).min(self.remaining()) as usize;
        if n == 0 {
            if self.remaining() == 0 {
                self.drained = true;
            }
            return Vec::new();
        }
        self.explore_credit += n as f64 * self.cfg.explore_share.clamp(0.0, 1.0);
        let n_exp = (self.explore_credit.floor() as usize).min(n);
        self.explore_credit -= n_exp as f64;
        let mut out = Vec::with_capacity(n);
        while out.len() < n - n_exp {
            let Some((idx, off, reason)) = self.next_main() else { break };
            out.push((self.hand(idx, off, reason), reason));
        }
        while out.len() < n {
            let Some((idx, off)) = self.next_explore() else { break };
            out.push((self.hand(idx, off, TargetReason::Explore), TargetReason::Explore));
        }
        while out.len() < n {
            let Some((idx, off, reason)) = self.next_main() else { break };
            out.push((self.hand(idx, off, reason), reason));
        }
        self.drained = out.len() < n;
        out
    }

    /// Outcome of one liveness probe, plus its probe cost (1 for an echo; a trace's cost is charged via `charge`).
    ///
    /// Addresses handed out by `next_batch` were already charged; any other in-scope address costs 1 here.
    /// Duplicates, out-of-scope and unusable (.0/.255) addresses are ignored.
    pub fn record(&mut self, ip: Ipv4Addr, alive: bool) {
        let a = u32::from(ip);
        let Some(idx) = self.idx_of(a) else { return };
        let geo = self.geo(idx);
        let off = a - geo.base;
        if !geo.usable(off) {
            return;
        }
        let off = off as u8;
        if let Some(j) = self.outstanding.remove(&a) {
            self.jobs[j as usize].recorded += 1;
        } else {
            if self.blocks.get(&idx).is_some_and(|b| bit(&b.recorded, off) || bit(&b.handed, off)) {
                return;
            }
            if self.remaining() > 0 {
                self.spent += 1;
            } else {
                self.overrun += 1;
            }
            let b = self.blk_mut(idx);
            set_bit(&mut b.handed, off);
            b.n_handed += 1;
        }
        self.observe(idx, off, alive);
    }

    fn observe(&mut self, idx: u32, off: u8, alive: bool) {
        let rank = self.geo(idx).gw().rank(off);
        let (da, db) = self.dens_ab(self.blocks.get(&idx));
        let before = self.blocks.get(&idx).and_then(Self::pool_contrib);
        let b = self.blk_mut(idx);
        set_bit(&mut b.recorded, off);
        b.n_recorded += 1;
        if let Some(r) = rank {
            b.gw_recorded |= 1u8 << r;
        }
        let mut became_live = false;
        if alive {
            b.hosts += 1;
            match rank {
                Some(r) => b.gw_hit |= 1u8 << r,
                None => b.reg_hits += 1,
            }
            if !b.live {
                b.live = true;
                b.found_by_reg = rank.is_none();
                became_live = true;
            }
        } else if rank.is_some() {
            // Gateway misses enter the likelihood on the fly (see `miss_lr`).
        } else {
            if !b.live {
                b.log_lr += (db / (da + db)).ln();
            }
            b.reg_miss += 1;
        }
        let after = Self::pool_contrib(b);
        // Gateway answer rates of live blocks.
        let mut gw_new = [(0u32, 0u32); 3];
        if b.live {
            let newly = b.gw_recorded & !b.gw_counted;
            for r in 0..8u8 {
                if newly & (1 << r) != 0 {
                    let k = usize::from(r.min(2));
                    gw_new[k].1 += 1;
                    gw_new[k].0 += u32::from(b.gw_hit & (1 << r) != 0);
                }
            }
            b.gw_counted |= newly;
        }
        // Empirical-Bayes block counts (focused /16s and the blind sample).
        let r0_mask = (1u8 << GW_ROUND0) - 1;
        let (mut add_n, mut add_live) = (false, false);
        if b.focus || b.blind {
            let mask = if b.focus { r0_mask } else { (1u8 << BLIND_GW_RANKS) - 1 };
            if !b.eb_n && (b.live || b.gw_recorded & mask == mask) {
                b.eb_n = true;
                add_n = true;
            }
            if b.live && b.eb_n && !b.eb_live {
                b.eb_live = true;
                add_live = true;
            }
        }
        let is_focus = b.focus;
        let key = self.geo(idx).base >> 16;
        if add_n || add_live {
            let c = if is_focus { self.eb16.entry(key).or_insert((0, 0)) } else { &mut self.eb_blind };
            c.0 += u32::from(add_n);
            c.1 += u32::from(add_live);
        }
        if is_focus && add_live {
            let geo = self.geo(idx);
            if geo.prefix == 24 {
                *self.tmpl_live.entry(((geo.base >> 8) & 0xff) as u8).or_default() += 1;
            }
        }
        for (k, (a, n)) in gw_new.iter().enumerate() {
            self.gw_live[k].0 += a;
            self.gw_live[k].1 += n;
        }
        self.pool_swap(before, after);
        if alive {
            self.hosts_found += 1;
        }
        if became_live {
            self.on_live(idx);
        }
        self.maybe_heap(idx);
        self.drained = false;
    }

    /// Charge probes spent outside `next_batch` (traces, TraceNET, IP-ID) against the shared budget.
    /// Anything beyond the remaining budget is clamped and counted in [`Sampler::overrun`].
    pub fn charge(&mut self, probes: u64) {
        let take = probes.min(self.remaining());
        self.spent += take;
        self.overrun += probes - take;
    }

    /// Remaining probe budget.
    pub fn remaining(&self) -> u64 {
        self.budget.max_probes.saturating_sub(self.spent)
    }

    /// Probes the caller spent although the budget was exhausted (charge/record past the limit).
    pub fn overrun(&self) -> u64 {
        self.overrun
    }

    /// Blocks in scope (after overlap removal).
    pub fn blocks_total(&self) -> u32 {
        self.n_blocks
    }

    /// Blocks (index, first offset, last offset) of the scope that intersect `c`, at most 65,536.
    fn blocks_in(&self, c: &Ipv4Cidr) -> Vec<(u32, u8, u8)> {
        let (lo, hi) = (u32::from(c.first()), u32::from(c.last()));
        let mut touched = Vec::new();
        let mut a = u64::from(lo);
        while a <= u64::from(hi) && touched.len() < MAX_ENUM_BLOCKS {
            match self.idx_of(a as u32) {
                Some(idx) => {
                    let geo = self.geo(idx);
                    let b_lo = (a as u32).max(geo.base) - geo.base;
                    let b_hi = (u64::from(geo.base) + u64::from(geo.size()) - 1).min(u64::from(hi)) as u32 - geo.base;
                    touched.push((idx, b_lo as u8, b_hi as u8));
                    a = u64::from(geo.base) + u64::from(geo.size());
                }
                None => {
                    // Jump to the next segment that starts after `a`.
                    let i = self.segs.partition_point(|sg| u64::from(sg.base) <= a);
                    match self.segs.get(i) {
                        Some(sg) => a = u64::from(sg.base),
                        None => break,
                    }
                }
            }
        }
        touched
    }

    /// Focus the survey on a region where evidence points to live address space (the observer's /16, /16s
    /// with a distinct route or with hop addresses, hinted ranges). Every block in it gets its round-0
    /// gateway candidates (.1, .254) ahead of open-ended sweeps, in address order. Once any region is
    /// focused, the blind gateway rounds over the rest of the scope are limited to the exploration share
    /// (and run in full only when everything else is exhausted), and the blocks' prior P(live) is fitted
    /// per /16 to the observed gateway hit rate (see `empirical_prior`). At most 65,536 blocks in total.
    /// Returns the number of newly focused blocks.
    pub fn focus(&mut self, c: &Ipv4Cidr) -> u32 {
        self.focus_used = true;
        let mut added = 0;
        let mut region = VecDeque::new();
        for (idx, _, _) in self.blocks_in(c) {
            if self.focused as usize >= MAX_ENUM_BLOCKS {
                break;
            }
            let b = self.blk_mut(idx);
            if b.focus {
                continue;
            }
            b.focus = true;
            self.focused += 1;
            added += 1;
            region.push_back(idx);
            let geo = self.geo(idx);
            if geo.prefix == 24 {
                self.focus16.insert(geo.base >> 16);
            }
        }
        if !region.is_empty() {
            self.focus_q.push_back(region);
        }
        self.drained = false;
        added
    }

    /// Mark the block holding `ip` as covered (mapped, or given up on): its sweeps yield priority to blocks
    /// still without a subnet. No budget cost.
    pub fn set_covered(&mut self, ip: Ipv4Addr) {
        if let Some(idx) = self.idx_of(u32::from(ip)) {
            self.blk_mut(idx).covered = true;
        }
    }

    /// Blocks focused so far.
    pub fn focused_blocks(&self) -> u32 {
        self.focused
    }

    /// A subnet was found: its blocks are marked live, dense and covered (their sweeps yield priority to
    /// blocks without a known subnet), and for subnets of at most 64 addresses the unprobed addresses are
    /// queued as SubnetExpand. Larger subnets are left to the yield-ordered sweeps.
    ///
    /// "Dense" means: the block is marked live when the subnet has members or responsive hosts, and its
    /// density posterior gets two pseudo-answers. Members inside scope are counted as observed alive (no
    /// budget cost: their probes were charged by the caller). At most 65,536 blocks are touched.
    pub fn add_subnet(&mut self, s: &InferredSubnet) {
        let Some(c) = Ipv4Cidr::parse(&s.cidr) else { return };
        let has_hosts = s.responsive_hosts > 0 || !s.members.is_empty();
        let touched = self.blocks_in(&c);
        let focus_used = self.focus_used;
        for &(idx, b_lo, b_hi) in &touched {
            let before = self.blocks.get(&idx).and_then(Self::pool_contrib);
            let b = self.blk_mut(idx);
            b.reason = TargetReason::SubnetExpand;
            // Pseudo-answers raise the sweep priority of a fresh subnet; with focus regions the blocks are live
            // already and the extra answers would only bias the density (and the live-host estimate) upwards.
            if !focus_used {
                b.dense += 2.0;
            }
            b.covered = true;
            let became = has_hosts && !b.live;
            if has_hosts {
                b.live = true;
            }
            let after = Self::pool_contrib(b);
            self.pool_swap(before, after);
            // Small subnets are expanded address by address; larger ones are left to the sweeps (by yield).
            if c.size() <= SUBNET_EXPAND_MAX {
                self.subnet_q.push_back((idx, b_lo, b_hi));
            }
            if became {
                self.on_live(idx);
            }
        }
        for m in &s.members {
            let Ok(ip) = m.parse::<Ipv4Addr>() else { continue };
            if !c.contains(ip) {
                continue;
            }
            let a = u32::from(ip);
            let Some(idx) = self.idx_of(a) else { continue };
            let geo = self.geo(idx);
            let off = a - geo.base;
            if !geo.usable(off) || self.blocks.get(&idx).is_some_and(|b| bit(&b.handed, off as u8)) {
                continue;
            }
            let b = self.blk_mut(idx);
            set_bit(&mut b.handed, off as u8);
            b.n_handed += 1;
            self.observe(idx, off as u8, true);
        }
        for &(idx, _, _) in &touched {
            self.maybe_heap(idx);
        }
        self.drained = false;
    }

    /// Touched blocks (probed, boosted or queued), in address order. Untouched blocks sit at their prior and
    /// are counted in `stats().blocks_total` only.
    pub fn blocks(&self) -> Vec<TargetBlock> {
        self.blocks
            .iter()
            .map(|(&idx, b)| {
                let geo = self.geo(idx);
                let m = self.moments(idx, &geo, &geo.gw(), Some(b), 0.0);
                TargetBlock {
                    cidr: geo.cidr(),
                    p_live: m.p_live,
                    expected_hosts: m.mean,
                    reason: b.reason,
                    probes_sent: u32::from(b.n_handed),
                    hosts_found: u32::from(b.hosts),
                    state: self.state_of(idx, Some(b)),
                }
            })
            .collect()
    }

    /// Sum of block means and variances over the whole scope (untouched blocks in closed form).
    fn estimate(&self, sh: f64) -> (f64, f64) {
        let (mut mean, mut var) = (0.0, 0.0);
        let f0 = self.untouched24(0.0, sh);
        for seg in &self.segs {
            if seg.prefix >= 24 {
                let geo = Geo { base: seg.base, prefix: seg.prefix };
                let m = self.moments(seg.start, &geo, &geo.gw(), None, sh);
                mean += m.mean;
                var += m.var;
            } else {
                mean += f64::from(seg.count) * f0.mean;
                var += f64::from(seg.count) * f0.var;
            }
        }
        // Hint pieces inside /24 runs.
        for &(a, b, w) in &self.hint_pieces {
            let fm = self.untouched24(w, sh);
            let mut i = self.segs.partition_point(|s| s.start <= a) - 1;
            while i < self.segs.len() && self.segs[i].start < b {
                let s = &self.segs[i];
                if s.prefix < 24 {
                    let lo = a.max(s.start);
                    let hi = b.min(s.start + s.count);
                    if hi > lo {
                        let n = f64::from(hi - lo);
                        mean += n * (fm.mean - f0.mean);
                        var += n * (fm.var - f0.var);
                    }
                }
                i += 1;
            }
        }
        // Touched blocks: replace their untouched contribution.
        for (&idx, b) in &self.blocks {
            let geo = self.geo(idx);
            let gw = geo.gw();
            let t = self.moments(idx, &geo, &gw, Some(b), sh);
            let u = if geo.prefix == 24 { self.untouched24(self.hint_boost(idx), sh) } else { self.moments(idx, &geo, &gw, None, sh) };
            mean += t.mean - u.mean;
            var += t.var - u.var;
        }
        (mean, var.max(0.0))
    }

    /// Stats including the chained jobs and the live-host estimate (mean, 90% interval).
    pub fn stats(&self) -> SamplingStats {
        let (mean, mut var) = self.estimate(0.0);
        // Propagate the uncertainty of the pooled density mean (fully correlated across blocks).
        if let Some((_, v_m)) = self.pool_mean() {
            let h = v_m.sqrt().max(1e-4);
            let slope = (self.estimate(h).0 - self.estimate(-h).0) / (2.0 * h);
            var += slope * slope * v_m;
        }
        // With focus regions most of a large scope stays untouched: their P(live) comes from one fitted prior,
        // so its uncertainty is shared by all of them (fully correlated, not averaged away).
        if self.focus_used {
            let n_u = f64::from(self.n_blocks.saturating_sub(self.blocks.len() as u32));
            let g = Geo { base: 0, prefix: 24 };
            let mu = self.live_moments(&g, &g.gw(), None, 0.0).0;
            var += (n_u * mu).powi(2) * self.untouched_p_var();
        }
        let found = f64::from(self.hosts_found);
        let sd = var.sqrt();
        let mean = mean.max(found);
        let est = (mean, (mean - Z90 * sd).max(found), mean + Z90 * sd);
        let mut probed = 0;
        let mut skipped = 0;
        for (&idx, b) in &self.blocks {
            if b.n_handed > 0 {
                probed += 1;
            }
            if self.state_of(idx, Some(b)) == BlockState::Skipped {
                skipped += 1;
            }
        }
        let jobs = self
            .jobs
            .iter()
            .enumerate()
            .map(|(i, j)| JobSlice {
                index: i as u32,
                targets: j.targets,
                blocks: j.blocks.iter().map(|&b| self.geo(b).cidr()).collect(),
                state: if j.recorded == 0 {
                    BlockState::Pending
                } else if j.recorded < j.targets {
                    BlockState::Sampled
                } else {
                    BlockState::Exhausted
                },
            })
            .collect();
        SamplingStats {
            budget: self.budget.clone(),
            probes_sent: self.spent,
            blocks_total: self.n_blocks,
            blocks_probed: probed,
            blocks_skipped: skipped,
            hosts_found: self.hosts_found,
            estimated_hosts: Some(est),
            jobs,
            within_budget: self.spent <= self.budget.max_probes && self.overrun == 0,
        }
    }

    /// Budget spent, or nothing left worth probing (the last `next_batch` could not fill its request and no
    /// result arrived since).
    pub fn done(&self) -> bool {
        self.remaining() == 0 || self.drained
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nc_model::{Epistemic, HintSource, SubnetMethod};

    /// Counts heap bytes allocated on the current thread (for the /8 memory test).
    mod alloc_count {
        use std::alloc::{GlobalAlloc, Layout, System};
        use std::cell::Cell;

        pub struct Counting;
        thread_local! {
            static CUR: Cell<isize> = const { Cell::new(0) };
            static PEAK: Cell<isize> = const { Cell::new(0) };
        }
        fn add(d: isize) {
            let _ = CUR.try_with(|c| {
                let v = c.get() + d;
                c.set(v);
                let _ = PEAK.try_with(|p| {
                    if v > p.get() {
                        p.set(v);
                    }
                });
            });
        }
        // SAFETY: forwards to the system allocator unchanged; only adds bookkeeping.
        unsafe impl GlobalAlloc for Counting {
            unsafe fn alloc(&self, l: Layout) -> *mut u8 {
                let p = unsafe { System.alloc(l) };
                if !p.is_null() {
                    add(l.size() as isize);
                }
                p
            }
            unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
                unsafe { System.dealloc(p, l) };
                add(-(l.size() as isize));
            }
            unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
                let q = unsafe { System.realloc(p, l, new) };
                if !q.is_null() {
                    add(new as isize - l.size() as isize);
                }
                q
            }
        }
        /// Resets the peak to the current level and returns the current level.
        pub fn reset() -> isize {
            let c = CUR.with(Cell::get);
            PEAK.with(|p| p.set(c));
            c
        }
        pub fn peak() -> isize {
            PEAK.with(Cell::get)
        }
    }
    #[global_allocator]
    static ALLOC: alloc_count::Counting = alloc_count::Counting;

    fn budget(max: u64) -> SamplingBudget {
        SamplingBudget { max_probes: max, pps: 50, max_targets_per_job: 4096 }
    }

    /// Ground truth over a contiguous scope.
    struct Truth {
        base: u32,
        alive: Vec<u64>,
        live_blocks: Vec<u32>,
    }
    impl Truth {
        fn new(base: u32, blocks: u32) -> Self {
            Self { base, alive: vec![0; blocks as usize * 4], live_blocks: Vec::new() }
        }
        fn set(&mut self, a: u32) {
            let i = (a - self.base) as usize;
            self.alive[i >> 6] |= 1 << (i & 63);
        }
        fn is_alive(&self, ip: Ipv4Addr) -> bool {
            let i = (u32::from(ip) - self.base) as usize;
            self.alive[i >> 6] >> (i & 63) & 1 == 1
        }
        fn hosts(&self) -> u32 {
            self.alive.iter().map(|w| w.count_ones()).sum()
        }
        /// A live block: gateway at .1 (70%), else .254 (50%), plus hosts at density d (at least one).
        fn fill_block(&mut self, blk: u32, d: f64, r: &mut Rng) {
            let base = self.base + blk * 256;
            let u = r.below(1000) as f64 / 1000.0;
            if u < 0.7 {
                self.set(base + 1);
            } else if u < 0.85 {
                self.set(base + 254);
            }
            let mut any = false;
            for o in 2..254u32 {
                if o != 129 && o != 65 && o != 193 && o != 126 && (r.below(1_000_000) as f64) < d * 1e6 {
                    self.set(base + o);
                    any = true;
                }
            }
            if !any {
                self.set(base + 2 + r.below(200) as u32);
            }
            self.live_blocks.push(blk);
        }
    }

    /// Site-clustered /16: 6 sites of 8–24 contiguous /24s (85% live) and 2% background live blocks.
    fn site_truth(seed: u64) -> Truth {
        let base = u32::from(Ipv4Addr::new(10, 20, 0, 0));
        let mut t = Truth::new(base, 256);
        let mut r = Rng(seed);
        let mut live = [false; 256];
        for _ in 0..6 {
            let start = r.below(232) as usize;
            let len = 8 + r.below(17) as usize;
            for l in live.iter_mut().take((start + len).min(256)).skip(start) {
                if r.below(100) < 85 {
                    *l = true;
                }
            }
        }
        for l in live.iter_mut() {
            if r.below(100) < 2 {
                *l = true;
            }
        }
        for (b, &l) in live.iter().enumerate() {
            if l {
                let d = 0.03 + r.below(320) as f64 / 1000.0;
                t.fill_block(b as u32, d, &mut r);
            }
        }
        t
    }

    fn found_live(s: &Sampler) -> usize {
        s.blocks().iter().filter(|b| b.hosts_found > 0).count()
    }

    #[test]
    fn feistel_is_a_permutation() {
        for n in [1u32, 2, 3, 7, 256, 1000, 65_536] {
            let p = Perm::new(n, 42);
            let mut seen = vec![false; n as usize];
            for i in 0..n {
                let x = p.apply(i) as usize;
                assert!(!seen[x]);
                seen[x] = true;
            }
        }
    }

    #[test]
    fn likeliest_first_finds_most_live_blocks_cheaply() {
        let full_sweep = 65_536u64;
        let cap = full_sweep * 15 / 100;
        for seed in 1..=5u64 {
            let truth = site_truth(seed * 7919);
            let n_live = truth.live_blocks.len();
            let mut s = Sampler::new(&["10.20.0.0/16".into()], &[], budget(cap), SamplerConfig::default(), seed).unwrap();
            let mut at80 = None;
            loop {
                let b = s.next_batch(256);
                if b.is_empty() {
                    break;
                }
                for (ip, _) in &b {
                    s.record(*ip, truth.is_alive(*ip));
                }
                if at80.is_none() && found_live(&s) * 10 >= n_live * 8 {
                    at80 = Some(s.stats().probes_sent);
                }
            }
            let st = s.stats();
            let recall = found_live(&s) as f64 / n_live as f64;
            eprintln!(
                "seed {seed}: live /24s {n_live}, recall {recall:.3} using {} probes ({:.1}% of a full sweep); 80% reached after {:?} probes ({:.1}%); hosts {} est {:?} truth {}",
                st.probes_sent,
                st.probes_sent as f64 / full_sweep as f64 * 100.0,
                at80,
                at80.unwrap_or(0) as f64 / full_sweep as f64 * 100.0,
                st.hosts_found,
                st.estimated_hosts,
                truth.hosts()
            );
            assert!(st.probes_sent <= cap && st.within_budget);
            assert!(at80.is_some_and(|p| p <= cap), "seed {seed}: recall {recall}");
        }
    }

    #[test]
    fn budget_never_exceeded_even_with_charges() {
        let truth = site_truth(3);
        let mut s = Sampler::new(&["10.20.0.0/16".into()], &[], budget(5_000), SamplerConfig::default(), 9).unwrap();
        let mut r = Rng(5);
        let mut handed = 0u64;
        while !s.done() {
            if r.below(3) == 0 {
                let c = r.below(200);
                let c = c.min(s.remaining());
                s.charge(c);
            }
            let rem = s.remaining();
            let b = s.next_batch(1 + r.below(700) as usize);
            assert!(b.len() as u64 <= rem);
            handed += b.len() as u64;
            for (ip, _) in &b {
                s.record(*ip, truth.is_alive(*ip));
            }
            let st = s.stats();
            assert!(st.probes_sent <= 5_000 && st.within_budget);
        }
        assert_eq!(s.remaining(), 0);
        assert!(s.next_batch(100).is_empty());
        assert!(handed < 5_000);
        // External over-spending is clamped and reported, never hidden.
        s.charge(10);
        let st = s.stats();
        assert_eq!(st.probes_sent, 5_000);
        assert_eq!(s.overrun(), 10);
        assert!(!st.within_budget);
    }

    #[test]
    fn deterministic_per_seed() {
        let truth = site_truth(11);
        let hints = vec![hint_cidr("10.20.77.0/24", 0.9)];
        let run = |seed: u64| {
            let mut s = Sampler::new(&["10.20.0.0/16".into()], &hints, budget(4_000), SamplerConfig::default(), seed).unwrap();
            let mut all = Vec::new();
            loop {
                let b = s.next_batch(300);
                if b.is_empty() {
                    break;
                }
                for (ip, _) in &b {
                    s.record(*ip, truth.is_alive(*ip));
                }
                all.extend(b);
            }
            (all, s.stats())
        };
        let (a, sa) = run(1);
        let (b, sb) = run(1);
        let (c, _) = run(2);
        assert_eq!(a, b);
        assert_eq!(sa, sb);
        assert_ne!(a, c);
    }

    #[test]
    fn slash8_is_cheap() {
        let before = alloc_count::reset();
        let t = std::time::Instant::now();
        let mut s = Sampler::new(&["10.0.0.0/8".into(), "10.1.0.0/16".into()], &[], budget(1_000_000), SamplerConfig::default(), 1).unwrap();
        let built = t.elapsed();
        let after_new = alloc_count::peak() - before;
        assert_eq!(s.blocks_total(), 65_536);
        // Drive a full blind gateway round 0 (131,072 probes) and a bit more.
        let mut n = 0;
        while n < 140_000 {
            let b = s.next_batch(4096);
            for (ip, _) in &b {
                let o = ip.octets();
                s.record(*ip, o[1] % 16 == 0 && o[3] == 1);
            }
            n += b.len();
        }
        let st = s.stats();
        let peak = alloc_count::peak() - before;
        eprintln!(
            "/8: new() {built:?}, {after_new} B after new(); peak {} MB after {n} targets ({} jobs, {:.1} s total); est {:?}",
            peak / (1 << 20),
            st.jobs.len(),
            t.elapsed().as_secs_f64(),
            st.estimated_hosts
        );
        assert!(built.as_secs_f64() < 1.0);
        assert!(after_new < 1 << 20);
        assert!(peak < 50 << 20, "peak {peak}");
        assert!(st.within_budget);
    }

    #[test]
    fn jobs_chain_past_4096() {
        let truth = site_truth(17);
        let mut s = Sampler::new(&["10.20.0.0/16".into()], &[], budget(10_000), SamplerConfig::default(), 3).unwrap();
        let mut all = Vec::new();
        loop {
            let b = s.next_batch(3_000);
            if b.is_empty() {
                break;
            }
            for (ip, _) in &b {
                s.record(*ip, truth.is_alive(*ip));
            }
            all.extend(b);
        }
        assert_eq!(all.len(), 10_000);
        let st = s.stats();
        let sizes: Vec<u32> = st.jobs.iter().map(|j| j.targets).collect();
        assert_eq!(sizes, vec![4096, 4096, 1808]);
        assert!(st.jobs.iter().enumerate().all(|(i, j)| j.index == i as u32 && j.state == BlockState::Exhausted));
        // Each job lists the blocks of its own targets, in first-touch order.
        for (k, job) in st.jobs.iter().enumerate() {
            let mut want: Vec<String> = Vec::new();
            for (ip, _) in all.iter().skip(k * 4096).take(4096) {
                let c = Ipv4Cidr::of(*ip, 24).to_string();
                if !want.contains(&c) {
                    want.push(c);
                }
            }
            assert_eq!(job.blocks, want);
        }
        // Job states follow the recorded results.
        let b = SamplingBudget { max_probes: 100_000, pps: 50, max_targets_per_job: 500 };
        let mut s = Sampler::new(&["10.20.0.0/16".into()], &[], b, SamplerConfig::default(), 3).unwrap();
        let out = s.next_batch(1_200);
        assert_eq!(out.len(), 1_200);
        for (ip, _) in &out[..700] {
            s.record(*ip, false);
        }
        let states: Vec<BlockState> = s.stats().jobs.iter().map(|j| j.state).collect();
        assert_eq!(states, vec![BlockState::Exhausted, BlockState::Sampled, BlockState::Pending]);
        // Default job cap when the budget says 0.
        let b = SamplingBudget { max_probes: 5000, pps: 50, max_targets_per_job: 0 };
        let mut s = Sampler::new(&["10.20.0.0/19".into()], &[], b, SamplerConfig::default(), 3).unwrap();
        loop {
            let out = s.next_batch(1000);
            if out.is_empty() {
                break;
            }
            for (ip, _) in &out {
                s.record(*ip, ip.octets()[3] % 2 == 1);
            }
        }
        assert_eq!(s.stats().jobs[0].targets, MAX_TARGETS_PER_JOB);
    }

    /// Truth drawn from the model itself: blocks live with p = 0.25, density ~ Beta(1, 9), gateway ranks
    /// answer with gw_answer_p. The 90% interval should cover the true count about 90% of the time.
    fn model_truth(blocks: u32, r: &mut Rng) -> Truth {
        let base = u32::from(Ipv4Addr::new(172, 16, 0, 0));
        let mut t = Truth::new(base, blocks);
        let cfg = SamplerConfig::default();
        let gw = Geo { base: 0, prefix: 24 }.gw();
        for b in 0..blocks {
            if r.below(4) != 0 {
                continue;
            }
            let u = (r.below(1 << 53) as f64 + 0.5) / (1u64 << 53) as f64;
            let d = 1.0 - u.powf(1.0 / 9.0); // Beta(1, 9) by inversion
            let mut any = false;
            for o in 1..255u32 {
                let p = match gw.rank(o as u8) {
                    Some(rk) => cfg.gw_answer_p[rk.min(2)],
                    None => d,
                };
                if (r.below(1 << 30) as f64) < p * (1u64 << 30) as f64 {
                    t.set(base + b * 256 + o);
                    any = true;
                }
            }
            if any {
                t.live_blocks.push(b);
            }
        }
        t
    }

    fn coverage(blocks: u32, budget_probes: u64, trials: u64, cfg: &SamplerConfig) -> (f64, f64) {
        let mut covered = 0;
        let mut width = 0.0;
        let mut r = Rng(99);
        let scope = format!("172.16.0.0/{}", 32 - (blocks * 256).trailing_zeros());
        for trial in 0..trials {
            let truth = model_truth(blocks, &mut r);
            let mut s = Sampler::new(std::slice::from_ref(&scope), &[], budget(budget_probes), cfg.clone(), trial).unwrap();
            loop {
                let b = s.next_batch(200);
                if b.is_empty() {
                    break;
                }
                for (ip, _) in &b {
                    s.record(*ip, truth.is_alive(*ip));
                }
            }
            let (_, lo, hi) = s.stats().estimated_hosts.unwrap();
            let h = f64::from(truth.hosts());
            if lo <= h && h <= hi {
                covered += 1;
            }
            width += (hi - lo) / h.max(1.0);
        }
        (covered as f64 / trials as f64, width / trials as f64)
    }

    #[test]
    fn interval_coverage_on_model_truths() {
        for pool in [true, false] {
            let cfg = SamplerConfig { pool_density: pool, ..Default::default() };
            for (blocks, probes) in [(64u32, 0u64), (64, 600), (64, 2_000), (256, 3_000)] {
                let (cov, w) = coverage(blocks, probes, 120, &cfg);
                eprintln!("coverage (pool {pool}): {blocks} blocks, {probes} probes: {cov:.3} (mean relative width {w:.2})");
                assert!((0.8..=0.98).contains(&cov), "coverage {cov} for {blocks} blocks / {probes} probes, pool {pool}");
            }
        }
    }

    fn hint_cidr(c: &str, conf: f64) -> NameHint {
        NameHint {
            source: HintSource::ActiveDirectory,
            ip: None,
            cidr: Some(c.into()),
            raw: c.into(),
            site: None,
            role: None,
            device_role: None,
            router_key: None,
            confidence: conf,
        }
    }

    #[test]
    fn scope_dedupe_small_blocks_and_never_repeat() {
        let scope: Vec<String> = ["10.0.0.0/23", "10.0.1.0/24", "10.0.0.128/25", "10.9.0.64/26", "10.9.0.64/27", "192.168.5.7", "fe80::/64"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut s = Sampler::new(&scope, &[], budget(100_000), SamplerConfig::default(), 4).unwrap();
        assert_eq!(s.blocks_total(), 4); // two /24s, one /26, one /32
        let mut seen = HashSet::new();
        while !s.done() {
            for (ip, _) in s.next_batch(97) {
                assert!(seen.insert(ip), "repeated {ip}");
                let o = ip.octets();
                assert!(ip == Ipv4Addr::new(192, 168, 5, 7) || (o[3] != 0 && o[3] != 255), "{ip}");
                s.record(ip, o[3] % 3 == 0);
            }
        }
        // Everything was swept (dense truth): 254 + 254 + 64 + 1.
        assert_eq!(seen.len(), 254 * 2 + 64 + 1);
        assert!(Sampler::new(&["nonsense".into()], &[], budget(1), SamplerConfig::default(), 0).is_err());
        assert!(Sampler::new(&[], &[], budget(1), SamplerConfig::default(), 0).is_err());
    }

    #[test]
    fn ordering_tiers_hints_neighbours_skip_and_subnets() {
        let hints = vec![hint_cidr("10.20.200.0/24", 0.8)];
        let mut s =
            Sampler::new(&["10.20.0.0/16".into()], &hints, budget(20_000), SamplerConfig { explore_share: 0.0, ..Default::default() }, 5).unwrap();
        // Hinted block's gateways come first.
        let b = s.next_batch(6);
        assert!(b.iter().all(|(ip, r)| ip.octets()[2] == 200 && *r == TargetReason::GatewayCandidate), "{b:?}");
        for (ip, _) in &b {
            s.record(*ip, false);
        }
        // Then the blind round 0 interleaves sites: the first 64 blocks touched span the /16.
        let b = s.next_batch(128);
        let thirds: HashSet<u8> = b.iter().map(|(ip, _)| ip.octets()[2] / 64).collect();
        assert_eq!(thirds.len(), 4);
        assert!(b.iter().all(|(ip, _)| matches!(ip.octets()[3], 1 | 254)));
        // A live .1 queues its neighbours' gateways next.
        let live = b[0].0;
        for (ip, _) in &b {
            s.record(*ip, *ip == live);
        }
        let nb = s.next_batch(4);
        let lo = live.octets()[2];
        assert!(nb.iter().all(|(ip, _)| ip.octets()[2].abs_diff(lo) <= 2 && ip.octets()[2] != lo), "{nb:?} vs {live}");
        let neighbour = s.blocks().into_iter().find(|t| t.reason == TargetReason::DenseNeighbour).unwrap();
        assert!(neighbour.p_live > 0.25);
        for (ip, _) in &nb {
            s.record(*ip, false);
        }
        // Run on with an empty network apart from `live`: dead blocks end up Skipped after their gateways.
        for _ in 0..4 {
            for (ip, _) in s.next_batch(512) {
                s.record(ip, ip == live);
            }
        }
        assert!(s.stats().blocks_skipped > 100, "{}", s.stats().blocks_skipped);
        // A subnet found by TraceNET is queued right after the gateway tiers drain.
        let sn = InferredSubnet {
            id: "sn:10.20.150.0/28".into(),
            cidr: "10.20.150.0/28".into(),
            prefix_len: 28,
            gateway: None,
            distance: Some(3),
            members: vec!["10.20.150.5".into()],
            responsive_hosts: 1,
            methods: vec![SubnetMethod::TraceNet],
            confidence: 0.8,
            epistemic: Epistemic::Inferred,
            evidence: vec![],
            site: None,
            role: None,
        };
        s.add_subnet(&sn);
        let mut got = Vec::new();
        for _ in 0..40 {
            let b = s.next_batch(256);
            if b.is_empty() {
                break;
            }
            for (ip, r) in &b {
                if *r == TargetReason::SubnetExpand {
                    got.push(*ip);
                }
                s.record(*ip, false);
            }
        }
        // The /28 comes first (.1 may already have gone out in a gateway round; the member .5 was observed),
        // then sweeps of the now-live block, still labelled SubnetExpand.
        let sn28 = Ipv4Cidr::parse("10.20.150.0/28").unwrap();
        let head: Vec<Ipv4Addr> = got.iter().copied().take_while(|ip| sn28.contains(*ip)).collect();
        assert!((2..=15u8).filter(|&o| o != 5).all(|o| head.contains(&Ipv4Addr::new(10, 20, 150, o))), "{got:?}");
        assert!(!got.contains(&Ipv4Addr::new(10, 20, 150, 5)));
        assert!(got.iter().all(|ip| ip.octets()[..3] == [10, 20, 150]));
        let st = s.stats();
        assert!(st.hosts_found >= 2 && st.within_budget);
    }

    #[test]
    fn focus_keeps_a_slash8_local_and_the_estimate_sane() {
        let site = Ipv4Cidr::parse("10.20.0.0/16").unwrap();
        for seed in 1..=4u64 {
            let truth = site_truth(seed * 31);
            let alive = |ip: Ipv4Addr| site.contains(ip) && truth.is_alive(ip);
            let cap = 15_000;
            let mut s = Sampler::new(&["10.0.0.0/8".into()], &[], budget(cap), SamplerConfig::default(), seed).unwrap();
            assert_eq!(s.focus(&site), 256);
            assert_eq!(s.focus(&site), 0, "focusing twice adds nothing");
            let mut outside = 0u64;
            loop {
                let b = s.next_batch(256);
                if b.is_empty() {
                    break;
                }
                for (ip, _) in &b {
                    if !site.contains(*ip) {
                        outside += 1;
                        // Blind exploration probes conventional gateways of untouched blocks.
                        assert!(matches!(ip.octets()[3], 1 | 254), "{ip}");
                    }
                    s.record(*ip, alive(*ip));
                }
            }
            let st = s.stats();
            assert!(st.within_budget && st.probes_sent <= cap);
            let recall = found_live(&s) as f64 / truth.live_blocks.len() as f64;
            let (mean, lo, hi) = st.estimated_hosts.unwrap();
            let h = f64::from(truth.hosts());
            eprintln!("seed {seed}: outside {outside} of {}, recall {recall:.3}, est {mean:.0} [{lo:.0}, {hi:.0}] vs {h}", st.probes_sent);
            // The other 255 /16s get about the exploration share, not a full blind pass.
            assert!(outside as f64 <= 0.12 * st.probes_sent as f64, "{outside}");
            assert!(recall >= 0.8, "recall {recall}");
            // The 90% interval covers the truth and stays far from a /8-sized prior.
            assert!(lo <= h && h <= hi, "{lo} {h} {hi}");
            assert!(hi < 4.0 * h, "{hi} vs {h}");
        }
    }
}
