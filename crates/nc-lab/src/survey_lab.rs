//! WalkSurvey experiment: simulated homes with known rooms and walls, a single router (optionally a mesh
//! node), neighbours' APs as landmarks, and a path-loss model with wall attenuation and shadowing. A
//! simulated owner walks and records spots, and `nc_engine::survey::analyse` is scored against truth:
//! - room verdict accuracy;
//! - zone recovery (adjusted Rand index of zones vs true rooms);
//! - wall-count error;
//! - heatmap RMSE at held-out points;
//! - layout check (Spearman of zone layout distances vs true room-centre distances).
//!
//! Everything here is Simulated.
//!
//! Home generator:
//! - each floor is a 2-row grid of rectangular rooms (column widths 3–5 m, row depths 3–4.5 m); upper floors use
//!   the first columns of the ground floor's footprint; corner cells are dropped until the room count fits;
//! - walls on every cell boundary: interior walls are open (no wall, `open_share`), brick (`brick_share`,
//!   6–12 dB at 2.4 GHz, ×1.4 at 5 GHz) or drywall (3–5 dB, ×1.5 at 5 GHz); exterior walls are brick 8–12 dB;
//!   floors 15–20 dB (+4 dB at 5 GHz), floor height 3 m;
//! - router (2.4 + 5 GHz BSSes) in a room at one end of the ground floor; optional mesh node (`mesh_p`) in the
//!   room farthest from it; 5–20 neighbours' APs outside the walls (random positions 1–12 m outside, adjacent
//!   floors in apartments, 0–10 dB extra loss for their own walls), one or two bands each.
//!
//! Propagation: RSSI = P(1 m) − 10·n·log10(d) − walls − floors + shadowing, n ∈ [2.6, 3.2] per home.
//! Shadowing (σ per noise level) = √0.6·σ·(a smooth per-BSS field on a 2 m lattice, bilinear) + √0.4·σ·(i.i.d.
//! per spot). Each spot takes `scans` scans with fast fading (σ per noise level); a scan hears a BSS with
//! probability 1/(1+e^(−(v+88)/2)) (50 % at −88 dBm); HeardBss.rssi = median of the integer readings heard.
//!
//! Link: the laptop picks the own BSS with the best measured RSSI, +8 dB for 5 GHz at ≥ −72 dBm (band
//! steering); with p = 0.15 it sticks with the previous spot's BSS if still ≥ −78 dBm. Disconnected below
//! −88 dBm (and with p = 0.5 below −84). Gateway RTT median = 2.9 ms (R1: Npcap p50 2.87 ms to the gateway on
//! a good Wi-Fi link) + 3·e^((−72−rssi)/4) ms (+1.5 ms via the mesh backhaul); 5 pings each ×
//! lognormal(median 1, p95 2.76 = R1's p95/p50); per-ping loss 1/(1+e^((rssi+84)/2)).
//!
//! Truth:
//! - room verdict = `spot_verdict` of the noise-free coverage (the strongest own BSS, as the engine defines
//!   it): per own BSS, the median over a 3×3 interior grid of the static signal (path loss + walls + the smooth
//!   shadowing field; no per-spot or per-scan noise), with that link's noise-free RTT and loss. A secondary
//!   truth drops shadowing altogether (path + walls only);
//! - zones: true rooms; "open-plan merged" truth joins rooms with no wall between them;
//! - walls: attenuation along the straight path router → room centre at 2.4 GHz divided by the engine's
//!   `wall_db_24` (equivalent drywall walls; primary) and the raw count of walls + floors crossed (secondary).
//!
//! Parameters (all optional):
//! - generator: `floor_cols` [[lo, hi], …] (one entry per floor), `rooms` [lo, hi], `mesh_p`, `neighbours`
//!   [lo, hi], `brick_share`, `open_share`
//! - visibility: `noise` ["low" (σ 3 / 2 dB), "mid" (4.5 / 3), "high" (6 / 4)], `modes` ["room_labels", "grid"],
//!   `spots` [lo, hi] per room, `mislabel_p`, `grid_error_m`, `scans`, `router_hint_p`, `heldout`
use std::collections::{BTreeMap, BTreeSet};

use chrono::Duration;
use nc_engine::survey::{self as sv, VerdictConfig, ZoneConfig};
use nc_model::{
    CoverageVerdict, Epistemic, ExperimentManifest, HeardBss, LinkReading, MetricValue, ResultTable, SketchRoom, SurveyMode, SurveySpot, WalkSurvey,
    WifiBand,
};

use crate::experiments::{Outcome, Progress};
use crate::metrics::intervals;
use crate::rng::Rng;

// ---------------------------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Noise {
    pub name: &'static str,
    pub shadow_db: f64,
    pub fading_db: f64,
}

pub const NOISE_LEVELS: [Noise; 3] = [
    Noise { name: "low", shadow_db: 3.0, fading_db: 2.0 },
    Noise { name: "mid", shadow_db: 4.5, fading_db: 3.0 },
    Noise { name: "high", shadow_db: 6.0, fading_db: 4.0 },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    RoomLabels,
    Grid,
}

impl Mode {
    pub fn key(self) -> &'static str {
        match self {
            Mode::RoomLabels => "room_labels",
            Mode::Grid => "grid",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub floor_cols: Vec<(u32, u32)>,
    pub rooms: (u32, u32),
    pub mesh_p: f64,
    pub neighbours: (u32, u32),
    pub brick_share: f64,
    pub open_share: f64,
    pub noise: Vec<Noise>,
    pub modes: Vec<Mode>,
    pub spots: (u32, u32),
    pub mislabel_p: f64,
    pub grid_error_m: f64,
    pub scans: u32,
    pub router_hint_p: f64,
    pub heldout: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            floor_cols: vec![(3, 4)],
            rooms: (5, 7),
            mesh_p: 0.0,
            neighbours: (5, 20),
            brick_share: 0.3,
            open_share: 0.15,
            noise: NOISE_LEVELS.to_vec(),
            modes: vec![Mode::RoomLabels, Mode::Grid],
            spots: (2, 4),
            mislabel_p: 0.05,
            grid_error_m: 1.0,
            scans: 4,
            router_hint_p: 0.5,
            heldout: 30,
        }
    }
}

fn num(v: &serde_json::Value, k: &str, d: f64) -> f64 {
    v.get(k).and_then(serde_json::Value::as_f64).unwrap_or(d)
}

fn pair_of(x: &serde_json::Value, d: (u32, u32), cap: u32) -> (u32, u32) {
    match x.as_array() {
        Some(a) if a.len() == 2 => {
            let lo = a[0].as_u64().unwrap_or(u64::from(d.0)).min(u64::from(cap)) as u32;
            let hi = a[1].as_u64().unwrap_or(u64::from(d.1)).min(u64::from(cap)) as u32;
            (lo.min(hi), hi.max(lo))
        }
        _ => d,
    }
}

pub fn config(m: &ExperimentManifest) -> Config {
    let d = Config::default();
    let (g, v) = (&m.generator, &m.visibility);
    let p = |v: &serde_json::Value, k: &str, d: f64| num(v, k, d).clamp(0.0, 1.0);
    let floor_cols = g
        .get("floor_cols")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().map(|f| pair_of(f, (3, 4), 8)).map(|(lo, hi)| (lo.max(1), hi.max(1))).take(4).collect::<Vec<_>>())
        .filter(|x| !x.is_empty())
        .unwrap_or(d.floor_cols);
    let max_rooms: u32 = floor_cols.iter().map(|c| 2 * c.1).sum();
    let rooms = g.get("rooms").map_or(d.rooms, |x| pair_of(x, d.rooms, 64));
    let rooms = (rooms.0.clamp(1, max_rooms), rooms.1.clamp(1, max_rooms));
    let noise = v
        .get("noise")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str()).filter_map(|s| NOISE_LEVELS.iter().find(|n| n.name == s).copied()).collect::<Vec<_>>())
        .filter(|x| !x.is_empty())
        .unwrap_or(d.noise);
    let mut modes = v
        .get("modes")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| match s.as_str() {
                    Some("room_labels") => Some(Mode::RoomLabels),
                    Some("grid") => Some(Mode::Grid),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .filter(|x| !x.is_empty())
        .unwrap_or(d.modes);
    // A 2D grid sketch cannot hold several floors.
    if floor_cols.len() > 1 {
        modes.retain(|m| *m != Mode::Grid);
        if modes.is_empty() {
            modes.push(Mode::RoomLabels);
        }
    }
    let spots = v.get("spots").map_or(d.spots, |x| pair_of(x, d.spots, 20));
    Config {
        floor_cols,
        rooms,
        mesh_p: p(g, "mesh_p", d.mesh_p),
        neighbours: g.get("neighbours").map_or(d.neighbours, |x| pair_of(x, d.neighbours, 60)),
        brick_share: p(g, "brick_share", d.brick_share),
        open_share: p(g, "open_share", d.open_share),
        noise,
        modes,
        spots: (spots.0.max(1), spots.1.max(1)),
        mislabel_p: p(v, "mislabel_p", d.mislabel_p),
        grid_error_m: num(v, "grid_error_m", d.grid_error_m).clamp(0.0, 5.0),
        scans: num(v, "scans", f64::from(d.scans)).clamp(1.0, 20.0) as u32,
        router_hint_p: p(v, "router_hint_p", d.router_hint_p),
        heldout: num(v, "heldout", f64::from(d.heldout)).clamp(0.0, 500.0) as u32,
    }
}

// ---------------------------------------------------------------------------------------------
// Home model
// ---------------------------------------------------------------------------------------------

pub const FLOOR_H: f64 = 3.0;

#[derive(Debug, Clone)]
pub struct Room {
    pub name: String,
    pub floor: i32,
    pub row: u32,
    pub col: u32,
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}

impl Room {
    pub fn centre(&self) -> [f64; 3] {
        [0.5 * (self.x0 + self.x1), 0.5 * (self.y0 + self.y1), f64::from(self.floor) * FLOOR_H]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallKind {
    Open,
    Drywall,
    Brick,
    Exterior,
}

/// An axis-aligned wall segment on one floor.
#[derive(Debug, Clone)]
pub struct Wall {
    pub floor: i32,
    /// true: vertical (x = c, y in [lo, hi]); false: horizontal (y = c, x in [lo, hi]).
    pub vertical: bool,
    pub c: f64,
    pub lo: f64,
    pub hi: f64,
    pub kind: WallKind,
    pub att24: f64,
    pub att5: f64,
    /// Rooms on either side (indices), if any.
    pub rooms: (Option<usize>, Option<usize>),
}

#[derive(Debug, Clone)]
pub struct Bss {
    pub key: String,
    pub own: bool,
    pub band: WifiBand,
    pub channel: u32,
    pub pos: [f64; 3],
    pub p1m: f64,
    /// Extra fixed loss (neighbours' own walls).
    pub extra: f64,
    /// 0 = router, 1 = mesh node, 2 = neighbour.
    pub ap: u32,
}

#[derive(Debug, Clone)]
pub struct Home {
    pub rooms: Vec<Room>,
    pub walls: Vec<Wall>,
    pub floors: i32,
    pub floor_att24: f64,
    pub floor_att5: f64,
    pub n: f64,
    pub bss: Vec<Bss>,
    pub router_room: usize,
    pub mesh_room: Option<usize>,
    /// Seed of the smooth shadowing field.
    pub field_seed: u64,
    pub width: f64,
    pub depth: f64,
}

const ROOM_NAMES: [&str; 16] = [
    "Living room",
    "Kitchen",
    "Hall",
    "Bedroom",
    "Bathroom",
    "Study",
    "Dining room",
    "Bedroom 2",
    "Utility",
    "Bedroom 3",
    "Landing",
    "Bathroom 2",
    "Playroom",
    "Office",
    "Guest room",
    "Lounge",
];

fn uniform(rng: &mut Rng, lo: f64, hi: f64) -> f64 {
    lo + (hi - lo) * rng.f64()
}

fn mac(rng: &mut Rng) -> [u8; 6] {
    let b = rng.next_u64().to_le_bytes();
    [b[0] & 0xFC, b[1], b[2], b[3], b[4], b[5] & 0xF0]
}

fn mac_str(m: [u8; 6]) -> String {
    m.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

pub fn generate_home(cfg: &Config, rng: &mut Rng) -> Home {
    let floors = cfg.floor_cols.len() as i32;
    let cols: Vec<u32> = cfg.floor_cols.iter().map(|&(lo, hi)| rng.range(u64::from(lo), u64::from(hi)) as u32).collect();
    let max_cols = cols.iter().copied().max().unwrap_or(1);
    let widths: Vec<f64> = (0..max_cols).map(|_| uniform(rng, 3.0, 5.0)).collect();
    let depths: Vec<f64> = (0..2).map(|_| uniform(rng, 3.0, 4.5)).collect();
    let xs: Vec<f64> = std::iter::once(0.0)
        .chain(widths.iter().scan(0.0, |a, w| {
            *a += w;
            Some(*a)
        }))
        .collect();
    let ys = [0.0, depths[0], depths[0] + depths[1]];
    // Cells present per floor.
    let mut present: Vec<Vec<[bool; 2]>> = cols.iter().map(|&c| vec![[true; 2]; c as usize]).collect();
    let total = |p: &Vec<Vec<[bool; 2]>>| p.iter().map(|f| f.iter().map(|c| c.iter().filter(|x| **x).count()).sum::<usize>()).sum::<usize>() as u32;
    let target = rng.range(u64::from(cfg.rooms.0), u64::from(cfg.rooms.1)) as u32;
    let mut guard = 0;
    while total(&present) > target.max(1) && guard < 64 {
        guard += 1;
        // Drop a corner cell at the far end (last column) of a random floor, upper floors first.
        let f = (floors - 1 - (rng.range(0, u64::from(floors.max(1) as u32 - 1)) as i32).min(floors - 1)).max(0) as usize;
        let c = present[f].iter().rposition(|cell| cell[0] || cell[1]);
        if let Some(c) = c {
            let r = if present[f][c][1] && present[f][c][0] {
                rng.range(0, 1) as usize
            } else if present[f][c][1] {
                1
            } else {
                0
            };
            // Keep at least one room per floor.
            if present[f].iter().map(|x| x.iter().filter(|y| **y).count()).sum::<usize>() > 1 {
                present[f][c][r] = false;
            }
        }
    }
    let mut rooms = vec![];
    let mut cell_room: BTreeMap<(i32, u32, u32), usize> = BTreeMap::new();
    let mut names: Vec<&str> = ROOM_NAMES.to_vec();
    for (f, fc) in present.iter().enumerate() {
        for (c, rowp) in fc.iter().enumerate() {
            for (r, here) in rowp.iter().enumerate() {
                if *here {
                    let name = if names.is_empty() { format!("Room {}", rooms.len() + 1) } else { names.remove(0).to_string() };
                    cell_room.insert((f as i32, r as u32, c as u32), rooms.len());
                    rooms.push(Room { name, floor: f as i32, row: r as u32, col: c as u32, x0: xs[c], y0: ys[r], x1: xs[c + 1], y1: ys[r + 1] });
                }
            }
        }
    }
    // Walls on every cell boundary of each floor (cells beyond the floor's columns count as outside).
    let mut walls = vec![];
    let interior = |rng: &mut Rng| -> (WallKind, f64, f64) {
        if rng.bool(cfg.open_share) {
            (WallKind::Open, 0.0, 0.0)
        } else if rng.bool(cfg.brick_share) {
            let a = uniform(rng, 6.0, 12.0);
            (WallKind::Brick, a, a * 1.4)
        } else {
            let a = uniform(rng, 3.0, 5.0);
            (WallKind::Drywall, a, a * 1.5)
        }
    };
    let exterior = |rng: &mut Rng| -> (WallKind, f64, f64) {
        let a = uniform(rng, 8.0, 12.0);
        (WallKind::Exterior, a, a * 1.4)
    };
    for f in 0..floors {
        let at = |r: i64, c: i64| -> Option<usize> {
            if r < 0 || c < 0 {
                return None;
            }
            cell_room.get(&(f, r as u32, c as u32)).copied()
        };
        let fcols = max_cols as i64;
        // Vertical boundaries x = xs[c] between columns c-1 and c, per row.
        for r in 0..2i64 {
            for c in 0..=fcols {
                let (a, b) = (at(r, c - 1), at(r, c));
                if a.is_none() && b.is_none() {
                    continue;
                }
                let (kind, a24, a5) = if a.is_some() && b.is_some() { interior(rng) } else { exterior(rng) };
                walls.push(Wall {
                    floor: f,
                    vertical: true,
                    c: xs[c as usize],
                    lo: ys[r as usize],
                    hi: ys[r as usize + 1],
                    kind,
                    att24: a24,
                    att5: a5,
                    rooms: (a, b),
                });
            }
        }
        // Horizontal boundaries y = ys[r] between rows r-1 and r, per column.
        for c in 0..fcols {
            for r in 0..=2i64 {
                let (a, b) = (at(r - 1, c), at(r, c));
                if a.is_none() && b.is_none() {
                    continue;
                }
                let (kind, a24, a5) = if a.is_some() && b.is_some() { interior(rng) } else { exterior(rng) };
                walls.push(Wall {
                    floor: f,
                    vertical: false,
                    c: ys[r as usize],
                    lo: xs[c as usize],
                    hi: xs[c as usize + 1],
                    kind,
                    att24: a24,
                    att5: a5,
                    rooms: (a, b),
                });
            }
        }
    }
    let floor_att24 = uniform(rng, 15.0, 20.0);
    let floor_att5 = floor_att24 + 4.0;
    let n = uniform(rng, 2.6, 3.2);
    // Router: a ground-floor room at one end (column 0).
    let ends: Vec<usize> = (0..rooms.len()).filter(|&i| rooms[i].floor == 0 && rooms[i].col == 0).collect();
    let router_room = if ends.is_empty() { 0 } else { *rng.pick(&ends) };
    let inside = |rng: &mut Rng, r: &Room, inset: f64| -> [f64; 3] {
        [uniform(rng, r.x0 + inset, r.x1 - inset), uniform(rng, r.y0 + inset, r.y1 - inset), f64::from(r.floor) * FLOOR_H + 1.0]
    };
    let mut bss = vec![];
    let rpos = inside(rng, &rooms[router_room], 0.5);
    let own_ap = |rng: &mut Rng, pos: [f64; 3], ap: u32, bss: &mut Vec<Bss>| {
        let base = mac(rng);
        let off = uniform(rng, -2.0, 2.0);
        let ch24 = *rng.pick(&[1u32, 6, 11]);
        let ch5 = *rng.pick(&[36u32, 44, 100, 149]);
        let mut m24 = base;
        m24[5] |= 0x01;
        let mut m5 = base;
        m5[5] |= 0x02;
        bss.push(Bss { key: mac_str(m24), own: true, band: WifiBand::Ghz2_4, channel: ch24, pos, p1m: -32.0 + off, extra: 0.0, ap });
        bss.push(Bss { key: mac_str(m5), own: true, band: WifiBand::Ghz5, channel: ch5, pos, p1m: -38.0 + off, extra: 0.0, ap });
    };
    own_ap(rng, rpos, 0, &mut bss);
    let mut mesh_room = None;
    if rng.bool(cfg.mesh_p) && rooms.len() >= 3 {
        let rc = rooms[router_room].centre();
        let far = (0..rooms.len())
            .max_by(|&a, &b| {
                let (ca, cb) = (rooms[a].centre(), rooms[b].centre());
                let da = (ca[0] - rc[0]).hypot(ca[1] - rc[1]) + (ca[2] - rc[2]).abs();
                let db = (cb[0] - rc[0]).hypot(cb[1] - rc[1]) + (cb[2] - rc[2]).abs();
                da.total_cmp(&db).then(b.cmp(&a))
            })
            .unwrap_or(0);
        let mpos = inside(rng, &rooms[far], 0.5);
        own_ap(rng, mpos, 1, &mut bss);
        mesh_room = Some(far);
    }
    let width = xs[max_cols as usize];
    let depth = ys[2];
    let k = rng.range(u64::from(cfg.neighbours.0), u64::from(cfg.neighbours.1));
    for _ in 0..k {
        // A point 1–12 m outside the footprint, on a random side.
        let out = uniform(rng, 1.0, 12.0);
        let side = rng.range(0, 3);
        let (x, y) = match side {
            0 => (-out, uniform(rng, -3.0, depth + 3.0)),
            1 => (width + out, uniform(rng, -3.0, depth + 3.0)),
            2 => (uniform(rng, -3.0, width + 3.0), -out),
            _ => (uniform(rng, -3.0, width + 3.0), depth + out),
        };
        let fl = if floors == 1 { *rng.pick(&[-1i32, 0, 0, 0, 1]) } else { rng.range(0, floors as u64 - 1) as i32 };
        let pos = [x, y, f64::from(fl) * FLOOR_H + 1.0];
        let extra = uniform(rng, 0.0, 10.0);
        let off = uniform(rng, -4.0, 4.0);
        let bands: &[WifiBand] = rng.pick(&[
            &[WifiBand::Ghz2_4][..],
            &[WifiBand::Ghz2_4],
            &[WifiBand::Ghz5],
            &[WifiBand::Ghz2_4, WifiBand::Ghz5],
            &[WifiBand::Ghz2_4, WifiBand::Ghz5],
        ]);
        for b in bands {
            let key = format!("nb:{:08x}", rng.next_u64() as u32);
            let (p1m, channel) = match b {
                WifiBand::Ghz2_4 => (-32.0 + off, *rng.pick(&[1u32, 6, 11])),
                _ => (-38.0 + off, *rng.pick(&[36u32, 44, 100, 149])),
            };
            bss.push(Bss { key, own: false, band: *b, channel, pos, p1m, extra, ap: 2 });
        }
    }
    Home { rooms, walls, floors, floor_att24, floor_att5, n, bss, router_room, mesh_room, field_seed: rng.next_u64(), width, depth }
}

fn crosses(w: &Wall, a: [f64; 2], b: [f64; 2]) -> bool {
    let (pa, pb, qa, qb) = if w.vertical { (a[0], b[0], a[1], b[1]) } else { (a[1], b[1], a[0], b[0]) };
    // Strictly on opposite sides of the wall line.
    if (pa - w.c) * (pb - w.c) >= 0.0 {
        return false;
    }
    let t = (w.c - pa) / (pb - pa);
    let q = qa + t * (qb - qa);
    q >= w.lo && q <= w.hi
}

/// Wall attenuation and count along the path a → b (3D). Different floors: half the 2D path on each floor.
pub fn path_walls(home: &Home, a: [f64; 3], b: [f64; 3], band: WifiBand) -> (f64, u32) {
    let fa = (a[2] / FLOOR_H).floor() as i32;
    let fb = (b[2] / FLOOR_H).floor() as i32;
    let five = band != WifiBand::Ghz2_4;
    let mut att = 0.0;
    let mut count = 0u32;
    let mut add = |floor: i32, p: [f64; 2], q: [f64; 2]| {
        for w in home.walls.iter().filter(|w| w.floor == floor && w.kind != WallKind::Open) {
            if crosses(w, p, q) {
                att += if five { w.att5 } else { w.att24 };
                count += 1;
            }
        }
    };
    if fa == fb {
        add(fa, [a[0], a[1]], [b[0], b[1]]);
    } else {
        let mid = [0.5 * (a[0] + b[0]), 0.5 * (a[1] + b[1])];
        add(fa, [a[0], a[1]], mid);
        add(fb, mid, [b[0], b[1]]);
        let df = (fa - fb).unsigned_abs();
        att += f64::from(df) * if five { home.floor_att5 } else { home.floor_att24 };
        count += df;
    }
    (att, count)
}

fn hash_normal(seed: u64, parts: [i64; 4]) -> f64 {
    let mut h = seed;
    for p in parts {
        h = (h ^ (p as u64).wrapping_add(0x9E37_79B9_7F4A_7C15)).wrapping_mul(0xBF58_476D_1CE4_E5B9).rotate_left(29);
    }
    Rng::new(h).normal()
}

/// Smooth unit-variance field for BSS `b` at receiver position p (2 m lattice, bilinear, variance-normalised).
fn field(home: &Home, b: usize, p: [f64; 3]) -> f64 {
    let fl = (p[2] / FLOOR_H).floor() as i64;
    let (gx, gy) = (p[0] / 2.0, p[1] / 2.0);
    let (ix, iy) = (gx.floor(), gy.floor());
    let (tx, ty) = (gx - ix, gy - iy);
    let (ix, iy) = (ix as i64, iy as i64);
    let w = [(1.0 - tx) * (1.0 - ty), tx * (1.0 - ty), (1.0 - tx) * ty, tx * ty];
    let v = [
        hash_normal(home.field_seed, [b as i64, fl, ix, iy]),
        hash_normal(home.field_seed, [b as i64, fl, ix + 1, iy]),
        hash_normal(home.field_seed, [b as i64, fl, ix, iy + 1]),
        hash_normal(home.field_seed, [b as i64, fl, ix + 1, iy + 1]),
    ];
    let s: f64 = w.iter().zip(&v).map(|(a, b)| a * b).sum();
    let norm = w.iter().map(|x| x * x).sum::<f64>().sqrt().max(1e-9);
    s / norm
}

/// Static signal of BSS `b` at p: path loss + walls (+ the smooth shadowing field scaled by `shadow_db`).
pub fn static_rssi(home: &Home, b: usize, p: [f64; 3], shadow_db: f64) -> f64 {
    let s = &home.bss[b];
    let d = ((s.pos[0] - p[0]).powi(2) + (s.pos[1] - p[1]).powi(2) + (s.pos[2] - p[2]).powi(2)).sqrt().max(1.0);
    let (att, _) = path_walls(home, s.pos, p, s.band);
    s.p1m - 10.0 * home.n * d.log10() - att - s.extra + shadow_db * 0.6f64.sqrt() * field(home, b, p)
}

/// Gateway RTT median (ms) for a link at `rssi`, via the mesh backhaul or not.
pub fn rtt_model(rssi: f64, via_mesh: bool) -> f64 {
    2.9 + 3.0 * ((-72.0 - rssi) / 4.0).exp() + if via_mesh { 1.5 } else { 0.0 }
}

pub fn loss_model(rssi: f64) -> f64 {
    1.0 / (1.0 + ((rssi + 84.0) / 2.0).exp())
}

fn steering_score(band: WifiBand, rssi: f64) -> f64 {
    rssi + if band != WifiBand::Ghz2_4 && rssi >= -72.0 { 8.0 } else { 0.0 }
}

/// Noise-free link verdict at the given own-BSS signals (index, rssi).
fn ideal_verdict(home: &Home, own: &[(usize, f64)], cfg: &VerdictConfig) -> (CoverageVerdict, f64) {
    // Coverage truth: the strongest own BSS (the engine's coverage RSSI), with that link's noise-free RTT and loss.
    let best = own.iter().max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)));
    match best {
        Some(&(i, r)) if r >= -88.0 => {
            let link = LinkReading {
                connected_bssid: Some(home.bss[i].key.clone()),
                band: Some(home.bss[i].band),
                channel: None,
                rssi_dbm: Some(r),
                rx_rate_mbps: None,
                tx_rate_mbps: None,
                gw_rtt_ms: Some(rtt_model(r, home.bss[i].ap == 1)),
                gw_rtt_p90_ms: None,
                gw_loss: Some(loss_model(r)),
                roamed: false,
            };
            (sv::spot_verdict(&link, cfg), r)
        }
        Some(&(_, r)) => (CoverageVerdict::Dead, r),
        None => (CoverageVerdict::Dead, -100.0),
    }
}

/// Truth per room: (verdict, rssi) with the smooth shadowing field, and (verdict) without shadowing.
pub fn room_truth(home: &Home, room: usize, shadow_db: f64, cfg: &VerdictConfig) -> (CoverageVerdict, f64, CoverageVerdict) {
    let r = &home.rooms[room];
    let own: Vec<usize> = (0..home.bss.len()).filter(|&b| home.bss[b].own).collect();
    let per_point = |sh: f64| -> Vec<f64> {
        let mut v = vec![];
        for i in 0..3 {
            for j in 0..3 {
                let p = [
                    r.x0 + 0.5 + (r.x1 - r.x0 - 1.0) * f64::from(i) / 2.0,
                    r.y0 + 0.5 + (r.y1 - r.y0 - 1.0) * f64::from(j) / 2.0,
                    f64::from(r.floor) * FLOOR_H + 1.0,
                ];
                v.push(own.iter().map(|&b| static_rssi(home, b, p, sh)).collect::<Vec<_>>());
            }
        }
        // Per BSS: median over points.
        (0..own.len()).map(|k| sv::median(&v.iter().map(|x| x[k]).collect::<Vec<_>>()).unwrap_or(-100.0)).collect()
    };
    let with = per_point(shadow_db);
    let without = per_point(0.0);
    let (v1, r1) = ideal_verdict(home, &own.iter().copied().zip(with).collect::<Vec<_>>(), cfg);
    let (v0, _) = ideal_verdict(home, &own.iter().copied().zip(without).collect::<Vec<_>>(), cfg);
    (v1, r1, v0)
}

/// Static own-network coverage at a point (the strongest own BSS).
pub fn point_truth(home: &Home, p: [f64; 3], shadow_db: f64) -> f64 {
    let own: Vec<(usize, f64)> = (0..home.bss.len()).filter(|&b| home.bss[b].own).map(|b| (b, static_rssi(home, b, p, shadow_db))).collect();
    own.iter().map(|x| x.1).fold(-100.0, f64::max)
}

// ---------------------------------------------------------------------------------------------
// Simulated owner
// ---------------------------------------------------------------------------------------------

/// One simulated survey: the engine inputs plus each spot's true room.
pub struct Walk {
    pub survey: WalkSurvey,
    pub spots: Vec<SurveySpot>,
    pub true_room: Vec<usize>,
}

fn neighbours_of(home: &Home, room: usize) -> Vec<usize> {
    let mut s: BTreeSet<usize> = BTreeSet::new();
    for w in &home.walls {
        if let (Some(a), Some(b)) = w.rooms {
            if a == room {
                s.insert(b);
            } else if b == room {
                s.insert(a);
            }
        }
    }
    s.into_iter().collect()
}

pub fn walk(home: &Home, cfg: &Config, mode: Mode, noise: Noise, start: chrono::DateTime<chrono::Utc>, rng: &mut Rng) -> Walk {
    let survey_id = "lab-survey".to_string();
    let mut spots = vec![];
    let mut true_room = vec![];
    let mut prev_bssid: Option<usize> = None;
    let iid_sigma = noise.shadow_db * 0.4f64.sqrt();
    // Walk order: ground floor first, along columns.
    let mut order: Vec<usize> = (0..home.rooms.len()).collect();
    order.sort_by_key(|&i| (home.rooms[i].floor, home.rooms[i].col, home.rooms[i].row));
    for &ri in &order {
        let room = &home.rooms[ri];
        let k = rng.range(u64::from(cfg.spots.0), u64::from(cfg.spots.1));
        for _ in 0..k {
            let p = [uniform(rng, room.x0 + 0.4, room.x1 - 0.4), uniform(rng, room.y0 + 0.4, room.y1 - 0.4), f64::from(room.floor) * FLOOR_H + 1.0];
            // Scans.
            let mut heard = vec![];
            let mut own_meas: Vec<(usize, f64, Vec<f64>)> = vec![];
            for (b, s) in home.bss.iter().enumerate() {
                let base = static_rssi(home, b, p, noise.shadow_db) + iid_sigma * rng.normal();
                let mut vals = vec![];
                for _ in 0..cfg.scans {
                    let v = base + noise.fading_db * rng.normal();
                    if rng.bool(1.0 / (1.0 + (-(v + 88.0) / 2.0).exp())) {
                        vals.push(v.round());
                    }
                }
                if vals.is_empty() {
                    continue;
                }
                let med = sv::median(&vals).unwrap_or(-100.0);
                if s.own {
                    own_meas.push((b, med, vals.clone()));
                }
                heard.push(HeardBss {
                    key: s.key.clone(),
                    own: s.own,
                    band: s.band,
                    channel: s.channel,
                    rssi_dbm: med,
                    seen: vals.len() as u32,
                    scans: cfg.scans,
                });
            }
            // Link.
            let best = own_meas
                .iter()
                .max_by(|a, b| steering_score(home.bss[a.0].band, a.1).total_cmp(&steering_score(home.bss[b.0].band, b.1)).then(b.0.cmp(&a.0)))
                .map(|x| (x.0, x.1));
            let sticky = prev_bssid.and_then(|pb| own_meas.iter().find(|x| x.0 == pb && x.1 >= -78.0)).map(|x| (x.0, x.1));
            let chosen = match (best, sticky) {
                (Some(_), Some(s)) if rng.bool(0.15) => Some(s),
                (Some(b), _) if b.1 >= -84.0 || (b.1 >= -88.0 && rng.bool(0.5)) => Some(b),
                _ => None,
            };
            let link = match chosen {
                Some((b, r)) => {
                    prev_bssid = Some(b);
                    let s = &home.bss[b];
                    let via_mesh = s.ap == 1;
                    let base = rtt_model(r, via_mesh);
                    let mut rtts = vec![];
                    let mut lost = 0;
                    for _ in 0..5 {
                        if rng.bool(loss_model(r)) {
                            lost += 1;
                        } else {
                            rtts.push(base * rng.lognormal_median_p95(1.0, 2.76));
                        }
                    }
                    rtts.sort_by(f64::total_cmp);
                    // Roam: another physical AP within 4 dB.
                    let roamed = own_meas.iter().any(|x| home.bss[x.0].ap != s.ap && (x.1 - r).abs() <= 4.0) && rng.bool(0.5);
                    let max_rate = if s.band == WifiBand::Ghz2_4 { 144.0 } else { 866.0 };
                    let rate = (max_rate * ((r + 92.0) / 37.0).clamp(0.03, 1.0)).round();
                    LinkReading {
                        connected_bssid: Some(s.key.clone()),
                        band: Some(s.band),
                        channel: Some(s.channel),
                        rssi_dbm: Some(r),
                        rx_rate_mbps: Some(rate),
                        tx_rate_mbps: Some((rate * 0.8).round()),
                        gw_rtt_ms: sv::median(&rtts).map(|x| (x * 100.0).round() / 100.0),
                        gw_rtt_p90_ms: rtts.last().map(|x| (x * 100.0).round() / 100.0),
                        gw_loss: Some(f64::from(lost) / 5.0),
                        roamed,
                    }
                }
                None => {
                    prev_bssid = None;
                    LinkReading {
                        connected_bssid: None,
                        band: None,
                        channel: None,
                        rssi_dbm: None,
                        rx_rate_mbps: None,
                        tx_rate_mbps: None,
                        gw_rtt_ms: None,
                        gw_rtt_p90_ms: None,
                        gw_loss: None,
                        roamed: false,
                    }
                }
            };
            let (label, x, y) = match mode {
                Mode::RoomLabels => {
                    let mut l = ri;
                    if rng.bool(cfg.mislabel_p) {
                        let nb = neighbours_of(home, ri);
                        l = if nb.is_empty() { rng.range(0, home.rooms.len() as u64 - 1) as usize } else { *rng.pick(&nb) };
                    }
                    (Some(home.rooms[l].name.clone()), None, None)
                }
                Mode::Grid => {
                    let e = cfg.grid_error_m;
                    (
                        None,
                        Some(((p[0] + 1.0 + uniform(rng, -e, e)) * 10.0).round() / 10.0),
                        Some(((p[1] + 1.0 + uniform(rng, -e, e)) * 10.0).round() / 10.0),
                    )
                }
            };
            let i = spots.len();
            spots.push(SurveySpot {
                id: format!("s{i:03}"),
                survey_id: survey_id.clone(),
                at: start + Duration::seconds(30 * i as i64),
                room: label,
                x,
                y,
                note: None,
                link,
                heard,
                duration_s: 8.0,
                epistemic: Epistemic::Observed,
            });
            true_room.push(ri);
        }
    }
    // Sketch (grid mode): true boxes ± 0.3 m per edge, shifted by the 1 m margin.
    let sketch: Vec<SketchRoom> = if mode == Mode::Grid {
        home.rooms
            .iter()
            .map(|r| {
                let (x0, y0) = (r.x0 + 1.0 + uniform(rng, -0.3, 0.3), r.y0 + 1.0 + uniform(rng, -0.3, 0.3));
                let (x1, y1) = (r.x1 + 1.0 + uniform(rng, -0.3, 0.3), r.y1 + 1.0 + uniform(rng, -0.3, 0.3));
                SketchRoom {
                    name: r.name.clone(),
                    x: (x0 * 10.0).round() / 10.0,
                    y: (y0 * 10.0).round() / 10.0,
                    w: ((x1 - x0) * 10.0).round() / 10.0,
                    h: ((y1 - y0) * 10.0).round() / 10.0,
                }
            })
            .collect()
    } else {
        vec![]
    };
    let survey = WalkSurvey {
        id: survey_id,
        network_id: "lab".into(),
        name: "Simulated walk".into(),
        mode: if mode == Mode::Grid { SurveyMode::GridSketch } else { SurveyMode::RoomLabels },
        started_at: start,
        finished_at: Some(start + Duration::seconds(30 * spots.len() as i64)),
        grid_w: if mode == Mode::Grid { Some((home.width + 2.0).ceil().max(20.0)) } else { None },
        grid_h: if mode == Mode::Grid { Some((home.depth + 2.0).ceil().max(15.0)) } else { None },
        unit_m: if mode == Mode::Grid { Some(1.0) } else { None },
        rooms: sketch,
        router_room: if rng.bool(cfg.router_hint_p) { Some(home.rooms[home.router_room].name.clone()) } else { None },
        router_x: None,
        router_y: None,
    };
    Walk { survey, spots, true_room }
}

// ---------------------------------------------------------------------------------------------
// Scores
// ---------------------------------------------------------------------------------------------

fn choose2(n: u64) -> f64 {
    (n * n.saturating_sub(1) / 2) as f64
}

/// Adjusted Rand index (Hubert–Arabie). Both partitions trivial and identical ⇒ 1.
pub fn ari<A: Ord, B: Ord>(a: &[A], b: &[B]) -> f64 {
    assert_eq!(a.len(), b.len());
    let n = a.len() as u64;
    let mut joint: BTreeMap<(&A, &B), u64> = BTreeMap::new();
    let mut ra: BTreeMap<&A, u64> = BTreeMap::new();
    let mut rb: BTreeMap<&B, u64> = BTreeMap::new();
    for (x, y) in a.iter().zip(b) {
        *joint.entry((x, y)).or_insert(0) += 1;
        *ra.entry(x).or_insert(0) += 1;
        *rb.entry(y).or_insert(0) += 1;
    }
    let sij: f64 = joint.values().map(|&v| choose2(v)).sum();
    let sa: f64 = ra.values().map(|&v| choose2(v)).sum();
    let sb: f64 = rb.values().map(|&v| choose2(v)).sum();
    let exp = sa * sb / choose2(n).max(1.0);
    let max = 0.5 * (sa + sb);
    if (max - exp).abs() < 1e-12 {
        return if (sij - exp).abs() < 1e-12 { 1.0 } else { 0.0 };
    }
    (sij - exp) / (max - exp)
}

fn ranks(v: &[f64]) -> Vec<f64> {
    let mut idx: Vec<usize> = (0..v.len()).collect();
    idx.sort_by(|&a, &b| v[a].total_cmp(&v[b]));
    let mut r = vec![0.0; v.len()];
    let mut i = 0;
    while i < idx.len() {
        let mut j = i;
        while j + 1 < idx.len() && v[idx[j + 1]] == v[idx[i]] {
            j += 1;
        }
        let avg = 0.5 * (i + j) as f64 + 1.0;
        for k in i..=j {
            r[idx[k]] = avg;
        }
        i = j + 1;
    }
    r
}

/// Spearman rank correlation (average ranks for ties); None with < 3 pairs or no variance.
pub fn spearman(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.len() < 3 || a.len() != b.len() {
        return None;
    }
    let (ra, rb) = (ranks(a), ranks(b));
    let n = ra.len() as f64;
    let (ma, mb) = (ra.iter().sum::<f64>() / n, rb.iter().sum::<f64>() / n);
    let cov: f64 = ra.iter().zip(&rb).map(|(x, y)| (x - ma) * (y - mb)).sum();
    let va: f64 = ra.iter().map(|x| (x - ma).powi(2)).sum();
    let vb: f64 = rb.iter().map(|y| (y - mb).powi(2)).sum();
    if va <= 0.0 || vb <= 0.0 { None } else { Some(cov / (va * vb).sqrt()) }
}

/// Rooms joined by open walls (no wall) share a label.
pub fn open_plan_labels(home: &Home) -> Vec<usize> {
    let n = home.rooms.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(p: &mut [usize], x: usize) -> usize {
        let mut r = x;
        while p[r] != r {
            r = p[r];
        }
        r
    }
    for w in home.walls.iter().filter(|w| w.kind == WallKind::Open) {
        if let (Some(a), Some(b)) = w.rooms {
            let (ra, rb) = (find(&mut parent, a), find(&mut parent, b));
            if ra != rb {
                parent[ra.max(rb)] = ra.min(rb);
            }
        }
    }
    (0..n).map(|i| find(&mut parent, i)).collect()
}

/// Scores of one analysed walk.
#[derive(Debug, Clone, Default)]
pub struct Score {
    pub rooms: u64,
    pub verdict_ok: u64,
    pub verdict_within1: u64,
    pub verdict_ok_pathonly: u64,
    pub rooms_missing: u64,
    pub ari_rooms: f64,
    pub ari_open: f64,
    pub ari_random: f64,
    pub zones: f64,
    pub true_rooms: f64,
    pub wall_abs_err: Vec<f64>,
    pub wall_abs_err_raw: Vec<f64>,
    pub router_zone_ok: Option<bool>,
    pub heat_sq_err: Vec<f64>,
    pub heat_sq_err_const: Vec<f64>,
    pub heat_points: u64,
    pub spearman: Option<f64>,
    pub confusion: BTreeMap<(CoverageVerdict, CoverageVerdict), u64>,
    pub open_pairs: u64,
}

fn level(v: CoverageVerdict) -> i32 {
    v as i32
}

pub fn score(home: &Home, w: &Walk, noise: Noise, cfg: &Config, rng: &mut Rng) -> Score {
    let vcfg = VerdictConfig::default();
    let zcfg = ZoneConfig::default();
    let a = sv::analyse(&w.survey, &w.spots);
    let mut sc = Score { true_rooms: home.rooms.len() as f64, ..Score::default() };
    // Verdicts.
    for (ri, room) in home.rooms.iter().enumerate() {
        let (tv, _, tv0) = room_truth(home, ri, noise.shadow_db, &vcfg);
        sc.rooms += 1;
        match a.rooms.iter().find(|r| r.room == room.name) {
            Some(rv) => {
                sc.verdict_ok += u64::from(rv.verdict == tv);
                sc.verdict_within1 += u64::from((level(rv.verdict) - level(tv)).abs() <= 1);
                sc.verdict_ok_pathonly += u64::from(rv.verdict == tv0);
                *sc.confusion.entry((tv, rv.verdict)).or_insert(0) += 1;
            }
            None => sc.rooms_missing += 1,
        }
    }
    // Zones.
    if let Some(zm) = &a.zones {
        let zone_of: BTreeMap<&str, usize> =
            zm.zones.iter().enumerate().flat_map(|(zi, z)| z.spot_ids.iter().map(move |s| (s.as_str(), zi))).collect();
        let pred: Vec<usize> = w.spots.iter().map(|s| zone_of.get(s.id.as_str()).copied().unwrap_or(usize::MAX)).collect();
        sc.ari_rooms = ari(&w.true_room, &pred);
        let open = open_plan_labels(home);
        sc.open_pairs = open.iter().enumerate().filter(|(i, r)| **r != *i).count() as u64;
        let open_truth: Vec<usize> = w.true_room.iter().map(|&r| open[r]).collect();
        sc.ari_open = ari(&open_truth, &pred);
        let mut shuffled = pred.clone();
        rng.shuffle(&mut shuffled);
        sc.ari_random = ari(&w.true_room, &shuffled);
        sc.zones = zm.zones.len() as f64;
        // Zone → majority true room.
        let maj: Vec<usize> = zm
            .zones
            .iter()
            .map(|z| {
                let mut c: BTreeMap<usize, u32> = BTreeMap::new();
                for s in &z.spot_ids {
                    if let Some(i) = w.spots.iter().position(|x| &x.id == s) {
                        *c.entry(w.true_room[i]).or_insert(0) += 1;
                    }
                }
                c.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))).map_or(0, |(r, _)| *r)
            })
            .collect();
        let router_pos = home.bss.iter().find(|b| b.own && b.ap == 0).map_or([0.0; 3], |b| b.pos);
        let rz = zm.router_zone.as_ref().and_then(|id| zm.zones.iter().position(|z| &z.id == id));
        sc.router_zone_ok = rz.map(|z| maj[z] == home.router_room);
        for (zi, z) in zm.zones.iter().enumerate() {
            if Some(zi) == rz {
                continue;
            }
            if let Some(est) = z.walls_estimate {
                let c = home.rooms[maj[zi]].centre();
                let target = [c[0], c[1], c[2] + 1.0];
                let (att, count) = path_walls(home, router_pos, target, WifiBand::Ghz2_4);
                sc.wall_abs_err.push((est - att / zcfg.wall_db_24).abs());
                sc.wall_abs_err_raw.push((est - f64::from(count)).abs());
            }
        }
        // Layout vs true centres, over zone pairs with distinct majority rooms.
        let (mut ld, mut td) = (vec![], vec![]);
        for i in 0..zm.zones.len() {
            for j in (i + 1)..zm.zones.len() {
                if maj[i] == maj[j] {
                    continue;
                }
                let (zi, zj) = (&zm.zones[i], &zm.zones[j]);
                ld.push((zi.x - zj.x).hypot(zi.y - zj.y));
                let (ci, cj) = (home.rooms[maj[i]].centre(), home.rooms[maj[j]].centre());
                td.push(((ci[0] - cj[0]).powi(2) + (ci[1] - cj[1]).powi(2) + (ci[2] - cj[2]).powi(2)).sqrt());
            }
        }
        sc.spearman = spearman(&ld, &td);
    }
    // Heatmap at held-out points (grid mode).
    if let Some(h) = &a.heatmap {
        let spot_vals: Vec<f64> = w.spots.iter().filter_map(sv::spot_own_rssi).collect();
        let constant = sv::median(&spot_vals).unwrap_or(-70.0);
        for _ in 0..cfg.heldout {
            let r = &home.rooms[rng.range(0, home.rooms.len() as u64 - 1) as usize];
            let p = [uniform(rng, r.x0 + 0.3, r.x1 - 0.3), uniform(rng, r.y0 + 0.3, r.y1 - 0.3), f64::from(r.floor) * FLOOR_H + 1.0];
            let truth = point_truth(home, p, noise.shadow_db);
            let (gx, gy) = (p[0] + 1.0, p[1] + 1.0);
            let (c, rr) = ((gx / h.cell).floor() as i64, (gy / h.cell).floor() as i64);
            if c < 0 || rr < 0 || c >= i64::from(h.cols) || rr >= i64::from(h.rows) {
                continue;
            }
            sc.heat_points += 1;
            if let Some(v) = h.rssi_dbm[(rr as u64 * u64::from(h.cols) + c as u64) as usize] {
                sc.heat_sq_err.push((v - truth).powi(2));
                sc.heat_sq_err_const.push((constant - truth).powi(2));
            }
        }
    }
    sc
}

// ---------------------------------------------------------------------------------------------
// Experiment
// ---------------------------------------------------------------------------------------------

fn r6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn metric(name: &str, value: f64, n: u64, ci: Option<(f64, f64)>, params: &[(&str, &str)]) -> MetricValue {
    MetricValue {
        name: name.into(),
        value: r6(value),
        ci_low: ci.map(|c| r6(c.0)),
        ci_high: ci.map(|c| r6(c.1)),
        n,
        params: params.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect(),
    }
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() { f64::NAN } else { v.iter().sum::<f64>() / v.len() as f64 }
}

#[derive(Default)]
struct Cell {
    rooms: u64,
    ok: u64,
    within1: u64,
    ok_path: u64,
    missing: u64,
    ari: Vec<f64>,
    ari_open: Vec<f64>,
    ari_open_homes: Vec<f64>,
    ari_random: Vec<f64>,
    zone_ratio: Vec<f64>,
    wall_mae: Vec<f64>,
    wall_mae_raw: Vec<f64>,
    router_ok: u64,
    router_n: u64,
    heat_rmse: Vec<f64>,
    heat_rmse_const: Vec<f64>,
    heat_cov: Vec<f64>,
    spearman: Vec<f64>,
    confusion: BTreeMap<(CoverageVerdict, CoverageVerdict), u64>,
}

const SALT_HOME: u64 = 0x5E_0001;
const SALT_WALK: u64 = 0x5E_0002;
const SALT_SCORE: u64 = 0x5E_0003;
const SALT_BOOT: u64 = 0x5E_0004;

fn vname(v: CoverageVerdict) -> &'static str {
    match v {
        CoverageVerdict::Good => "good",
        CoverageVerdict::Usable => "usable",
        CoverageVerdict::Weak => "weak",
        CoverageVerdict::Dead => "dead",
    }
}

pub fn run(m: &ExperimentManifest, progress: Progress<'_>) -> Result<Outcome, String> {
    let cfg = config(m);
    let root = Rng::new(m.seed);
    let reps = m.replicates.max(1);
    let mut cells: BTreeMap<(Mode, usize), Cell> = BTreeMap::new();
    let (mut room_total, mut mesh_homes, mut open_homes) = (0usize, 0u32, 0u32);
    let total = u64::from(reps) * (cfg.modes.len() * cfg.noise.len()) as u64;
    let mut done = 0u64;
    for r in 0..reps {
        let rr = root.fork(u64::from(r));
        let home = generate_home(&cfg, &mut rr.fork(SALT_HOME));
        room_total += home.rooms.len();
        mesh_homes += u32::from(home.mesh_room.is_some());
        let has_open = home.walls.iter().any(|w| w.kind == WallKind::Open && w.rooms.0.is_some() && w.rooms.1.is_some());
        open_homes += u32::from(has_open);
        for (mi, &mode) in cfg.modes.iter().enumerate() {
            for (ni, &noise) in cfg.noise.iter().enumerate() {
                progress("survey", done, total);
                done += 1;
                let salt = (mi as u64) << 8 | ni as u64;
                let w = walk(&home, &cfg, mode, noise, m.start, &mut rr.fork(SALT_WALK + salt));
                let sc = score(&home, &w, noise, &cfg, &mut rr.fork(SALT_SCORE + salt));
                let c = cells.entry((mode, ni)).or_default();
                c.rooms += sc.rooms;
                c.ok += sc.verdict_ok;
                c.within1 += sc.verdict_within1;
                c.ok_path += sc.verdict_ok_pathonly;
                c.missing += sc.rooms_missing;
                if sc.zones > 0.0 {
                    c.ari.push(sc.ari_rooms);
                    c.ari_open.push(sc.ari_open);
                    if sc.open_pairs > 0 {
                        c.ari_open_homes.push(sc.ari_open);
                    }
                    c.ari_random.push(sc.ari_random);
                    c.zone_ratio.push(sc.zones / sc.true_rooms);
                }
                if !sc.wall_abs_err.is_empty() {
                    c.wall_mae.push(mean(&sc.wall_abs_err));
                    c.wall_mae_raw.push(mean(&sc.wall_abs_err_raw));
                }
                if let Some(ok) = sc.router_zone_ok {
                    c.router_n += 1;
                    c.router_ok += u64::from(ok);
                }
                if !sc.heat_sq_err.is_empty() {
                    c.heat_rmse.push(mean(&sc.heat_sq_err).sqrt());
                    c.heat_rmse_const.push(mean(&sc.heat_sq_err_const).sqrt());
                    c.heat_cov.push(sc.heat_sq_err.len() as f64 / sc.heat_points.max(1) as f64);
                }
                if let Some(s) = sc.spearman {
                    c.spearman.push(s);
                }
                for (k, v) in sc.confusion {
                    *c.confusion.entry(k).or_insert(0) += v;
                }
            }
        }
    }
    progress("survey", total, total);
    let mut boot = root.fork(SALT_BOOT);
    let mut metrics = vec![];
    let mut rows = vec![];
    let mut boot_ci = |v: &[f64]| -> Option<(f64, f64)> { if v.len() >= 2 { Some(intervals::bootstrap_ci(v, mean, 1000, &mut boot)) } else { None } };
    let fmt_ci = |v: f64, ci: Option<(f64, f64)>| match ci {
        Some((lo, hi)) if v.is_finite() => format!("{v:.3} [{lo:.3}, {hi:.3}]"),
        _ if v.is_finite() => format!("{v:.3}"),
        _ => "–".into(),
    };
    let mut summary: Vec<(String, f64, f64, f64)> = vec![];
    for ((mode, ni), c) in &cells {
        let noise = cfg.noise[*ni];
        let params = [("mode", mode.key()), ("noise", noise.name)];
        let acc = c.ok as f64 / c.rooms.max(1) as f64;
        let acc_ci = intervals::wilson(c.ok, c.rooms, 1.96);
        metrics.push(metric("verdict_accuracy", acc, c.rooms, Some(acc_ci), &params));
        metrics.push(metric(
            "verdict_within_one_level",
            c.within1 as f64 / c.rooms.max(1) as f64,
            c.rooms,
            Some(intervals::wilson(c.within1, c.rooms, 1.96)),
            &params,
        ));
        metrics.push(metric(
            "verdict_accuracy_vs_path_only_truth",
            c.ok_path as f64 / c.rooms.max(1) as f64,
            c.rooms,
            Some(intervals::wilson(c.ok_path, c.rooms, 1.96)),
            &params,
        ));
        metrics.push(metric("rooms_without_verdict", c.missing as f64 / c.rooms.max(1) as f64, c.rooms, None, &params));
        let ari = mean(&c.ari);
        let ari_ci = boot_ci(&c.ari);
        metrics.push(metric("zone_ari_vs_rooms", ari, c.ari.len() as u64, ari_ci, &params));
        let ari_o = mean(&c.ari_open);
        let ari_o_ci = boot_ci(&c.ari_open);
        metrics.push(metric("zone_ari_vs_open_plan_merged", ari_o, c.ari_open.len() as u64, ari_o_ci, &params));
        if !c.ari_open_homes.is_empty() {
            metrics.push(metric(
                "zone_ari_vs_open_plan_merged_open_homes_only",
                mean(&c.ari_open_homes),
                c.ari_open_homes.len() as u64,
                boot_ci(&c.ari_open_homes),
                &params,
            ));
        }
        let ari_r = mean(&c.ari_random);
        metrics.push(metric("zone_ari_random_baseline", ari_r, c.ari_random.len() as u64, boot_ci(&c.ari_random), &params));
        metrics.push(metric("zones_per_true_room", mean(&c.zone_ratio), c.zone_ratio.len() as u64, boot_ci(&c.zone_ratio), &params));
        let wm = mean(&c.wall_mae);
        let wm_ci = boot_ci(&c.wall_mae);
        metrics.push(metric("wall_mae_equivalent_walls", wm, c.wall_mae.len() as u64, wm_ci, &params));
        metrics.push(metric("wall_mae_raw_count", mean(&c.wall_mae_raw), c.wall_mae_raw.len() as u64, boot_ci(&c.wall_mae_raw), &params));
        if c.router_n > 0 {
            metrics.push(metric(
                "router_zone_correct",
                c.router_ok as f64 / c.router_n as f64,
                c.router_n,
                Some(intervals::wilson(c.router_ok, c.router_n, 1.96)),
                &params,
            ));
        }
        let hr = mean(&c.heat_rmse);
        let hr_ci = boot_ci(&c.heat_rmse);
        if !c.heat_rmse.is_empty() {
            metrics.push(metric("heatmap_rmse_db", hr, c.heat_rmse.len() as u64, hr_ci, &params));
            metrics.push(metric(
                "heatmap_rmse_constant_baseline_db",
                mean(&c.heat_rmse_const),
                c.heat_rmse_const.len() as u64,
                boot_ci(&c.heat_rmse_const),
                &params,
            ));
            metrics.push(metric("heatmap_heldout_coverage", mean(&c.heat_cov), c.heat_cov.len() as u64, None, &params));
        }
        let sp = mean(&c.spearman);
        let sp_ci = boot_ci(&c.spearman);
        metrics.push(metric("layout_spearman_vs_true_distance", sp, c.spearman.len() as u64, sp_ci, &params));
        summary.push((format!("{} / {}", mode.key(), noise.name), acc, ari, wm));
        rows.push(vec![
            mode.key().to_string(),
            format!("{} (σ {} / {} dB)", noise.name, noise.shadow_db, noise.fading_db),
            fmt_ci(acc, Some(acc_ci)),
            fmt_ci(ari, ari_ci),
            fmt_ci(ari_o, ari_o_ci),
            format!("{ari_r:.3}"),
            format!("{:.2}", mean(&c.zone_ratio)),
            fmt_ci(wm, wm_ci),
            if c.router_n > 0 { format!("{:.2}", c.router_ok as f64 / c.router_n as f64) } else { "–".into() },
            if c.heat_rmse.is_empty() { "–".into() } else { format!("{} (const {:.2})", fmt_ci(hr, hr_ci), mean(&c.heat_rmse_const)) },
            fmt_ci(sp, sp_ci),
        ]);
    }
    let mut tables = vec![ResultTable {
        title: "Walk-survey scores by mode and noise (95 % CI: Wilson for accuracy, bootstrap over homes otherwise)".into(),
        columns: [
            "mode",
            "noise (shadowing / fading)",
            "verdict accuracy",
            "zone ARI vs rooms",
            "zone ARI vs open-plan merged",
            "ARI random",
            "zones per room",
            "wall MAE (equiv.)",
            "router zone ok",
            "heatmap RMSE dB",
            "layout Spearman",
        ]
        .map(String::from)
        .to_vec(),
        rows,
    }];
    // Confusion at the middle noise level (first mode).
    if let Some(((mode, ni), c)) = cells.iter().find(|((_, ni), _)| *ni == cfg.noise.len() / 2) {
        let vs = [CoverageVerdict::Good, CoverageVerdict::Usable, CoverageVerdict::Weak, CoverageVerdict::Dead];
        tables.push(ResultTable {
            title: format!("Room verdict confusion ({}, noise {}): rows truth, columns engine", mode.key(), cfg.noise[*ni].name),
            columns: std::iter::once("truth".to_string()).chain(vs.iter().map(|v| vname(*v).to_string())).collect(),
            rows: vs
                .iter()
                .map(|t| {
                    std::iter::once(vname(*t).to_string())
                        .chain(vs.iter().map(|p| c.confusion.get(&(*t, *p)).copied().unwrap_or(0).to_string()))
                        .collect()
                })
                .collect(),
        });
    }
    let mut notes = vec![
        format!(
            "{reps} simulated homes ({:.1} rooms on average; {} with a mesh node; {} with at least one open-plan pair), {}–{} neighbours' APs as landmarks; each home walked once per mode × noise level.",
            room_total as f64 / f64::from(reps),
            mesh_homes,
            open_homes,
            cfg.neighbours.0,
            cfg.neighbours.1
        ),
        format!(
            "Owner: {}–{} spots per room, {} scans per spot, {:.0} % mislabels (to a neighbouring room), grid positions ±{} m, router room stated with p = {}.",
            cfg.spots.0,
            cfg.spots.1,
            cfg.scans,
            100.0 * cfg.mislabel_p,
            cfg.grid_error_m,
            cfg.router_hint_p
        ),
        "Truth verdict: the engine's own thresholds on the room's noise-free coverage (strongest own BSS; per BSS the median over a 3×3 interior grid of path loss + walls + the smooth shadowing field) with noise-free RTT and loss. So accuracy measures robustness to spot sampling, per-spot shadowing, fading, scan misses and mislabels, not whether −60/−70/−80 dBm are the right thresholds.".into(),
        "Wall MAE: |zone estimate − true attenuation (router → room centre, 2.4 GHz) ÷ 4 dB|, router zone excluded; the raw-count variant counts each wall or floor as one and is expected to be worse (a brick wall ≈ 2, a floor ≈ 4 equivalent walls).".into(),
        "ARI random baseline: the engine's zone labels shuffled across spots (same zone sizes). Layout Spearman: zone layout distances vs true room-centre distances over zone pairs with different majority rooms.".into(),
    ];
    if cfg.floor_cols.len() > 1 {
        notes.push("Grid mode is skipped for multi-floor homes: a 2D sketch cannot hold two floors.".into());
    }
    for (name, acc, ari, wm) in &summary {
        let mut flags = vec![];
        flags.push(if *acc >= 0.85 { format!("verdicts {acc:.2} ≥ 0.85 ✓") } else { format!("verdicts {acc:.2} < 0.85 ✗") });
        flags.push(if *ari >= 0.5 { format!("ARI {ari:.2} ≥ 0.5 ✓") } else { format!("ARI {ari:.2} < 0.5 ✗") });
        flags.push(if *wm <= 1.0 { format!("wall MAE {wm:.2} ≤ 1 ✓") } else { format!("wall MAE {wm:.2} > 1 ✗") });
        notes.push(format!("{name}: {}.", flags.join("; ")));
    }
    let mut algorithms = BTreeMap::new();
    algorithms.insert(sv::ALGORITHM.0.to_string(), sv::ALGORITHM.1.to_string());
    Ok(Outcome { metrics, calibration: vec![], tables, notes, algorithms })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str, reps: u32, seed: u64) -> ExperimentManifest {
        let mut m = crate::experiments::presets().into_iter().find(|p| p.name.starts_with(name)).expect("preset");
        m.replicates = reps;
        m.seed = seed;
        m
    }

    #[test]
    fn survey_reproducible_and_seed_sensitive() {
        let a = run(&manifest("survey-apartment", 3, 1), &mut |_, _, _| {}).unwrap();
        let b = run(&manifest("survey-apartment", 3, 1), &mut |_, _, _| {}).unwrap();
        let c = run(&manifest("survey-apartment", 3, 2), &mut |_, _, _| {}).unwrap();
        let h = |o: &Outcome| crate::experiments::output_hash(o);
        assert_eq!(h(&a), h(&b));
        assert_ne!(h(&a), h(&c));
    }

    /// Tuning aid: `cargo test -p nc-lab survey_diagnostics -- --ignored --nocapture`.
    #[test]
    #[ignore = "diagnostic output for tuning"]
    fn survey_diagnostics() {
        for preset in ["survey-apartment", "survey-house"] {
            let cfg = config(&manifest(preset, 1, 1));
            let zc = ZoneConfig::default();
            let vc = VerdictConfig::default();
            for noise in NOISE_LEVELS {
                let (mut same, mut wall, mut open, mut far) = (vec![], vec![], vec![], vec![]);
                let (mut bias, mut wall_signed): (Vec<f64>, Vec<f64>) = (vec![], vec![]);
                for s in 0..30u64 {
                    let home = generate_home(&cfg, &mut Rng::new(s));
                    let w = walk(&home, &cfg, Mode::RoomLabels, noise, crate::experiments::presets()[0].start, &mut Rng::new(s + 100));
                    let d = sv::spot_distance_matrix(&w.spots, &zc);
                    for i in 0..d.len() {
                        for j in (i + 1)..d.len() {
                            let (a, b) = (w.true_room[i], w.true_room[j]);
                            let shared: Vec<&Wall> =
                                home.walls.iter().filter(|x| x.rooms == (Some(a), Some(b)) || x.rooms == (Some(b), Some(a))).collect();
                            if a == b {
                                same.push(d[i][j]);
                            } else if shared.iter().any(|x| x.kind == WallKind::Open) {
                                open.push(d[i][j]);
                            } else if !shared.is_empty() {
                                wall.push(d[i][j]);
                            } else {
                                far.push(d[i][j]);
                            }
                        }
                    }
                    let a = sv::analyse(&w.survey, &w.spots);
                    for (ri, room) in home.rooms.iter().enumerate() {
                        let (_, tr, _) = room_truth(&home, ri, noise.shadow_db, &vc);
                        if let Some(rv) = a.rooms.iter().find(|r| r.room == room.name)
                            && let Some(x) = rv.rssi_dbm
                        {
                            bias.push(x - tr);
                        }
                    }
                    if let Some(zm) = &a.zones {
                        let router_pos = home.bss[0].pos;
                        for z in &zm.zones {
                            let mut c: BTreeMap<usize, u32> = BTreeMap::new();
                            for sid in &z.spot_ids {
                                let i = w.spots.iter().position(|x| &x.id == sid).unwrap();
                                *c.entry(w.true_room[i]).or_insert(0) += 1;
                            }
                            let maj = *c.iter().max_by_key(|x| x.1).unwrap().0;
                            if maj == home.router_room || Some(&z.id) == zm.router_zone.as_ref() {
                                continue;
                            }
                            let cc = home.rooms[maj].centre();
                            let (att, _) = path_walls(&home, router_pos, [cc[0], cc[1], cc[2] + 1.0], WifiBand::Ghz2_4);
                            if let Some(e) = z.walls_estimate {
                                wall_signed.push(e - att / 4.0);
                            }
                        }
                    }
                }
                let q = |v: &mut Vec<f64>| {
                    v.sort_by(f64::total_cmp);
                    if v.is_empty() {
                        return "-".to_string();
                    }
                    format!("n={} p10 {:.1} p50 {:.1} p90 {:.1}", v.len(), v[v.len() / 10], v[v.len() / 2], v[v.len() * 9 / 10])
                };
                println!("{preset} {}: same {} | wall {} | open {} | far {}", noise.name, q(&mut same), q(&mut wall), q(&mut open), q(&mut far));
                println!("   rssi bias {} | wall signed err {}", q(&mut bias), q(&mut wall_signed));
                let mut line = String::new();
                let variants: Vec<(String, ZoneConfig)> = [(1.5, 0.0), (1.0, 2.5), (1.0, 3.0), (1.0, 3.5), (1.0, 4.0), (1.2, 2.0), (0.8, 4.0)]
                    .iter()
                    .map(|(f, o)| (format!("nn×{f}+{o}"), ZoneConfig { nn_factor: *f, nn_offset_db: *o, ..ZoneConfig::default() }))
                    .chain(
                        [7.0, 8.0, 9.0, 10.0]
                            .iter()
                            .map(|t| (format!("fix {t}"), ZoneConfig { merge_threshold_db: Some(*t), ..ZoneConfig::default() })),
                    )
                    .collect();
                for (name, zc) in variants {
                    let (mut ar, mut ao, mut zr) = (vec![], vec![], vec![]);
                    for s in 0..30u64 {
                        let home = generate_home(&cfg, &mut Rng::new(s));
                        let w = walk(&home, &cfg, Mode::RoomLabels, noise, crate::experiments::presets()[0].start, &mut Rng::new(s + 100));
                        let zm = sv::zone_map(&w.spots, &zc).unwrap();
                        let zone_of: BTreeMap<&str, usize> =
                            zm.zones.iter().enumerate().flat_map(|(zi, z)| z.spot_ids.iter().map(move |s| (s.as_str(), zi))).collect();
                        let pred: Vec<usize> = w.spots.iter().map(|s| zone_of[s.id.as_str()]).collect();
                        ar.push(ari(&w.true_room, &pred));
                        let open = open_plan_labels(&home);
                        ao.push(ari(&w.true_room.iter().map(|&r| open[r]).collect::<Vec<_>>(), &pred));
                        zr.push(zm.zones.len() as f64 / home.rooms.len() as f64);
                    }
                    line += &format!(" [{name}: ari {:.2} open {:.2} z/r {:.2}]", mean(&ar), mean(&ao), mean(&zr));
                }
                println!("  {line}");
                // Walls: MAE by same / other floor for engine variants (router hint given, to isolate the model).
                let mut wl = String::new();
                for (n_pl, pitch) in [(3.0, 4.0), (2.5, 4.0), (3.0, 3.0), (3.0, 5.0), (2.5, 5.0), (3.5, 4.0)] {
                    let (mut same_f, mut other_f, mut signed) = (vec![], vec![], vec![]);
                    for s in 0..30u64 {
                        let home = generate_home(&cfg, &mut Rng::new(s));
                        let w = walk(&home, &cfg, Mode::RoomLabels, noise, crate::experiments::presets()[0].start, &mut Rng::new(s + 100));
                        let zc = ZoneConfig {
                            path_loss_exponent: n_pl,
                            room_pitch_m: pitch,
                            router_hint: Some(home.rooms[home.router_room].name.clone()),
                            ..ZoneConfig::default()
                        };
                        let zm = sv::zone_map(&w.spots, &zc).unwrap();
                        let router_pos = home.bss[0].pos;
                        for z in &zm.zones {
                            let mut c: BTreeMap<usize, u32> = BTreeMap::new();
                            for sid in &z.spot_ids {
                                let i = w.spots.iter().position(|x| &x.id == sid).unwrap();
                                *c.entry(w.true_room[i]).or_insert(0) += 1;
                            }
                            let maj = *c.iter().max_by_key(|x| x.1).unwrap().0;
                            if Some(&z.id) == zm.router_zone.as_ref() {
                                continue;
                            }
                            let cc = home.rooms[maj].centre();
                            let (att, _) = path_walls(&home, router_pos, [cc[0], cc[1], cc[2] + 1.0], WifiBand::Ghz2_4);
                            if let Some(e) = z.walls_estimate {
                                let err = e - att / 4.0;
                                signed.push(err);
                                if home.rooms[maj].floor == 0 { same_f.push(err.abs()) } else { other_f.push(err.abs()) }
                            }
                        }
                    }
                    wl += &format!(" [n{n_pl} p{pitch}: same {:.2} other {:.2} bias {:.2}]", mean(&same_f), mean(&other_f), mean(&signed));
                }
                println!("  walls:{wl}");
            }
        }
    }

    #[test]
    fn survey_ari_and_spearman() {
        assert!((ari(&[0, 0, 1, 1], &[5, 5, 7, 7]) - 1.0).abs() < 1e-12);
        assert!(ari(&[0, 0, 1, 1, 2, 2], &[0, 1, 0, 1, 0, 1]) < 0.0);
        assert!((spearman(&[1.0, 2.0, 3.0, 4.0], &[10.0, 20.0, 30.0, 40.0]).unwrap() - 1.0).abs() < 1e-12);
        assert!((spearman(&[1.0, 2.0, 3.0], &[3.0, 2.0, 1.0]).unwrap() + 1.0).abs() < 1e-12);
    }

    #[test]
    fn survey_generator_shapes() {
        let ap = config(&manifest("survey-apartment", 1, 1));
        let house = config(&manifest("survey-house", 1, 1));
        assert!(!house.modes.contains(&Mode::Grid));
        for s in 0..30 {
            let h = generate_home(&ap, &mut Rng::new(s));
            assert!((5..=7).contains(&h.rooms.len()), "{}", h.rooms.len());
            assert_eq!(h.rooms[h.router_room].col, 0);
            assert!(h.bss.iter().filter(|b| !b.own).count() >= 5);
            let hh = generate_home(&house, &mut Rng::new(s));
            assert!((10..=14).contains(&hh.rooms.len()), "{}", hh.rooms.len());
            assert!(hh.rooms.iter().any(|r| r.floor == 1));
        }
    }

    #[test]
    fn survey_walls_attenuate() {
        let cfg = Config { open_share: 0.0, brick_share: 0.0, ..Config::default() };
        let h = generate_home(&cfg, &mut Rng::new(3));
        let r = &h.rooms[0];
        let c = r.centre();
        let inside = [c[0], c[1], 1.0];
        // Same room: no walls.
        assert_eq!(path_walls(&h, inside, [r.x0 + 0.2, r.y0 + 0.2, 1.0], WifiBand::Ghz2_4).1, 0);
        // To a point outside the footprint: at least the exterior wall.
        let (att, n) = path_walls(&h, inside, [-5.0, c[1], 1.0], WifiBand::Ghz2_4);
        assert!(n >= 1 && att >= 8.0);
        let (att5, _) = path_walls(&h, inside, [-5.0, c[1], 1.0], WifiBand::Ghz5);
        assert!(att5 > att);
    }

    #[test]
    fn survey_walk_is_consistent() {
        let cfg = Config::default();
        let h = generate_home(&cfg, &mut Rng::new(9));
        let w = walk(&h, &cfg, Mode::Grid, NOISE_LEVELS[1], crate::experiments::presets()[0].start, &mut Rng::new(4));
        assert_eq!(w.spots.len(), w.true_room.len());
        assert!(w.spots.len() >= 2 * h.rooms.len());
        assert!(w.spots.iter().all(|s| s.x.is_some() && s.room.is_none()));
        assert_eq!(w.survey.rooms.len(), h.rooms.len());
        // Foreign keys are anonymised.
        assert!(w.spots.iter().flat_map(|s| &s.heard).filter(|b| !b.own).all(|b| b.key.starts_with("nb:")));
        let a = sv::analyse(&w.survey, &w.spots);
        assert!(a.heatmap.is_some() && a.zones.is_some());
    }
}
