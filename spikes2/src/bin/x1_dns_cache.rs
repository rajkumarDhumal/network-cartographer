//! X1 spike: does the home router's DNS cache reveal other devices' recent lookups (RD=0 "cache snooping")?
//!
//! Usage: x1_dns_cache [out_dir] [rounds]
//! Writes a JSONL raw log (per-domain, kept out of the results file for privacy) and prints a category summary.
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nc_observe::discovery::announce::mdns::{TYPE_A, build_query, parse_dns_message};

const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// (category, name). Hostnames devices actually resolve where known; CDN shard names are unpredictable.
const PROBES: &[(&str, &str)] = &[
    ("streaming", "www.netflix.com"),
    ("streaming", "www.youtube.com"),
    ("streaming", "i.ytimg.com"),
    ("streaming", "youtubei.googleapis.com"),
    ("streaming", "www.hotstar.com"),
    ("streaming", "www.primevideo.com"),
    ("streaming", "spclient.wg.spotify.com"),
    ("messaging", "g.whatsapp.net"),
    ("messaging", "web.whatsapp.com"),
    ("messaging", "mmg.whatsapp.net"),
    ("messaging", "telegram.org"),
    ("messaging", "chat.signal.org"),
    ("social", "i.instagram.com"),
    ("social", "graph.instagram.com"),
    ("social", "www.facebook.com"),
    ("social", "graph.facebook.com"),
    ("gaming", "title.mgt.xboxlive.com"),
    ("gaming", "api.steampowered.com"),
    ("gaming", "store.steampowered.com"),
    ("gaming", "playstation.net"),
    ("os_update_telemetry", "ctldl.windowsupdate.com"),
    ("os_update_telemetry", "www.apple.com"),
    ("os_update_telemetry", "gateway.icloud.com"),
    ("os_update_telemetry", "android.googleapis.com"),
    ("os_update_telemetry", "connectivitycheck.gstatic.com"),
    ("os_update_telemetry", "captive.apple.com"),
    ("os_update_telemetry", "www.msftconnecttest.com"),
    ("smart_home", "api.amazonalexa.com"),
    ("smart_home", "tuya.com"),
    ("smart_home", "ezvizlife.com"),
    ("smart_home", "tplinkcloud.com"),
    ("other", "www.google.com"),
    ("other", "www.amazon.in"),
    ("other", "www.flipkart.com"),
    ("other", "zoom.us"),
    ("other", "teams.microsoft.com"),
    ("other", "chatgpt.com"),
    ("control_laptop_curl", "speed.cloudflare.com"),
];

static NEXT_ID: AtomicU16 = AtomicU16::new(0);

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()
}

#[derive(Debug, Clone, Default)]
struct Resp {
    rcode: u16,
    ancount: u16,
    nscount: u16,
    ra: bool,
    aa: bool,
    first_ttl: Option<u32>,
    a_records: usize,
    latency_us: u64,
}

/// One UDP query for `name`/A. `rd` sets Recursion Desired. Err = timeout / socket error.
fn query(server: Ipv4Addr, name: &str, rd: bool, timeout: Duration) -> std::io::Result<Resp> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed) ^ (std::process::id() as u16).rotate_left(7);
    let mut q = build_query(id, &[(name, TYPE_A)], false).ok_or_else(|| std::io::Error::other("bad name"))?;
    if rd {
        q[2] |= 0x01;
    }
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    sock.connect(SocketAddrV4::new(server, 53))?;
    let t0 = Instant::now();
    sock.send(&q)?;
    let mut buf = [0u8; 4096];
    loop {
        let left = timeout.saturating_sub(t0.elapsed());
        if left.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"));
        }
        sock.set_read_timeout(Some(left))?;
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e),
        };
        let latency_us = t0.elapsed().as_micros() as u64;
        let msg = &buf[..n];
        let Some(m) = parse_dns_message(msg) else { continue };
        if m.id != id || !m.is_response() {
            continue;
        }
        let ancount = u16::from_be_bytes([msg[6], msg[7]]);
        let answers: Vec<_> = m.records.iter().take(ancount as usize).collect();
        return Ok(Resp {
            rcode: m.flags & 0x000F,
            ancount,
            nscount: u16::from_be_bytes([msg[8], msg[9]]),
            ra: m.flags & 0x0080 != 0,
            aa: m.flags & 0x0400 != 0,
            first_ttl: answers.first().map(|r| r.ttl),
            a_records: answers.iter().filter(|r| r.rtype == TYPE_A).count(),
            latency_us,
        });
    }
}

fn show(r: &std::io::Result<Resp>) -> String {
    match r {
        Ok(r) => format!(
            "rcode={} an={} ns={} A={} ttl={:?} ra={} aa={} lat={:.1}ms",
            r.rcode,
            r.ancount,
            r.nscount,
            r.a_records,
            r.first_ttl,
            r.ra,
            r.aa,
            r.latency_us as f64 / 1000.0
        ),
        Err(e) => format!("ERR {e}"),
    }
}

fn json_resp(r: &std::io::Result<Resp>) -> serde_json::Value {
    match r {
        Ok(r) => serde_json::json!({"rcode": r.rcode, "ancount": r.ancount, "a": r.a_records, "ttl": r.first_ttl, "ra": r.ra, "aa": r.aa, "lat_us": r.latency_us}),
        Err(e) => serde_json::json!({"error": e.to_string()}),
    }
}

/// Lower-cased names currently in this laptop's own DNS client cache (to exclude self-caused lookups).
fn laptop_cache() -> String {
    std::process::Command::new("ipconfig")
        .arg("/displaydns")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_ascii_lowercase())
        .unwrap_or_default()
}

/// Diagnostics: is the RD=0 answer coming from the router's own cache or from a forwarded upstream resolver?
fn extra() {
    let to = Duration::from_millis(2500);
    let gw: Vec<f64> = (0..10)
        .filter_map(|_| {
            std::thread::sleep(Duration::from_millis(100));
            nc_observe::discovery::icmp::echo(ROUTER, 64, 1000).1.map(|u| u as f64 / 1000.0)
        })
        .collect();
    println!("gateway ICMP RTTs ms: {gw:.1?}");
    match nc_observe::upstream::dns::query_txt(ROUTER, nc_observe::upstream::dns::GOOGLE_MYADDR, to) {
        Ok(t) => println!("resolver egress seen by Google via router: {:?}", nc_observe::upstream::dns::google_egress(&t)),
        Err(e) => println!("whoami via router failed: {e}"),
    }
    // (a) TTL consistency of popular names, RD=0, 10x 600 ms apart.
    for name in ["www.google.com", "www.youtube.com", "www.facebook.com", "i.instagram.com"] {
        let mut s = vec![];
        for _ in 0..10 {
            let r = query(ROUTER, name, false, to);
            s.push(match r {
                Ok(r) => format!("{:?}/{:.1}ms", r.first_ttl, r.latency_us as f64 / 1000.0),
                Err(_) => "timeout".into(),
            });
            std::thread::sleep(Duration::from_millis(600));
        }
        println!("(a) popular-name RD=0 ttl/latency sequence: {}", s.join(" "));
    }
    // (b) fresh names: RD=0 before, RD=1, then RD=0 x6 at 400 ms; also RD=1 again (router cache => fast).
    let nonce = (now_ms() % 1_000_000_000) as u64;
    for i in 0..4 {
        let name = format!("x1b{i}n{nonce}.1-1-1-1.sslip.io");
        let before = query(ROUTER, &name, false, to);
        let rec = query(ROUTER, &name, true, to);
        let mut s = vec![];
        for _ in 0..6 {
            std::thread::sleep(Duration::from_millis(400));
            s.push(show(&query(ROUTER, &name, false, to)));
        }
        let rec2 = query(ROUTER, &name, true, to);
        println!("(b{i}) before [{}]\n      RD=1 [{}]\n      RD=0 x6: {}\n      RD=1 again [{}]", show(&before), show(&rec), s.join(" | "), show(&rec2));
    }
    // (c) RD=1 latency for popular names (router-local cache hit would be ~ gateway RTT).
    for name in ["www.google.com", "www.youtube.com", "www.facebook.com"] {
        let s: Vec<String> = (0..3)
            .map(|_| {
                std::thread::sleep(Duration::from_millis(300));
                show(&query(ROUTER, name, true, to))
            })
            .collect();
        println!("(c) RD=1 popular: {}", s.join(" | "));
    }
}

/// Alternative one-shot technique: RD=1 query to the router; a router-cache hit answers in ~gateway RTT,
/// a miss is forwarded upstream (slower). The probe itself then caches the name, so it is single-use per TTL.
/// Second pass (now surely cached) gives the "hit" latency distribution for comparison.
fn rd1_timing() {
    let to = Duration::from_millis(2500);
    let mut first = vec![];
    for (cat, name) in PROBES {
        let r = query(ROUTER, name, true, to);
        let gw = nc_observe::discovery::icmp::echo(ROUTER, 64, 1000).1.map(|u| u as f64 / 1000.0);
        first.push((*cat, *name, r.ok().map(|x| x.latency_us as f64 / 1000.0), gw));
        std::thread::sleep(Duration::from_millis(250));
    }
    std::thread::sleep(Duration::from_secs(2));
    let second: Vec<Option<f64>> = PROBES
        .iter()
        .map(|(_, n)| {
            std::thread::sleep(Duration::from_millis(250));
            query(ROUTER, n, true, to).ok().map(|x| x.latency_us as f64 / 1000.0)
        })
        .collect();
    let mut by_cat: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (i, (cat, _name, l1, gw)) in first.iter().enumerate() {
        let fast = matches!(l1, Some(x) if *x < 3.5);
        let e = by_cat.entry(cat).or_default();
        e.1 += 1;
        if fast {
            e.0 += 1;
        }
        println!("{cat:22} first {:>7} ms  second {:>7} ms  gw-icmp {:>6} ms  => {}", fmt(*l1), fmt(second[i]), fmt(*gw), if fast { "router-cached" } else { "miss/slow" });
    }
    println!("router-cached (first RD=1 < 3.5 ms) by category: {by_cat:?}");
    let mut s: Vec<f64> = second.iter().flatten().copied().collect();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mut f: Vec<f64> = first.iter().filter_map(|x| x.2).collect();
    f.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("first-pass latency sorted: {f:.1?}");
    println!("second-pass (all cached) latency sorted: {s:.1?}");
}

fn fmt(x: Option<f64>) -> String {
    x.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("extra") {
        return extra();
    }
    if args.get(1).map(String::as_str) == Some("rd1") {
        return rd1_timing();
    }
    if args.get(1).map(String::as_str) == Some("q") {
        // Ad-hoc RD=0 probe of the listed names (population check: is the RD=0 cache shared beyond this home?).
        for name in &args[2..] {
            println!("{name:32} {}", show(&query(ROUTER, name, false, Duration::from_millis(2500))));
            std::thread::sleep(Duration::from_millis(300));
        }
        return;
    }
    let out_dir = args.get(1).cloned().unwrap_or_else(|| ".".into());
    let rounds: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(8);
    let path = format!("{out_dir}/x1_raw.jsonl");
    let mut log = std::fs::File::create(&path).expect("create log");
    let mut emit = |v: serde_json::Value| {
        writeln!(log, "{v}").unwrap();
        log.flush().unwrap();
    };
    let to = Duration::from_millis(2500);
    println!("X1 start {} log={path}", now_ms());

    // ---------- Validation ----------
    let nonce = (now_ms() % 1_000_000_000) as u64;
    let fresh = |tag: &str| format!("x1{tag}{nonce}.1-1-1-1.sslip.io");
    // V1: never-queried name with RD=0 (must NOT answer), and again 3 s later (did the router recurse in the background?).
    let never = fresh("never");
    let v1a = query(ROUTER, &never, false, to);
    std::thread::sleep(Duration::from_secs(3));
    let v1b = query(ROUTER, &never, false, to);
    println!("V1 never-queried RD=0: first [{}] / +3s [{}]", show(&v1a), show(&v1b));
    emit(serde_json::json!({"phase":"v1_never","t":now_ms(),"first":json_resp(&v1a),"after3s":json_resp(&v1b)}));

    // V2: fresh name resolved recursively, then RD=0 at +0, +20, +40 s.
    let fname = fresh("pos");
    let pre = query(ROUTER, &fname, false, to);
    let rec = query(ROUTER, &fname, true, to);
    let g = query(GOOGLE, &fname, true, to);
    println!("V2 fresh name: RD=0 before [{}]", show(&pre));
    println!("V2 RD=1 via router [{}] ; via 8.8.8.8 [{}]", show(&rec), show(&g));
    let mut v2 = vec![];
    for i in 0..3 {
        if i > 0 {
            std::thread::sleep(Duration::from_secs(20));
        }
        let r = query(ROUTER, &fname, false, to);
        println!("V2 RD=0 +{}s [{}]", i * 20, show(&r));
        v2.push(json_resp(&r));
    }
    emit(serde_json::json!({"phase":"v2_fresh","t":now_ms(),"pre":json_resp(&pre),"rec":json_resp(&rec),"google":json_resp(&g),"rd0":v2}));

    // V3: a real, less popular domain, RD=0 before and after a recursive lookup.
    let real = "lwn.net";
    let a = query(ROUTER, real, false, to);
    let b = query(ROUTER, real, true, to);
    let c = query(ROUTER, real, false, to);
    println!("V3 {real}: RD=0 before [{}] / RD=1 [{}] / RD=0 after [{}]", show(&a), show(&b), show(&c));
    emit(serde_json::json!({"phase":"v3_real","t":now_ms(),"before":json_resp(&a),"rec":json_resp(&b),"after":json_resp(&c)}));

    // ---------- Reference TTLs (public resolvers, recursive; max over 3 asks) ----------
    let mut ref_ttl: HashMap<&str, u32> = HashMap::new();
    for (_, name) in PROBES {
        let mut best = 0;
        for srv in [GOOGLE, GOOGLE, CLOUDFLARE] {
            if let Ok(r) = query(srv, name, true, to)
                && let Some(t) = r.first_ttl
            {
                best = best.max(t);
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        ref_ttl.insert(name, best);
    }
    emit(serde_json::json!({"phase":"ref_ttl","t":now_ms(),"ttl":ref_ttl}));
    println!("reference TTLs collected");

    // ---------- Timeline rounds (RD=0, A, ~39 queries per 60 s, all to the router) ----------
    // state: name -> (cached?, expected ttl at time t, t)
    let mut prev: HashMap<&str, (bool, Option<u32>, Instant)> = HashMap::new();
    let mut events: Vec<(usize, &str, &str, String)> = vec![];
    for round in 0..rounds {
        let start = Instant::now();
        let round_ms = now_ms();
        let mut per_cat: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        let mut lat_hit = vec![];
        let mut lat_miss = vec![];
        let mut rows = vec![];
        for (cat, name) in PROBES {
            let r = query(ROUTER, name, false, to);
            let t = Instant::now();
            let cached = matches!(&r, Ok(x) if x.ancount > 0);
            let ttl = r.as_ref().ok().and_then(|x| x.first_ttl);
            if let Ok(x) = &r {
                if cached { lat_hit.push(x.latency_us) } else { lat_miss.push(x.latency_us) }
            }
            let e = per_cat.entry(cat).or_default();
            e.1 += 1;
            if cached {
                e.0 += 1;
            }
            let reft = *ref_ttl.get(name).unwrap_or(&0);
            let since = ttl.map(|x| reft as i64 - x as i64);
            // Change detection vs previous round.
            if let Some((pc, pttl, pt)) = prev.get(name) {
                let dt = t.duration_since(*pt).as_secs() as i64;
                if cached && !pc {
                    events.push((round, cat, name, format!("newly cached, ttl={ttl:?} ref={reft} => looked up ~{since:?}s ago")));
                } else if cached && *pc
                    && let (Some(now), Some(before)) = (ttl, pttl)
                    && (now as i64) > (*before as i64 - dt) + 5
                {
                    events.push((round, cat, name, format!("TTL refreshed {before}->{now} over {dt}s (re-fetched after expiry)")));
                } else if !cached && *pc {
                    events.push((round, cat, name, "expired".to_string()));
                }
            }
            prev.insert(name, (cached, ttl, t));
            rows.push(serde_json::json!({"cat":cat,"name":name,"r":json_resp(&r),"ref_ttl":reft,"since_s":since}));
            std::thread::sleep(Duration::from_millis(200));
        }
        let lc = laptop_cache();
        let laptop_has: Vec<&str> = PROBES.iter().map(|p| p.1).filter(|n| lc.contains(n)).collect();
        emit(serde_json::json!({"phase":"round","round":round,"t":round_ms,"rows":rows,"laptop_cache_has":laptop_has}));
        let med = |v: &mut Vec<u64>| {
            v.sort();
            v.get(v.len() / 2).map(|x| *x as f64 / 1000.0)
        };
        println!(
            "round {round} t={round_ms} cached by cat {:?} | lat hit med {:?}ms miss med {:?}ms | laptop cache has {}",
            per_cat,
            med(&mut lat_hit),
            med(&mut lat_miss),
            laptop_has.len()
        );
        if round + 1 < rounds {
            let left = Duration::from_secs(60).saturating_sub(start.elapsed());
            std::thread::sleep(left);
        }
    }
    for (round, cat, name, what) in &events {
        emit(serde_json::json!({"phase":"event","round":round,"cat":cat,"name":name,"what":what}));
    }
    println!("events: {}", events.len());
    for (round, cat, _name, what) in &events {
        println!("  round {round} [{cat}] {what}");
    }
    println!("X1 end {}", now_ms());
}
