//! X2 spike: can NAT external-port allocation act as an odometer of the household's outbound flows?
//!
//! Phase 1: 30 fresh UDP sockets ~200 ms apart -> one STUN Binding each (Google, then Cloudflare).
//! Phase 2 (unless the allocation is random/preserving, or `--burst-only`): every 15 s for ~10 min,
//! one fresh-socket STUN binding, while a 1 Hz sampler counts this laptop's new outbound flows.
//! At ~4 min, 50 TCP connects to 1.1.1.1:443 as a known event.
//! Public IPs are printed redacted to the first two octets.
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nc_observe::upstream::stun;

const GOOGLE: &str = "stun.l.google.com:19302";
const CLOUDFLARE: &str = "stun.cloudflare.com:3478";

fn redact(ip: &Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.x.x", o[0], o[1])
}

/// One binding on a fresh socket; returns (local port, mapped).
fn fresh_binding(server: &str) -> Option<(u16, SocketAddrV4)> {
    // Re-implemented on top of the public helpers so the local port is known.
    let dest = server.to_socket_addrs().ok()?.find_map(|a| match a {
        std::net::SocketAddr::V4(v) => Some(v),
        _ => None,
    })?;
    let sock = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    let local = sock.local_addr().ok()?.port();
    sock.connect(dest).ok()?;
    let txid = stun::new_txid();
    let req = stun::build_binding_request(&txid);
    let mut buf = [0u8; 1500];
    for _attempt in 0..2 {
        sock.send(&req).ok()?;
        sock.set_read_timeout(Some(Duration::from_millis(1000))).ok()?;
        let until = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < until {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    if let Some(m) = stun::parse_binding_response(&buf[..n], &txid) {
                        return Some((local, m));
                    }
                }
                Err(_) => break,
            }
        }
    }
    None
}

#[derive(Clone)]
struct Sample {
    local: u16,
    mapped: SocketAddrV4,
}

fn burst(server: &str, n: usize) -> Vec<Sample> {
    let mut out = vec![];
    for i in 0..n {
        match fresh_binding(server) {
            Some((local, mapped)) => {
                println!("burst {server} #{i:02} local={local} mapped={}:{}", redact(mapped.ip()), mapped.port());
                out.push(Sample { local, mapped });
            }
            None => println!("burst {server} #{i:02} no answer"),
        }
        thread::sleep(Duration::from_millis(200));
    }
    out
}

fn median(v: &mut [i64]) -> i64 {
    if v.is_empty() {
        return 0;
    }
    v.sort();
    v[v.len() / 2]
}

/// Returns classification label.
fn analyse(name: &str, s: &[Sample]) -> &'static str {
    if s.is_empty() {
        println!("[{name}] no samples");
        return "none";
    }
    let preserved = s.iter().filter(|x| x.local == x.mapped.port()).count();
    let ips: HashSet<Ipv4Addr> = s.iter().map(|x| *x.mapped.ip()).collect();
    let ports: Vec<i64> = s.iter().map(|x| x.mapped.port() as i64).collect();
    let deltas: Vec<i64> = ports.windows(2).map(|w| w[1] - w[0]).collect();
    let locals: Vec<i64> = s.iter().map(|x| x.local as i64).collect();
    let ldeltas: Vec<i64> = locals.windows(2).map(|w| w[1] - w[0]).collect();
    let (pmin, pmax) = (ports.iter().min().unwrap(), ports.iter().max().unwrap());
    let small = deltas.iter().filter(|d| (1..=16).contains(*d)).count();
    let plus1 = deltas.iter().filter(|d| **d == 1).count();
    let neg = deltas.iter().filter(|d| **d < 0).count();
    let mut abs: Vec<i64> = deltas.iter().map(|d| d.abs()).collect();
    println!("[{name}] n={} preserved={} distinct_public_ips={} {:?}", s.len(), preserved, ips.len(), ips.iter().map(redact).collect::<Vec<_>>());
    println!("[{name}] mapped port range {pmin}..{pmax} (span {})", pmax - pmin);
    println!("[{name}] mapped deltas: {deltas:?}");
    println!("[{name}] local deltas:  {ldeltas:?}");
    println!(
        "[{name}] deltas: +1={plus1} small(1..16)={small} negative={neg} of {} ; median|d|={}",
        deltas.len(),
        median(&mut abs)
    );
    let n = deltas.len().max(1);
    if preserved * 10 >= s.len() * 8 {
        "port-preserving"
    } else if small * 10 >= n * 7 {
        "sequential"
    } else if (pmax - pmin) < 4096 {
        "block-based (random within a small range)"
    } else {
        "random"
    }
}

/// Key for a "flow" of this laptop: TCP (local,remote) with public remote; UDP local port.
fn own_flow_keys() -> HashSet<String> {
    let mut k = HashSet::new();
    for c in nc_observe::host::connections() {
        match c.proto {
            nc_model::Proto::Tcp => {
                if let Some(r) = &c.remote {
                    let ip: Option<Ipv4Addr> = r.rsplit_once(':').and_then(|(a, _)| a.parse().ok());
                    if let Some(ip) = ip
                        && !(ip.is_private() || ip.is_loopback() || ip.is_unspecified() || ip.is_link_local())
                    {
                        k.insert(format!("T {} {}", c.local, r));
                    }
                }
            }
            nc_model::Proto::Udp => {
                // Only sockets bound on a non-loopback address/wildcard can reach the internet.
                if !c.local.starts_with("127.") {
                    k.insert(format!("U {}", c.local));
                }
            }
        }
    }
    k
}

fn main() {
    let burst_only = std::env::args().any(|a| a == "--burst-only");
    let force = std::env::args().any(|a| a == "--force");
    let minutes: u64 = std::env::args()
        .skip_while(|a| a != "--minutes")
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);

    println!("=== Phase 1: allocation characterisation ===");
    let g = burst(GOOGLE, 30);
    let cg = analyse("google", &g);
    let c = burst(CLOUDFLARE, 30);
    let cc = analyse("cloudflare", &c);
    let mut all = g.clone();
    all.extend(c.iter().cloned());
    let ca = analyse("combined", &all);
    println!("classification: google={cg} cloudflare={cc} combined={ca}");

    if burst_only {
        return;
    }
    if !force && (ca == "random" || ca == "port-preserving" || ca == "none") {
        println!("Allocation is {ca}: odometer impossible; skipping long run (use --force to run anyway).");
        return;
    }

    println!("=== Phase 2: odometer run ({minutes} min) ===");
    // Sampler: counts new own flow keys every second; STUN sockets we create are tagged and excluded.
    let stop = Arc::new(AtomicBool::new(false));
    let new_flows = Arc::new(AtomicU64::new(0));
    let new_tcp = Arc::new(AtomicU64::new(0));
    let ours: Arc<Mutex<HashSet<u16>>> = Arc::new(Mutex::new(HashSet::new()));
    let sampler = {
        let (stop, new_flows, new_tcp, ours) = (stop.clone(), new_flows.clone(), new_tcp.clone(), ours.clone());
        thread::spawn(move || {
            let mut seen = own_flow_keys();
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(1));
                let now = own_flow_keys();
                let ours = ours.lock().unwrap().clone();
                for k in now.difference(&seen) {
                    if let Some(p) = k.strip_prefix("U ").and_then(|l| l.rsplit_once(':')).and_then(|(_, p)| p.parse::<u16>().ok())
                        && ours.contains(&p)
                    {
                        continue;
                    }
                    new_flows.fetch_add(1, Ordering::Relaxed);
                    if k.starts_with("T ") {
                        new_tcp.fetch_add(1, Ordering::Relaxed);
                    }
                }
                seen = now;
            }
        })
    };

    let start = Instant::now();
    let interval = Duration::from_secs(15);
    let total = Duration::from_secs(minutes * 60);
    let event_at = Duration::from_secs(4 * 60);
    let mut event_done = false;
    let mut prev: Option<(f64, SocketAddrV4)> = None;
    let mut k = 0u32;
    println!("t_s\tlocal\tmapped_port\tgap\town_new\town_tcp\tother_est\tnote");
    while start.elapsed() < total {
        let target = interval * k;
        if let Some(wait) = target.checked_sub(start.elapsed()) {
            thread::sleep(wait);
        }
        // Known event fires a few seconds after the sample nearest 4 min.
        let mut note = String::new();
        let t = start.elapsed().as_secs_f64();
        let res = fresh_binding(GOOGLE);
        if let Some((local, _)) = res {
            ours.lock().unwrap().insert(local);
        }
        let own = new_flows.swap(0, Ordering::Relaxed);
        let own_tcp = new_tcp.swap(0, Ordering::Relaxed);
        match res {
            Some((local, m)) => {
                let (gap, other) = match prev {
                    Some((_, pm)) => {
                        let gap = m.port() as i64 - pm.port() as i64;
                        // gap = 1 (this STUN socket) + own + others
                        (Some(gap), Some(gap - 1 - own as i64))
                    }
                    None => (None, None),
                };
                if prev.is_some_and(|(_, pm)| pm.ip() != m.ip()) {
                    note.push_str("public-ip-changed ");
                }
                println!(
                    "{t:.1}\t{local}\t{}\t{}\t{own}\t{own_tcp}\t{}\t{note}",
                    m.port(),
                    gap.map_or("-".into(), |g| g.to_string()),
                    other.map_or("-".into(), |g| g.to_string())
                );
                prev = Some((t, m));
            }
            None => println!("{t:.1}\t-\t-\t-\t{own}\t{own_tcp}\t-\tno-answer"),
        }
        if !event_done && start.elapsed() + Duration::from_secs(3) >= event_at {
            thread::sleep(Duration::from_secs(3));
            let ok = known_event();
            println!("# EVENT at t={:.1}s: 50 TCP connects to 1.1.1.1:443, {ok} succeeded", start.elapsed().as_secs_f64());
            event_done = true;
        }
        k += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let _ = sampler.join();
}

/// 50 outbound TCP connects to 1.1.1.1:443 within ~10 s; each held briefly then closed.
fn known_event() -> usize {
    let dest: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();
    let mut ok = 0;
    let mut held = vec![];
    for _ in 0..50 {
        if let Ok(s) = TcpStream::connect_timeout(&dest, Duration::from_secs(2)) {
            ok += 1;
            held.push(s);
        }
        thread::sleep(Duration::from_millis(100));
    }
    thread::sleep(Duration::from_secs(1));
    drop(held);
    ok
}
