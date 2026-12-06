//! S4: ARP-population sweep of the connected IPv4 subnet with SendARP (unprivileged).
//! ACTIVE: only run on networks you own / are authorized for. Rate-limited.
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nc_spikes::*;
use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;

const MAX_HOSTS: usize = 1024; // refuse anything larger than a /22 in this spike
const THREADS: usize = 16;
const MAX_STARTS_PER_SEC: u32 = 50;

fn main() {
    banner("S4 ARP-population sweep (SendARP)");
    let Some(ctx) = egress_context() else {
        verdict("egress", false, "no interface");
        return;
    };
    let hosts = ctx.subnet_hosts();
    println!("Subnet {:?}/{} → {} candidate hosts", ctx.ipv4, ctx.prefix_len, hosts.len());
    if hosts.is_empty() || hosts.len() > MAX_HOSTS {
        verdict("scope", false, "subnet empty or larger than /22 — refusing in spike");
        return;
    }
    let src = ctx.ipv4.unwrap();
    let queue = Arc::new(Mutex::new(hosts.clone()));
    let found: Arc<Mutex<BTreeMap<Ipv4Addr, ([u8; 6], u128)>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let pacer = Arc::new(Mutex::new(Instant::now()));
    let interval = Duration::from_secs_f64(1.0 / MAX_STARTS_PER_SEC as f64);
    let t0 = Instant::now();

    let mut handles = vec![];
    for _ in 0..THREADS {
        let q = queue.clone();
        let f = found.clone();
        let p = pacer.clone();
        handles.push(std::thread::spawn(move || loop {
            let Some(ip) = q.lock().unwrap().pop() else { break };
            // global pacing: at most MAX_STARTS_PER_SEC request starts
            {
                let mut next = p.lock().unwrap();
                let now = Instant::now();
                if *next > now {
                    std::thread::sleep(*next - now);
                }
                *next = Instant::now().max(*next) + interval;
            }
            let mut mac = [0u8; 8];
            let mut len = 8u32;
            let ts = Instant::now();
            let rc = unsafe {
                SendARP(u32::from_ne_bytes(ip.octets()), u32::from_ne_bytes(src.octets()), mac.as_mut_ptr() as _, &mut len)
            };
            if rc == 0 && len >= 6 {
                let mut m = [0u8; 6];
                m.copy_from_slice(&mac[..6]);
                f.lock().unwrap().insert(ip, (m, ts.elapsed().as_micros()));
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let found = found.lock().unwrap();
    let elapsed = t0.elapsed();
    let mut macs: BTreeMap<[u8; 6], usize> = BTreeMap::new();
    for (ip, (m, us)) in found.iter() {
        *macs.entry(*m).or_default() += 1;
        println!("  {ip:<15} {} randomized={} resolve={}us", mac_str(m), mac_is_local(m), us);
    }
    let shared: Vec<_> = macs.iter().filter(|(_, c)| **c > 3).collect();
    verdict(
        "ARP sweep unprivileged",
        !found.is_empty(),
        &format!("{} hosts answered of {} in {:.1}s; randomized MACs: {}", found.len(), hosts.len(), elapsed.as_secs_f64(), found.values().filter(|(m, _)| mac_is_local(m)).count()),
    );
    if !shared.is_empty() {
        println!("NOTE: MAC answering for >3 IPs (proxy-ARP artifact?): {:?}", shared.iter().map(|(m, c)| (mac_str(*m), **c)).collect::<Vec<_>>());
    }
}
