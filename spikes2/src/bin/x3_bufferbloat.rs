//! X3 spike: is upstream queueing delay (RTT(first ISP hop) - RTT(gateway)) a sensor for household traffic?
//!
//! Usage:
//!   x3_bufferbloat run <out_dir> [duration_s=600] [event_at_s=180] [event_len_s=25]
//!   x3_bufferbloat analyze <out_dir>
//! `run` pings both targets at 4 Hz (one thread per probe, aligned ticks), launches a known curl download at
//! `event_at_s`, writes x3_samples.csv + x3_event.json, then analyzes.
use std::net::Ipv4Addr;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nc_model::ProbeOutcome;
use nc_observe::discovery::icmp::echo;

const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const ISP: Ipv4Addr = Ipv4Addr::new(10, 174, 0, 1);
const TICK_MS: u64 = 250;
const URL: &str = "https://speed.cloudflare.com/__down?bytes=50000000";

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn run(dir: &str, dur_s: u64, ev_at: u64, ev_len: u64) {
    // Pre-check: does the ISP hop answer echo directly?
    let ok = (0..5).filter(|_| echo(ISP, 64, 1000).0 == ProbeOutcome::Reply).count();
    println!("ISP hop {ISP} direct echo replies: {ok}/5");
    assert!(ok > 0, "ISP hop does not answer echo; TTL-limited fallback needed");

    let t0 = Instant::now();
    let t0_ms = now_ms();
    let (tx, rx) = mpsc::channel::<(u64, u8, Option<u64>)>();
    let ticks = dur_s * 1000 / TICK_MS;
    let evt = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(ev_at));
        // speed.cloudflare.com refuses > ~50 MB per request: repeat 50 MB downloads until ev_len elapses.
        let s = now_ms();
        let mut code = None;
        let mut total = 0u64;
        let mut reqs = 0;
        loop {
            let left_ms = (s + ev_len * 1000).saturating_sub(now_ms());
            if left_ms < 500 {
                break;
            }
            let out = std::process::Command::new("curl.exe")
                .args(["-s", "-o", "NUL", "--max-time", &format!("{:.1}", left_ms as f64 / 1000.0), "-w", "%{size_download}", URL])
                .output();
            reqs += 1;
            match out {
                Ok(o) => {
                    code = o.status.code();
                    total += String::from_utf8_lossy(&o.stdout).trim().parse::<f64>().unwrap_or(0.0) as u64;
                }
                Err(_) => break,
            }
        }
        let e = now_ms();
        let w = format!("{reqs} requests, {total} bytes, {:.1} Mbit/s", total as f64 * 8.0 / ((e - s) as f64 / 1000.0) / 1e6);
        println!("event: curl {s}..{e} exit={code:?} size/speed={w}");
        (s, e, code, w)
    });
    for k in 0..ticks {
        let due = t0 + Duration::from_millis(k * TICK_MS);
        if let Some(d) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(d);
        }
        for (i, dst) in [(0u8, GW), (1u8, ISP)] {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let (o, rtt, _) = echo(dst, 64, 2000);
                let _ = tx.send((k, i, if o == ProbeOutcome::Reply { rtt } else { None }));
            });
        }
        if k % 240 == 0 {
            println!("tick {k}/{ticks} t={}", now_ms());
        }
    }
    std::thread::sleep(Duration::from_millis(2500));
    drop(tx);
    let mut gw = vec![None; ticks as usize];
    let mut isp = vec![None; ticks as usize];
    for (k, i, r) in rx {
        if i == 0 { gw[k as usize] = r } else { isp[k as usize] = r }
    }
    let mut csv = String::from("tick,unix_ms,gw_us,isp_us\n");
    let f = |x: Option<u64>| x.map(|v| v.to_string()).unwrap_or_default();
    for k in 0..ticks as usize {
        csv.push_str(&format!("{k},{},{},{}\n", t0_ms + k as u64 * TICK_MS, f(gw[k]), f(isp[k])));
    }
    std::fs::write(format!("{dir}/x3_samples.csv"), csv).unwrap();
    let (s, e, code, w) = evt.join().unwrap();
    let j = serde_json::json!({"t0_ms": t0_ms, "event_start_ms": s, "event_end_ms": e, "curl_exit": code, "curl_w": w});
    std::fs::write(format!("{dir}/x3_event.json"), j.to_string()).unwrap();
}

fn median(v: &[f64]) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    s[s.len() / 2]
}

fn pct(v: &[f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    s[((s.len() - 1) as f64 * p).round() as usize]
}

fn analyze(dir: &str) {
    let csv = std::fs::read_to_string(format!("{dir}/x3_samples.csv")).unwrap();
    let ev: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/x3_event.json")).unwrap()).unwrap();
    let t0 = ev["t0_ms"].as_u64().unwrap();
    let es = (ev["event_start_ms"].as_u64().unwrap() - t0) as f64 / 1000.0;
    let ee = (ev["event_end_ms"].as_u64().unwrap() - t0) as f64 / 1000.0;
    println!("event window: {es:.1}s .. {ee:.1}s (curl {})", ev["curl_w"]);
    let mut rows: Vec<(f64, Option<f64>, Option<f64>)> = vec![];
    for l in csv.lines().skip(1) {
        let c: Vec<&str> = l.split(',').collect();
        let t = (c[1].parse::<u64>().unwrap() - t0) as f64 / 1000.0;
        let p = |s: &str| s.parse::<f64>().ok().map(|x| x / 1000.0);
        rows.push((t, p(c[2]), p(c[3])));
    }
    let n = rows.len();
    let loss_gw = rows.iter().filter(|r| r.1.is_none()).count();
    let loss_isp = rows.iter().filter(|r| r.2.is_none()).count();
    let in_ev = |t: f64| t >= es && t <= ee;
    let loss_isp_ev = rows.iter().filter(|r| in_ev(r.0) && r.2.is_none()).count();
    let n_ev = rows.iter().filter(|r| in_ev(r.0)).count();
    println!("samples {n}; loss gw {loss_gw}, isp {loss_isp} (isp loss during event {loss_isp_ev}/{n_ev})");

    // Per-tick difference, and raw per-target stats.
    let gw_all: Vec<f64> = rows.iter().filter_map(|r| r.1).collect();
    let isp_all: Vec<f64> = rows.iter().filter_map(|r| r.2).collect();
    println!(
        "raw RTT gw: med {:.2} p95 {:.2} max {:.1} ms | isp: med {:.2} p95 {:.2} max {:.1} ms",
        median(&gw_all),
        pct(&gw_all, 0.95),
        pct(&gw_all, 1.0),
        median(&isp_all),
        pct(&isp_all, 0.95),
        pct(&isp_all, 1.0)
    );
    let diff: Vec<(f64, f64)> = rows.iter().filter_map(|r| Some((r.0, r.2? - r.1?))).collect();

    // 1-second signals: rolling minimum of the 4 diffs in each second, and of raw isp/gw.
    let secs = (rows.last().unwrap().0 as usize) + 1;
    let mut q: Vec<Option<f64>> = vec![None; secs];
    let mut qisp: Vec<Option<f64>> = vec![None; secs];
    let mut qgw: Vec<Option<f64>> = vec![None; secs];
    for (t, d) in &diff {
        let s = *t as usize;
        q[s] = Some(q[s].map_or(*d, |x: f64| x.min(*d)));
    }
    for r in &rows {
        let s = r.0 as usize;
        if let Some(v) = r.2 {
            qisp[s] = Some(qisp[s].map_or(v, |x: f64| x.min(v)));
        }
        if let Some(v) = r.1 {
            qgw[s] = Some(qgw[s].map_or(v, |x: f64| x.min(v)));
        }
        // a second where every isp probe was lost counts as a large delay
    }
    let base: Vec<f64> = (10..secs).filter(|s| (*s as f64) < es - 1.0).filter_map(|s| q[s]).collect();
    let during: Vec<f64> = (0..secs).filter(|s| *s as f64 >= es + 1.0 && (*s as f64) < ee).filter_map(|s| q[s]).collect();
    let after: Vec<f64> = (0..secs).filter(|s| *s as f64 >= ee + 5.0 && (*s as f64) < ee + 65.0).filter_map(|s| q[s]).collect();
    let rest: Vec<f64> = (10..secs).filter(|s| (*s as f64) < es - 1.0 || (*s as f64) > ee + 10.0).filter_map(|s| q[s]).collect();
    println!(
        "queue signal (1s rolling-min of isp-gw), ms: baseline(pre) med {:.2} p95 {:.2} | during med {:.2} p95 {:.2} max {:.2} | after(+5..+65s) med {:.2} p95 {:.2} | all non-event med {:.2} p95 {:.2} p99 {:.2} max {:.2}",
        median(&base),
        pct(&base, 0.95),
        median(&during),
        pct(&during, 0.95),
        pct(&during, 1.0),
        median(&after),
        pct(&after, 0.95),
        median(&rest),
        pct(&rest, 0.95),
        pct(&rest, 0.99),
        pct(&rest, 1.0)
    );
    let isp_b: Vec<f64> = (10..secs).filter(|s| (*s as f64) < es - 1.0).filter_map(|s| qisp[s]).collect();
    let isp_d: Vec<f64> = (0..secs).filter(|s| *s as f64 >= es + 1.0 && (*s as f64) < ee).filter_map(|s| qisp[s]).collect();
    let gw_b: Vec<f64> = (10..secs).filter(|s| (*s as f64) < es - 1.0).filter_map(|s| qgw[s]).collect();
    let gw_d: Vec<f64> = (0..secs).filter(|s| *s as f64 >= es + 1.0 && (*s as f64) < ee).filter_map(|s| qgw[s]).collect();
    println!(
        "1s-min isp RTT: base med {:.2} during med {:.2} | 1s-min gw RTT: base med {:.2} during med {:.2}",
        median(&isp_b),
        median(&isp_d),
        median(&gw_b),
        median(&gw_d)
    );

    // Detector: alarm when q[s] > trailing-60s median + k*MAD for >= 2 consecutive seconds.
    for (k, floor) in [(3.0, 0.0), (3.0, 1.0), (5.0, 1.0), (3.0, 2.0), (3.0, 3.0)] {
        let mut alarm = vec![false; secs];
        for s in 30..secs {
            let Some(v) = q[s] else {
                // all isp probes lost in this second (with gw alive) = treat as alarm candidate
                alarm[s] = qisp[s].is_none() && qgw[s].is_some();
                continue;
            };
            let win: Vec<f64> = (s.saturating_sub(60)..s).filter_map(|i| q[i]).collect();
            let m = median(&win);
            let dev: Vec<f64> = win.iter().map(|x| (x - m).abs()).collect();
            let mad = median(&dev);
            alarm[s] = v > m + (k * mad).max(floor);
        }
        let mut eps: Vec<(usize, usize)> = vec![];
        let mut s = 0;
        while s < secs {
            if alarm[s] {
                let st = s;
                while s < secs && alarm[s] {
                    s += 1;
                }
                if s - st >= 2 {
                    eps.push((st, s - 1));
                }
            } else {
                s += 1;
            }
        }
        let hit = |e: &(usize, usize)| (e.1 as f64) >= es - 2.0 && (e.0 as f64) <= ee + 10.0;
        let det: Vec<_> = eps.iter().filter(|e| hit(e)).collect();
        let fa: Vec<_> = eps.iter().filter(|e| !hit(e)).collect();
        let ev_cov = (es as usize..=ee as usize).filter(|s| *s < secs && alarm[*s]).count();
        println!(
            "detector k={k} floor={floor}ms: episodes {} | event detected: {} (alarm secs in event {ev_cov}/{}) | false alarm episodes {}: {:?}",
            eps.len(),
            !det.is_empty(),
            (ee - es).round(),
            fa.len(),
            fa.iter().map(|e| format!("{}-{}s(+{}ms)", e.0, e.1, t0 + e.0 as u64 * 1000)).collect::<Vec<_>>()
        );
    }
    // Compact timeline: 10-s medians of the queue signal.
    let mut line = String::new();
    for c in 0..secs.div_ceil(10) {
        let v: Vec<f64> = (c * 10..(c * 10 + 10).min(secs)).filter_map(|s| q[s]).collect();
        line.push_str(&format!("{}s:{:.1} ", c * 10, median(&v)));
    }
    println!("10s medians (ms): {line}");
    let mut line = String::new();
    for c in 0..secs.div_ceil(10) {
        let v: Vec<f64> = (c * 10..(c * 10 + 10).min(secs)).filter_map(|s| q[s]).collect();
        line.push_str(&format!("{}s:{:.1} ", c * 10, pct(&v, 1.0)));
    }
    println!("10s max of 1s-min (ms): {line}");
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = a.get(2).cloned().unwrap_or_else(|| ".".into());
    match a.get(1).map(String::as_str) {
        Some("run") => {
            let g = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
            run(&dir, g(3, 600), g(4, 180), g(5, 25));
            analyze(&dir);
        }
        Some("analyze") => analyze(&dir),
        _ => eprintln!("usage: x3_bufferbloat run|analyze <dir> [dur] [event_at] [event_len]"),
    }
}
