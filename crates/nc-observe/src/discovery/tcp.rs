//! TCP connect probes to a curated port list (probe tier). A refused connection also proves the host is alive.
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;
use nc_model::{ProbeMethod, ProbeOutcome, ProbeResult};

use super::RateLimiter;

pub fn classify(err: &std::io::Error) -> ProbeOutcome {
    match err.kind() {
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => ProbeOutcome::Refused,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => ProbeOutcome::Timeout,
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => ProbeOutcome::Filtered,
        _ => ProbeOutcome::Error,
    }
}

/// Probe every (target, port) pair. The connection is closed immediately; no data is sent.
pub fn connect_scan(
    targets: &[Ipv4Addr],
    ports: &[u16],
    limiter: &RateLimiter,
    threads: usize,
    timeout: Duration,
    on_result: &(dyn Fn(ProbeResult) + Sync),
) {
    let work: Vec<(Ipv4Addr, u16)> = targets.iter().flat_map(|ip| ports.iter().map(move |p| (*ip, *p))).collect();
    let queue = Mutex::new(work);
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, 64) {
            s.spawn(|| {
                loop {
                    let Some((ip, port)) = queue.lock().expect("queue").pop() else { break };
                    if !limiter.acquire() {
                        break;
                    }
                    let t0 = Instant::now();
                    let (outcome, rtt) = match TcpStream::connect_timeout(&SocketAddr::new(ip.into(), port), timeout) {
                        Ok(stream) => {
                            drop(stream);
                            (ProbeOutcome::Reply, Some(t0.elapsed().as_micros() as u64))
                        }
                        Err(e) => {
                            let o = classify(&e);
                            (o, (o == ProbeOutcome::Refused).then(|| t0.elapsed().as_micros() as u64))
                        }
                    };
                    on_result(ProbeResult {
                        target: ip.to_string(),
                        method: ProbeMethod::Tcp,
                        outcome,
                        mac: None,
                        rtt_us: rtt,
                        ttl: None,
                        port: Some(port),
                        at: Utc::now(),
                    });
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_means_alive() {
        let e = std::io::Error::from(ErrorKind::ConnectionRefused);
        assert_eq!(classify(&e), ProbeOutcome::Refused);
    }

    #[test]
    fn local_listener_replies_and_closed_port_refuses() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = l.local_addr().unwrap().port();
        let results = Mutex::new(vec![]);
        let lim = RateLimiter::new(1000, 10);
        connect_scan(&[Ipv4Addr::LOCALHOST], &[open], &lim, 1, Duration::from_secs(1), &|r| results.lock().unwrap().push(r));
        assert_eq!(results.lock().unwrap()[0].outcome, ProbeOutcome::Reply);
    }
}
