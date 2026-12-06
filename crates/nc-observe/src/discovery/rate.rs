//! Global token-bucket rate limiter + cancellation flag shared by all probes of a job.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use std::sync::Mutex;

#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<Inner>,
}

struct Inner {
    interval: Duration,
    next: Mutex<Instant>,
    cancelled: AtomicBool,
    sent: AtomicU64,
    budget: u64,
}

impl RateLimiter {
    /// `pps` probes per second (clamped 1..=1000), `budget` = max probes for the job.
    pub fn new(pps: u32, budget: u64) -> Self {
        let pps = pps.clamp(1, 1000);
        Self {
            inner: Arc::new(Inner {
                interval: Duration::from_secs_f64(1.0 / pps as f64),
                next: Mutex::new(Instant::now()),
                cancelled: AtomicBool::new(false),
                sent: AtomicU64::new(0),
                budget,
            }),
        }
    }

    /// Block until the next probe may be sent. Returns false if cancelled or the budget is exhausted.
    pub fn acquire(&self) -> bool {
        if self.is_cancelled() {
            return false;
        }
        if self.inner.sent.fetch_add(1, Ordering::SeqCst) >= self.inner.budget {
            return false;
        }
        let wait = {
            let mut next = self.inner.next.lock().expect("limiter lock");
            let now = Instant::now();
            let slot = (*next).max(now);
            *next = slot + self.inner.interval;
            slot.saturating_duration_since(now)
        };
        // Sleep in small steps so cancellation takes effect quickly (kill switch < 1 s).
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if self.is_cancelled() {
                return false;
            }
            std::thread::sleep((deadline - Instant::now()).min(Duration::from_millis(50)));
        }
        !self.is_cancelled()
    }

    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Probes started so far (capped at the budget).
    pub fn sent(&self) -> u64 {
        self.inner.sent.load(Ordering::SeqCst).min(self.inner.budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_budget() {
        let r = RateLimiter::new(1000, 3);
        assert!(r.acquire() && r.acquire() && r.acquire());
        assert!(!r.acquire());
        assert_eq!(r.sent(), 3);
    }

    #[test]
    fn paces_requests() {
        let r = RateLimiter::new(100, 100);
        let t = Instant::now();
        for _ in 0..11 {
            assert!(r.acquire());
        }
        assert!(t.elapsed() >= Duration::from_millis(95));
    }

    #[test]
    fn zero_budget_refuses_everything() {
        let r = RateLimiter::new(1000, 0);
        assert!(!r.acquire());
        assert_eq!(r.sent(), 0);
    }

    #[test]
    fn cancelled_before_start_refuses() {
        let r = RateLimiter::new(1000, 100);
        r.cancel();
        assert!(!r.acquire());
        assert_eq!(r.sent(), 0);
    }

    #[test]
    fn rate_is_clamped() {
        // pps 0 is treated as 1/s (not unlimited); pps above 1000 is capped.
        let r = RateLimiter::new(0, 10);
        assert!(r.acquire());
        let t = Instant::now();
        r.cancel();
        assert!(!r.acquire());
        assert!(t.elapsed() < Duration::from_millis(100));
        let r = RateLimiter::new(u32::MAX, 3);
        let t = Instant::now();
        assert!(r.acquire() && r.acquire() && r.acquire());
        assert!(t.elapsed() >= Duration::from_millis(1), "1000 pps cap paces the 3rd probe");
    }

    #[test]
    fn clones_share_budget_and_cancel() {
        let a = RateLimiter::new(1000, 2);
        let b = a.clone();
        assert!(a.acquire() && b.acquire());
        assert!(!a.acquire() && !b.acquire());
        let c = RateLimiter::new(1000, 10);
        let d = c.clone();
        c.cancel();
        assert!(d.is_cancelled() && !d.acquire());
    }

    #[test]
    fn cancel_stops_immediately() {
        let r = RateLimiter::new(1, 100);
        assert!(r.acquire());
        r.cancel();
        let t = Instant::now();
        assert!(!r.acquire());
        assert!(t.elapsed() < Duration::from_millis(100));
    }
}
