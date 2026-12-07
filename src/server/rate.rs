//! Bounded per-IP token-bucket rate limiter (PLAN.md §5).
//!
//! Disabled when `rate_limit_per_ip_per_minute = 0` (the default). Otherwise a
//! per-IP bucket starts full at `rate_limit_burst` tokens and refills at
//! `rate_limit_per_ip_per_minute` tokens/minute. A request consumes one token;
//! an empty bucket means "slow down" (44). State has a hard entry cap with
//! oldest-entry eviction, never an unbounded IP map (PLAN.md §5).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// A per-IP token bucket and its bookkeeping.
struct Bucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

#[derive(Default)]
struct State {
    buckets: HashMap<IpAddr, Bucket>,
}

/// A bounded per-IP token-bucket rate limiter.
pub struct RateLimiter {
    /// Refill rate in tokens per minute; `0` disables the limiter.
    per_minute: u64,
    /// Bucket capacity (initial tokens).
    burst: u64,
    /// Hard cap on the number of tracked IPs.
    max_entries: usize,
    inner: Mutex<State>,
}

impl RateLimiter {
    pub fn new(per_minute: u64, burst: u64, max_entries: usize) -> Self {
        RateLimiter {
            per_minute,
            burst,
            max_entries: max_entries.max(1),
            inner: Mutex::new(State::default()),
        }
    }

    /// Whether a request from `ip` is currently allowed. `true` consumes one
    /// token; `false` means the bucket is empty (the caller should emit 44).
    pub fn allow(&self, ip: IpAddr) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let cap = self.burst as f64;
        if cap < 1.0 {
            return false;
        }
        let now = Instant::now();
        let mut state = self.inner.lock().unwrap();

        match state.buckets.get_mut(&ip) {
            Some(bucket) => {
                refill(bucket, self.per_minute, cap, now);
                bucket.last_seen = now;
                if bucket.tokens >= 1.0 {
                    bucket.tokens -= 1.0;
                    true
                } else {
                    false
                }
            }
            None => {
                if state.buckets.len() >= self.max_entries {
                    evict_oldest(&mut state.buckets);
                }
                let mut bucket = Bucket {
                    tokens: cap - 1.0, // consume the first token
                    last_refill: now,
                    last_seen: now,
                };
                bucket.tokens = bucket.tokens.max(0.0);
                state.buckets.insert(ip, bucket);
                true
            }
        }
    }
}

/// Refill a bucket by the elapsed time at `per_minute` tokens/minute, clamped
/// to `cap`. Updates `last_refill`.
fn refill(bucket: &mut Bucket, per_minute: u64, cap: f64, now: Instant) {
    let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
    bucket.tokens = (bucket.tokens + elapsed * per_minute as f64 / 60.0).min(cap);
    bucket.last_refill = now;
}

/// Evict the least-recently-seen entry (bounded map; linear scan is fine for a
/// hard-capped map and only runs on overflow).
fn evict_oldest(buckets: &mut HashMap<IpAddr, Bucket>) {
    if let Some(oldest) = buckets
        .iter()
        .min_by_key(|(_, b)| b.last_seen)
        .map(|(ip, _)| *ip)
    {
        buckets.remove(&oldest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_limiter_always_allows() {
        let rl = RateLimiter::new(0, 60, 100);
        let ip = "127.0.0.1".parse().unwrap();
        for _ in 0..1000 {
            assert!(rl.allow(ip));
        }
    }

    #[test]
    fn burst_then_throttle() {
        // 2-token burst, negligible refill (1/min): the 3rd request is refused.
        let rl = RateLimiter::new(1, 2, 100);
        let ip = "127.0.0.1".parse().unwrap();
        assert!(rl.allow(ip));
        assert!(rl.allow(ip));
        assert!(!rl.allow(ip), "3rd request must be throttled");
    }

    #[test]
    fn independent_per_ip_buckets() {
        let rl = RateLimiter::new(1, 1, 100);
        let a = "127.0.0.1".parse().unwrap();
        let b = "127.0.0.2".parse().unwrap();
        assert!(rl.allow(a));
        assert!(!rl.allow(a), "a's single token is spent");
        assert!(rl.allow(b), "b has its own bucket");
    }

    #[test]
    fn entry_cap_evicts_oldest() {
        let rl = RateLimiter::new(60, 10, 2);
        let ips: Vec<IpAddr> = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        // Fill the map to capacity with three distinct IPs; the cap (2) forces
        // eviction, and every request must still be answered (allowed here).
        for ip in &ips {
            assert!(rl.allow(*ip));
        }
        // The map never exceeds the cap.
        assert!(rl.inner.lock().unwrap().buckets.len() <= 2);
    }
}
