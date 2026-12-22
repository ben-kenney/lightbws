//! In-memory limits on failed sign-in attempts.
//!
//! Each [`RateLimiter`] counts failures per key inside a sliding window. Only the key being
//! touched is pruned on each call, plus an occasional sweep of the whole map, so a check costs
//! the same however many keys are tracked.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Failed web sign-ins allowed per username and address in [`WINDOW`].
pub const ACCOUNT_LIMIT: usize = 8;
/// Failed web sign-ins allowed per address in [`WINDOW`], whatever the username. This stops one
/// address from trying a different username on every request.
pub const ADDRESS_LIMIT: usize = 30;
/// Failed machine token requests allowed per address in [`WINDOW`].
pub const MACHINE_ADDRESS_LIMIT: usize = 30;
/// Length of the sliding window for all limits.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Most keys each limiter tracks; the key with the oldest failure is evicted beyond that.
pub const CAPACITY: usize = 4096;

pub struct RateLimiter {
    limit: usize,
    window: Duration,
    capacity: usize,
    state: Mutex<State>,
}

struct State {
    failures: HashMap<String, VecDeque<Instant>>,
    last_sweep: Instant,
}

impl RateLimiter {
    pub fn new(limit: usize, window: Duration, capacity: usize) -> Self {
        Self {
            limit,
            window,
            capacity,
            state: Mutex::new(State {
                failures: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        }
    }

    /// Returns `false` once `key` has reached the limit inside the window.
    pub fn check(&self, key: &str) -> bool {
        self.check_at(key, Instant::now())
    }

    pub fn record_failure(&self, key: &str) {
        self.record_failure_at(key, Instant::now());
    }

    pub fn clear(&self, key: &str) {
        self.lock().failures.remove(key);
    }

    fn check_at(&self, key: &str, now: Instant) -> bool {
        let mut state = self.lock();
        self.sweep_if_due(&mut state, now);
        let Some(attempts) = state.failures.get_mut(key) else {
            return true;
        };
        prune(attempts, now, self.window);
        if attempts.is_empty() {
            state.failures.remove(key);
            return true;
        }
        attempts.len() < self.limit
    }

    fn record_failure_at(&self, key: &str, now: Instant) {
        let mut state = self.lock();
        self.sweep_if_due(&mut state, now);
        if state.failures.len() >= self.capacity
            && !state.failures.contains_key(key)
            && let Some(oldest) = state
                .failures
                .iter()
                .min_by_key(|(_, attempts)| attempts.front().copied())
                .map(|(key, _)| key.clone())
        {
            state.failures.remove(&oldest);
        }
        let attempts = state.failures.entry(key.to_owned()).or_default();
        prune(attempts, now, self.window);
        attempts.push_back(now);
        // Nothing beyond the limit changes the outcome, so keep memory per key bounded.
        while attempts.len() > self.limit {
            attempts.pop_front();
        }
    }

    fn sweep_if_due(&self, state: &mut State, now: Instant) {
        if now.saturating_duration_since(state.last_sweep) < self.window {
            return;
        }
        state.last_sweep = now;
        let window = self.window;
        state.failures.retain(|_, attempts| {
            prune(attempts, now, window);
            !attempts.is_empty()
        });
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock().failures.len()
    }
}

fn prune(attempts: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while attempts
        .front()
        .is_some_and(|time| now.saturating_duration_since(*time) >= window)
    {
        attempts.pop_front();
    }
}

/// The limiters shared by the web sign-in and the machine token endpoint.
pub struct LoginLimits {
    pub account: RateLimiter,
    pub address: RateLimiter,
    pub machine_address: RateLimiter,
}

impl Default for LoginLimits {
    fn default() -> Self {
        Self {
            account: RateLimiter::new(ACCOUNT_LIMIT, WINDOW, CAPACITY),
            address: RateLimiter::new(ADDRESS_LIMIT, WINDOW, CAPACITY),
            machine_address: RateLimiter::new(MACHINE_ADDRESS_LIMIT, WINDOW, CAPACITY),
        }
    }
}

pub fn account_key(username: &str, client: Option<IpAddr>) -> String {
    format!("{}|{}", username.trim().to_lowercase(), address_key(client))
}

pub fn address_key(client: Option<IpAddr>) -> String {
    client.map_or_else(|| "unknown".into(), |client| client.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter() -> RateLimiter {
        RateLimiter::new(3, Duration::from_secs(60), 2)
    }

    #[test]
    fn refuses_once_the_limit_is_reached() {
        let limiter = limiter();
        let now = Instant::now();
        for _ in 0..3 {
            assert!(limiter.check_at("a", now));
            limiter.record_failure_at("a", now);
        }
        assert!(!limiter.check_at("a", now));
        assert!(limiter.check_at("b", now));
    }

    #[test]
    fn failures_expire_after_the_window() {
        let limiter = limiter();
        let now = Instant::now();
        for _ in 0..3 {
            limiter.record_failure_at("a", now);
        }
        assert!(!limiter.check_at("a", now + Duration::from_secs(59)));
        assert!(limiter.check_at("a", now + Duration::from_secs(60)));
    }

    #[test]
    fn clear_forgets_failures() {
        let limiter = limiter();
        let now = Instant::now();
        for _ in 0..3 {
            limiter.record_failure_at("a", now);
        }
        limiter.clear("a");
        assert!(limiter.check_at("a", now));
    }

    #[test]
    fn evicts_the_oldest_key_at_capacity() {
        let limiter = limiter();
        let now = Instant::now();
        for _ in 0..3 {
            limiter.record_failure_at("old", now);
        }
        limiter.record_failure_at("middle", now + Duration::from_secs(1));
        limiter.record_failure_at("new", now + Duration::from_secs(2));
        assert_eq!(limiter.tracked(), 2);
        assert!(limiter.check_at("old", now + Duration::from_secs(2)));
    }

    #[test]
    fn sweep_drops_expired_keys() {
        let limiter = limiter();
        let now = Instant::now();
        limiter.record_failure_at("a", now);
        limiter.record_failure_at("b", now);
        assert!(limiter.check_at("c", now + Duration::from_secs(120)));
        assert_eq!(limiter.tracked(), 0);
    }

    #[test]
    fn keys_combine_username_and_address() {
        let address = Some("203.0.113.7".parse().unwrap());
        assert_eq!(account_key(" Admin ", address), "admin|203.0.113.7");
        assert_eq!(address_key(None), "unknown");
    }
}
