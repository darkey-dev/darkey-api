//! Brute-force protection for `/v1/vault/unlock` and `/v1/vault/init`, in memory.
//!
//! Every attempt counts as a failure until it succeeds, so a burst of parallel requests cannot
//! slip past the backoff while the KDF is still running. After `free` failures, each new one
//! blocks the key for `base * 2^(n - free - 1)`, up to `max`. A success clears the client's
//! counter. Counters are forgotten after `forget_after` without attempts.
//!
//! There are two keys: the client address (an IPv6 /64 counts as one client) and a global one,
//! which bounds distributed guessing. The global cap is short so that an attacker can only
//! delay the owner, not lock them out.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub free: u32,
    pub base: Duration,
    pub max: Duration,
    pub forget_after: Duration,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub per_client: Policy,
    pub global: Policy,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_client: Policy {
                free: 5,
                base: Duration::from_secs(1),
                max: Duration::from_secs(15 * 60),
                forget_after: Duration::from_secs(60 * 60),
            },
            global: Policy {
                free: 20,
                base: Duration::from_secs(1),
                max: Duration::from_secs(60),
                forget_after: Duration::from_secs(60 * 60),
            },
        }
    }
}

/// Above this many tracked clients, new ones share only the global counter.
const MAX_CLIENTS: usize = 10_000;

#[derive(Clone, Copy)]
struct Counter {
    failures: u32,
    blocked_until: Option<Instant>,
    last_attempt: Instant,
}

impl Counter {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            blocked_until: None,
            last_attempt: now,
        }
    }

    fn stale(&self, policy: &Policy, now: Instant) -> bool {
        now.duration_since(self.last_attempt) >= policy.forget_after
            && self.blocked_until.is_none_or(|b| b <= now)
    }

    fn retry_after(&self, now: Instant) -> Option<Duration> {
        self.blocked_until
            .filter(|b| *b > now)
            .map(|b| b.duration_since(now))
    }

    /// Returns true when this attempt starts a new block.
    fn record(&mut self, policy: &Policy, now: Instant) -> bool {
        if self.stale(policy, now) {
            *self = Counter::new(now);
        }
        self.failures = self.failures.saturating_add(1);
        self.last_attempt = now;
        if self.failures <= policy.free {
            return false;
        }
        let exp = (self.failures - policy.free - 1).min(31);
        let delay = policy.base.saturating_mul(1 << exp).min(policy.max);
        self.blocked_until = Some(now + delay);
        true
    }
}

/// Client key: the IPv4 address, or the /64 prefix of an IPv6 address.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6([s[0], s[1], s[2], s[3], 0, 0, 0, 0].into())
            }
        },
    }
}

pub struct AuthLimiter {
    limits: Limits,
    inner: Mutex<State>,
}

struct State {
    global: Counter,
    clients: HashMap<Option<IpAddr>, Counter>,
}

impl AuthLimiter {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            inner: Mutex::new(State {
                global: Counter::new(Instant::now()),
                clients: HashMap::new(),
            }),
        }
    }

    /// Call before doing any work for an attempt. On `Err`, the attempt must be refused and
    /// carries how long to wait; it is not counted.
    pub fn begin(&self, ip: Option<IpAddr>) -> Result<(), Duration> {
        let now = Instant::now();
        let key = ip.map(client_key);
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let State { global, clients } = &mut *state;

        let client_wait = clients.get(&key).and_then(|c| c.retry_after(now));
        if let Some(wait) = client_wait.max(global.retry_after(now)) {
            return Err(wait);
        }

        if !clients.contains_key(&key) && clients.len() >= MAX_CLIENTS {
            let policy = self.limits.per_client;
            clients.retain(|_, c| !c.stale(&policy, now));
        }
        if clients.contains_key(&key) || clients.len() < MAX_CLIENTS {
            let client = clients.entry(key).or_insert_with(|| Counter::new(now));
            if client.record(&self.limits.per_client, now) {
                tracing::warn!(client = ?key, failures = client.failures, "vault auth attempts throttled for client");
            }
        }
        if global.record(&self.limits.global, now) {
            tracing::warn!(
                failures = global.failures,
                "vault auth attempts throttled globally"
            );
        }
        Ok(())
    }

    /// The attempt succeeded: forget the client's failures and take it back from the global count.
    pub fn succeeded(&self, ip: Option<IpAddr>) {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.clients.remove(&ip.map(client_key));
        state.global.failures = state.global.failures.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(free: u32, global_free: u32) -> AuthLimiter {
        let p = |free| Policy {
            free,
            base: Duration::from_secs(10),
            max: Duration::from_secs(40),
            forget_after: Duration::from_secs(3600),
        };
        AuthLimiter::new(Limits {
            per_client: p(free),
            global: p(global_free),
        })
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn backs_off_after_free_attempts() {
        let l = limiter(2, 100);
        let a = ip("10.0.0.1");
        assert!(l.begin(a).is_ok());
        assert!(l.begin(a).is_ok());
        assert!(
            l.begin(a).is_ok(),
            "third attempt runs and starts the block"
        );
        let wait = l.begin(a).unwrap_err();
        assert!(wait > Duration::from_secs(9) && wait <= Duration::from_secs(10));
        assert!(
            l.begin(ip("10.0.0.2")).is_ok(),
            "other clients are not blocked"
        );
    }

    #[test]
    fn delay_doubles_and_is_capped() {
        let p = Policy {
            free: 0,
            base: Duration::from_secs(10),
            max: Duration::from_secs(40),
            forget_after: Duration::from_secs(3600),
        };
        let now = Instant::now();
        let mut c = Counter::new(now);
        let mut delays = Vec::new();
        for _ in 0..5 {
            c.record(&p, now);
            delays.push(c.blocked_until.unwrap() - now);
        }
        let secs: Vec<u64> = delays.iter().map(Duration::as_secs).collect();
        assert_eq!(secs, [10, 20, 40, 40, 40]);
    }

    #[test]
    fn success_resets_the_client() {
        let l = limiter(1, 100);
        let a = ip("10.0.0.1");
        assert!(l.begin(a).is_ok());
        l.succeeded(a);
        assert!(l.begin(a).is_ok());
        l.succeeded(a);
        assert!(l.begin(a).is_ok());
    }

    #[test]
    fn global_limit_spans_clients() {
        let l = limiter(100, 2);
        assert!(l.begin(ip("10.0.0.1")).is_ok());
        assert!(l.begin(ip("10.0.0.2")).is_ok());
        assert!(l.begin(ip("10.0.0.3")).is_ok());
        assert!(l.begin(ip("10.0.0.4")).is_err());
    }

    #[test]
    fn ipv6_clients_are_grouped_by_64() {
        let l = limiter(0, 100);
        assert!(l.begin(ip("2001:db8:1:2::1")).is_ok());
        assert!(l.begin(ip("2001:db8:1:2:ffff::9")).is_err());
        assert!(l.begin(ip("2001:db8:1:3::1")).is_ok());
    }
}
