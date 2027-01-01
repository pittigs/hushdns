use anyhow::{anyhow, Result};
use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use std::num::NonZeroU32;

pub const SESSION_COOKIE_NAME: &str = "hushdns_session";
const PBKDF2_ITERATIONS: u32 = 100_000;

pub fn hash_password(password: &str) -> Result<String> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| anyhow!("Failed to generate salt"))?;

    let mut hash = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERATIONS).unwrap(),
        &salt,
        password.as_bytes(),
        &mut hash,
    );

    Ok(format!(
        "pbkdf2_sha256${}${}${}",
        PBKDF2_ITERATIONS,
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(hash),
    ))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(nz_iters) = NonZeroU32::new(iters) else {
        return false;
    };
    let Ok(salt) = URL_SAFE_NO_PAD.decode(parts[2]) else {
        return false;
    };
    let Ok(expected_hash) = URL_SAFE_NO_PAD.decode(parts[3]) else {
        return false;
    };

    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        nz_iters,
        &salt,
        password.as_bytes(),
        &expected_hash,
    )
    .is_ok()
}

pub fn generate_session_token() -> Result<String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| anyhow!("Failed to generate session token"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth_val.strip_prefix("Bearer ") {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    if let Some(cookie_val) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_val.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
                let token = val.trim();
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }

    None
}

pub fn build_session_cookie(token: &str, max_age_secs: i64) -> String {
    format!("{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}")
}

/// Maximum failed logins per client key within `LOGIN_WINDOW` before lockout.
pub const LOGIN_MAX_FAILURES: u32 = 5;
pub const LOGIN_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);
pub const LOGIN_LOCKOUT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

#[derive(Clone, Copy)]
struct FailureRecord {
    failures: u32,
    window_start: std::time::Instant,
    locked_until: Option<std::time::Instant>,
}

/// In-memory per-client throttle for admin credential checks (brute-force
/// protection). Every attempt counts up front; a correct credential resets.
#[derive(Default)]
pub struct LoginThrottle {
    records: std::sync::Mutex<std::collections::HashMap<String, FailureRecord>>,
}

impl LoginThrottle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically check the throttle and count an attempt for `key`.
    ///
    /// Returns `false` (caller answers 429) while the client is locked out.
    /// Otherwise the attempt is counted *before* the caller does the slow
    /// credential check, so parallel requests cannot all slip past the limit
    /// while earlier ones are still verifying: at most `LOGIN_MAX_FAILURES`
    /// attempts are let through per window. Reaching the limit starts the
    /// lockout. Call [`reset`](Self::reset) once the credential was correct.
    pub fn try_acquire(&self, key: &str, now: std::time::Instant) -> bool {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        // Drop stale entries so the map cannot grow without bound.
        records.retain(|_, r| {
            r.locked_until.is_some_and(|u| u > now)
                || now.duration_since(r.window_start) < LOGIN_WINDOW
        });

        let fresh = FailureRecord {
            failures: 0,
            window_start: now,
            locked_until: None,
        };
        let entry = records.entry(key.to_string()).or_insert(fresh);
        match entry.locked_until {
            Some(until) if now < until => return false,
            Some(_) => *entry = fresh,
            None if now.duration_since(entry.window_start) >= LOGIN_WINDOW => *entry = fresh,
            None => {}
        }
        if entry.failures >= LOGIN_MAX_FAILURES {
            return false;
        }
        entry.failures += 1;
        if entry.failures >= LOGIN_MAX_FAILURES {
            entry.locked_until = Some(now + LOGIN_LOCKOUT);
        }
        true
    }

    /// Clear all failure state for a client after a successful login.
    pub fn reset(&self, key: &str) {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

#[cfg(test)]
mod throttle_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn allows_attempts_until_limit_then_locks() {
        let t = LoginThrottle::new();
        let now = Instant::now();
        for _ in 0..LOGIN_MAX_FAILURES {
            assert!(t.try_acquire("1.2.3.4", now));
        }
        assert!(!t.try_acquire("1.2.3.4", now));
    }

    #[test]
    fn lockout_is_per_client() {
        let t = LoginThrottle::new();
        let now = Instant::now();
        for _ in 0..LOGIN_MAX_FAILURES {
            t.try_acquire("1.2.3.4", now);
        }
        assert!(!t.try_acquire("1.2.3.4", now));
        assert!(t.try_acquire("5.6.7.8", now));
    }

    #[test]
    fn lockout_expires() {
        let t = LoginThrottle::new();
        let now = Instant::now();
        for _ in 0..LOGIN_MAX_FAILURES {
            t.try_acquire("1.2.3.4", now);
        }
        assert!(!t.try_acquire("1.2.3.4", now + LOGIN_LOCKOUT - Duration::from_secs(1)));
        assert!(t.try_acquire("1.2.3.4", now + LOGIN_LOCKOUT));
    }

    #[test]
    fn attempts_outside_window_do_not_accumulate() {
        let t = LoginThrottle::new();
        let start = Instant::now();
        for _ in 0..LOGIN_MAX_FAILURES - 1 {
            assert!(t.try_acquire("1.2.3.4", start));
        }
        // The window has rolled over: the counter restarts
        let later = start + LOGIN_WINDOW + Duration::from_secs(1);
        for _ in 0..LOGIN_MAX_FAILURES {
            assert!(t.try_acquire("1.2.3.4", later));
        }
        assert!(!t.try_acquire("1.2.3.4", later));
    }

    #[test]
    fn reset_clears_attempts() {
        let t = LoginThrottle::new();
        let now = Instant::now();
        for _ in 0..LOGIN_MAX_FAILURES {
            t.try_acquire("1.2.3.4", now);
        }
        t.reset("1.2.3.4");
        assert!(t.try_acquire("1.2.3.4", now));
    }

    #[test]
    fn concurrent_attempts_cannot_exceed_limit() {
        let t = std::sync::Arc::new(LoginThrottle::new());
        let now = Instant::now();
        let handles: Vec<_> = (0..64)
            .map(|_| {
                let t = t.clone();
                std::thread::spawn(move || t.try_acquire("1.2.3.4", now))
            })
            .collect();
        let granted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(granted, LOGIN_MAX_FAILURES as usize);
    }
}

/// Public bypass requests allowed per client IP within `BYPASS_REQUEST_WINDOW`.
pub const BYPASS_REQUEST_LIMIT: usize = 10;
pub const BYPASS_REQUEST_WINDOW: std::time::Duration = std::time::Duration::from_secs(3600);

/// In-memory sliding-window rate limiter keyed by client (e.g. IP).
pub struct RateLimiter {
    max: usize,
    window: std::time::Duration,
    hits: std::sync::Mutex<
        std::collections::HashMap<String, std::collections::VecDeque<std::time::Instant>>,
    >,
}

impl RateLimiter {
    pub fn new(max: usize, window: std::time::Duration) -> Self {
        Self {
            max,
            window,
            hits: Default::default(),
        }
    }

    /// Limiter for `POST /api/public/bypass-requests`.
    pub fn for_bypass_requests() -> Self {
        Self::new(BYPASS_REQUEST_LIMIT, BYPASS_REQUEST_WINDOW)
    }

    /// Record an attempt and return `true` if it is within the limit.
    /// Rejected attempts are not recorded, so a blocked client regains
    /// access as soon as its oldest counted attempt leaves the window.
    pub fn try_acquire(&self, key: &str, now: std::time::Instant) -> bool {
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let window = self.window;
        let expired = |t: &std::time::Instant| now.duration_since(*t) >= window;
        // Bound memory: drop clients with no attempts left in the window.
        if hits.len() > 1024 {
            hits.retain(|_, q| q.back().is_some_and(|t| !expired(t)));
        }
        let queue = hits.entry(key.to_string()).or_default();
        while queue.front().is_some_and(expired) {
            queue.pop_front();
        }
        if queue.len() >= self.max {
            return false;
        }
        queue.push_back(now);
        true
    }

    /// How long a client that was just rejected has to wait for its next try.
    pub fn retry_after(&self, key: &str, now: std::time::Instant) -> std::time::Duration {
        let hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let oldest = hits.get(key).and_then(|queue| queue.front());
        oldest.map_or(std::time::Duration::ZERO, |t| {
            self.window.saturating_sub(now.duration_since(*t))
        })
    }
}

#[cfg(test)]
mod rate_limiter_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn allows_up_to_max_per_window_per_key() {
        let rl = RateLimiter::new(3, Duration::from_secs(60));
        let now = Instant::now();
        for _ in 0..3 {
            assert!(rl.try_acquire("a", now));
        }
        assert!(!rl.try_acquire("a", now));
        assert!(rl.try_acquire("b", now), "other clients are unaffected");
    }

    #[test]
    fn window_slides() {
        let rl = RateLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(rl.try_acquire("a", t0));
        assert!(rl.try_acquire("a", t0 + Duration::from_secs(30)));
        assert!(!rl.try_acquire("a", t0 + Duration::from_secs(59)));
        assert_eq!(
            rl.retry_after("a", t0 + Duration::from_secs(59)),
            Duration::from_secs(1)
        );
        // First attempt expired, one slot frees up
        assert!(rl.try_acquire("a", t0 + Duration::from_secs(60)));
        assert!(!rl.try_acquire("a", t0 + Duration::from_secs(61)));
    }
}

/// Compare two byte strings in constant time (for equal lengths), so token
/// checks don't leak how many leading characters matched.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// One-time token that must accompany first-run admin setup.
///
/// Generated at startup only when no admin password exists, printed to the
/// server log, and consumed by the first successful setup. Without it, any
/// host on the LAN could claim the admin account on a fresh install.
#[derive(Default)]
pub struct SetupToken {
    token: std::sync::Mutex<Option<String>>,
}

impl SetupToken {
    pub fn new(token: Option<String>) -> Self {
        Self {
            token: std::sync::Mutex::new(token),
        }
    }

    /// `true` only if a token is pending and `candidate` matches it.
    pub fn verify(&self, candidate: &str) -> bool {
        let guard = self.token.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_deref() {
            Some(expected) => constant_time_eq(expected.as_bytes(), candidate.trim().as_bytes()),
            None => false,
        }
    }

    /// Invalidate the token after a successful setup.
    pub fn consume(&self) {
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[cfg(test)]
mod setup_token_tests {
    use super::*;

    #[test]
    fn constant_time_eq_basics() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn verifies_only_the_pending_token() {
        let t = SetupToken::new(Some("s3cret-token".into()));
        assert!(t.verify("s3cret-token"));
        assert!(
            t.verify("  s3cret-token\n"),
            "surrounding whitespace from copy-paste is ignored"
        );
        assert!(!t.verify("wrong"));
        assert!(!t.verify(""));
    }

    #[test]
    fn consumed_or_absent_token_never_verifies() {
        let t = SetupToken::new(Some("once".into()));
        t.consume();
        assert!(!t.verify("once"));

        let none = SetupToken::new(None);
        assert!(!none.verify(""));
        assert!(!none.verify("anything"));
    }
}
