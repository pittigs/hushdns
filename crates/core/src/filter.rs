use anyhow::{Context, Result};
use parking_lot::RwLock;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::info;

/// Fast rule engine for exact, wildcard/subdomain, and hosts-list matching
#[derive(Default)]
pub struct FilterEngine {
    blocked_domains: RwLock<HashSet<String>>,
    allowed_domains: RwLock<HashSet<String>>,
    paused: AtomicBool,
}

impl FilterEngine {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            blocked_domains: RwLock::new(HashSet::new()),
            allowed_domains: RwLock::new(HashSet::new()),
            paused: AtomicBool::new(false),
        })
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        if self.is_paused() {
            return false;
        }
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();

        // 1. Allowlist always takes precedence. Like the blocklist, an allowed
        //    domain also covers all of its subdomains (allow `example.com` =>
        //    `www.example.com` is allowed too), matched on label boundaries.
        {
            let allowed = self.allowed_domains.read();
            if !allowed.is_empty() && suffixes(&domain).any(|s| allowed.contains(s)) {
                return false;
            }
        }

        // 2. Exact or parent-domain match (ads.doubleclick.net -> doubleclick.net)
        let blocked = self.blocked_domains.read();
        let is_blocked = suffixes(&domain).any(|s| blocked.contains(s));
        is_blocked
    }

    pub fn add_blocked(&self, domain: &str) {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !domain.is_empty() {
            self.blocked_domains.write().insert(domain);
        }
    }

    pub fn remove_blocked(&self, domain: &str) {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.blocked_domains.write().remove(&domain);
    }

    pub fn add_allowed(&self, domain: &str) {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !domain.is_empty() {
            self.allowed_domains.write().insert(domain);
        }
    }

    pub fn remove_allowed(&self, domain: &str) {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.allowed_domains.write().remove(&domain);
    }

    pub fn clear_all(&self) {
        self.blocked_domains.write().clear();
        self.allowed_domains.write().clear();
    }

    /// Parse standard hosts format (`0.0.0.0 example.com`), plain domain lists,
    /// or Adblock-style `||example.com^` rules.
    pub fn load_hosts_str(&self, content: &str) -> usize {
        let mut parsed = Vec::new();

        for raw_line in content.lines() {
            // Strip inline comments
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty()
                || line.starts_with('!')
                || line.starts_with('[')
                || line.starts_with("@@")
            {
                continue;
            }

            // Adblock format: ||domain.com^ or ||domain.com^$important
            if let Some(rest) = line.strip_prefix("||") {
                if let Some(domain_part) = rest.split('^').next() {
                    let clean = domain_part
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if is_valid_domain(&clean) {
                        parsed.push(clean);
                    }
                }
                continue;
            }

            let mut parts = line.split_whitespace();
            let first = match parts.next() {
                Some(v) => v,
                None => continue,
            };

            let candidate =
                if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
                    match parts.next() {
                        Some(domain) => domain,
                        None => continue,
                    }
                } else {
                    first
                };

            let stripped = candidate.strip_prefix("*.").unwrap_or(candidate);
            let clean = stripped.trim_end_matches('.').to_ascii_lowercase();
            if is_valid_domain(&clean)
                && clean != "localhost"
                && clean != "localhost.localdomain"
                && clean != "local"
                && clean != "broadcasthost"
            {
                parsed.push(clean);
            }
        }

        let count = parsed.len();
        let mut blocked = self.blocked_domains.write();
        for domain in parsed {
            blocked.insert(domain);
        }
        count
    }

    /// Download and parse a remote blocklist URL (e.g. StevenBlack hosts)
    pub async fn load_from_url(&self, url: &str) -> Result<usize> {
        info!("Downloading blocklist from {}", url);
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;

        let text = client
            .get(url)
            .send()
            .await
            .context("Failed to fetch blocklist")?
            .error_for_status()
            .context("Blocklist server returned error status")?
            .text()
            .await
            .context("Failed to read blocklist body")?;

        let count = self.load_hosts_str(&text);
        info!("Loaded {} domains from {}", count, url);
        Ok(count)
    }

    pub fn count_rules(&self) -> (usize, usize) {
        (
            self.blocked_domains.read().len(),
            self.allowed_domains.read().len(),
        )
    }
}

/// Yields `domain` itself followed by each parent domain on label boundaries:
/// `a.b.c` -> `a.b.c`, `b.c`, `c`. O(labels), no allocation.
fn suffixes(domain: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(domain);
    std::iter::from_fn(move || {
        let current = next.filter(|s| !s.is_empty())?;
        next = current.find('.').map(|pos| &current[pos + 1..]);
        Some(current)
    })
}

fn is_valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && !s.contains('/')
        && !s.contains('*')
        && !s.starts_with('.')
        && !s.ends_with('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine_with_blocked(domains: &[&str]) -> Arc<FilterEngine> {
        let e = FilterEngine::new();
        for d in domains {
            e.add_blocked(d);
        }
        e
    }

    #[test]
    fn exact_blocked_domain_is_blocked_and_unrelated_is_not() {
        let e = engine_with_blocked(&["tracker.example"]);
        assert!(e.is_blocked("tracker.example"));
        assert!(!e.is_blocked("example"));
        assert!(!e.is_blocked("other.example"));
    }

    #[test]
    fn subdomains_of_blocked_domain_are_blocked_but_lookalikes_are_not() {
        let e = engine_with_blocked(&["doubleclick.net"]);
        assert!(e.is_blocked("ads.doubleclick.net"));
        assert!(e.is_blocked("a.b.c.doubleclick.net"));
        // Must match on label boundaries, not string suffixes
        assert!(!e.is_blocked("notdoubleclick.net"));
        assert!(!e.is_blocked("doubleclick.net.evil.org"));
    }

    #[test]
    fn query_is_normalised_for_case_and_trailing_dot() {
        let e = engine_with_blocked(&["ads.example.com"]);
        assert!(e.is_blocked("ADS.Example.COM."));
        assert!(e.is_blocked("ads.example.com."));
    }

    #[test]
    fn allowlist_overrides_exact_block() {
        let e = engine_with_blocked(&["cdn.example.com"]);
        e.add_allowed("cdn.example.com");
        assert!(!e.is_blocked("cdn.example.com"));
        e.remove_allowed("cdn.example.com");
        assert!(e.is_blocked("cdn.example.com"));
    }

    #[test]
    fn allowlisting_a_domain_also_allows_its_subdomains() {
        let e = engine_with_blocked(&["example.com"]);
        e.add_allowed("example.com");
        assert!(!e.is_blocked("example.com"));
        assert!(!e.is_blocked("www.example.com"));
        assert!(!e.is_blocked("a.b.example.com"));
        e.remove_allowed("example.com");
        assert!(e.is_blocked("www.example.com"));
    }

    #[test]
    fn allowlisted_subdomain_does_not_unblock_siblings_or_parent() {
        let e = engine_with_blocked(&["ads.com"]);
        e.add_allowed("good.ads.com");
        assert!(!e.is_blocked("good.ads.com"));
        assert!(!e.is_blocked("x.good.ads.com"));
        assert!(e.is_blocked("bad.ads.com"));
        assert!(e.is_blocked("ads.com"));
    }

    #[test]
    fn allowlist_matches_on_label_boundaries_only() {
        let e = engine_with_blocked(&["example.com", "notexample.com"]);
        e.add_allowed("example.com");
        assert!(e.is_blocked("notexample.com"));
        assert!(e.is_blocked("www.notexample.com"));
    }

    #[test]
    fn allowlisted_parent_overrides_blocked_child() {
        let e = engine_with_blocked(&["ads.example.com"]);
        e.add_allowed("example.com");
        assert!(!e.is_blocked("ads.example.com"));
    }

    #[test]
    fn allowlist_query_is_normalised() {
        let e = engine_with_blocked(&["example.com"]);
        e.add_allowed("Example.COM.");
        assert!(!e.is_blocked("WWW.example.com."));
    }

    #[test]
    fn suffixes_walks_labels() {
        assert_eq!(
            suffixes("a.b.c").collect::<Vec<_>>(),
            vec!["a.b.c", "b.c", "c"]
        );
        assert_eq!(suffixes("").count(), 0);
    }

    #[test]
    fn paused_engine_blocks_nothing() {
        let e = engine_with_blocked(&["ads.example.com"]);
        e.set_paused(true);
        assert!(!e.is_blocked("ads.example.com"));
        e.set_paused(false);
        assert!(e.is_blocked("ads.example.com"));
    }

    #[test]
    fn parses_hosts_format_with_comments_and_crlf() {
        let e = FilterEngine::new();
        let text = "# header comment\r\n\
                    0.0.0.0 ads.one.test   # inline comment\r\n\
                    127.0.0.1\tads.two.test\r\n\
                    0.0.0.0 localhost\r\n\
                    0.0.0.0 broadcasthost\r\n";
        let n = e.load_hosts_str(text);
        assert_eq!(n, 2);
        assert!(e.is_blocked("ads.one.test"));
        assert!(e.is_blocked("ads.two.test"));
        assert!(!e.is_blocked("localhost"));
    }

    #[test]
    fn parses_plain_domain_list_and_wildcards() {
        let e = FilterEngine::new();
        let n = e.load_hosts_str("plain.test\n*.wild.test\n");
        assert_eq!(n, 2);
        assert!(e.is_blocked("plain.test"));
        assert!(e.is_blocked("wild.test"));
    }

    #[test]
    fn parses_adblock_rules_and_ignores_comments_and_allow_rules() {
        let e = FilterEngine::new();
        let text = "[Adblock Plus 2.0]\n\
                    ! a comment\n\
                    ||ads.adblock.test^\n\
                    ||tracker.adblock.test^$third-party\n\
                    @@||allowed.adblock.test^\n";
        let n = e.load_hosts_str(text);
        assert_eq!(n, 2);
        assert!(e.is_blocked("ads.adblock.test"));
        assert!(e.is_blocked("tracker.adblock.test"));
        // @@ exception rules are currently skipped, not honoured
        assert!(!e.is_blocked("allowed.adblock.test"));
    }

    #[test]
    fn rejects_invalid_domain_entries() {
        let e = FilterEngine::new();
        let n = e.load_hosts_str("nodot\n/path/only.test\nbad*.test\n");
        assert_eq!(n, 0);
        let (blocked, _) = e.count_rules();
        assert_eq!(blocked, 0);
    }

    #[test]
    fn remove_and_clear_update_counts() {
        let e = engine_with_blocked(&["a.test", "b.test"]);
        e.add_allowed("c.test");
        assert_eq!(e.count_rules(), (2, 1));
        e.remove_blocked("a.test");
        assert_eq!(e.count_rules(), (1, 1));
        e.clear_all();
        assert_eq!(e.count_rules(), (0, 0));
    }
}
