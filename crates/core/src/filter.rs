use crate::domain::{normalize_domain, suffixes};
use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Canonical domains of one blocklist.
pub type DomainSet = HashSet<Box<str>>;

/// Larger downloads are aborted; the biggest public lists are around 30 MB.
const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// Decides which domains are blocked. Blocklists and the admin's own rules
/// are kept apart, so changing one never alters the other. Lists are swapped
/// as a whole: lookups see either the old or the new state, never a gap.
#[derive(Default)]
pub struct FilterEngine {
    lists: ArcSwap<ListSet>,
    custom: RwLock<CustomRules>,
    /// Serialises `sync_custom`, so an older snapshot never replaces a newer one.
    custom_sync: Mutex<()>,
    paused: AtomicBool,
}

#[derive(Default)]
struct ListSet {
    lists: Vec<(i64, Arc<DomainSet>)>,
    /// Distinct domains over all lists.
    unique: usize,
}

impl ListSet {
    fn new(lists: Vec<(i64, Arc<DomainSet>)>) -> Self {
        let unique = lists
            .iter()
            .enumerate()
            .map(|(i, (_, set))| {
                set.iter()
                    .filter(|d| !lists[..i].iter().any(|(_, earlier)| earlier.contains(*d)))
                    .count()
            })
            .sum();
        Self { lists, unique }
    }
}

#[derive(Default)]
struct CustomRules {
    blocked: HashSet<String>,
    allowed: HashSet<String>,
}

impl FilterEngine {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    /// Allow rules win over everything else. Like a block, an allowed domain
    /// covers all of its subdomains, matched on label boundaries.
    pub fn is_blocked(&self, domain: &str) -> bool {
        if self.is_paused() {
            return false;
        }
        // Odd names (`x%y.tracker.test`) never equal a rule, but their parents can.
        let domain = normalize_domain(domain)
            .unwrap_or_else(|| domain.trim_end_matches('.').to_ascii_lowercase());
        {
            let custom = self.custom.read();
            if suffixes(&domain).any(|s| custom.allowed.contains(s)) {
                return false;
            }
            if suffixes(&domain).any(|s| custom.blocked.contains(s)) {
                return true;
            }
        }
        let lists = self.lists.load();
        let listed = |s: &str| lists.lists.iter().any(|(_, set)| set.contains(s));
        let blocked = suffixes(&domain).any(listed);
        blocked
    }

    /// Whether an own allow rule covers `domain`.
    pub fn is_allowed(&self, domain: &str) -> bool {
        let Some(domain) = normalize_domain(domain) else {
            return false;
        };
        let custom = self.custom.read();
        let allowed = suffixes(&domain).any(|s| custom.allowed.contains(s));
        allowed
    }

    // --- The admin's own rules ---

    pub fn add_blocked(&self, domain: &str) {
        if let Some(domain) = normalize_domain(domain) {
            self.custom.write().blocked.insert(domain);
        }
    }

    pub fn add_allowed(&self, domain: &str) {
        if let Some(domain) = normalize_domain(domain) {
            self.custom.write().allowed.insert(domain);
        }
    }

    /// Replace all own rules with what `load` returns: `(domain, is_allow)`.
    pub fn sync_custom<E>(
        &self,
        load: impl FnOnce() -> std::result::Result<Vec<(String, bool)>, E>,
    ) -> std::result::Result<(), E> {
        let _guard = self.custom_sync.lock();
        let mut next = CustomRules::default();
        for (domain, is_allow) in load()? {
            if let Some(domain) = normalize_domain(&domain) {
                if is_allow {
                    next.allowed.insert(domain);
                } else {
                    next.blocked.insert(domain);
                }
            }
        }
        *self.custom.write() = next;
        Ok(())
    }

    // --- Blocklists ---

    /// Replace all blocklists at once.
    pub fn replace_lists(&self, lists: Vec<(i64, Arc<DomainSet>)>) {
        self.lists.store(Arc::new(ListSet::new(lists)));
    }

    /// Remove one blocklist and keep the others.
    pub fn remove_list(&self, id: i64) {
        if self.list(id).is_none() {
            return;
        }
        self.lists.rcu(|current| {
            let rest = current.lists.iter().filter(|(other, _)| *other != id);
            ListSet::new(rest.cloned().collect())
        });
    }

    /// The domains currently active for list `id`.
    pub fn list(&self, id: i64) -> Option<Arc<DomainSet>> {
        let current = self.lists.load();
        let found = current.lists.iter().find(|(list_id, _)| *list_id == id);
        found.map(|(_, set)| set.clone())
    }

    /// Number of (blocked, allowed) domains, without duplicates between lists.
    pub fn count_rules(&self) -> (usize, usize) {
        let custom = self.custom.read();
        let lists = self.lists.load();
        let own_blocked = custom
            .blocked
            .iter()
            .filter(|d| !lists.lists.iter().any(|(_, set)| set.contains(d.as_str())))
            .count();
        (lists.unique + own_blocked, custom.allowed.len())
    }
}

/// Parse a blocklist: hosts format (`0.0.0.0 a.test b.test`), plain domains
/// (also `*.a.test`) and Adblock rules for whole domains (`||a.test^`).
/// Rules that only apply to parts of a page or to some requests are skipped,
/// because DNS could only enforce them by blocking the entire domain.
pub fn parse_list(content: &str) -> DomainSet {
    let mut domains = DomainSet::new();
    let mut cancelled = Vec::new();

    for raw_line in content.trim_start_matches('\u{feff}').lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() || line.starts_with(['!', '[']) || line.starts_with("@@") {
            continue;
        }
        if let Some(rule) = line.strip_prefix("||") {
            match parse_adblock(rule) {
                Some((domain, true)) => cancelled.push(domain),
                Some((domain, false)) => {
                    domains.insert(domain.into());
                }
                None => {}
            }
            continue;
        }

        let mut names = line.split_whitespace();
        let first = names.next().unwrap_or_default();
        if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
            domains.extend(names.filter_map(listed_name));
        } else {
            domains.extend(listed_name(first));
        }
    }

    for domain in cancelled {
        domains.remove(domain.as_str());
    }
    domains
}

/// `#` starts a comment only at the beginning of the line or after
/// whitespace; inside a word it belongs to a cosmetic rule (`a.test##.ad`).
fn strip_comment(line: &str) -> &str {
    let mut after_space = true;
    for (pos, c) in line.char_indices() {
        if c == '#' && after_space {
            return &line[..pos];
        }
        after_space = c.is_whitespace();
    }
    line
}

/// The part of an Adblock rule after `||`, as (domain, is a `$badfilter`).
/// Top-level domains are accepted here: `||zip^` blocks all of `.zip`.
fn parse_adblock(rule: &str) -> Option<(String, bool)> {
    let (pattern, modifiers) = match rule.split_once('$') {
        Some((pattern, modifiers)) => (pattern, Some(modifiers)),
        None => (rule, None),
    };
    let mut badfilter = false;
    for modifier in modifiers.into_iter().flat_map(|m| m.split(',')) {
        match modifier.trim() {
            "badfilter" => badfilter = true,
            // These still mean "the whole domain" as far as DNS can tell.
            "important" | "all" | "document" | "doc" | "third-party" | "3p" => {}
            _ => return None,
        }
    }
    let domain = normalize_domain(pattern.strip_suffix('^').unwrap_or(pattern))?;
    (domain.parse::<IpAddr>().is_err()).then_some((domain, badfilter))
}

/// A name from a hosts or plain list. Needs a dot, so that stray words
/// (an HTML error page, for example) do not turn into rules.
fn listed_name(raw: &str) -> Option<Box<str>> {
    let name = normalize_domain(raw.strip_prefix("*.").unwrap_or(raw))?;
    let usable =
        name.contains('.') && name != "localhost.localdomain" && name.parse::<IpAddr>().is_err();
    usable.then(|| name.into())
}

/// Whether `url` is an address that [`download_list`] can load.
pub fn is_list_url(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host())
}

/// Download and parse a blocklist. A list without any usable rule counts as
/// an error: that is what captive portals and error pages look like.
pub async fn download_list(url: &str) -> Result<DomainSet> {
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut response = client
        .get(url)
        .send()
        .await
        .context("Failed to fetch blocklist")?
        .error_for_status()
        .context("Blocklist server returned error status")?;

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("Failed to read blocklist body")?
    {
        if body.len() + chunk.len() > MAX_LIST_BYTES {
            bail!(
                "Blocklist is larger than {} MB",
                MAX_LIST_BYTES / 1024 / 1024
            );
        }
        body.extend_from_slice(&chunk);
    }

    let domains =
        tokio::task::spawn_blocking(move || parse_list(&String::from_utf8_lossy(&body))).await?;
    if domains.is_empty() {
        bail!("Blocklist contains no usable rules");
    }
    Ok(domains)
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

    /// Load `text` as the only blocklist; returns the number of rules.
    fn load(e: &FilterEngine, text: &str) -> usize {
        let set = parse_list(text);
        let n = set.len();
        e.replace_lists(vec![(1, Arc::new(set))]);
        n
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
        // Labels that no rule could contain do not get around the parent
        assert!(e.is_blocked("x%y.DoubleClick.net."));
    }

    #[test]
    fn query_is_normalised_for_case_and_trailing_dot() {
        let e = engine_with_blocked(&["ads.example.com"]);
        assert!(e.is_blocked("ADS.Example.COM."));
        assert!(e.is_blocked("ads.example.com."));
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
        let n = load(&e, text);
        assert_eq!(n, 2);
        assert!(e.is_blocked("ads.one.test"));
        assert!(e.is_blocked("ads.two.test"));
        assert!(!e.is_blocked("localhost"));
    }

    #[test]
    fn parses_plain_domain_list_and_wildcards() {
        let e = FilterEngine::new();
        let n = load(&e, "plain.test\n*.wild.test\n");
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
        let n = load(&e, text);
        assert_eq!(n, 2);
        assert!(e.is_blocked("ads.adblock.test"));
        assert!(e.is_blocked("tracker.adblock.test"));
        // @@ exception rules are currently skipped, not honoured
        assert!(!e.is_blocked("allowed.adblock.test"));
    }

    #[test]
    fn rejects_invalid_domain_entries() {
        let e = FilterEngine::new();
        let n = load(&e, "nodot\n/path/only.test\nbad*.test\n");
        assert_eq!(n, 0);
        let (blocked, _) = e.count_rules();
        assert_eq!(blocked, 0);
    }

    #[test]
    fn allowlist_overrides_lists_and_own_blocks_including_subdomains() {
        let e = engine_with_blocked(&["own.test"]);
        load(&e, "listed.test\n");
        for d in ["own.test", "listed.test"] {
            assert!(e.is_blocked(d));
            e.add_allowed(d);
            assert!(!e.is_blocked(d));
            assert!(!e.is_blocked(&format!("a.b.{d}")));
        }
    }

    #[test]
    fn removing_an_own_rule_restores_the_blocklist() {
        let e = FilterEngine::new();
        load(&e, "listed.test\n");
        let sync = |rules: &[(&str, bool)]| {
            let rules = rules.iter().map(|(d, a)| (d.to_string(), *a)).collect();
            e.sync_custom(|| Ok::<_, ()>(rules)).unwrap();
        };
        sync(&[("listed.test", true)]);
        assert!(!e.is_blocked("listed.test"));
        sync(&[("listed.test", false)]);
        assert!(e.is_blocked("listed.test"));
        sync(&[]);
        assert!(e.is_blocked("listed.test"));
    }

    #[test]
    fn replacing_lists_keeps_own_rules_and_counts_unique_domains() {
        let e = engine_with_blocked(&["own.test", "a.test"]);
        e.add_allowed("ok.test");
        let list = |text: &str| Arc::new(parse_list(text));
        e.replace_lists(vec![
            (1, list("a.test\nb.test")),
            (2, list("b.test\nc.test")),
        ]);
        assert_eq!(e.count_rules(), (4, 1));
        assert_eq!(e.list(2).unwrap().len(), 2);
        e.replace_lists(vec![]);
        assert!(e.list(2).is_none());
        assert_eq!(e.count_rules(), (2, 1));
        assert!(e.is_blocked("own.test"));
    }

    #[test]
    fn rules_for_parts_of_a_page_do_not_block_the_domain() {
        for line in [
            "shop.test##.ad-banner",
            "news.test#@#.ad",
            "news.test#?#div:has(.ad)",
            "a.test,b.test##.ad",
            "||video.test^*/ads.js$script",
            "||video.test/ads.js",
            "||cdn.test^$script,domain=foo.test",
            "||cdn.test^$third-party,script",
            "||bad.test^$badfilter",
            "||1.2.3.4^",
        ] {
            assert!(parse_list(line).is_empty(), "{line}");
        }
    }

    #[test]
    fn whole_domain_adblock_rules_block() {
        for line in [
            "||x.test^",
            "||x.test",
            "||x.test^$important",
            "||x.test$third-party",
            "||X.test^$all # note",
        ] {
            assert!(parse_list(line).contains("x.test"), "{line}");
        }
    }

    #[test]
    fn badfilter_cancels_the_rule_in_the_same_list() {
        let set = parse_list("||bad.test^$badfilter\n||bad.test^\n||other.test^\n");
        assert_eq!(set.len(), 1);
        assert!(set.contains("other.test"));
    }

    #[test]
    fn hosts_line_blocks_every_name() {
        let set = parse_list("0.0.0.0 one.test two.test localhost # three.test");
        assert_eq!(set.len(), 2);
        assert!(set.contains("one.test") && set.contains("two.test"));
    }

    #[test]
    fn adblock_rule_can_block_a_tld() {
        let e = FilterEngine::new();
        load(&e, "||zip^\ncom\n");
        assert!(e.is_blocked("anything.zip"));
        assert!(!e.is_blocked("zip.test"));
        assert!(!e.is_blocked("anything.com"));
    }

    #[test]
    fn punycode_and_unicode_match_in_lists_and_own_rules() {
        let e = FilterEngine::new();
        load(&e, "||xn--bcher-kva.example^\nmünchen.example\n");
        assert!(e.is_blocked("xn--bcher-kva.example"));
        assert!(e.is_blocked("www.xn--mnchen-3ya.example"));
        e.add_allowed("bücher.example");
        assert!(!e.is_blocked("xn--bcher-kva.example"));
    }

    #[test]
    fn html_pages_contain_no_rules() {
        let html = "<!DOCTYPE html>\n<html><head><title>Login</title></head>\n\
                    <a href=\"https://portal.test/login\">portal.test</a>\n</html>\n";
        assert!(parse_list(html).is_empty());
    }
}
