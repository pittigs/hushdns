use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientBypass {
    pub id: i64,
    pub client_ip: Option<String>,
    pub client_mac: Option<String>,
    pub device_name: Option<String>,
    pub reason: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    /// `None` means permanent (unbefristet) until manually revoked
    pub expires_at: Option<DateTime<Utc>>,
}

/// In-memory manager of temporary & permanent per-client (IP and/or MAC) blocklist bypasses.
#[derive(Default)]
pub struct BypassManager {
    entries: RwLock<Vec<ClientBypass>>,
}

impl BypassManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entries: RwLock::new(Vec::new()),
        })
    }

    pub fn replace_all(&self, entries: Vec<ClientBypass>) {
        *self.entries.write() = entries;
    }

    /// Check if a client identified by `ip` and optional `mac` has an active (non-expired) bypass.
    pub fn active_bypass_for(&self, ip: &str, mac: Option<&str>) -> Option<ClientBypass> {
        let now = Utc::now();
        let guard = self.entries.read();
        guard
            .iter()
            .find(|entry| {
                let not_expired = entry.expires_at.map(|e| e > now).unwrap_or(true);
                if !not_expired {
                    return false;
                }
                let ip_match = entry.client_ip.as_deref() == Some(ip);
                let mac_match = mac.is_some() && entry.client_mac.as_deref() == mac;
                ip_match || mac_match
            })
            .cloned()
    }

    pub fn list_active(&self) -> Vec<ClientBypass> {
        let now = Utc::now();
        self.entries
            .read()
            .iter()
            .filter(|entry| entry.expires_at.map(|e| e > now).unwrap_or(true))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    fn entry(ip: Option<&str>, mac: Option<&str>, expires_in: Option<i64>) -> ClientBypass {
        let now = Utc::now();
        ClientBypass {
            id: 1,
            client_ip: ip.map(str::to_string),
            client_mac: mac.map(str::to_string),
            device_name: None,
            reason: None,
            created_by: "admin".into(),
            created_at: now,
            expires_at: expires_in.map(|s| now + ChronoDuration::seconds(s)),
        }
    }

    #[test]
    fn matches_by_ip() {
        let m = BypassManager::new();
        m.replace_all(vec![entry(Some("192.168.1.10"), None, None)]);
        assert!(m.active_bypass_for("192.168.1.10", None).is_some());
        assert!(m.active_bypass_for("192.168.1.11", None).is_none());
    }

    #[test]
    fn matches_by_mac_when_ip_changed() {
        let m = BypassManager::new();
        m.replace_all(vec![entry(
            Some("192.168.1.10"),
            Some("aa:bb:cc:dd:ee:ff"),
            None,
        )]);
        // DHCP moved the device to a new IP; MAC still identifies it
        assert!(m
            .active_bypass_for("192.168.1.99", Some("aa:bb:cc:dd:ee:ff"))
            .is_some());
        assert!(m
            .active_bypass_for("192.168.1.99", Some("00:00:00:00:00:00"))
            .is_none());
    }

    #[test]
    fn mac_only_entry_matches_via_mac() {
        let m = BypassManager::new();
        m.replace_all(vec![entry(None, Some("aa:bb:cc:dd:ee:ff"), None)]);
        assert!(m
            .active_bypass_for("10.0.0.5", Some("aa:bb:cc:dd:ee:ff"))
            .is_some());
        // No MAC known and no IP entry: must not match
        assert!(m.active_bypass_for("10.0.0.5", None).is_none());
    }

    #[test]
    fn expired_entries_are_ignored() {
        let m = BypassManager::new();
        m.replace_all(vec![entry(Some("10.0.0.7"), None, Some(-60))]);
        assert!(m.active_bypass_for("10.0.0.7", None).is_none());
        assert!(m.list_active().is_empty());
    }

    #[test]
    fn permanent_entries_never_expire() {
        let m = BypassManager::new();
        m.replace_all(vec![entry(Some("10.0.0.8"), None, None)]);
        assert!(m.active_bypass_for("10.0.0.8", None).is_some());
        assert_eq!(m.list_active().len(), 1);
    }

    #[test]
    fn list_active_filters_only_expired() {
        let m = BypassManager::new();
        m.replace_all(vec![
            entry(Some("10.0.0.1"), None, Some(300)),
            entry(Some("10.0.0.2"), None, Some(-300)),
            entry(Some("10.0.0.3"), None, None),
        ]);
        assert_eq!(m.list_active().len(), 2);
    }
}
