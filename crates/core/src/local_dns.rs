use crate::domain::normalize_domain;
pub use hickory_proto::rr::RecordType;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalDnsRecord {
    pub id: i64,
    pub domain: String,
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
    pub created_at: String,
}

/// In-memory lookup store for custom local DNS A/AAAA overrides.
#[derive(Default)]
pub struct LocalDnsStore {
    records: RwLock<HashMap<(String, String), (IpAddr, u32)>>,
}

impl LocalDnsStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            records: RwLock::new(HashMap::new()),
        })
    }

    pub fn replace_all(&self, records: &[LocalDnsRecord]) {
        let mut next = HashMap::with_capacity(records.len());
        for rec in records {
            let Some(domain) = normalize_domain(&rec.domain) else {
                continue;
            };
            let rtype = rec.record_type.trim().to_ascii_uppercase();
            let Ok(ip) = rec.value.trim().parse::<IpAddr>() else {
                continue;
            };
            let matches_type = matches!(
                (rtype.as_str(), ip),
                ("A", IpAddr::V4(_)) | ("AAAA", IpAddr::V6(_))
            );
            if matches_type {
                next.insert((domain, rtype), (ip, rec.ttl));
            }
        }
        *self.records.write() = next;
    }

    pub fn lookup(&self, domain: &str, qtype: RecordType) -> Option<(IpAddr, u32)> {
        let rtype = match qtype {
            RecordType::A => "A",
            RecordType::AAAA => "AAAA",
            _ => return None,
        };

        let guard = self.records.read();
        if guard.is_empty() {
            return None;
        }

        let clean_domain = normalize_domain(domain)?;
        let &(ip, ttl) = guard.get(&(clean_domain, rtype.to_string()))?;
        match (qtype, ip) {
            (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_)) => Some((ip, ttl)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_record(
        id: i64,
        domain: &str,
        record_type: &str,
        value: &str,
        ttl: u32,
    ) -> LocalDnsRecord {
        LocalDnsRecord {
            id,
            domain: domain.to_string(),
            record_type: record_type.to_string(),
            value: value.to_string(),
            ttl,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn test_local_dns_lookup_and_normalization() {
        let store = LocalDnsStore::new();
        store.replace_all(&[
            make_record(1, "NAS.Local.", "A", "192.168.1.50", 300),
            make_record(2, "nas.local", "AAAA", "fd00::50", 600),
            // Mismatched type/ip should be ignored
            make_record(3, "bad.local", "A", "fd00::1", 300),
        ]);

        assert_eq!(
            store.lookup("nas.local", RecordType::A),
            Some((IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 300))
        );
        assert_eq!(
            store.lookup("NAS.LOCAL.", RecordType::AAAA),
            Some((IpAddr::V6("fd00::50".parse::<Ipv6Addr>().unwrap()), 600))
        );
        assert_eq!(store.lookup("nas.local", RecordType::TXT), None);
        assert_eq!(store.lookup("bad.local", RecordType::A), None);

        // International names match in both spellings
        store.replace_all(&[make_record(4, "büro.example", "A", "192.168.1.51", 300)]);
        assert!(store.lookup("xn--bro-hoa.example", RecordType::A).is_some());

        // Replacing clears old entries
        store.replace_all(&[]);
        assert_eq!(store.lookup("nas.local", RecordType::A), None);
    }
}
