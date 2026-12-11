use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

/// Normalize a MAC address into lowercase `xx:xx:xx:xx:xx:xx` format.
/// Accepts `:` or `-` separators and 1–2 hex digits per octet (macOS `arp` often omits leading zeroes).
/// Rejects all-zero (`00:00:00:00:00:00`) and broadcast (`ff:ff:ff:ff:ff:ff`) addresses.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let sep = if trimmed.contains(':') {
        ':'
    } else if trimmed.contains('-') {
        '-'
    } else {
        return None;
    };

    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }

    let mut octets = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        octets[i] = u8::from_str_radix(part, 16).ok()?;
    }

    if octets == [0, 0, 0, 0, 0, 0] || octets == [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] {
        return None;
    }

    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

/// Cross-platform in-memory ARP / MAC address cache.
/// Never runs subprocesses on the DNS hot path; updated periodically in the background.
#[derive(Default)]
pub struct ArpTable {
    entries: RwLock<HashMap<IpAddr, String>>,
}

impl ArpTable {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entries: RwLock::new(HashMap::new()),
        })
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.entries.read().get(&ip).cloned()
    }

    pub fn all_entries(&self) -> Vec<(String, String)> {
        let guard = self.entries.read();
        let mut items: Vec<(String, String)> = guard
            .iter()
            .map(|(ip, mac)| (ip.to_string(), mac.clone()))
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items
    }

    pub async fn refresh(&self) {
        match tokio::task::spawn_blocking(read_os_arp_table).await {
            Ok(map) => {
                debug!("Refreshed ARP table: {} entries", map.len());
                *self.entries.write() = map;
            }
            Err(e) => {
                debug!("ARP refresh task failed: {}", e);
            }
        }
    }

    pub fn spawn_background_refresh(self: Arc<Self>, interval_secs: u64) {
        tokio::spawn(async move {
            self.refresh().await;
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.tick().await; // skip immediate first tick
            loop {
                ticker.tick().await;
                self.refresh().await;
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn read_os_arp_table() -> HashMap<IpAddr, String> {
    let mut map = HashMap::new();
    let Ok(content) = std::fs::read_to_string("/proc/net/arp") else {
        return map;
    };
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            // Column 2 is Flags; 0x0 means incomplete/invalid entry
            if cols[2] == "0x0" {
                continue;
            }
            if let (Ok(ip), Some(mac)) = (cols[0].parse::<IpAddr>(), normalize_mac(cols[3])) {
                map.insert(ip, mac);
            }
        }
    }
    map
}

#[cfg(target_os = "macos")]
fn read_os_arp_table() -> HashMap<IpAddr, String> {
    let mut map = HashMap::new();
    let Ok(output) = std::process::Command::new("arp").arg("-an").output() else {
        return map;
    };
    if !output.status.success() {
        return map;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    // macOS format: "? (192.168.1.10) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"
    for line in text.lines() {
        let Some(lparen) = line.find('(') else {
            continue;
        };
        let Some(rparen) = line[lparen + 1..].find(')') else {
            continue;
        };
        let ip_str = &line[lparen + 1..lparen + 1 + rparen];
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };

        let rest = &line[lparen + 1 + rparen + 1..];
        let Some(at_pos) = rest.find(" at ") else {
            continue;
        };
        let after_at = rest[at_pos + 4..].trim_start();
        let Some(mac_token) = after_at.split_whitespace().next() else {
            continue;
        };
        if let Some(mac) = normalize_mac(mac_token) {
            map.insert(ip, mac);
        }
    }
    map
}

#[cfg(target_os = "windows")]
fn read_os_arp_table() -> HashMap<IpAddr, String> {
    let mut map = HashMap::new();
    let Ok(output) = std::process::Command::new("arp").arg("-a").output() else {
        return map;
    };
    if !output.status.success() {
        return map;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    // Windows format: "  192.168.1.10          aa-bb-cc-dd-ee-ff     dynamic"
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 {
            if let (Ok(ip), Some(mac)) = (cols[0].parse::<IpAddr>(), normalize_mac(cols[1])) {
                map.insert(ip, mac);
            }
        }
    }
    map
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn read_os_arp_table() -> HashMap<IpAddr, String> {
    HashMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_mac() {
        assert_eq!(
            normalize_mac("AA:b:C:1:2:FF"),
            Some("aa:0b:0c:01:02:ff".to_string())
        );
        assert_eq!(
            normalize_mac("aa-bb-cc-dd-ee-ff"),
            Some("aa:bb:cc:dd:ee:ff".to_string())
        );
        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(normalize_mac("(incomplete)"), None);
    }
}
