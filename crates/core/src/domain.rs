//! One canonical spelling for domain names: lowercase ASCII, no trailing dot,
//! international names as Punycode (the form DNS queries use).

/// Canonical form of `raw`, or `None` if no DNS query can carry that name.
/// Accepts letters, digits, `-` and `_`, in labels of 1 to 63 bytes.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let name = raw.trim().trim_end_matches('.');
    let ascii = if name.is_ascii() {
        name.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii(name).ok()?
    };
    is_valid(&ascii).then_some(ascii)
}

fn is_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Yields `domain` itself followed by each parent domain on label boundaries:
/// `a.b.c` -> `a.b.c`, `b.c`, `c`. O(labels), no allocation.
pub fn suffixes(domain: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(domain);
    std::iter::from_fn(move || {
        let current = next.filter(|s| !s.is_empty())?;
        next = current.find('.').map(|pos| &current[pos + 1..]);
        Some(current)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffixes_walks_labels() {
        assert_eq!(
            suffixes("a.b.c").collect::<Vec<_>>(),
            vec!["a.b.c", "b.c", "c"]
        );
        assert_eq!(suffixes("").count(), 0);
    }

    #[test]
    fn unicode_and_punycode_share_one_form() {
        for name in [
            "bücher.example",
            "BÜCHER.example.",
            "xn--bcher-kva.example",
            "XN--BCHER-KVA.Example",
        ] {
            assert_eq!(
                normalize_domain(name).as_deref(),
                Some("xn--bcher-kva.example"),
                "{name}"
            );
        }
    }

    #[test]
    fn rejects_names_no_query_can_carry() {
        let long_label = format!("{}.test", "a".repeat(64));
        for name in [
            "",
            ".",
            "a..test",
            ".a.test",
            "a b.test",
            "a.test/x",
            "*.a.test",
            "a.test$x",
            "a.test#x",
            long_label.as_str(),
        ] {
            assert_eq!(normalize_domain(name), None, "{name}");
        }
        assert_eq!(
            normalize_domain("_dmarc.a-1.test").as_deref(),
            Some("_dmarc.a-1.test")
        );
    }
}
