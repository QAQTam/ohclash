use crate::app::{
    geodata::geodata_proto::{Domain, domain::Type},
    router::rules::geodata::str_matcher::{Matcher, try_new_matcher},
};
use aho_corasick::AhoCorasick;
use std::collections::HashSet;

pub trait DomainGroupMatcher: Send + Sync {
    fn apply(&self, domain: &str) -> bool;
}

/// Compact immutable domain suffix matcher backed by a single sorted,
/// deduplicated arena of reversed lowercased domains (`Box<[u8]>`) and a `u32`
/// offset table. Uses ~1.7 MB for `geosite:cn` (110k domains) instead of
/// ~35–45 MB in `radix_trie::Trie`.
struct CompactSuffixSet {
    bytes: Box<[u8]>,
    offsets: Box<[u32]>,
}

impl CompactSuffixSet {
    fn build<'a>(domains: impl IntoIterator<Item = &'a str>) -> Result<Self, crate::Error> {
        let mut arena = Vec::new();
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut tmp = Vec::new();

        for raw in domains {
            reverse_normalized_domain(raw, &mut tmp);
            if tmp.is_empty() {
                continue;
            }
            let start = u32::try_from(arena.len()).map_err(|_| {
                crate::Error::InvalidConfig("geosite suffix table too large".into())
            })?;
            let len = u32::try_from(tmp.len()).map_err(|_| {
                crate::Error::InvalidConfig("geosite domain entry too large".into())
            })?;
            arena.extend_from_slice(&tmp);
            ranges.push((start, len));
        }

        if ranges.is_empty() {
            return Ok(Self {
                bytes: Box::new([]),
                offsets: Box::new([0]),
            });
        }

        ranges.sort_unstable_by(|&(a_s, a_l), &(b_s, b_l)| {
            let a = &arena[a_s as usize..(a_s + a_l) as usize];
            let b = &arena[b_s as usize..(b_s + b_l) as usize];
            a.cmp(b)
        });
        ranges.dedup_by(|&mut (a_s, a_l), &mut (b_s, b_l)| {
            arena[a_s as usize..(a_s + a_l) as usize]
                == arena[b_s as usize..(b_s + b_l) as usize]
        });

        let total_bytes: usize = ranges.iter().map(|&(_, l)| l as usize).sum();
        let mut bytes = Vec::with_capacity(total_bytes);
        let mut offsets = Vec::with_capacity(ranges.len() + 1);
        offsets.push(0u32);
        for (start, len) in ranges {
            let slice = &arena[start as usize..(start + len) as usize];
            bytes.extend_from_slice(slice);
            let next = u32::try_from(bytes.len()).map_err(|_| {
                crate::Error::InvalidConfig("geosite suffix table too large".into())
            })?;
            offsets.push(next);
        }

        Ok(Self {
            bytes: bytes.into_boxed_slice(),
            offsets: offsets.into_boxed_slice(),
        })
    }

    #[inline]
    fn contains_exact(&self, target: &[u8]) -> bool {
        let count = self.offsets.len().saturating_sub(1);
        if count == 0 {
            return false;
        }
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let start = self.offsets[mid] as usize;
            let end = self.offsets[mid + 1] as usize;
            match self.bytes[start..end].cmp(target) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }

    fn matches(&self, domain: &str) -> bool {
        if self.offsets.len() <= 1 {
            return false;
        }
        let trimmed = domain.trim().trim_start_matches('.').trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.len() <= 256 && trimmed.is_ascii() {
            let mut buf = [0u8; 256];
            for (dst, &src) in buf[..trimmed.len()]
                .iter_mut()
                .zip(trimmed.as_bytes().iter().rev())
            {
                *dst = src.to_ascii_lowercase();
            }
            return self.matches_reversed(&buf[..trimmed.len()]);
        }
        let mut reversed = Vec::with_capacity(trimmed.len());
        reverse_normalized_domain(trimmed, &mut reversed);
        self.matches_reversed(&reversed)
    }

    fn matches_reversed(&self, rev: &[u8]) -> bool {
        for (i, &b) in rev.iter().enumerate() {
            if b == b'.' && self.contains_exact(&rev[..i]) {
                return true;
            }
        }
        self.contains_exact(rev)
    }
}

fn reverse_normalized_domain(domain: &str, out: &mut Vec<u8>) {
    out.clear();
    let trimmed = domain.trim().trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty() {
        return;
    }
    out.reserve(trimmed.len());
    if trimmed.is_ascii() {
        for &b in trimmed.as_bytes().iter().rev() {
            out.push(b.to_ascii_lowercase());
        }
    } else {
        let mut utf8 = [0u8; 4];
        for c in trimmed.chars().rev() {
            let lower = c.to_ascii_lowercase();
            out.extend_from_slice(lower.encode_utf8(&mut utf8).as_bytes());
        }
    }
}

pub struct SuccinctMatcherGroup {
    exact: HashSet<String>,
    suffix_set: CompactSuffixSet,
    plain_ac: Option<AhoCorasick>,
    regex_matchers: Vec<Box<dyn Matcher>>,
    not: bool,
}

impl SuccinctMatcherGroup {
    pub fn try_new<'a>(
        domains: impl IntoIterator<Item = &'a Domain>,
        not: bool,
    ) -> Result<Self, crate::Error> {
        let mut exact = HashSet::new();
        let mut suffix_domains = Vec::new();
        let mut plain_patterns = Vec::new();
        let mut regex_matchers = Vec::new();

        for domain in domains {
            let t = Type::try_from(domain.r#type).map_err(|x| {
                crate::Error::InvalidConfig(format!("invalid domain type: {x}"))
            })?;

            match t {
                Type::Plain => {
                    plain_patterns.push(domain.value.as_str());
                }
                Type::Regex => {
                    let matcher = try_new_matcher(domain.value.clone(), t)?;
                    regex_matchers.push(matcher);
                }
                Type::Domain => {
                    suffix_domains.push(domain.value.as_str());
                }
                Type::Full => {
                    exact.insert(domain.value.to_ascii_lowercase());
                }
            }
        }

        let suffix_set = CompactSuffixSet::build(suffix_domains)?;

        let plain_ac = if !plain_patterns.is_empty() {
            Some(
                aho_corasick::AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&plain_patterns)
                    .map_err(|e| {
                        crate::Error::InvalidConfig(format!(
                            "geosite matcher build failed: {e}"
                        ))
                    })?,
            )
        } else {
            None
        };

        Ok(SuccinctMatcherGroup {
            exact,
            suffix_set,
            plain_ac,
            regex_matchers,
            not,
        })
    }
}

impl DomainGroupMatcher for SuccinctMatcherGroup {
    fn apply(&self, domain: &str) -> bool {
        let is_matched = (!self.exact.is_empty()
            && self.exact.contains(&domain.to_ascii_lowercase()))
            || self.suffix_set.matches(domain)
            || self.plain_ac.as_ref().is_some_and(|ac| ac.is_match(domain))
            || self.regex_matchers.iter().any(|m| m.matches(domain));

        if self.not { !is_matched } else { is_matched }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_suffix_set_matches_exact_subdomains_and_tlds() {
        let set = CompactSuffixSet::build([
            "google.com",
            "mail.google.com",
            "google.com", // duplicate
            ".cn",
            "例.jp",
        ])
        .unwrap();

        assert!(set.matches("google.com"));
        assert!(set.matches("GOOGLE.COM"));
        assert!(set.matches("www.google.com"));
        assert!(set.matches("a.b.mail.google.com"));
        assert!(set.matches("baidu.cn"));
        assert!(set.matches("cn"));
        assert!(set.matches("sub.例.JP"));

        assert!(!set.matches("fakegoogle.com"));
        assert!(!set.matches("google.com.org"));
        assert!(!set.matches("fcn"));
        assert!(!set.matches("example.com"));
        assert!(!set.matches(""));
    }
}
