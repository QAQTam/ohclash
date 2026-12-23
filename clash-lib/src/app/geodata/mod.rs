use super::http_client::{HttpClient, download_to_temp, forces_download};
use crate::{Error, app::router::rules::geodata::DomainGroupMatcher};
use geodata_proto::domain::Type;
use prost::{
    Message,
    bytes::Buf,
    encoding::{DecodeContext, WireType, decode_key, decode_length_delimiter, skip_field},
};
use std::{collections::HashSet, path::Path, time::Duration};
use tempfile::NamedTempFile;
use tracing::{debug, warn};

pub const DEFAULT_GEOSITE_DOWNLOAD_URLS: &[&str] = &[
    "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
];

pub(crate) mod geodata_proto {
    include!(concat!(env!("OUT_DIR"), "/geodata.rs"));
}

pub(crate) fn compile_domain_regex(pattern: &str) -> crate::Result<regex::Regex> {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .map_err(|e| Error::InvalidConfig(format!("invalid regex: {e}")))
}

pub struct GeoData {
    cache: geodata_proto::GeoSiteList,
}

pub type GeoDataLookup = std::sync::Arc<dyn GeoDataLookupTrait + Send + Sync>;

#[cfg_attr(test, mockall::automock)]
pub trait GeoDataLookupTrait {
    fn matcher(&self, code: &str) -> crate::Result<Box<dyn DomainGroupMatcher>>;
}

impl GeoDataLookupTrait for GeoData {
    fn matcher(&self, code: &str) -> crate::Result<Box<dyn DomainGroupMatcher>> {
        Ok(Box::new(self.compile(code)?))
    }
}

impl GeoData {
    pub(crate) fn get(&self, list: &str) -> Option<&geodata_proto::GeoSite> {
        self.cache
            .entry
            .iter()
            .find(|x| x.country_code.eq_ignore_ascii_case(list))
    }

    pub async fn new(
        path: &Path,
        urls: &[impl AsRef<str>],
        client: &HttpClient,
    ) -> Result<Self, Error> {
        Self::new_selected(path, urls, client, None).await
    }

    pub async fn new_selected(
        path: &Path,
        urls: &[impl AsRef<str>],
        client: &HttpClient,
        wanted_codes: Option<&HashSet<String>>,
    ) -> Result<Self, Error> {
        debug!("geosite path: {}", path.display());
        if path.exists() && !urls.iter().any(|url| forces_download(url.as_ref())) {
            return match wanted_codes {
                Some(codes) => Self::from_file_selected(path, codes).await,
                None => Self::from_file(path).await,
            };
        }
        let parent = path.parent().unwrap_or(Path::new("."));
        let (file, sites) =
            Self::download(urls, parent, client).await.map_err(|e| {
                Error::InvalidConfig(format!("geosite download failed: {e}"))
            })?;
        file.persist(path).map_err(|e| e.error)?;
        Ok(match wanted_codes {
            Some(codes) => sites.retain_codes(codes),
            None => sites,
        })
    }

    pub(crate) async fn download(
        urls: &[impl AsRef<str>],
        parent: &Path,
        client: &HttpClient,
    ) -> anyhow::Result<(NamedTempFile, Self)> {
        let mut mirrors = urls.iter().peekable();
        while let Some(url) = mirrors.next() {
            let attempt = async {
                let file = download_to_temp(url.as_ref(), parent, client).await?;
                tokio::task::spawn_blocking(move || {
                    let sites = Self::open_verified(file.path())?;
                    Ok((file, sites))
                })
                .await?
            };
            if mirrors.peek().is_none() {
                return attempt.await;
            }
            // Leave time for the fallback within the updater's overall
            // deadline.
            match tokio::time::timeout(Duration::from_secs(20), attempt).await {
                Ok(Ok(candidate)) => return Ok(candidate),
                Ok(Err(e)) => {
                    warn!("GeoSite mirror failed, trying the next URL: {e}")
                }
                Err(_) => warn!("GeoSite mirror timed out, trying the next URL"),
            }
        }
        anyhow::bail!("no GeoSite download URLs configured")
    }

    pub(crate) fn open_verified(path: &Path) -> Result<Self, Error> {
        let sites = Self::decode(&std::fs::read(path)?)?;
        sites.validate()?;
        Ok(sites)
    }

    pub async fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let bytes = tokio::fs::read(path).await?;
        Self::decode(&bytes)
    }

    pub async fn from_file_selected<P: AsRef<Path>>(
        path: P,
        wanted_codes: &HashSet<String>,
    ) -> Result<Self, Error> {
        if wanted_codes.is_empty() {
            return Ok(Self {
                cache: geodata_proto::GeoSiteList::default(),
            });
        }
        let path = path.as_ref().to_path_buf();
        let wanted = wanted_codes.clone();
        tokio::task::spawn_blocking(move || {
            let bytes = std::fs::read(&path)?;
            Self::decode_selected(&bytes, &wanted)
        })
        .await
        .map_err(|e| Error::Operation(format!("geosite decode task failed: {e}")))?
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let cache = geodata_proto::GeoSiteList::decode(bytes).map_err(|x| {
            Error::InvalidConfig(format!("geosite decode failed: {x}"))
        })?;
        Ok(Self { cache })
    }

    /// Decodes only the `GeoSite` entries whose `country_code` matches
    /// `wanted_codes` (case-insensitively), skipping every other submessage
    /// without allocating its `Domain` list.
    pub fn decode_selected(
        bytes: &[u8],
        wanted_codes: &HashSet<String>,
    ) -> Result<Self, Error> {
        if wanted_codes.is_empty() {
            return Ok(Self {
                cache: geodata_proto::GeoSiteList::default(),
            });
        }
        let mut buf = bytes;
        let ctx = DecodeContext::default();
        let mut entry = Vec::with_capacity(wanted_codes.len());
        while buf.has_remaining() {
            let (tag, wire_type) = decode_key(&mut buf).map_err(|x| {
                Error::InvalidConfig(format!("geosite decode failed: {x}"))
            })?;
            if tag == 1 && wire_type == WireType::LengthDelimited {
                let len = decode_length_delimiter(&mut buf).map_err(|x| {
                    Error::InvalidConfig(format!("geosite decode failed: {x}"))
                })?;
                if buf.len() < len {
                    return Err(Error::InvalidConfig(
                        "geosite decode failed: buffer underflow".into(),
                    ));
                }
                let entry_bytes = &buf[..len];
                buf.advance(len);
                let code = peek_country_code(entry_bytes)?;
                if code.is_some_and(|c| {
                    wanted_codes.iter().any(|w| w.eq_ignore_ascii_case(c))
                }) {
                    let site = geodata_proto::GeoSite::decode(entry_bytes).map_err(
                        |x| Error::InvalidConfig(format!("geosite decode failed: {x}")),
                    )?;
                    entry.push(site);
                }
            } else {
                skip_field(wire_type, tag, &mut buf, ctx.clone()).map_err(|x| {
                    Error::InvalidConfig(format!("geosite decode failed: {x}"))
                })?;
            }
        }
        Ok(Self {
            cache: geodata_proto::GeoSiteList { entry },
        })
    }

    fn retain_codes(mut self, wanted_codes: &HashSet<String>) -> Self {
        self.cache.entry.retain(|site| {
            wanted_codes
                .iter()
                .any(|w| w.eq_ignore_ascii_case(&site.country_code))
        });
        self
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.cache.entry.is_empty() {
            return Err(Error::InvalidConfig("empty geosite database".into()));
        }
        for site in &self.cache.entry {
            if site.country_code.trim().is_empty() {
                return Err(Error::InvalidConfig("invalid geosite entry".into()));
            }
            for domain in &site.domain {
                let kind = Type::try_from(domain.r#type).map_err(|_| {
                    Error::InvalidConfig("invalid geosite entry".into())
                })?;
                if domain.value.is_empty() {
                    return Err(Error::InvalidConfig(
                        "invalid geosite entry".into(),
                    ));
                }
                if kind == Type::Regex {
                    compile_domain_regex(&domain.value)?;
                }
            }
        }
        Ok(())
    }
}

fn peek_country_code(mut bytes: &[u8]) -> Result<Option<&str>, Error> {
    let ctx = DecodeContext::default();
    while bytes.has_remaining() {
        let (tag, wire_type) = decode_key(&mut bytes).map_err(|x| {
            Error::InvalidConfig(format!("geosite decode failed: {x}"))
        })?;
        if tag == 1 && wire_type == WireType::LengthDelimited {
            let len = decode_length_delimiter(&mut bytes).map_err(|x| {
                Error::InvalidConfig(format!("geosite decode failed: {x}"))
            })?;
            if bytes.len() < len {
                return Err(Error::InvalidConfig(
                    "geosite decode failed: buffer underflow".into(),
                ));
            }
            let code = std::str::from_utf8(&bytes[..len]).map_err(|_| {
                Error::InvalidConfig("geosite decode failed: invalid utf-8".into())
            })?;
            return Ok(Some(code));
        }
        skip_field(wire_type, tag, &mut bytes, ctx.clone()).map_err(|x| {
            Error::InvalidConfig(format!("geosite decode failed: {x}"))
        })?;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use geodata_proto::{Domain, GeoSite, GeoSiteList};

    fn make_site(code: &str, domain: &str) -> GeoSite {
        GeoSite {
            country_code: code.to_owned(),
            domain: vec![Domain {
                r#type: Type::Domain.into(),
                value: domain.to_owned(),
                attribute: vec![],
            }],
        }
    }

    #[test]
    fn decode_selected_keeps_only_wanted_categories() {
        let bytes = GeoSiteList {
            entry: vec![
                make_site("GOOGLE", "google.com"),
                make_site("CN", "baidu.com"),
                make_site("TELEGRAM", "t.me"),
            ],
        }
        .encode_to_vec();

        let wanted: HashSet<String> = ["cn".to_owned()].into_iter().collect();
        let data = GeoData::decode_selected(&bytes, &wanted).unwrap();
        assert_eq!(data.cache.entry.len(), 1);
        assert!(data.get("cn").is_some());
        assert!(data.get("google").is_none());
        assert!(data.get("telegram").is_none());
    }

    #[test]
    fn decode_selected_empty_wanted_skips_entries() {
        let bytes = b"not even parsed when wanted is empty";
        let wanted = HashSet::new();
        let data = GeoData::decode_selected(bytes, &wanted).unwrap();
        assert!(data.cache.entry.is_empty());
    }

    #[test]
    fn decode_selected_rejects_truncated_entry() {
        // field 1 (length-delimited), len 10, only 2 bytes present
        let bytes = b"\x0a\x0a\x0a\x01";
        let wanted: HashSet<String> = ["cn".to_owned()].into_iter().collect();
        assert!(GeoData::decode_selected(bytes, &wanted).is_err());
    }
}
