//! Automated TLE feed fetching (Phase 32) — pull current element
//! sets from a remote HTTPS feed instead of hand-placing a TLE file.
//!
//! The default feed is the CelesTrak GP API, which serves one
//! element set per requested NORAD id:
//!
//! ```no_run
//! use dtn_gateway::tle_feed::TleFeed;
//!
//! let feed = TleFeed::celestrak(25_544); // the ISS
//! let tle = feed.fetch_to_file("iss.tle".as_ref()).unwrap();
//! println!(
//!     "fetched {tle}: epoch age ~{:.1} h",
//!     tle.epoch_age_s() / 3_600.0
//! );
//! ```
//!
//! The feed body is exactly the standard element-set text (an
//! optional name line plus the two element lines), so it parses
//! with the unchanged [`Tle::parse`](crate::tle::Tle::parse) and
//! round-trips to disk as a plain TLE file that
//! `dtn-link tle passes|plan` already consumes. `fetch_if_stale`
//! adds a simple on-disk cache: a cached element set younger than
//! `max_age_s` is reused without touching the network; anything
//! older (or unparsable, or for a different NORAD id) triggers a
//! fresh fetch that is written back atomically.
//!
//! Honest scope: CelesTrak rate-limits and occasionally rotates
//! endpoints, so the URL template is configurable; there is no
//! Space-Track login flow and no refresh daemon — the feed is
//! fetched when the operator runs the CLI, and the staleness check
//! keeps repeated runs cheap.

use crate::tle::Tle;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

/// CelesTrak GP query template; `{norad}` becomes the NORAD id.
pub const CELESTRAK_GP_TEMPLATE: &str =
    "https://celestrak.org/NORAD/elements/gp.php?CATNR={norad}&FORMAT=TLE";

/// Maximum feed body we are willing to read (1 MiB: hundreds of
/// element sets would still fit).
const MAX_BODY_BYTES: u64 = 1 << 20;

/// A configurable remote TLE feed for one satellite.
#[derive(Debug, Clone, PartialEq)]
pub struct TleFeed {
    /// Feed URL template; `{norad}` is substituted with the NORAD
    /// id. A template without the marker is used as a literal URL
    /// (the NORAD-id check still applies to whatever it serves).
    pub url_template: String,
    /// The NORAD catalog id the fetched element set must carry.
    pub norad_id: u32,
    /// Per-request timeout in seconds (default 30).
    pub timeout_s: u64,
}

impl TleFeed {
    /// The CelesTrak GP API feed for one NORAD id.
    pub fn celestrak(norad_id: u32) -> TleFeed {
        TleFeed {
            url_template: CELESTRAK_GP_TEMPLATE.to_string(),
            norad_id,
            timeout_s: 30,
        }
    }

    /// A custom feed template; must be HTTPS when validated or
    /// fetched.
    pub fn new(url_template: impl Into<String>, norad_id: u32) -> TleFeed {
        TleFeed {
            url_template: url_template.into(),
            norad_id,
            timeout_s: 30,
        }
    }

    /// The concrete URL for this feed's satellite.
    pub fn url(&self) -> String {
        self.url_template
            .replace("{norad}", &self.norad_id.to_string())
    }

    /// Fail fast on misconfiguration: only HTTPS feeds are allowed
    /// (element sets arrive unauthenticated, so never fetch them in
    /// the clear) and the timeout must be positive.
    pub fn validate(&self) -> Result<(), String> {
        if !self.url_template.starts_with("https://") {
            return Err(format!(
                "TLE feed URL must use HTTPS: {}",
                self.url_template
            ));
        }
        if self.timeout_s == 0 {
            return Err("TLE feed timeout must be positive".into());
        }
        Ok(())
    }

    /// Parse a feed body (the standard element-set text) and
    /// enforce the requested NORAD id.
    pub fn parse_response(&self, body: &str) -> Result<Tle, String> {
        let tle = Tle::parse(body)?;
        if tle.norad_id != self.norad_id {
            return Err(format!(
                "feed returned NORAD {}, requested {}",
                tle.norad_id, self.norad_id
            ));
        }
        Ok(tle)
    }

    /// Fetch the raw feed body over HTTPS.
    pub fn fetch_raw(&self) -> Result<String, String> {
        self.validate()?;
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(self.timeout_s))
            .build();
        let resp = agent
            .get(&self.url())
            .call()
            .map_err(|e| format!("TLE feed request failed: {e}"))?;
        let status = resp.status();
        if status != 200 {
            return Err(format!(
                "TLE feed returned HTTP {status} for {}",
                self.url()
            ));
        }
        let mut body = String::new();
        resp.into_reader()
            .take(MAX_BODY_BYTES + 1)
            .read_to_string(&mut body)
            .map_err(|e| format!("TLE feed body read failed: {e}"))?;
        if body.len() as u64 > MAX_BODY_BYTES {
            return Err("TLE feed body exceeds 1 MiB".into());
        }
        Ok(body)
    }

    /// Fetch and parse the current element set.
    pub fn fetch(&self) -> Result<Tle, String> {
        let body = self.fetch_raw()?;
        self.parse_response(&body)
    }

    /// Fetch and persist the raw feed body as a plain TLE file that
    /// `dtn-link tle passes|plan` (and this module's cache) consume.
    pub fn fetch_to_file(&self, path: &Path) -> Result<Tle, String> {
        let body = self.fetch_raw()?;
        let tle = self.parse_response(&body)?;
        write_atomic(path, &body)?;
        Ok(tle)
    }

    /// Cached fetch: if `path` holds a parsable element set for this
    /// NORAD id whose epoch is at most `max_age_s` old, return it
    /// without touching the network; otherwise fetch fresh and
    /// (re)write the cache.
    pub fn fetch_if_stale(&self, path: &Path, max_age_s: u64) -> Result<Tle, String> {
        if let Some(tle) = cached_fresh(path, self.norad_id, max_age_s) {
            return Ok(tle);
        }
        self.fetch_to_file(path)
    }
}

/// A cached element set that is usable: it parses, it is for the
/// requested NORAD id, and its epoch is within `max_age_s` of now.
fn cached_fresh(path: &Path, norad_id: u32, max_age_s: u64) -> Option<Tle> {
    let body = std::fs::read_to_string(path).ok()?;
    let tle = Tle::parse(&body).ok()?;
    if tle.norad_id != norad_id {
        return None;
    }
    (tle.epoch_age_s() <= max_age_s as f64).then_some(tle)
}

/// Write the feed body (write-then-rename, so a failed fetch can
/// never leave a truncated cache file behind).
fn write_atomic(path: &Path, body: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("cache directory: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, body).map_err(|e| format!("cache write: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cache rename: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const ISS_TLE: &str = "ISS (ZARYA)\n\
        1 25544U 98067A   24300.51782528  .00016717  00000+0  30777-3 0  9993\n\
        2 25544  51.6400 208.9163 0006317  69.9862 290.2588 15.49660025472736\n";

    fn cache_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "dtn-tle-feed-test-{tag}-{}.tle",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn celestrak_template_substitutes_the_norad_id() {
        let feed = TleFeed::celestrak(25_544);
        assert_eq!(
            feed.url(),
            "https://celestrak.org/NORAD/elements/gp.php?CATNR=25544&FORMAT=TLE"
        );
        assert_eq!(feed.norad_id, 25_544);
        assert_eq!(feed.timeout_s, 30);
    }

    #[test]
    fn custom_urls_are_used_verbatim() {
        let feed = TleFeed::new("https://example.net/tle/{norad}.txt", 99_999);
        assert_eq!(feed.url(), "https://example.net/tle/99999.txt");
    }

    #[test]
    fn only_https_feeds_validate() {
        assert!(TleFeed::celestrak(25_544).validate().is_ok());
        assert!(TleFeed::new("http://example.net/{norad}", 1)
            .validate()
            .is_err());
        assert!(TleFeed::new("ftp://example.net/{norad}", 1)
            .validate()
            .is_err());
        let mut zero = TleFeed::celestrak(25_544);
        zero.timeout_s = 0;
        assert!(zero.validate().is_err());
    }

    #[test]
    fn parses_a_celestrak_body_and_checks_the_norad_id() {
        let feed = TleFeed::celestrak(25_544);
        let tle = feed.parse_response(ISS_TLE).unwrap();
        assert_eq!(tle.norad_id, 25_544);
        assert_eq!(tle.name.as_deref(), Some("ISS (ZARYA)"));
        // A body for a different satellite is rejected.
        let wrong = ISS_TLE.replace("25544", "25545");
        assert!(feed.parse_response(&wrong).is_err());
        // Not an element set at all: rejected.
        assert!(feed.parse_response("<html>maintenance</html>").is_err());
    }

    #[test]
    fn a_fresh_cache_is_used_without_the_network() {
        let path = cache_path("fresh");
        std::fs::write(&path, ISS_TLE).unwrap();
        let feed = TleFeed::celestrak(25_544);
        // The ISS element epoch is long past, so only a huge max-age
        // accepts the cache; that path must never touch the network.
        let fresh = feed.fetch_if_stale(&path, 10 * 365 * 86_400).unwrap();
        assert_eq!(fresh.norad_id, 25_544);
        assert!(fresh.epoch_age_s() > 0.0);
        // A cache file for a different satellite is never served.
        assert!(cached_fresh(&path, 25_545, 10 * 365 * 86_400).is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cache_write_renames_atomically_and_creates_directories() {
        let root = std::env::temp_dir().join(format!("dtn-tle-feed-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let path = root.join("sub").join("x.tle");
        write_atomic(&path, ISS_TLE).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), ISS_TLE);
        assert!(!root.join("sub").join("x.tmp").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn element_age_is_reported_against_the_epoch() {
        let feed = TleFeed::celestrak(25_544);
        let tle = feed.parse_response(ISS_TLE).unwrap();
        let age = tle.epoch_age_s();
        // Epoch 2024-10-26; by now (2026) it is years stale.
        assert!(age > 365.0 * 86_400.0, "age {age}");
    }
}
