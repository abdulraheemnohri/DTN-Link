//! Persisted dial-side TOFU pin store for TCPCLv4 TLS sessions —
//! Phase 42, behind the cargo feature `tls`.
//!
//! Phase 41 introduced dial-side TOFU pin learning
//! (`v4_tls::TofuClientSetup`), but the learned pin lived only in the
//! caller's hands: nothing persisted it, so every restart started
//! from zero and the "enforce from the second contact on" half of
//! TOFU was left to each caller. This module is the daemon's answer:
//!
//!   * `TofuPinStore::open(path)` loads (or creates) a simple
//!     line-based store: one `host pin-hex` entry per line, `#`
//!     comments allowed, malformed lines skipped on load.
//!   * `learn(host, pin)` records a first-contact pin and persists
//!     the store atomically (temporary file + rename, like the
//!     Phase 41 AutoCertStore), so a crash never loses trust data.
//!   * `pin_for(host)` is the enforcement lookup: the daemon dials
//!     with `TlsClientSetup::from_pin(stored_pin, host)`, which fails
//!     the TLS handshake closed against any other certificate.
//!
//! Dial policy (daemon `sync_peers`): peers on the well-known TCPCL
//! port 4556 (RFC 9174 section 8.1) are dialed with TLS per sections
//! 4.4 + 8.1 — a stored pin is enforced, an unknown peer is learned
//! via `TofuClientSetup` and its pin persisted. Peers on any other
//! port stay plaintext, so existing non-TLS deployments are
//! unaffected. An explicit `--tls-pin` (Phase 30) always wins over
//! the store.
//!
//! Honest scope: pins are keyed by the dial host (the peer EID is
//! only known after the TCPCLv4 handshake, which already rides inside
//! the TLS session); Phase 43 adds the `dtn-link tls pins list` and
//! `dtn-link tls pins remove` management commands over the same store. The store
//! trusts the local disk exactly like the keyring does.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

/// First line of a freshly created store file.
pub const FILE_HEADER: &str =
    "# dtn-link TLS TOFU pin store: one \"host pin-hex\" entry per line";

/// One learned pin: the dial host and the SHA-256 of the peer's leaf
/// certificate DER (see `dtn_tcpcl::v4_tls::cert_pin`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinEntry {
    pub host: String,
    pub pin: [u8; 32],
}

/// The persisted pin store.
#[derive(Debug, Default)]
pub struct TofuPinStore {
    path: PathBuf,
    pins: BTreeMap<String, [u8; 32]>,
}

impl TofuPinStore {
    /// Open (or create) the store at `path`. Parent directories are
    /// created as needed; a missing file is an empty store, a
    /// malformed line is skipped (never fatal).
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut pins = BTreeMap::new();
        match std::fs::read_to_string(path) {
            Ok(text) => {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let Some((host, hex)) = line.split_once(' ') else {
                        continue;
                    };
                    let host = host.trim();
                    if host.is_empty() {
                        continue;
                    }
                    if let Some(pin) = parse_pin_hex(hex.trim()) {
                        pins.insert(host.to_string(), pin);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(TofuPinStore {
            path: path.to_path_buf(),
            pins,
        })
    }

    /// The pin enforced for `host`, if one was learned.
    pub fn pin_for(&self, host: &str) -> Option<[u8; 32]> {
        self.pins.get(host).copied()
    }

    /// Record `pin` for `host` and persist. Returns true when the pin
    /// was newly learned, false when the identical pin was already
    /// stored. A DIFFERENT pin replaces the old one (deliberate: pin
    /// rotation is an operator action via remove + learn).
    pub fn learn(&mut self, host: &str, pin: [u8; 32]) -> io::Result<bool> {
        if self.pins.get(host) == Some(&pin) {
            return Ok(false);
        }
        self.pins.insert(host.to_string(), pin);
        self.persist()?;
        Ok(true)
    }

    /// Forget `host`; persists. Returns true when something was
    /// removed.
    pub fn remove(&mut self, host: &str) -> io::Result<bool> {
        if self.pins.remove(host).is_some() {
            self.persist()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// All entries, ordered by host.
    pub fn entries(&self) -> Vec<PinEntry> {
        self.pins
            .iter()
            .map(|(host, pin)| PinEntry {
                host: host.clone(),
                pin: *pin,
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.pins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    /// The store file this instance persists to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomic persist: write a temporary file next to the store, then
    /// rename over the real one (a crash never loses trust data).
    fn persist(&self) -> io::Result<()> {
        let mut body = String::from(FILE_HEADER);
        body.push('\n');
        for (host, pin) in &self.pins {
            body.push_str(host);
            body.push(' ');
            body.push_str(&pin_hex(pin));
            body.push('\n');
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// Lowercase hex of a pin (the on-disk and log-line form).
pub fn pin_hex(pin: &[u8; 32]) -> String {
    pin.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode 64 hex characters into a pin; None on anything else.
pub fn parse_pin_hex(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "dtn-daemon-pins-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn learn_persists_and_reloads() {
        let dir = temp_dir("persist");
        let path = dir.join("pins.txt");
        let mut store = TofuPinStore::open(&path).unwrap();
        assert!(store.is_empty());
        assert!(store.pin_for("localhost").is_none());

        let pin = [0xabu8; 32];
        assert!(store.learn("localhost", pin).unwrap());
        // Learning the identical pin again is a no-op...
        assert!(!store.learn("localhost", pin).unwrap());
        // ...and the same instance already enforces it.
        assert_eq!(store.pin_for("localhost"), Some(pin));
        assert_eq!(store.len(), 1);
        drop(store);

        // A fresh instance (a daemon restart) enforces the same pin.
        let store2 = TofuPinStore::open(&path).unwrap();
        assert_eq!(store2.pin_for("localhost"), Some(pin));
        assert_eq!(store2.entries().len(), 1);
        assert_eq!(store2.entries()[0].host, "localhost");
        assert_eq!(store2.entries()[0].pin, pin);
    }

    #[test]
    fn malformed_lines_are_skipped_on_load() {
        let dir = temp_dir("malformed");
        let path = dir.join("pins.txt");
        let pin = [0x01u8; 32];
        std::fs::write(
            &path,
            format!(
                "# comment\nlocalhost {}\ngarbage\nbadhost zz\n\nonlyhost\n{} peer2\n",
                pin_hex(&pin),
                pin_hex(&[0x02u8; 32])
            ),
        )
        .unwrap();
        let store = TofuPinStore::open(&path).unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store.pin_for("localhost"), Some(pin));
        assert_eq!(store.pin_for("peer2"), Some([0x02u8; 32]));
    }

    #[test]
    fn remove_forgets_and_persists() {
        let dir = temp_dir("remove");
        let path = dir.join("pins.txt");
        let mut store = TofuPinStore::open(&path).unwrap();
        store.learn("a", [1u8; 32]).unwrap();
        store.learn("b", [2u8; 32]).unwrap();
        assert!(store.remove("a").unwrap());
        assert!(!store.remove("a").unwrap());
        assert_eq!(store.len(), 1);
        drop(store);
        let store2 = TofuPinStore::open(&path).unwrap();
        assert!(store2.pin_for("a").is_none());
        assert!(store2.pin_for("b").is_some());
    }

    #[test]
    fn hex_roundtrip_rejects_bad_input() {
        let pin = [0xffu8; 32];
        assert_eq!(parse_pin_hex(&pin_hex(&pin)), Some(pin));
        assert!(parse_pin_hex("zz").is_none());
        assert!(parse_pin_hex("").is_none());
        assert!(parse_pin_hex(&"a".repeat(63)).is_none());
    }
}
