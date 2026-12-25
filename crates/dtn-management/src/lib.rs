successfully downloaded text file (SHA: 575e2ed7b9766ee060aae602450821c97dacaa32)//! Phase 33 — network-wide management plane.
//!
//! Every node can publish a compact management snapshot of itself as
//! an ordinary store-carry-forward bundle payload (wire format
//! "DTNM1"), and a designated collector node ingests those payloads
//! into a local inventory database:
//!
//!   [5-byte magic "DTNM1"]
//!   [u16 BE eid length][eid UTF-8 bytes]
//!   [u64 BE reported-at (unix seconds)]
//!   [u16 BE metric count]
//!   per metric:
//!     [u16 BE key length][key UTF-8 bytes][u64 BE value]
//!
//! decode() is strict: exact lengths, no trailing bytes, bounded EID
//! and metric keys, at most MAX_METRICS entries, duplicate metric
//! keys rejected. A snapshot is built from the real node state
//! (HealthReport totals + ContactLog aggregates), never from
//! hand-written numbers, so the inventory reflects what the daemons
//! actually recorded.
//!
//! The collector-side Inventory is a SQLite table keyed by node EID.
//! Ingest is monotonic: an older snapshot never replaces a newer one.
//!
//! Honest scope: snapshots travel as ordinary bundles under whatever
//! routing strategy the network runs; collection happens when the
//! operator (or a cron job) runs "dtn-link manage collect" on the
//! collector. There is no long-running management service yet.

use dtn_core::Node;
use dtn_diagnostics::{ContactLog, HealthReport};
use rusqlite::{params, Connection};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// DTNM1 wire format
// ---------------------------------------------------------------------------

/// Wire-format magic prefix for management snapshot payloads.
pub const MAGIC: &[u8; 5] = b"DTNM1";
/// Maximum metrics per snapshot.
pub const MAX_METRICS: usize = 64;
/// Maximum node EID length in bytes (UTF-8).
pub const MAX_EID_BYTES: usize = 256;
/// Maximum metric-key length in bytes (UTF-8).
pub const MAX_KEY_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSnapshot {
    pub node_eid: String,
    pub reported_at: u64,
    /// BTreeMap so encoding order is deterministic.
    pub metrics: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MgmtError {
    TooShort,
    BadMagic,
    TooManyMetrics,
    EidError,
    KeyError,
    DuplicateMetric,
    LengthMismatch,
}

impl std::fmt::Display for MgmtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MgmtError::TooShort => write!(f, "management snapshot payload truncated"),
            MgmtError::BadMagic => write!(f, "not a management snapshot payload (bad magic)"),
            MgmtError::TooManyMetrics => {
                write!(f, "management snapshot carries too many metrics (max {MAX_METRICS})")
            }
            MgmtError::EidError => write!(
                f,
                "management snapshot has an invalid node EID (empty, over {MAX_EID_BYTES} bytes or not UTF-8)"
            ),
            MgmtError::KeyError => write!(
                f,
                "management snapshot has an invalid metric key (empty, over {MAX_KEY_BYTES} bytes or not UTF-8)"
            ),
            MgmtError::DuplicateMetric => write!(f, "management snapshot repeats one metric key"),
            MgmtError::LengthMismatch => {
                write!(f, "management snapshot length fields do not match the payload")
            }
        }
    }
}

impl std::error::Error for MgmtError {}

fn validate_text(field: &str, cap: usize, err: MgmtError) -> Result<(), MgmtError> {
    if field.is_empty() || field.len() > cap || field.chars().any(|c| c.is_control()) {
        return Err(err);
    }
    Ok(())
}

impl NodeSnapshot {
    /// A snapshot for "node_eid" reported at unix time "reported_at".
    pub fn new(
        node_eid: String,
        reported_at: u64,
        metrics: BTreeMap<String, u64>,
    ) -> Result<Self, MgmtError> {
        validate_text(&node_eid, MAX_EID_BYTES, MgmtError::EidError)?;
        if metrics.len() > MAX_METRICS {
            return Err(MgmtError::TooManyMetrics);
        }
        for key in metrics.keys() {
            validate_text(key, MAX_KEY_BYTES, MgmtError::KeyError)?;
        }
        Ok(NodeSnapshot {
            node_eid,
            reported_at,
            metrics,
        })
    }

    /// Build a snapshot from the real state of a node: the store-wide
    /// health totals plus, when a contact log is available, the
    /// aggregate contact counters. "soon" is the expiring-soon horizon
    /// in seconds handed to HealthReport::scan.
    pub fn scan_node(
        node: &Node,
        contact_log: Option<&ContactLog>,
        now: u64,
        soon: u64,
    ) -> Result<Self, rusqlite::Error> {
        let health = HealthReport::scan(node, now, soon)?;
        let mut metrics = BTreeMap::new();
        metrics.insert("bundles_total".to_string(), health.total_bundles as u64);
        metrics.insert("bundles_delivered".to_string(), health.delivered as u64);
        metrics.insert("pending_inbox".to_string(), health.pending_inbox as u64);
        metrics.insert("expired_now".to_string(), health.expired_now as u64);
        metrics.insert("expiring_soon".to_string(), health.expiring_soon as u64);
        metrics.insert("corrupt_rows".to_string(), health.corrupt_rows as u64);
        metrics.insert("store_bytes".to_string(), health.store_bytes as u64);
        if let Some(log) = contact_log {
            let peers = log.summary()?;
            let mut contacts = 0u64;
            let mut successful = 0u64;
            let mut sent = 0u64;
            let mut received = 0u64;
            let mut resumes = 0u64;
            for p in peers {
                contacts += p.contacts as u64;
                successful += p.successful as u64;
                sent += p.total_sent as u64;
                received += p.total_received as u64;
                // Phase 50: how many interrupted transfers were saved
                // as reactive-fragment resume tails for later contacts.
                resumes += p.total_resumes as u64;
            }
            metrics.insert("contacts_total".to_string(), contacts);
            metrics.insert("contacts_successful".to_string(), successful);
            metrics.insert("bundles_sent".to_string(), sent);
            metrics.insert("bundles_received".to_string(), received);
            metrics.insert("resumes_stored".to_string(), resumes);
            // Phase 56/57: per-link-family contact totals so the
            // network inventory shows how much traffic flows over
            // radio links (Bluetooth SPP/RFCOMM, Wi-Fi Direct group
            // owners and LoRa/serial radio modems).
            // kind_totals reports every family, so the metrics are
            // present (0) even without radio contacts and collector
            // totals stay aligned across snapshots.
            for (kind, kind_contacts, _) in log.kind_totals()? {
                let key = match kind {
                    dtn_diagnostics::Kind::Bluetooth => "contacts_bt",
                    dtn_diagnostics::Kind::WifiDirect => "contacts_wfd",
                    dtn_diagnostics::Kind::Lora => "contacts_lora",
                    _ => continue,
                };
                metrics.insert(key.to_string(), kind_contacts as u64);
            }
        }
        Ok(NodeSnapshot {
            node_eid: node.eid().as_uri(),
            reported_at: now,
            metrics,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            5 + 2
                + self.node_eid.len()
                + 8
                + 2
                + self
                    .metrics
                    .iter()
                    .map(|(k, _)| 2 + k.len() + 8)
                    .sum::<usize>(),
        );
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.node_eid.len() as u16).to_be_bytes());
        out.extend_from_slice(self.node_eid.as_bytes());
        out.extend_from_slice(&self.reported_at.to_be_bytes());
        out.extend_from_slice(&(self.metrics.len() as u16).to_be_bytes());
        for (key, value) in &self.metrics {
            out.extend_from_slice(&(key.len() as u16).to_be_bytes());
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(&value.to_be_bytes());
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, MgmtError> {
        // Smallest possible payload: magic + eid len + reported-at + metric count.
        if data.len() < 5 + 2 + 8 + 2 {
            return Err(MgmtError::TooShort);
        }
        if &data[..5] != MAGIC {
            return Err(MgmtError::BadMagic);
        }
        let eid_len = u16::from_be_bytes([data[5], data[6]]) as usize;
        let mut idx = 7usize;
        if eid_len == 0 || eid_len > MAX_EID_BYTES || data.len() < idx + eid_len {
            return Err(MgmtError::EidError);
        }
        let node_eid =
            std::str::from_utf8(&data[idx..idx + eid_len]).map_err(|_| MgmtError::EidError)?;
        validate_text(node_eid, MAX_EID_BYTES, MgmtError::EidError)?;
        idx += eid_len;
        if data.len() < idx + 8 {
            return Err(MgmtError::TooShort);
        }
        let reported_at = u64::from_be_bytes(data[idx..idx + 8].try_into().unwrap());
        idx += 8;
        if data.len() < idx + 2 {
            return Err(MgmtError::TooShort);
        }
        let count = u16::from_be_bytes(data[idx..idx + 2].try_into().unwrap()) as usize;
        idx += 2;
        if count > MAX_METRICS {
            return Err(MgmtError::TooManyMetrics);
        }
        let mut metrics = BTreeMap::new();
        for _ in 0..count {
            if data.len() < idx + 2 {
                return Err(MgmtError::TooShort);
            }
            let klen = u16::from_be_bytes(data[idx..idx + 2].try_into().unwrap()) as usize;
            idx += 2;
            if klen == 0 || klen > MAX_KEY_BYTES || data.len() < idx + klen {
                return Err(MgmtError::KeyError);
            }
            let key =
                std::str::from_utf8(&data[idx..idx + klen]).map_err(|_| MgmtError::KeyError)?;
            validate_text(key, MAX_KEY_BYTES, MgmtError::KeyError)?;
            idx += klen;
            if data.len() < idx + 8 {
                return Err(MgmtError::TooShort);
            }
            let value = u64::from_be_bytes(data[idx..idx + 8].try_into().unwrap());
            idx += 8;
            if metrics.insert(key.to_string(), value).is_some() {
                return Err(MgmtError::DuplicateMetric);
            }
        }
        if idx != data.len() {
            return Err(MgmtError::LengthMismatch);
        }
        Ok(NodeSnapshot {
            node_eid: node_eid.to_string(),
            reported_at,
            metrics,
        })
    }
}

// ---------------------------------------------------------------------------
// Collector-side inventory
// ---------------------------------------------------------------------------

/// One inventory row: the node's latest snapshot and when we received it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryNode {
    pub snapshot: NodeSnapshot,
    pub received_at: u64,
}

/// SQLite-backed network inventory for the collector node.
pub struct Inventory {
    conn: Connection,
}

impl Inventory {
    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, rusqlite::Error> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, rusqlite::Error> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mgmt_nodes (
               node_eid    TEXT PRIMARY KEY,
               reported_at INTEGER NOT NULL,
               received_at INTEGER NOT NULL,
               payload     BLOB NOT NULL
             );",
        )?;
        Ok(Inventory { conn })
    }

    /// Ingest a snapshot. Returns true when the row was written or
    /// updated; false when an older snapshot for the same node was
    /// ignored (monotonic ingest: reported_at must strictly increase).
    pub fn ingest(&self, snap: &NodeSnapshot, now: u64) -> Result<bool, rusqlite::Error> {
        let payload = snap.encode();
        let changed = self.conn.execute(
            "INSERT INTO mgmt_nodes (node_eid, reported_at, received_at, payload)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_eid) DO UPDATE SET
               reported_at = excluded.reported_at,
               received_at = excluded.received_at,
               payload     = excluded.payload
             WHERE excluded.reported_at > mgmt_nodes.reported_at",
            params![snap.node_eid, snap.reported_at as i64, now as i64, payload],
        )?;
        Ok(changed > 0)
    }

    /// All nodes in the inventory, ordered by EID.
    pub fn nodes(&self) -> Result<Vec<InventoryNode>, rusqlite::Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT node_eid, received_at, payload FROM mgmt_nodes ORDER BY node_eid")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (eid, received_at, payload) = row?;
            let snapshot = NodeSnapshot::decode(&payload).map_err(|_| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::Type::Blob,
                    "corrupt management snapshot in inventory".into(),
                )
            })?;
            if snapshot.node_eid != eid {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::Type::Text,
                    "inventory row EID does not match its payload".into(),
                ));
            }
            out.push(InventoryNode {
                snapshot,
                received_at: received_at as u64,
            });
        }
        Ok(out)
    }

    /// EIDs whose latest snapshot is older than "max_age" seconds.
    pub fn stale_ids(&self, now: u64, max_age: u64) -> Result<Vec<String>, rusqlite::Error> {
        Ok(self
            .nodes()?
            .into_iter()
            .filter(|n| n.snapshot.reported_at.saturating_add(max_age) < now)
            .map(|n| n.snapshot.node_eid)
            .collect())
    }

    /// Network-wide totals: every metric summed across all nodes.
    pub fn totals(&self) -> Result<BTreeMap<String, u64>, rusqlite::Error> {
        let mut totals: BTreeMap<String, u64> = BTreeMap::new();
        for node in self.nodes()? {
            for (key, value) in node.snapshot.metrics {
                *totals.entry(key).or_insert(0) += value;
            }
        }
        Ok(totals)
    }

    /// Human-readable rendering (used by "dtn-link manage show").
    pub fn render_text(&self, now: u64, max_age: u64) -> String {
        let mut s = String::new();
        let nodes = match self.nodes() {
            Ok(n) => n,
            Err(e) => {
                return format!(
                    "management inventory read failed: {e}
"
                )
            }
        };
        s.push_str(
            "=== DTN-Link network inventory ===
",
        );
        s.push_str(&format!(
            "Nodes:        {}
",
            nodes.len()
        ));
        s.push_str(&format!(
            "Stale after:  {max_age}s without a snapshot
"
        ));
        if nodes.is_empty() {
            s.push_str(
                "(no snapshots collected yet)
",
            );
            return s;
        }
        for n in &nodes {
            let age = now.saturating_sub(n.snapshot.reported_at);
            let flag = if age > max_age { "  [STALE]" } else { "" };
            s.push_str(&format!(
                "
{}  reported {age}s ago (received {}s ago){flag}
",
                n.snapshot.node_eid,
                now.saturating_sub(n.received_at)
            ));
            for (key, value) in &n.snapshot.metrics {
                s.push_str(&format!(
                    "  {key}={value}
"
                ));
            }
        }
        match self.totals() {
            Ok(totals) if !totals.is_empty() => {
                s.push_str(
                    "
Network totals:
",
                );
                for (key, value) in totals {
                    s.push_str(&format!(
                        "  {key}={value}
"
                    ));
                }
            }
            Ok(_) => {}
            Err(e) => s.push_str(&format!(
                "
Totals unavailable: {e}
"
            )),
        }
        s
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

static TEST_DB_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn test_db_path(tag: &str) -> std::path::PathBuf {
    let n = TEST_DB_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("dtn-mgmt-{}-{}-{tag}.db", std::process::id(), n))
}

fn snap(eid: &str, at: u64, pairs: &[(&str, u64)]) -> NodeSnapshot {
    let mut m = BTreeMap::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), *v);
    }
    NodeSnapshot::new(eid.to_string(), at, m).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtn_bpv7::Eid;
    use dtn_routing::Strategy;

    #[test]
    fn roundtrip_is_exact() {
        let s = snap(
            "dtn://node-a",
            1_700_000_123,
            &[("bundles_total", 12), ("store_bytes", 4096)],
        );
        let d = NodeSnapshot::decode(&s.encode()).unwrap();
        assert_eq!(d, s);
        assert_eq!(d.metrics.len(), 2);
    }

    #[test]
    fn empty_metric_set_is_valid() {
        let s = snap("dtn://lonely", 7, &[]);
        assert_eq!(NodeSnapshot::decode(&s.encode()).unwrap(), s);
    }

    #[test]
    fn decode_rejects_bad_magic_and_truncation() {
        let good = snap("dtn://x", 1, &[("a", 1)]).encode();
        // bad magic
        let mut bad = good.clone();
        bad[0] = b'X';
        assert_eq!(NodeSnapshot::decode(&bad).unwrap_err(), MgmtError::BadMagic);
        // truncated mid-metric
        assert_eq!(
            NodeSnapshot::decode(&good[..good.len() - 4]).unwrap_err(),
            MgmtError::TooShort
        );
        // trailing byte
        let mut longer = good.clone();
        longer.push(0);
        assert_eq!(
            NodeSnapshot::decode(&longer).unwrap_err(),
            MgmtError::LengthMismatch
        );
        // empty payload
        assert_eq!(NodeSnapshot::decode(&[]).unwrap_err(), MgmtError::TooShort);
    }

    #[test]
    fn decode_rejects_bad_fields() {
        // duplicate metric keys in one payload
        let mut raw = Vec::new();
        raw.extend_from_slice(MAGIC);
        raw.extend_from_slice(&3u16.to_be_bytes());
        raw.extend_from_slice(b"dtn://x");
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.extend_from_slice(&2u16.to_be_bytes());
        for _ in 0..2 {
            raw.extend_from_slice(&1u16.to_be_bytes());
            raw.extend_from_slice(b"a");
            raw.extend_from_slice(&1u64.to_be_bytes());
        }
        assert_eq!(
            NodeSnapshot::decode(&raw).unwrap_err(),
            MgmtError::DuplicateMetric
        );
        // empty eid
        let e = NodeSnapshot::new(String::new(), 1, BTreeMap::new());
        assert_eq!(e.unwrap_err(), MgmtError::EidError);
        // empty metric key
        let mut m: BTreeMap<String, u64> = BTreeMap::new();
        m.insert(String::new(), 1u64);
        assert_eq!(
            NodeSnapshot::new("dtn://x".into(), 1, m).unwrap_err(),
            MgmtError::KeyError
        );
        // control character in key
        let mut m: BTreeMap<String, u64> = BTreeMap::new();
        m.insert(
            "bad
key"
            .to_string(),
            1u64,
        );
        assert_eq!(
            NodeSnapshot::new("dtn://x".into(), 1, m).unwrap_err(),
            MgmtError::KeyError
        );
        // eid length field lies
        let mut raw = snap("dtn://x", 1, &[]).encode();
        raw[5] = 0xff;
        raw[6] = 0xff;
        assert_eq!(NodeSnapshot::decode(&raw).unwrap_err(), MgmtError::EidError);
        // too many metrics
        let mut m: BTreeMap<String, u64> = BTreeMap::new();
        for i in 0..(MAX_METRICS + 1) {
            m.insert(format!("k{i}"), 1);
        }
        assert_eq!(
            NodeSnapshot::new("dtn://x".into(), 1, m).unwrap_err(),
            MgmtError::TooManyMetrics
        );
    }

    #[test]
    fn inventory_is_monotonic_per_node() {
        let inv = Inventory::open_in_memory().unwrap();
        // first snapshot accepted
        assert!(inv.ingest(&snap("dtn://a", 100, &[("n", 1)]), 100).unwrap());
        // same timestamp ignored
        assert!(!inv.ingest(&snap("dtn://a", 100, &[("n", 2)]), 101).unwrap());
        // older snapshot ignored
        assert!(!inv.ingest(&snap("dtn://a", 50, &[("n", 3)]), 102).unwrap());
        // newer snapshot replaces
        assert!(inv.ingest(&snap("dtn://a", 200, &[("n", 4)]), 102).unwrap());
        let nodes = inv.nodes().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].snapshot.reported_at, 200);
        assert_eq!(nodes[0].snapshot.metrics.get("n"), Some(&4));
        assert_eq!(nodes[0].received_at, 102);
    }

    #[test]
    fn stale_ids_and_totals_aggregate() {
        let inv = Inventory::open_in_memory().unwrap();
        inv.ingest(
            &snap(
                "dtn://a",
                1000,
                &[("bundles_total", 5), ("pending_inbox", 2)],
            ),
            1000,
        )
        .unwrap();
        inv.ingest(
            &snap(
                "dtn://b",
                1900,
                &[("bundles_total", 7), ("pending_inbox", 0)],
            ),
            1900,
        )
        .unwrap();
        let totals = inv.totals().unwrap();
        assert_eq!(totals.get("bundles_total"), Some(&12));
        assert_eq!(totals.get("pending_inbox"), Some(&2));
        // now = 2000, max age 500: a (1000) is stale, b (1900) is not.
        let stale = inv.stale_ids(2000, 500).unwrap();
        assert_eq!(stale, vec!["dtn://a".to_string()]);
        let text = inv.render_text(2000, 500);
        assert!(text.contains("[STALE]"));
        assert!(text.contains("Network totals:"));
    }

    #[test]
    fn snapshot_scan_reflects_the_real_store() {
        let path = test_db_path("scan");
        let node = Node::open(1, &path, Strategy::Epidemic).expect("node");
        let now = 1_700_000_000;
        node.send(Eid::dtn("mgmt-peer"), b"ping".to_vec(), 3600)
            .expect("send");
        let s = NodeSnapshot::scan_node(&node, None, now, 3600).expect("scan");
        assert_eq!(s.node_eid, node.eid().as_uri());
        assert_eq!(s.reported_at, now);
        assert_eq!(s.metrics.get("bundles_total"), Some(&1));
        assert!(s.metrics.contains_key("store_bytes"));
        assert!(!s.metrics.contains_key("contacts_total"));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn snapshot_scan_includes_contact_aggregates() {
        let db = test_db_path("scan-contacts");
        let log_path = test_db_path("scan-contacts-log");
        let node = Node::open(2, &db, Strategy::Epidemic).expect("node");
        let log = ContactLog::open(&log_path).expect("contact log");
        let s = NodeSnapshot::scan_node(&node, Some(&log), 1_700_000_000, 3600).expect("scan");
        assert_eq!(s.metrics.get("contacts_total"), Some(&0));
        assert_eq!(s.metrics.get("bundles_sent"), Some(&0));
        // Phase 50: the resume metric is always present (0 without
        // recorded resumes), so inventory totals stay aligned.
        assert_eq!(s.metrics.get("resumes_stored"), Some(&0));
        std::fs::remove_file(&db).ok();
        std::fs::remove_file(&log_path).ok();
    }

    #[test]
    fn snapshot_scan_surfaces_resume_counters() {
        let db = test_db_path("scan-resumes");
        let log_path = test_db_path("scan-resumes-log");
        let node = Node::open(3, &db, Strategy::Epidemic).expect("node");
        let mut log = ContactLog::open(&log_path).expect("contact log");
        log.record(&dtn_diagnostics::ContactRecord {
            peer: "ipn:9.0".into(),
            started_at: 1_700_000_000,
            direction: dtn_diagnostics::Direction::Outgoing,
            sent: 1,
            received: 0,
            resumes: 2,
            ok: false,
            kind: dtn_diagnostics::Kind::Peer,
        })
        .expect("record");
        let s = NodeSnapshot::scan_node(&node, Some(&log), 1_700_000_000, 3600).expect("scan");
        assert_eq!(s.metrics.get("resumes_stored"), Some(&2));
        assert_eq!(s.metrics.get("contacts_total"), Some(&1));
        // The encoded snapshot carries the metric to the collector.
        let d = NodeSnapshot::decode(&s.encode()).expect("decode");
        assert_eq!(d.metrics.get("resumes_stored"), Some(&2));
        std::fs::remove_file(&db).ok();
        std::fs::remove_file(&log_path).ok();
    }

    #[test]
    fn snapshot_scan_surfaces_radio_link_kinds() {
        let db = test_db_path("scan-radio");
        let log_path = test_db_path("scan-radio-log");
        let node = Node::open(4, &db, Strategy::Epidemic).expect("node");
        let mut log = ContactLog::open(&log_path).expect("contact log");
        for (peer, kind, ok) in [
            ("ipn:7.0", dtn_diagnostics::Kind::Bluetooth, true),
            ("wfd-owner", dtn_diagnostics::Kind::WifiDirect, false),
        ] {
            log.record(&dtn_diagnostics::ContactRecord {
                peer: peer.into(),
                started_at: 1_700_000_000,
                direction: dtn_diagnostics::Direction::Outgoing,
                sent: 1,
                received: 0,
                resumes: 0,
                ok,
                kind,
            })
            .expect("record");
        }
        let s = NodeSnapshot::scan_node(&node, Some(&log), 1_700_000_000, 3600).expect("scan");
        assert_eq!(s.metrics.get("contacts_bt"), Some(&1));
        assert_eq!(s.metrics.get("contacts_wfd"), Some(&1));
        // The encoded snapshot carries the radio metrics to the
        // collector.
        let d = NodeSnapshot::decode(&s.encode()).expect("decode");
        assert_eq!(d.metrics.get("contacts_bt"), Some(&1));
        assert_eq!(d.metrics.get("contacts_wfd"), Some(&1));
        std::fs::remove_file(&db).ok();
        std::fs::remove_file(&log_path).ok();
    }

    #[test]
    fn snapshot_scan_radio_metrics_present_without_radio_contacts() {
        let db = test_db_path("scan-radio-empty");
        let log_path = test_db_path("scan-radio-empty-log");
        let node = Node::open(5, &db, Strategy::Epidemic).expect("node");
        let log = ContactLog::open(&log_path).expect("contact log");
        let s = NodeSnapshot::scan_node(&node, Some(&log), 1_700_000_000, 3600).expect("scan");
        assert_eq!(s.metrics.get("contacts_bt"), Some(&0));
        assert_eq!(s.metrics.get("contacts_wfd"), Some(&0));
        std::fs::remove_file(&db).ok();
        std::fs::remove_file(&log_path).ok();
    }
}
