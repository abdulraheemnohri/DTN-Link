//! BPv7 bundle: primary block, payload block, encode/decode, lifecycle
//! rules per RFC 9171.

use crate::cbor::{self, Value};
use crate::eid::Eid;

pub const BPV7_VERSION: u64 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrcType {
    None = 0,
    Crc16 = 1,
    Crc32 = 2,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrimaryBlock {
    pub version: u64,
    pub control_flags: u64,
    pub crc_type: CrcType,
    pub destination: Eid,
    pub source_node: Eid,
    pub report_to: Eid,
    pub creation_ts: (u64, u64),
    pub lifetime: u64,
    pub hop_count: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CanonicalBlock {
    pub type_code: u64,
    pub block_number: u64,
    pub control_flags: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Bundle {
    pub primary: PrimaryBlock,
    pub blocks: Vec<CanonicalBlock>,
}

/// Unique bundle identifier per RFC 9171 section 4.3.1
/// (source EID + creation timestamp pair).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BundleId {
    pub source: Eid,
    pub creation_ts: (u64, u64),
}

fn eid_from(v: &Value) -> Result<Eid, String> {
    match v {
        Value::Text(s) => {
            if let Some(rest) = s.strip_prefix("ipn:") {
                Ok(Eid {
                    scheme: "ipn".into(),
                    ssp: rest.to_string(),
                })
            } else {
                let rest = s.trim_start_matches("dtn://").to_string();
                Ok(Eid {
                    scheme: "dtn".into(),
                    ssp: rest,
                })
            }
        }
        _ => Err("EID must be a text string".into()),
    }
}

fn eid_to_value(e: &Eid) -> Value {
    cbor::text(&e.as_uri())
}

fn u64_of(v: &Value) -> Result<u64, String> {
    match v {
        Value::Uint(u) => Ok(*u),
        _ => Err("expected unsigned integer".into()),
    }
}

fn ts_of(v: &Value) -> Result<(u64, u64), String> {
    match v {
        Value::Array(a) if a.len() == 2 => Ok((u64_of(&a[0])?, u64_of(&a[1])?)),
        _ => Err("expected timestamp pair".into()),
    }
}

impl PrimaryBlock {
    pub fn new(source: Eid, destination: Eid, lifetime: u64, seq: u64, now: u64) -> Self {
        PrimaryBlock {
            version: BPV7_VERSION,
            control_flags: 0,
            crc_type: CrcType::None,
            destination,
            source_node: source,
            report_to: Eid::dtn_null(),
            creation_ts: (now, seq),
            lifetime,
            hop_count: 0,
        }
    }

    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.version),
            Value::Uint(self.control_flags),
            Value::Uint(self.crc_type as u64),
            eid_to_value(&self.destination),
            eid_to_value(&self.source_node),
            eid_to_value(&self.report_to),
            Value::Array(vec![
                Value::Uint(self.creation_ts.0),
                Value::Uint(self.creation_ts.1),
            ]),
            Value::Uint(self.lifetime),
            Value::Uint(self.hop_count),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self, String> {
        let a = match v {
            Value::Array(a) if a.len() == 9 => a,
            _ => return Err("primary block must be a 9-element array".into()),
        };
        let version = u64_of(&a[0])?;
        if version != BPV7_VERSION {
            return Err(format!("unsupported bundle version {version}"));
        }
        let crc_type = match u64_of(&a[2])? {
            0 => CrcType::None,
            1 => CrcType::Crc16,
            2 => CrcType::Crc32,
            _ => return Err("invalid CRC type".into()),
        };
        Ok(PrimaryBlock {
            version,
            control_flags: u64_of(&a[1])?,
            crc_type,
            destination: eid_from(&a[3])?,
            source_node: eid_from(&a[4])?,
            report_to: eid_from(&a[5])?,
            creation_ts: ts_of(&a[6])?,
            lifetime: u64_of(&a[7])?,
            hop_count: u64_of(&a[8])?,
        })
    }
}

impl Bundle {
    pub fn new(
        source: Eid,
        destination: Eid,
        payload: Vec<u8>,
        lifetime: u64,
        seq: u64,
        now: u64,
    ) -> Self {
        Bundle {
            primary: PrimaryBlock::new(source, destination, lifetime, seq, now),
            blocks: vec![CanonicalBlock {
                type_code: 1,
                block_number: 1,
                control_flags: 0,
                data: payload,
            }],
        }
    }

    pub fn payload(&self) -> Option<&[u8]> {
        self.blocks
            .iter()
            .find(|b| b.type_code == 1)
            .map(|b| b.data.as_slice())
    }

    pub fn id(&self) -> BundleId {
        BundleId {
            source: self.primary.source_node.clone(),
            creation_ts: self.primary.creation_ts,
        }
    }

    pub fn is_expired(&self, now: u64) -> bool {
        self.primary
            .creation_ts
            .0
            .saturating_add(self.primary.lifetime)
            < now
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut elems: Vec<Value> = vec![self.primary.to_value()];
        for b in &self.blocks {
            elems.push(Value::Array(vec![
                Value::Uint(b.type_code),
                Value::Uint(b.block_number),
                Value::Uint(b.control_flags),
                cbor::bytes(&b.data),
            ]));
        }
        cbor::encode(&Value::Array(elems))
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        let (v, used) = cbor::decode(buf).map_err(|e| format!("CBOR error: {e:?}"))?;
        if used != buf.len() {
            return Err("trailing bytes after bundle".into());
        }
        let a = match v {
            Value::Array(a) if a.len() >= 2 => a,
            _ => return Err("bundle must be an array of at least 2 blocks".into()),
        };
        let primary = PrimaryBlock::from_value(&a[0])?;
        let mut blocks = Vec::new();
        for bv in &a[1..] {
            let ba = match bv {
                Value::Array(x) if x.len() == 4 => x,
                _ => return Err("invalid canonical block".into()),
            };
            let data = match &ba[3] {
                Value::Bytes(d) => d.clone(),
                _ => return Err("block data must be byte string".into()),
            };
            blocks.push(CanonicalBlock {
                type_code: u64_of(&ba[0])?,
                block_number: u64_of(&ba[1])?,
                control_flags: u64_of(&ba[2])?,
                data,
            });
        }
        if !blocks.iter().any(|b| b.type_code == 1) {
            return Err("missing payload block".into());
        }
        Ok(Bundle { primary, blocks })
    }
}

/// Upper bound on the announced total length a reactive-fragment
/// reassembly will honor, so a hostile fragment cannot drive a huge
/// preallocation (`reassemble_from_prefix`).
pub const MAX_REASSEMBLY_TOTAL: u64 = 64 * 1024 * 1024;

/// Metadata carried by a reactive-fragmentation fragment bundle's
/// payload block (RFC 9171 section 4.2.1 style): where the carried
/// tail starts inside the original transfer, how long the original
/// transfer was, and the original bundle's creation timestamp for
/// traceability. `data` holds the fragment's own payload bytes (the
/// carried tail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentInfo {
    pub offset: u64,
    pub total: u64,
    pub orig_ts: (u64, u64),
    pub data: Vec<u8>,
}

impl Bundle {
    /// Build a reactive-fragmentation fragment bundle (RFC 9171
    /// section 4.2.1 style): a fresh, self-contained bundle addressed
    /// like the original whose payload block carries
    /// `[crc-type, [offset, total], tail-bytes, [orig-creation-ts]]`,
    /// with the tail of the original transfer's wire encoding
    /// starting at `offset`. The fresh creation timestamp `(now,
    /// seq)` keeps the fragment's bundle identity distinct from the
    /// original's so the bundle store retains both.
    pub fn fragment_tail(
        &self,
        wire: &[u8],
        offset: usize,
        seq: u64,
        now: u64,
    ) -> Result<Bundle, String> {
        if offset == 0 || offset >= wire.len() {
            return Err("fragment offset must split the transfer".into());
        }
        let record = cbor::encode(&Value::Array(vec![
            Value::Uint(0), // CRC type of the fragmented payload block: none
            Value::Array(vec![
                Value::Uint(offset as u64),
                Value::Uint(wire.len() as u64),
            ]),
            Value::Bytes(wire[offset..].to_vec()),
            Value::Array(vec![
                Value::Uint(self.primary.creation_ts.0),
                Value::Uint(self.primary.creation_ts.1),
            ]),
        ]));
        let mut frag = Bundle {
            primary: self.primary.clone(),
            blocks: vec![CanonicalBlock {
                type_code: 1,
                block_number: 1,
                control_flags: 0,
                data: record,
            }],
        };
        frag.primary.creation_ts = (now, seq);
        Ok(frag)
    }

    /// Fragment metadata when this bundle is a reactive-fragmentation
    /// fragment (see [`Bundle::fragment_tail`]); None for whole
    /// bundles and for malformed fragment payloads.
    pub fn fragment_info(&self) -> Option<FragmentInfo> {
        let payload = self.payload()?;
        let (v, used) = cbor::decode(payload).ok()?;
        if used != payload.len() {
            return None;
        }
        let Value::Array(a) = v else {
            return None;
        };
        if a.len() != 4 {
            return None;
        }
        let Value::Uint(_) = a[0] else {
            return None;
        };
        let Value::Array(range) = &a[1] else {
            return None;
        };
        if range.len() != 2 {
            return None;
        }
        let Value::Uint(offset) = range[0] else {
            return None;
        };
        let Value::Uint(total) = range[1] else {
            return None;
        };
        let Value::Bytes(data) = &a[2] else {
            return None;
        };
        let Value::Array(ts) = &a[3] else {
            return None;
        };
        if ts.len() != 2 {
            return None;
        }
        let Value::Uint(t0) = ts[0] else {
            return None;
        };
        let Value::Uint(t1) = ts[1] else {
            return None;
        };
        Some(FragmentInfo {
            offset,
            total,
            orig_ts: (t0, t1),
            data: data.clone(),
        })
    }
}

/// Reassemble the original transfer from a retained wire prefix and a
/// reactive-fragmentation fragment bundle (see
/// [`Bundle::fragment_tail`]): the fragment must continue the prefix
/// exactly (offset == prefix length), the combined length must match
/// the announced total, and the reassembled bytes must decode as a
/// complete bundle. Returns the reassembled wire encoding.
pub fn reassemble_from_prefix(prefix: &[u8], fragment: &Bundle) -> Option<Vec<u8>> {
    let fi = fragment.fragment_info()?;
    // A hostile fragment must not drive a huge preallocation; the
    // announced total is bounded before the buffer is reserved.
    if fi.total > MAX_REASSEMBLY_TOTAL {
        return None;
    }
    if fi.offset != prefix.len() as u64 {
        return None;
    }
    if fi.total != prefix.len() as u64 + fi.data.len() as u64 {
        return None;
    }
    let mut out = Vec::with_capacity(fi.total as usize);
    out.extend_from_slice(prefix);
    out.extend_from_slice(&fi.data);
    Bundle::decode(&out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Bundle {
        Bundle::new(
            Eid::dtn("a"),
            Eid::dtn("b"),
            b"hello dtn".to_vec(),
            3600,
            1,
            1000,
        )
    }

    #[test]
    fn roundtrip() {
        let b = sample();
        let d = Bundle::decode(&b.encode()).unwrap();
        assert_eq!(d, b);
    }

    #[test]
    fn bundle_id_stable() {
        let b = sample();
        assert_eq!(b.id(), b.id());
        assert_eq!(b.primary.creation_ts, (1000, 1));
    }

    #[test]
    fn expiry() {
        let b = sample();
        assert!(!b.is_expired(2000));
        assert!(b.is_expired(10_000));
    }

    #[test]
    fn rejects_bad_version() {
        let mut b = sample();
        b.primary.version = 6;
        assert!(Bundle::decode(&b.encode()).is_err());
    }

    #[test]
    fn rejects_malformed() {
        assert!(Bundle::decode(&[0x81, 0x07]).is_err());
    }

    #[test]
    fn fragment_tail_carries_metadata_and_tail() {
        let b = sample();
        let wire = b.encode();
        let frag = b.fragment_tail(&wire, 3, 9, 2000).unwrap();
        let fi = frag.fragment_info().expect("fragment metadata");
        assert_eq!(fi.offset, 3);
        assert_eq!(fi.total, wire.len() as u64);
        assert_eq!(fi.orig_ts, (1000, 1));
        assert_eq!(fi.data, &wire[3..]);
        // The fragment is an ordinary bundle: it survives encode/decode.
        let decoded = Bundle::decode(&frag.encode()).unwrap();
        assert_eq!(decoded.fragment_info().as_ref(), Some(&fi));
        // A whole bundle is not a fragment.
        assert_eq!(sample().fragment_info(), None);
    }

    #[test]
    fn fragment_tail_rejects_bad_offsets() {
        let b = sample();
        let wire = b.encode();
        assert!(b.fragment_tail(&wire, 0, 1, 1).is_err());
        assert!(b.fragment_tail(&wire, wire.len(), 1, 1).is_err());
    }

    #[test]
    fn reassemble_from_prefix_completes_the_transfer() {
        let b = sample();
        let wire = b.encode();
        let cut = wire.len() / 2;
        let frag = b.fragment_tail(&wire, cut, 5, 2000).unwrap();
        let full = reassemble_from_prefix(&wire[..cut], &frag).expect("reassembles");
        assert_eq!(full, wire);
        // A stale prefix does not reassemble.
        assert!(reassemble_from_prefix(&wire[..1], &frag).is_none());
        // A fragment continuing at the wrong offset is rejected.
        let other = sample();
        let wire2 = other.encode();
        let frag2 = other.fragment_tail(&wire2, cut + 1, 6, 2000).unwrap();
        assert!(reassemble_from_prefix(&wire[..cut], &frag2).is_none());
    }
}
