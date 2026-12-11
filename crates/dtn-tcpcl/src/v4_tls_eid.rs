//! bundleEID otherName SAN support for TCPCLv4 TLS certificates —
//! Phase 43, behind the cargo feature "tls".
//!
//! RFC 9174 section 4.4.1 defines how a TLS certificate binds a
//! bundle-protocol endpoint identifier: the EID URI travels in a
//! subjectAltName GeneralName of the otherName form, typed by the
//! id-on-bundleEID object identifier (1.3.6.1.5.5.7.8.10) and valued
//! as an IA5String holding the EID URI. This module is the minimal
//! DER codec for exactly that form:
//!
//! * 'san_extension_value' encodes the GeneralNames SEQUENCE (an
//!   optional dNSName plus the bundleEID otherName) that a certificate
//!   issuer drops into the subjectAltName extension value — see
//!   v4_tls_ca::AutoCertStore::ensure_node_cert_eid, which issues the
//!   Phase 41 local-CA node certificate with it.
//! * 'san_from_cert_der' / 'bundle_eid_from_cert_pem' walk an X.509
//!   certificate with a hand-rolled DER TLV walker (no x509 parser
//!   dependency) and recover the peer's bundleEID and dNSName SANs,
//!   so a dialing node can bind the transport identity to the
//!   bundle-layer EID.
//!
//! Honest scope: this module encodes and decodes the SAN only;
//! matching the recovered EID against an expected peer EID is a
//! dial-side policy decision (future work), and certificates are
//! issued by the Phase 41 local CA exactly as before.

/// DER body of the subjectAltName extension (2.5.29.17): a
/// GeneralNames SEQUENCE with one dNSName GeneralName (when 'dns' is
/// given) and one bundleEID otherName GeneralName (when 'eid' is
/// given). At least one of the two must be present.
pub fn san_extension_value(dns: Option<&str>, eid: Option<&str>) -> Vec<u8> {
    assert!(dns.is_some() || eid.is_some(), "empty subjectAltName");
    let mut body = Vec::new();
    if let Some(d) = dns {
        body.extend_from_slice(&tlv(0x82, d.as_bytes()));
    }
    if let Some(e) = eid {
        body.extend_from_slice(&bundle_eid_other_name(e));
    }
    tlv(0x30, &body)
}

/// The bundleEID otherName GeneralName for 'eid':
///
///   OtherName ::= SEQUENCE { type-id OID, value [0] EXPLICIT ANY }
///
/// GeneralName otherName is [0] IMPLICIT, so the context tag 0xA0
/// carries the type-id and the [0]-explicit IA5String directly.
pub fn bundle_eid_other_name(eid: &str) -> Vec<u8> {
    let oid = tlv(0x06, OID_BUNDLE_EID_DER);
    let value = tlv(0xa0, &tlv(0x16, eid.as_bytes()));
    let mut body = oid;
    body.extend_from_slice(&value);
    tlv(0xa0, &body)
}

/// The id-on-bundleEID object identifier, DER body:
/// 1.3.6.1.5.5.7.8.10 (RFC 9174 section 4.4.1).
const OID_BUNDLE_EID_DER: &[u8] = &[0x2b, 0x01, 0x05, 0x05, 0x07, 0x08, 0x0a];
/// The subjectAltName extension OID 2.5.29.17, DER body.
const OID_SAN_DER: &[u8] = &[0x55, 0x1d, 0x0b];

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// One parsed DER TLV: tag + content slice over the input buffer.
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
}

/// Parse one TLV at 'pos'; returns the element and the position just
/// past it. Rejects indefinite lengths and truncated input.
fn parse_tlv(buf: &[u8], pos: usize) -> Option<(Tlv<'_>, usize)> {
    if pos >= buf.len() {
        return None;
    }
    let tag = buf[pos];
    let mut i = pos + 1;
    if i >= buf.len() {
        return None;
    }
    let first = buf[i];
    i += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || i + n > buf.len() {
            return None;
        }
        let mut len = 0usize;
        for k in 0..n {
            len = (len << 8) | buf[i + k] as usize;
        }
        i += n;
        len
    };
    if i.checked_add(len)? > buf.len() {
        return None;
    }
    Some((Tlv { tag, content: &buf[i..i + len] }, i + len))
}

fn oid_eq(der_body: &[u8], expected: &[u8]) -> bool {
    der_body == expected
}

/// Walk 'cert_der' (a DER X.509 Certificate) and return its
/// (dNSName SANs, bundleEID otherName SAN). None when the structure
/// is not parseable; an empty DNS list / None EID when the
/// certificate simply carries no subjectAltName extension.
pub fn san_from_cert_der(cert_der: &[u8]) -> Option<(Vec<String>, Option<String>)> {
    let (top, _) = parse_tlv(cert_der, 0)?;
    if top.tag != 0x30 {
        return None;
    }
    let (tbs, _) = parse_tlv(top.content, 0)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    // Optional [0] EXPLICIT version, then the mandatory fields.
    if let Some((first, next)) = parse_tlv(tbs.content, pos) {
        if first.tag == 0xa0 {
            pos = next;
        }
    }
    // serialNumber, signature AlgorithmIdentifier, issuer Name,
    // validity, subject Name, subjectPublicKeyInfo.
    for expected in [0x02u8, 0x30, 0x30, 0x30, 0x30, 0x30] {
        let (tl, next) = parse_tlv(tbs.content, pos)?;
        if tl.tag != expected {
            return None;
        }
        pos = next;
    }
    // Remaining optional fields until the [3] EXPLICIT extensions.
    let mut extensions = None;
    while pos < tbs.content.len() {
        let (tl, next) = parse_tlv(tbs.content, pos)?;
        if tl.tag == 0xa3 {
            extensions = Some(tl);
            break;
        }
        pos = next;
    }
    let ext_outer = extensions?;
    let (ext_seq, _) = parse_tlv(ext_outer.content, 0)?;
    if ext_seq.tag != 0x30 {
        return None;
    }
    let mut dns = Vec::new();
    let mut eid = None;
    let mut p = 0usize;
    while p < ext_seq.content.len() {
        let (ext, next) = parse_tlv(ext_seq.content, p)?;
        p = next;
        let (oid, q) = parse_tlv(ext.content, 0)?;
        if oid.tag != 0x06 || !oid_eq(oid.content, OID_SAN_DER) {
            continue;
        }
        // Skip an optional criticality BOOLEAN, take the OCTET STRING.
        let mut q = q;
        let value = loop {
            let (tl, nq) = parse_tlv(ext.content, q)?;
            if tl.tag == 0x04 {
                break tl.content;
            }
            q = nq;
        };
        let (general_names, _) = parse_tlv(value, 0)?;
        if general_names.tag != 0x30 {
            continue;
        }
        let mut gp = 0usize;
        while gp < general_names.content.len() {
            let (name, next) = parse_tlv(general_names.content, gp)?;
            gp = next;
            match name.tag {
                // dNSName: [2] IMPLICIT IA5String
                0x82 => dns.push(String::from_utf8_lossy(name.content).into_owned()),
                // otherName: [0] IMPLICIT OtherName
                0xa0 => {
                    let (type_id, r) = parse_tlv(name.content, 0)?;
                    if type_id.tag == 0x06 && oid_eq(type_id.content, OID_BUNDLE_EID_DER) {
                        if let Some((explicit, _)) = parse_tlv(name.content, r) {
                            if explicit.tag == 0xa0 {
                                if let Some((ia5, _)) = parse_tlv(explicit.content, 0) {
                                    if ia5.tag == 0x16 {
                                        eid = Some(
                                            String::from_utf8_lossy(ia5.content).into_owned(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Some((dns, eid))
}

/// The leaf certificate DER of a PEM-encoded certificate (the first
/// CERTIFICATE block, as parsed by rustls-pemfile).
pub fn cert_der_from_pem(cert_pem: &str) -> Option<Vec<u8>> {
    let mut pem = cert_pem.as_bytes();
    let cert = rustls_pemfile::certs(&mut pem).next()?.ok()?;
    Some(cert.as_ref().to_vec())
}

/// The bundleEID otherName SAN of a PEM-encoded certificate, if any.
pub fn bundle_eid_from_cert_pem(cert_pem: &str) -> Option<String> {
    san_from_cert_der(&cert_der_from_pem(cert_pem)?)?.1
}

#[cfg(all(test, feature = "tls"))]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, CustomExtension, DnType, IsCa, KeyPair};

    /// A self-signed certificate carrying exactly the given SAN value.
    fn cert_with(san: Option<Vec<u8>>) -> String {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::ExplicitNoCa;
        params.distinguished_name.push(DnType::CommonName, "san-test");
        if let Some(v) = san {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(&[2, 5, 29, 17], v));
        }
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn eid_survives_encode_and_decode() {
        let eid = "dtn://gateway.example.net/";
        let pem = cert_with(Some(san_extension_value(Some("gateway.example.net"), Some(eid))));
        let (dns, got) = san_from_cert_der(&cert_der_from_pem(&pem).unwrap()).unwrap();
        assert_eq!(dns, vec!["gateway.example.net".to_string()]);
        assert_eq!(got.as_deref(), Some(eid));
        assert_eq!(bundle_eid_from_cert_pem(&pem).as_deref(), Some(eid));
    }

    #[test]
    fn eid_only_san_has_no_dns_entries() {
        let pem = cert_with(Some(san_extension_value(None, Some("ipn:1.1"))));
        let (dns, got) = san_from_cert_der(&cert_der_from_pem(&pem).unwrap()).unwrap();
        assert!(dns.is_empty());
        assert_eq!(got.as_deref(), Some("ipn:1.1"));
    }

    #[test]
    fn certificate_without_san_decodes_to_none() {
        let pem = cert_with(None);
        let (dns, got) = san_from_cert_der(&cert_der_from_pem(&pem).unwrap()).unwrap();
        assert!(dns.is_empty());
        assert!(got.is_none());
        assert!(bundle_eid_from_cert_pem(&pem).is_none());
    }

    #[test]
    fn san_without_bundle_eid_type_decodes_to_none() {
        // A dNSName-only SAN must not produce an EID.
        let pem = cert_with(Some(san_extension_value(Some("host.example"), None)));
        let (_, got) = san_from_cert_der(&cert_der_from_pem(&pem).unwrap()).unwrap();
        assert!(got.is_none());
    }

    #[test]
    fn malformed_der_is_rejected_not_panicked() {
        let mut garbage = vec![0x30, 0xff, 0xff]; // truncated length
        garbage.extend_from_slice(&[0u8; 16]);
        assert!(san_from_cert_der(&garbage).is_none());
        assert!(san_from_cert_der(&[0x02, 0x01, 0x00]).is_none()); // not a SEQUENCE
        assert!(san_from_cert_der(&[]).is_none());
        assert!(cert_der_from_pem("not a pem").is_none());
    }

    #[test]
    fn empty_san_value_is_rejected_at_encode_time() {
        let result = std::panic::catch_unwind(|| san_extension_value(None, None));
        assert!(result.is_err());
    }
}
