//! Automated certificate issuance for TCPCLv4 TLS sessions —
//! Phase 41, behind the cargo feature `tls`.
//!
//! RFC 9174 section 4.4.5 recommends a strict TLS security policy —
//! one shared CA, certificate-based authentication — for private
//! networks. This module automates exactly that flow: on first
//! start a node creates a local CA (self-signed, unconstrained) and
//! issues itself an end-entity certificate (CN = the node name, one
//! DNS SAN, signed by the CA); every later start reuses the
//! persisted PEM files. The leaf certificate is served by
//! `TlsServerSetup` like any operator-provided PEM, and peers pin
//! its fingerprint (see `v4_tls::cert_pin`) exactly as they would
//! pin an operator-supplied certificate.
//!
//! On-disk layout in the store directory:
//!
//!   ca-cert.pem       the local CA certificate (PEM)
//!   ca-key.pem        the local CA private key (PEM)
//!   <node>-cert.pem   this node's end-entity certificate (PEM)
//!   <node>-key.pem    this node's private key (PEM)
//!
//! Writes are atomic (temporary file + rename), so a crash never
//! leaves a half-written key.
//!
//! Honest scope: the CA private key lives next to the certificates
//! (a single-node trust anchor, matching the project's per-node
//! TOFU keyring model); there is no revocation list and no automated
//! CA distribution — peers learn the leaf pin out of band or via
//! `v4_tls::TofuClientSetup`. Since Phase 43 the issued leaf can
//! carry the node EID as a bundleEID otherName SAN (RFC 9174 section
//! 4.4.1, `ensure_node_cert_eid` + `v4_tls_eid`); `ensure_node_cert`
//! keeps issuing the DNS-only form for compatibility.

use std::io;
use std::path::{Path, PathBuf};

use rcgen::{BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, KeyPair};

/// The persisted PEM material of the local certificate authority.
#[derive(Debug, Clone)]
pub struct CaPems {
    pub cert_pem: String,
    pub key_pem: String,
}

/// A node end-entity certificate issued by the store's CA.
#[derive(Debug, Clone)]
pub struct IssuedCert {
    /// The leaf certificate PEM (what peers pin).
    pub cert_pem: String,
    /// The leaf private key PEM.
    pub key_pem: String,
    /// The issuing CA certificate PEM (append after the leaf to
    /// serve a full chain).
    pub ca_cert_pem: String,
}

impl IssuedCert {
    /// Leaf + CA concatenated — a PEM chain ready for
    /// `TlsServerSetup::from_pem`.
    pub fn cert_chain_pem(&self) -> String {
        format!("{}\n{}", self.cert_pem, self.ca_cert_pem)
    }
}

/// A directory-backed store that creates (once) and reuses a local
/// CA plus per-node end-entity certificates.
pub struct AutoCertStore {
    dir: PathBuf,
}

impl AutoCertStore {
    /// Open (creating if needed) the store directory.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(AutoCertStore { dir })
    }

    /// The store directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Load the persisted CA, or generate and persist one.
    pub fn ca(&self) -> io::Result<CaPems> {
        let cert_path = self.dir.join("ca-cert.pem");
        let key_path = self.dir.join("ca-key.pem");
        if let (Ok(cert_pem), Ok(key_pem)) = (
            std::fs::read_to_string(&cert_path),
            std::fs::read_to_string(&key_path),
        ) {
            if !cert_pem.trim().is_empty() && !key_pem.trim().is_empty() {
                return Ok(CaPems { cert_pem, key_pem });
            }
        }
        let ca = generate_ca()?;
        atomic_write(&cert_path, ca.cert_pem.as_bytes())?;
        atomic_write(&key_path, ca.key_pem.as_bytes())?;
        Ok(ca)
    }

    /// Return the node's end-entity certificate, issuing it once
    /// (CN = `node`, DNS SAN = the sanitized node name, signed by
    /// the store CA) and reusing the persisted copy afterwards.
    pub fn ensure_node_cert(&self, node: &str) -> io::Result<IssuedCert> {
        self.ensure_node_cert_eid(node, None)
    }

    /// Like `ensure_node_cert`, but the issued certificate also
    /// carries `eid` as a bundleEID otherName SAN (RFC 9174 section
    /// 4.4.1, encoded by `v4_tls_eid::san_extension_value`) next to
    /// the DNS SAN. The certificate is cached per node name, so the
    /// EID choice matters only on the FIRST issue — later calls with
    /// a different EID return the persisted certificate unchanged.
    pub fn ensure_node_cert_eid(&self, node: &str, eid: Option<&str>) -> io::Result<IssuedCert> {
        let base = sanitize_name(node);
        let cert_path = self.dir.join(format!("{base}-cert.pem"));
        let key_path = self.dir.join(format!("{base}-key.pem"));
        if let (Ok(cert_pem), Ok(key_pem)) = (
            std::fs::read_to_string(&cert_path),
            std::fs::read_to_string(&key_path),
        ) {
            if !cert_pem.trim().is_empty() && !key_pem.trim().is_empty() {
                let ca = self.ca()?;
                return Ok(IssuedCert {
                    cert_pem,
                    key_pem,
                    ca_cert_pem: ca.cert_pem,
                });
            }
        }
        let ca = self.ca()?;
        let (cert_pem, key_pem) = issue_leaf(&ca, node, &base, eid)?;
        atomic_write(&cert_path, cert_pem.as_bytes())?;
        atomic_write(&key_path, key_pem.as_bytes())?;
        Ok(IssuedCert {
            cert_pem,
            key_pem,
            ca_cert_pem: ca.cert_pem,
        })
    }
}

fn rcgen_io(e: rcgen::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Generate a fresh self-signed local CA.
fn generate_ca() -> io::Result<CaPems> {
    let key = KeyPair::generate().map_err(rcgen_io)?;
    let mut params =
        CertificateParams::new(Vec::<String>::new()).map_err(rcgen_io)?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "DTN-Link Auto CA");
    let cert = params.self_signed(&key).map_err(rcgen_io)?;
    Ok(CaPems {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// Issue an end-entity certificate for `node` signed by the CA.
/// The subjectAltName extension carries the dNSName and, when `eid`
/// is given, the bundleEID otherName form of RFC 9174 section 4.4.1
/// (rcgen has no otherName SAN type, so the whole GeneralNames value
/// is supplied as a custom extension by `v4_tls_eid`).
fn issue_leaf(
    ca: &CaPems,
    node: &str,
    dns_name: &str,
    eid: Option<&str>,
) -> io::Result<(String, String)> {
    let ca_key = KeyPair::from_pem(&ca.key_pem).map_err(rcgen_io)?;
    let issuer_params =
        CertificateParams::from_ca_cert_pem(&ca.cert_pem).map_err(rcgen_io)?;
    let issuer_cert = issuer_params.self_signed(&ca_key).map_err(rcgen_io)?;
    let leaf_key = KeyPair::generate().map_err(rcgen_io)?;
    let mut params =
        CertificateParams::new(Vec::<String>::new()).map_err(rcgen_io)?;
    params.is_ca = IsCa::ExplicitNoCa;
    params.distinguished_name.push(DnType::CommonName, node);
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[2, 5, 29, 17],
            crate::v4_tls_eid::san_extension_value(Some(dns_name), eid),
        ));
    let cert = params
        .signed_by(&leaf_key, &issuer_cert, &ca_key)
        .map_err(rcgen_io)?;
    Ok((cert.pem(), leaf_key.serialize_pem()))
}

/// Filesystem-safe name: alphanumeric, '-' and '_' kept, everything
/// else mapped to '_'; empty input becomes "node".
fn sanitize_name(node: &str) -> String {
    let s: String = node
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "node".to_string()
    } else {
        s
    }
}

/// Atomic write: temporary file in the same directory, then rename.
fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4::{Event, Session, TERM_OTHER};
    use crate::v4_tls::{cert_pin, TlsClientSetup, TlsServerSetup};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DIRS: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "dtn-tcpcl-ca-{}-{}-{}",
            tag,
            std::process::id(),
            DIRS.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A connected loopback TCP socket pair.
    fn channel() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn ca_is_created_once_and_reused() {
        let dir = temp_dir("ca");
        let store = AutoCertStore::open(&dir).unwrap();
        let ca1 = store.ca().unwrap();
        let ca2 = store.ca().unwrap();
        assert_eq!(ca1.cert_pem, ca2.cert_pem);
        assert_eq!(ca1.key_pem, ca2.key_pem);
        assert!(dir.join("ca-cert.pem").exists());
        assert!(dir.join("ca-key.pem").exists());
        assert!(ca1.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(ca1.key_pem.contains("PRIVATE KEY"));
    }

    #[test]
    fn corrupt_ca_regenerates() {
        let dir = temp_dir("corrupt");
        let store = AutoCertStore::open(&dir).unwrap();
        let ca1 = store.ca().unwrap();
        std::fs::write(dir.join("ca-cert.pem"), "not a pem").unwrap();
        let ca2 = store.ca().unwrap();
        assert_ne!(ca1.cert_pem, ca2.cert_pem);
    }

    #[test]
    fn node_cert_issued_once_then_reused() {
        let dir = temp_dir("node");
        let store = AutoCertStore::open(&dir).unwrap();
        let a1 = store.ensure_node_cert("node-1").unwrap();
        let a2 = store.ensure_node_cert("node-1").unwrap();
        assert_eq!(a1.cert_pem, a2.cert_pem);
        assert_eq!(a1.key_pem, a2.key_pem);
        assert!(dir.join("node-1-cert.pem").exists());
        assert!(dir.join("node-1-key.pem").exists());
        let b = store.ensure_node_cert("node-2").unwrap();
        assert_ne!(a1.cert_pem, b.cert_pem);
        // The leaf pin is stable across store handles.
        assert_eq!(
            cert_pin(&a1.cert_pem).unwrap(),
            cert_pin(&a2.cert_pem).unwrap()
        );
    }

    #[test]
    fn unsafe_names_are_sanitized() {
        assert_eq!(sanitize_name("dtn://node-1/"), "dtn___node-1_");
        assert_eq!(sanitize_name(""), "node");
        assert_eq!(sanitize_name("a/b\\c"), "a_b_c");
        assert_eq!(sanitize_name("node-1"), "node-1");
    }

    #[test]
    fn auto_issued_cert_serves_a_full_tcpclv4_tls_session() {
        let dir = temp_dir("session");
        let store = AutoCertStore::open(&dir).unwrap();
        let issued = store.ensure_node_cert("node-1").unwrap();
        let server_setup =
            TlsServerSetup::from_pem(&issued.cert_chain_pem(), &issued.key_pem).unwrap();
        let client_pin = cert_pin(&issued.cert_pem).unwrap();
        let client_setup = TlsClientSetup::from_pin(client_pin, "localhost").unwrap();

        let (c_sock, s_sock) = channel();
        let server_thread = std::thread::spawn(move || {
            let tls = server_setup.upgrade(s_sock).unwrap();
            let mut passive = Session::new(tls, "dtn://node-b", 30);
            passive.handshake(false).unwrap();
            passive.send_bundle(b"ca reply").unwrap();
            loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    Some(Event::Terminated { .. }) | None => panic!("server ended early"),
                    _ => continue,
                }
            }
        });

        let tls = client_setup.upgrade(c_sock).unwrap();
        let mut active = Session::new(tls, "dtn://node-a", 30);
        active.handshake(true).unwrap();
        active.send_bundle(b"ca signed contact").unwrap();
        let mut acked = false;
        while !acked {
            if let Some(Event::Acked { received, .. }) = active.pump().unwrap() {
                assert_eq!(received, b"ca signed contact".len() as u64);
                acked = true;
            }
        }
        let reply = loop {
            match active.pump().unwrap() {
                Some(Event::Bundle(b)) => break b,
                _ => continue,
            }
        };
        assert_eq!(reply, b"ca reply");
        active.send_sess_term(0, TERM_OTHER).unwrap();
        assert_eq!(
            server_thread.join().unwrap(),
            b"ca signed contact".to_vec()
        );
    }

    #[test]
    fn corrupted_ca_key_fails_issuance_cleanly() {
        let dir = temp_dir("badkey");
        let store = AutoCertStore::open(&dir).unwrap();
        store.ca().unwrap();
        std::fs::write(dir.join("ca-key.pem"), "garbage").unwrap();
        assert!(store.ensure_node_cert("node-x").is_err());
    }
}
