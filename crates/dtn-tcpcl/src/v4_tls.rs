successfully downloaded text file (SHA: baacd5e4e64d63fce8e942746b7893d02e93d3bb)//! TLS session security for the RFC 9174 TCPCLv4 session
//! (RFC 9174 section 4.4) — Phase 29, behind the cargo feature `tls`.
//!
//! RFC 9174 section 4.4 requires that the TLS handshake completes
//! immediately after the TCP connection is established and BEFORE the
//! TCPCL contact header is exchanged; the whole session then runs
//! inside the TLS channel. This module provides exactly that layer:
//!
//! * [`TlsServerSetup`] — loads a PEM certificate chain + private key
//!   and upgrades an accepted TCP stream to a server-side TLS stream.
//! * Phase 44: the dial side can require the peer certificate's
//!   bundleEID otherName SAN (RFC 9174 section 4.4.1) to match the
//!   expected peer EID (`with_expected_eid`, `TlsError::EidMismatch`).
//! * [`TlsClientSetup`] — connects with a pinned certificate
//!   fingerprint (SHA-256 of the peer's leaf DER, TOFU-style pinning
//!   matching the project's keyring philosophy) and upgrades an
//!   outgoing TCP stream to a client-side TLS stream. Standard
//!   TLS-level signatures remain fully verified by rustls; only the
//!   web-PKI trust decision is replaced by the pin, so a MITM without
//!   the pinned certificate's private key cannot complete the
//!   handshake.
//! * [`cert_pin`] — computes the pin for a PEM certificate so an
//!   operator can record it out of band (the TOFU fingerprint).
//!
//! The resulting [`TlsServerStream`] / [`TlsClientStream`] implement
//! `Read + Write`, so they plug straight into
//! `crate::v4::Session::new`: the full TCPCLv4 session protocol
//! (handshake, keepalives, acked transfers incl. chunked
//! segmentation, SESS_TERM) runs unchanged inside TLS.
//!
//! Mutual TLS (Phase 31): TlsServerSetup::from_pem_with_client_auth
//! requires a client certificate whose leaf DER matches one of the
//! operator-pinned SHA-256 fingerprints (mandatory client auth), and
//! TlsClientSetup::pinned_with_client_cert /
//! from_pin_with_client_cert present a client certificate chain +
//! key to such servers. Any other (or missing) client certificate
//! fails the handshake closed.
//!
//! Honest scope: RFC 9174 section 4.2 discovery of TLS support over
//! well-known ports is future work; the pins are checked per
//! connection; the daemon/CLI wiring lives in dtn-daemon (Phases
//! 30/31).

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::conn::SideData;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::stream::StreamOwned;
use rustls::{ClientConfig, ClientConnection, CommonState, Error, ServerConfig, ServerConnection};
use sha2::{Digest, Sha256};

/// Server-side TLS stream over TCP (accept side of a TCPCLv4 TLS
/// session).
pub type TlsServerStream = StreamOwned<ServerConnection, TcpStream>;
/// Client-side TLS stream over TCP (dial side of a TCPCLv4 TLS
/// session).
pub type TlsClientStream = StreamOwned<ClientConnection, TcpStream>;

/// Errors produced by the TLS session layer.
#[derive(Debug)]
pub enum TlsError {
    Io(io::Error),
    Tls(Error),
    Config(&'static str),
    /// Phase 44: dial-side bundleEID enforcement (RFC 9174 section
    /// 4.4.1) — the peer certificate's bundleEID otherName SAN did
    /// not match the expected peer EID (or the certificate carries
    /// none at all).
    EidMismatch {
        expected: String,
        presented: Option<String>,
    },
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsError::Io(e) => write!(f, "io error: {e}"),
            TlsError::Tls(e) => write!(f, "tls error: {e}"),
            TlsError::Config(m) => write!(f, "tls config error: {m}"),
            TlsError::EidMismatch { expected, presented } => {
                write!(f, "peer certificate bundleEID mismatch: expected {expected}")?;
                match presented {
                    Some(e) => write!(f, ", certificate presents {e}"),
                    None => write!(f, ", certificate carries no bundleEID SAN"),
                }
            }
        }
    }
}
impl std::error::Error for TlsError {}
impl From<io::Error> for TlsError {
    fn from(e: io::Error) -> Self {
        TlsError::Io(e)
    }
}
impl From<Error> for TlsError {
    fn from(e: Error) -> Self {
        TlsError::Tls(e)
    }
}

use crate::v4_tls_eid::san_from_cert_der;

/// Phase 44: the bundleEID otherName SAN (RFC 9174 section 4.4.1) of
/// the peer's leaf certificate as presented in the completed TLS
/// handshake, if any.
pub fn peer_bundle_eid<Side: SideData>(
    conn: &rustls::ConnectionCommon<Side>,
) -> Option<String> {
    let der = conn.peer_certificates()?.first()?;
    san_from_cert_der(der.as_ref())?.1
}

/// Phase 44: dial-side bundleEID enforcement — fail the upgrade
/// closed when an expected EID was configured and the certificate's
/// bundleEID SAN differs from it (or is absent).
fn enforce_expected_eid<Side: SideData>(
    conn: &rustls::ConnectionCommon<Side>,
    expected: Option<&str>,
) -> Result<(), TlsError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let presented = peer_bundle_eid(conn);
    if presented.as_deref() == Some(expected) {
        Ok(())
    } else {
        Err(TlsError::EidMismatch {
            expected: expected.to_string(),
            presented,
        })
    }
}

/// SHA-256 fingerprint of a PEM-encoded certificate — the TOFU pin a
/// client pins its peer with. This is the whole leaf certificate DER,
/// so any re-issued certificate changes the pin and fails closed.
pub fn cert_pin(cert_pem: &str) -> Result<[u8; 32], TlsError> {
    let mut pem = cert_pem.as_bytes();
    let cert = rustls_pemfile::certs(&mut pem)
        .next()
        .ok_or(TlsError::Config("no certificate found in PEM"))??;
    Ok(Sha256::digest(cert.as_ref()).into())
}

/// TLS accept-side setup: certificate chain + private key, no client
/// authentication (RFC 9174 does not require it; peer authentication
/// is provided by the bundle-layer BPSec signatures and, on the
/// client side, by the certificate pin).
pub struct TlsServerSetup {
    config: Arc<ServerConfig>,
}

impl TlsServerSetup {
    /// Build the server setup from a PEM certificate chain and PEM
    /// private key (ECDSA or RSA, as parsed by rustls-pemfile).
    pub fn from_pem(cert_chain_pem: &str, key_pem: &str) -> Result<Self, TlsError> {
        let (certs, key) = load_certs_and_key(cert_chain_pem, key_pem)?;
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        Ok(TlsServerSetup {
            config: Arc::new(config),
        })
    }

    /// Mutual TLS accept side (Phase 31): require a client
    /// certificate whose leaf DER matches one of the pinned SHA-256
    /// fingerprints. The rustls client-cert verifier defaults to
    /// mandatory client auth, so a contact without a client
    /// certificate fails the handshake closed, and so does a
    /// certificate that is not in the pinned set.
    pub fn from_pem_with_client_auth(
        cert_chain_pem: &str,
        key_pem: &str,
        client_pins: &[[u8; 32]],
    ) -> Result<Self, TlsError> {
        if client_pins.is_empty() {
            return Err(TlsError::Config(
                "client auth requested but no client pins were given",
            ));
        }
        let (certs, key) = load_certs_and_key(cert_chain_pem, key_pem)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(PinnedClientVerifier {
            pins: client_pins.to_vec(),
            provider: provider.clone(),
        });
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_single_cert(certs, key)?;
        Ok(TlsServerSetup {
            config: Arc::new(config),
        })
    }

    /// Wrap an accepted TCP stream in TLS and complete the handshake.
    pub fn upgrade(&self, stream: TcpStream) -> Result<TlsServerStream, TlsError> {
        let conn = ServerConnection::new(self.config.clone())?;
        let mut tls = StreamOwned::new(conn, stream);
        complete_handshake(&mut tls.conn, &mut tls.sock)?;
        Ok(tls)
    }
}

/// TLS dial-side setup: pin the peer's certificate fingerprint
/// (TOFU-style). TLS-level signature verification is unaffected.
pub struct TlsClientSetup {
    config: Arc<ClientConfig>,
    server_name: String,
    /// Phase 44: the EID the peer certificate's bundleEID otherName
    /// SAN must carry (RFC 9174 section 4.4.1); None = no check.
    expected_eid: Option<String>,
}

impl TlsClientSetup {
    /// Pin the peer to the certificate whose PEM is given and dial it
    /// as `server_name` (used in the TLS SNI extension; with the pin
    /// verifier the name itself carries no trust decision, but it must
    /// still be a valid DNS name or IP).
    pub fn pinned(cert_pem: &str, server_name: &str) -> Result<Self, TlsError> {
        Self::from_pin(cert_pin(cert_pem)?, server_name)
    }

    /// Pin the peer to a raw SHA-256 leaf-certificate fingerprint
    /// (e.g. the hex pin an operator recorded out of band; see
    /// `dtn_daemon::tls_pin_from_spec` for the hex/@pem decoding).
    pub fn from_pin(pin: [u8; 32], server_name: &str) -> Result<Self, TlsError> {
        Self::build(pin, server_name, None)
    }

    /// Mutual TLS dial side (Phase 31): pin the server certificate as
    /// usual AND present a client certificate chain + private key to
    /// servers with mandatory client authentication.
    pub fn pinned_with_client_cert(
        cert_pem: &str,
        server_name: &str,
        client_cert_chain_pem: &str,
        client_key_pem: &str,
    ) -> Result<Self, TlsError> {
        Self::from_pin_with_client_cert(
            cert_pin(cert_pem)?,
            server_name,
            client_cert_chain_pem,
            client_key_pem,
        )
    }

    /// Same as pinned_with_client_cert, but with a raw 32-byte
    /// server-certificate pin (see from_pin).
    pub fn from_pin_with_client_cert(
        pin: [u8; 32],
        server_name: &str,
        client_cert_chain_pem: &str,
        client_key_pem: &str,
    ) -> Result<Self, TlsError> {
        let mut pem = client_cert_chain_pem.as_bytes();
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut pem).collect::<Result<_, _>>()?;
        if certs.is_empty() {
            return Err(TlsError::Config("no client certificates in PEM chain"));
        }
        let mut key_pem_bytes = client_key_pem.as_bytes();
        let key = rustls_pemfile::private_key(&mut key_pem_bytes)?
            .ok_or(TlsError::Config("no client private key found in PEM"))?;
        Self::build(pin, server_name, Some((certs, key)))
    }

    fn build(
        pin: [u8; 32],
        server_name: &str,
        client_auth: Option<(
            Vec<CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        )>,
    ) -> Result<Self, TlsError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(PinnedVerifier {
            pin,
            provider: provider.clone(),
        });
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let config = match client_auth {
            Some((certs, key)) => builder.with_client_auth_cert(certs, key)?,
            None => builder.with_no_client_auth(),
        };
        Ok(TlsClientSetup {
            config: Arc::new(config),
            server_name: server_name.to_string(),
            expected_eid: None,
        })
    }

    /// Wrap an outgoing TCP stream in TLS and complete the handshake.
    pub fn upgrade(&self, stream: TcpStream) -> Result<TlsClientStream, TlsError> {
        let name = ServerName::try_from(self.server_name.clone())
            .map_err(|_| TlsError::Config("invalid server name"))?;
        let conn = ClientConnection::new(self.config.clone(), name)?;
        let mut tls = StreamOwned::new(conn, stream);
        complete_handshake(&mut tls.conn, &mut tls.sock)?;
        enforce_expected_eid(&tls.conn, self.expected_eid.as_deref())?;
        Ok(tls)
    }

    /// Phase 44: require the peer certificate to carry `eid` as its
    /// bundleEID otherName SAN (RFC 9174 section 4.4.1). The check
    /// runs inside `upgrade`, after the TLS handshake completes and
    /// before the stream is handed back, so a peer presenting a
    /// different (or no) bundleEID never reaches the bundle layer.
    pub fn with_expected_eid(mut self, expected_eid: Option<String>) -> Self {
        self.expected_eid = expected_eid;
        self
    }
}

/// Drive the rustls handshake to completion (RFC 9174 section 4.4:
/// TLS finishes before the contact header exchange begins).
fn complete_handshake<Side: SideData>(
    conn: &mut rustls::ConnectionCommon<Side>,
    sock: &mut TcpStream,
) -> Result<(), TlsError> {
    let mut attempts = 0;
    while conn.is_handshaking() {
        conn.complete_io(sock)?;
        attempts += 1;
        if attempts > 64 {
            return Err(TlsError::Config("TLS handshake did not converge"));
        }
    }
    Ok(())
}

/// A `ServerCertVerifier` that accepts exactly one certificate: the
/// one whose DER matches the pinned SHA-256 fingerprint. Signature
/// verification (both TLS 1.2 and TLS 1.3) is delegated to the rustls
/// provider's standard algorithm set, so a tampered handshake still
/// fails; only the web-PKI chain-of-trust decision is replaced by the
/// pin.
#[derive(Debug)]
struct PinnedVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if digest == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General(
                "pinned certificate mismatch (TOFU fingerprint)".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Load a PEM certificate chain + private key (shared by both
/// accept-side setups).
fn load_certs_and_key(
    cert_chain_pem: &str,
    key_pem: &str,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    TlsError,
> {
    let mut pem = cert_chain_pem.as_bytes();
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut pem).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::Config("no certificates in PEM chain"));
    }
    let mut key_pem_bytes = key_pem.as_bytes();
    let key = rustls_pemfile::private_key(&mut key_pem_bytes)?
        .ok_or(TlsError::Config("no private key found in PEM"))?;
    Ok((certs, key))
}

/// A ClientCertVerifier (server side) that requires a client
/// certificate and accepts exactly the ones whose leaf DER matches a
/// pinned SHA-256 fingerprint. TLS-level signature verification stays
/// with the rustls provider's standard algorithm set, so only the
/// chain-of-trust decision is replaced by the pin — the same TOFU
/// model as the server pin.
#[derive(Debug)]
struct PinnedClientVerifier {
    pins: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if self.pins.contains(&digest) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(Error::General(
                "client certificate not in the pinned set".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}


// ---------------------------------------------------------------------------
// Phase 41: well-known-port TLS discovery (RFC 9174 sections 4.4 + 8.1)
// ---------------------------------------------------------------------------

/// The well-known TCPCL port (RFC 9174 section 8.1). A TCPCL entity
/// that serves TLS on the well-known port announces "TLS expected
/// here" (sections 4.4 + 7.4: a fixed TLS-capable port defeats
/// transport-security stripping because a plaintext peer never
/// completes a TLS handshake).
pub const WELL_KNOWN_PORT: u16 = 4556;

/// True when `port` is the well-known TCPCL port, i.e. a dialing
/// entity SHOULD speak TLS first (RFC 9174 section 4.4).
pub fn is_tls_well_known_port(port: u16) -> bool {
    port == WELL_KNOWN_PORT
}

/// The TLS record content type for the handshake (RFC 8446 section
/// 5.1) — the first octet a TLS client puts on the wire.
pub const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

/// One-octet TLS detection used by the accept-side discovery helper:
/// a TLS ClientHello begins with 0x16.
pub fn looks_like_tls(first_octet: u8) -> bool {
    first_octet == TLS_CONTENT_TYPE_HANDSHAKE
}

/// TOFU (trust-on-first-use) dial-side setup (Phase 41): complete the
/// TLS handshake accepting ANY server certificate (TLS-level
/// signatures stay fully verified by rustls) and report the peer's
/// leaf-certificate pin (TofuUpgrade::peer_pin) so the second contact
/// can be pinned with TlsClientSetup::from_pin — the same fingerprint
/// an operator records out of band via dtn_daemon::tls_pin_from_spec.
pub struct TofuClientSetup {
    config: Arc<ClientConfig>,
    server_name: String,
    learned: Arc<std::sync::Mutex<Option<[u8; 32]>>>,
    /// Phase 44: optional expected peer EID (bundleEID SAN check).
    expected_eid: Option<String>,
}

/// A completed TOFU upgrade: the usable client stream plus the pin of
/// the certificate the server presented.
pub struct TofuUpgrade {
    pub stream: TlsClientStream,
    pub peer_pin: [u8; 32],
    /// Phase 44: the bundleEID otherName SAN (RFC 9174 section 4.4.1)
    /// of the certificate the server presented, if any.
    pub peer_eid: Option<String>,
}

impl TofuClientSetup {
    /// Build a learning (any-certificate) client setup for
    /// `server_name` (used in the TLS SNI extension).
    pub fn new(server_name: &str) -> Result<Self, TlsError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let learned = Arc::new(std::sync::Mutex::new(None));
        let verifier = Arc::new(LearningVerifier {
            learned: learned.clone(),
            provider: provider.clone(),
        });
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(TofuClientSetup {
            config: Arc::new(config),
            server_name: server_name.to_string(),
            learned,
            expected_eid: None,
        })
    }

    /// Phase 44: require the learned server certificate to carry
    /// `eid` as its bundleEID otherName SAN (RFC 9174 section 4.4.1);
    /// a mismatch fails the upgrade closed.
    pub fn with_expected_eid(mut self, expected_eid: Option<String>) -> Self {
        self.expected_eid = expected_eid;
        self
    }

    /// Upgrade an outgoing TCP stream, learning the server pin.
    pub fn upgrade(&self, stream: TcpStream) -> Result<TofuUpgrade, TlsError> {
        let name = ServerName::try_from(self.server_name.clone())
            .map_err(|_| TlsError::Config("invalid server name"))?;
        let conn = ClientConnection::new(self.config.clone(), name)?;
        let mut tls = StreamOwned::new(conn, stream);
        complete_handshake(&mut tls.conn, &mut tls.sock)?;
        let peer_eid = peer_bundle_eid(&tls.conn);
        enforce_expected_eid(&tls.conn, self.expected_eid.as_deref())?;
        let learned = self.learned.lock().unwrap();
        let pin = (*learned).ok_or(TlsError::Config(
            "TLS handshake completed without a server certificate",
        ))?;
        Ok(TofuUpgrade {
            stream: tls,
            peer_pin: pin,
            peer_eid,
        })
    }
}

/// A `ServerCertVerifier` that accepts any certificate but records its
/// leaf pin (TOFU learning); TLS signature verification is delegated
/// to the rustls provider like the pinned verifier.
#[derive(Debug)]
struct LearningVerifier {
    learned: Arc<std::sync::Mutex<Option<[u8; 32]>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for LearningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        *self.learned.lock().unwrap() = Some(digest);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What the dial-side discovery found: a plaintext stream or a TLS
/// stream. Both implement Read + Write, so either plugs into
/// crate::v4::Session::new and the daemon exchange loop unchanged.
pub enum DiscoveredStream {
    Plain(TcpStream),
    Tls(TlsClientStream),
}

impl Read for DiscoveredStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            DiscoveredStream::Plain(s) => s.read(buf),
            DiscoveredStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for DiscoveredStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            DiscoveredStream::Plain(s) => s.write(buf),
            DiscoveredStream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            DiscoveredStream::Plain(s) => s.flush(),
            DiscoveredStream::Tls(s) => s.flush(),
        }
    }
}

/// How to secure a discovered dial.
pub enum DialSecurity {
    /// Plaintext contact (no TLS).
    Plain,
    /// TLS with a pinned certificate (strict; the Phase 29 setup).
    Pinned(TlsClientSetup),
    /// TLS with TOFU pin learning (first contact; pin the learned
    /// certificate from the second contact on).
    Tofu,
}

/// The result of a discovered dial.
pub struct DiscoveredDial {
    pub stream: DiscoveredStream,
    /// The learned leaf pin (DialSecurity::Tofu only).
    pub peer_pin: Option<[u8; 32]>,
}

/// Dial-side well-known-port discovery (Phase 41): connect and secure
/// the stream according to `security`. A caller discovering peers by
/// address can select Pinned automatically when
/// `is_tls_well_known_port(port)` and a pin is known, Tofu on the
/// first contact, and Plain for non-TLS ports.
pub fn dial_discovered(
    host: &str,
    port: u16,
    security: DialSecurity,
) -> Result<DiscoveredDial, TlsError> {
    let stream = TcpStream::connect((host, port)).map_err(TlsError::Io)?;
    match security {
        DialSecurity::Plain => Ok(DiscoveredDial {
            stream: DiscoveredStream::Plain(stream),
            peer_pin: None,
        }),
        DialSecurity::Pinned(setup) => {
            let tls = setup.upgrade(stream)?;
            Ok(DiscoveredDial {
                stream: DiscoveredStream::Tls(tls),
                peer_pin: None,
            })
        }
        DialSecurity::Tofu => {
            let up = TofuClientSetup::new(host)?.upgrade(stream)?;
            Ok(DiscoveredDial {
                stream: DiscoveredStream::Tls(up.stream),
                peer_pin: Some(up.peer_pin),
            })
        }
    }
}

/// What the accept-side discovery found on an incoming connection.
pub enum DetectedAccept {
    /// The peer spoke plaintext (first octet was not a TLS
    /// handshake record).
    Plain(TcpStream),
    /// The peer spoke TLS first (handshake completed).
    Tls(TlsServerStream),
}

impl Read for DetectedAccept {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            DetectedAccept::Plain(s) => s.read(buf),
            DetectedAccept::Tls(s) => s.read(buf),
        }
    }
}

impl Write for DetectedAccept {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            DetectedAccept::Plain(s) => s.write(buf),
            DetectedAccept::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            DetectedAccept::Plain(s) => s.flush(),
            DetectedAccept::Tls(s) => s.flush(),
        }
    }
}

/// Accept-side TLS discovery (Phase 41): serve plaintext and TLS
/// peers on the same port by peeking the first octet — 0x16 means the
/// peer began a TLS ClientHello (RFC 9174 section 4.4 puts TLS before
/// the contact header, so a TLS client's first octet always arrives
/// before any TCPCL byte). Blocks until the peer sends its first
/// octet; a peer that closes silently fails the accept.
pub fn accept_detected(
    stream: TcpStream,
    tls: &TlsServerSetup,
) -> Result<DetectedAccept, TlsError> {
    let mut probe = [0u8; 1];
    let n = stream.peek(&mut probe).map_err(TlsError::Io)?;
    if n == 0 {
        return Err(TlsError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed before speaking",
        )));
    }
    if looks_like_tls(probe[0]) {
        Ok(DetectedAccept::Tls(tls.upgrade(stream)?))
    } else {
        Ok(DetectedAccept::Plain(stream))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4::{Event, Session};
    use std::net::{TcpListener, TcpStream};

    /// Generate a fresh self-signed certificate for "localhost"
    /// (test-only; the production operator supplies real PEM files).
    fn test_cert() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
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
    fn full_tcpclv4_session_over_tls() {
        let (cert_pem, key_pem) = test_cert();
        let server_setup = TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap();
        let client_setup = TlsClientSetup::pinned(&cert_pem, "localhost").unwrap();

        let (c_sock, s_sock) = channel();

        let server_thread = std::thread::spawn(move || {
            let tls = server_setup.upgrade(s_sock).unwrap();
            let mut passive = Session::new(tls, "dtn://node-b", 30);
            passive.handshake(false).unwrap();
            assert_eq!(passive.peer_eid.as_slice(), b"dtn://node-a");
            let bundle = loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    _ => continue,
                }
            };
            assert_eq!(bundle, b"secret over tls");
            passive.send_bundle(b"tls reply").unwrap();
            passive.send_sess_term(0, crate::v4::TERM_OTHER).unwrap();
        });

        let tls = client_setup.upgrade(c_sock).unwrap();
        let mut active = Session::new(tls, "dtn://node-a", 30);
        active.handshake(true).unwrap();
        assert_eq!(active.peer_eid.as_slice(), b"dtn://node-b");
        assert_eq!(active.negotiated_keepalive, 30);

        active.send_bundle(b"secret over tls").unwrap();
        let mut acked = false;
        while !acked {
            if let Some(Event::Acked { received, .. }) = active.pump().unwrap() {
                assert_eq!(received, b"secret over tls".len() as u64);
                acked = true;
            }
        }
        let reply = loop {
            match active.pump().unwrap() {
                Some(Event::Bundle(b)) => break b,
                _ => continue,
            }
        };
        assert_eq!(reply, b"tls reply");
        let reason = loop {
            match active.pump().unwrap() {
                Some(Event::Terminated { reason, .. }) => break reason,
                _ => continue,
            }
        };
        assert_eq!(reason, crate::v4::TERM_OTHER);
        server_thread.join().unwrap();
    }

    #[test]
    fn chunked_transfer_over_tls() {
        let (cert_pem, key_pem) = test_cert();
        let server_setup = TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap();
        let client_setup = TlsClientSetup::pinned(&cert_pem, "localhost").unwrap();

        let (c_sock, s_sock) = channel();
        let data: Vec<u8> = (0..20000u32).map(|i| (i % 253) as u8).collect();
        let expected = data.clone();

        let server_thread = std::thread::spawn(move || {
            let tls = server_setup.upgrade(s_sock).unwrap();
            let mut passive = Session::new(tls, "dtn://node-b", 5);
            passive.handshake(false).unwrap();
            loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    _ => continue,
                }
            }
        });

        let tls = client_setup.upgrade(c_sock).unwrap();
        let mut active = Session::new(tls, "dtn://node-a", 5);
        active.handshake(true).unwrap();
        // 20000 bytes in ~1400-byte segments — the Phase 28 chunked
        // policy must work unchanged inside the TLS channel.
        active.send_bundle_chunked(&data, 1400).unwrap();
        assert_eq!(server_thread.join().unwrap(), expected);
    }

    #[test]
    fn wrong_pin_fails_the_handshake() {
        let (cert_pem, key_pem) = test_cert();
        let (other_pem, _other_key) = test_cert();
        let server_setup = TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap();
        // Client pins the WRONG certificate.
        let client_setup = TlsClientSetup::pinned(&other_pem, "localhost").unwrap();

        let (c_sock, s_sock) = channel();
        let server_thread = std::thread::spawn(move || server_setup.upgrade(s_sock).is_err());

        assert!(client_setup.upgrade(c_sock).is_err());
        assert!(server_thread.join().unwrap());
    }

    #[test]
    fn cert_pin_is_deterministic_and_distinguishes_certificates() {
        let (cert_pem, _) = test_cert();
        let (other_pem, _) = test_cert();
        let a = cert_pin(&cert_pem).unwrap();
        let a2 = cert_pin(&cert_pem).unwrap();
        let b = cert_pin(&other_pem).unwrap();
        assert_eq!(a, a2);
        assert_ne!(a, b);
    }

    #[test]
    fn empty_pem_is_rejected() {
        assert!(matches!(
            cert_pin(""),
            Err(TlsError::Config("no certificate found in PEM"))
        ));
        assert!(matches!(
            TlsServerSetup::from_pem("", ""),
            Err(TlsError::Config("no certificates in PEM chain"))
        ));
    }

    #[test]
    fn cert_without_matching_key_is_rejected() {
        let (cert_pem, _) = test_cert();
        let (_other_cert, other_key) = test_cert();
        assert!(TlsServerSetup::from_pem(&cert_pem, &other_key).is_err());
    }

    #[test]
    fn tls_error_renders() {
        assert_eq!(
            TlsError::Config("bad setup").to_string(),
            "tls config error: bad setup"
        );
    }

    #[test]
    fn mutual_tls_full_session_with_client_cert() {
        let (server_pem, server_key) = test_cert();
        let (client_pem, client_key) = test_cert();
        let server_setup = TlsServerSetup::from_pem_with_client_auth(
            &server_pem,
            &server_key,
            &[cert_pin(&client_pem).unwrap()],
        )
        .unwrap();
        let client_setup = TlsClientSetup::pinned_with_client_cert(
            &server_pem,
            "localhost",
            &client_pem,
            &client_key,
        )
        .unwrap();

        let (c_sock, s_sock) = channel();
        let server_thread = std::thread::spawn(move || {
            let tls = server_setup.upgrade(s_sock).unwrap();
            let mut passive = Session::new(tls, "dtn://node-b", 30);
            passive.handshake(false).unwrap();
            loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    _ => continue,
                }
            }
        });

        let tls = client_setup.upgrade(c_sock).unwrap();
        let mut active = Session::new(tls, "dtn://node-a", 30);
        active.handshake(true).unwrap();
        active.send_bundle(b"mutual tls payload").unwrap();
        assert_eq!(
            server_thread.join().unwrap(),
            b"mutual tls payload".to_vec()
        );
    }

    #[test]
    fn server_without_client_cert_fails_closed() {
        let (server_pem, server_key) = test_cert();
        let (client_pem, _client_key) = test_cert();
        let server_setup = TlsServerSetup::from_pem_with_client_auth(
            &server_pem,
            &server_key,
            &[cert_pin(&client_pem).unwrap()],
        )
        .unwrap();
        // the client presents NO certificate at all
        let client_setup = TlsClientSetup::pinned(&server_pem, "localhost").unwrap();

        let (c_sock, s_sock) = channel();
        let server_thread = std::thread::spawn(move || server_setup.upgrade(s_sock).is_err());
        assert!(
            client_setup.upgrade(c_sock).is_err(),
            "the contact must fail closed without a client certificate"
        );
        assert!(server_thread.join().unwrap());
    }

    #[test]
    fn unpinned_client_cert_fails_closed() {
        let (server_pem, server_key) = test_cert();
        let (client_pem, client_key) = test_cert();
        let (stranger_pem, stranger_key) = test_cert();
        let server_setup = TlsServerSetup::from_pem_with_client_auth(
            &server_pem,
            &server_key,
            &[cert_pin(&client_pem).unwrap()],
        )
        .unwrap();
        // the client presents a syntactically valid certificate that
        // is NOT in the pinned set
        let client_setup = TlsClientSetup::pinned_with_client_cert(
            &server_pem,
            "localhost",
            &stranger_pem,
            &stranger_key,
        )
        .unwrap();

        let (c_sock, s_sock) = channel();
        let server_thread = std::thread::spawn(move || server_setup.upgrade(s_sock).is_err());
        assert!(
            client_setup.upgrade(c_sock).is_err(),
            "an unpinned client certificate must fail the handshake"
        );
        assert!(server_thread.join().unwrap());
    }

    #[test]
    fn client_auth_without_pins_is_rejected() {
        let (server_pem, server_key) = test_cert();
        assert!(matches!(
            TlsServerSetup::from_pem_with_client_auth(&server_pem, &server_key, &[]),
            Err(TlsError::Config(
                "client auth requested but no client pins were given"
            ))
        ));
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use crate::v4::{Event, Session};

    /// Fresh self-signed certificate for "localhost" (test-only).
    fn test_cert() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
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
    fn well_known_port_is_4556() {
        assert!(is_tls_well_known_port(4556));
        assert!(!is_tls_well_known_port(4557));
        assert!(!is_tls_well_known_port(0));
        assert_eq!(WELL_KNOWN_PORT, 4556);
    }

    #[test]
    fn first_octet_detection() {
        assert!(looks_like_tls(0x16));
        assert!(!looks_like_tls(0x00));
        assert!(!looks_like_tls(0x64));
    }

    #[test]
    fn tofu_upgrade_learns_the_server_pin() {
        let (cert_pem, key_pem) = test_cert();
        let server_setup = TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap();
        let (c_sock, s_sock) = channel();
        let server_thread = std::thread::spawn(move || {
            let tls = server_setup.upgrade(s_sock).unwrap();
            let mut passive = Session::new(tls, "dtn://node-b", 30);
            passive.handshake(false).unwrap();
            loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    Some(Event::Terminated { .. }) | None => panic!("server ended early"),
                    _ => continue,
                }
            }
        });

        let tofu = TofuClientSetup::new("localhost").unwrap();
        let up = tofu.upgrade(c_sock).unwrap();
        assert_eq!(up.peer_pin, cert_pin(&cert_pem).unwrap());

        let mut active = Session::new(up.stream, "dtn://node-a", 30);
        active.handshake(true).unwrap();
        active.send_bundle(b"tofu first contact").unwrap();
        assert_eq!(
            server_thread.join().unwrap(),
            b"tofu first contact".to_vec()
        );
    }

    #[test]
    fn learned_pin_pins_the_second_contact() {
        let (cert_pem, key_pem) = test_cert();
        let server_setup = TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap();
        let learned_pin = cert_pin(&cert_pem).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let tls = server_setup.upgrade(stream).unwrap();
            let mut passive = Session::new(tls, "dtn://node-b", 30);
            passive.handshake(false).unwrap();
            loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    Some(Event::Terminated { .. }) | None => panic!("server ended early"),
                    _ => continue,
                }
            }
        });

        // Second contact: the pin learned on the first one, dialed
        // through the discovery path.
        let dial = dial_discovered(
            "127.0.0.1",
            addr.port(),
            DialSecurity::Pinned(TlsClientSetup::from_pin(learned_pin, "localhost").unwrap()),
        )
        .unwrap();
        assert!(dial.peer_pin.is_none());
        let mut active = Session::new(dial.stream, "dtn://node-a", 30);
        active.handshake(true).unwrap();
        active.send_bundle(b"pinned second contact").unwrap();
        assert_eq!(
            server_thread.join().unwrap(),
            b"pinned second contact".to_vec()
        );
    }

    #[test]
    fn accept_detected_splits_plain_and_tls_peers() {
        let (cert_pem, key_pem) = test_cert();
        let server_setup = TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server_thread = std::thread::spawn(move || {
            // The plain peer speaks first.
            let (plain, _) = listener.accept().unwrap();
            match accept_detected(plain, &server_setup).unwrap() {
                DetectedAccept::Plain(mut s) => {
                    s.write_all(b"ok-plain").unwrap();
                }
                _ => panic!("expected a plain accept"),
            }
            // The TLS peer speaks TLS first.
            let (tls_sock, _) = listener.accept().unwrap();
            match accept_detected(tls_sock, &server_setup).unwrap() {
                DetectedAccept::Tls(tls) => {
                    let mut passive = Session::new(tls, "dtn://node-b", 30);
                    passive.handshake(false).unwrap();
                    loop {
                        match passive.pump().unwrap() {
                            Some(Event::Bundle(b)) => break b,
                            Some(Event::Terminated { .. }) | None => panic!("ended early"),
                            _ => continue,
                        }
                    }
                }
                _ => panic!("expected a TLS accept"),
            }
        });

        // Plain client: first octet is a TCPCL-lite length byte.
        let mut p = TcpStream::connect(addr).unwrap();
        p.write_all(&[0x64]).unwrap();
        let mut buf = [0u8; 8];
        p.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ok-plain");

        // TLS client: TLS first, then the TCPCLv4 session.
        let t = TcpStream::connect(addr).unwrap();
        let client_setup = TlsClientSetup::pinned(&cert_pem, "localhost").unwrap();
        let tls = client_setup.upgrade(t).unwrap();
        let mut active = Session::new(tls, "dtn://node-a", 30);
        active.handshake(true).unwrap();
        active.send_bundle(b"over the detected tls").unwrap();
        assert_eq!(
            server_thread.join().unwrap(),
            b"over the detected tls".to_vec()
        );
    }

    #[test]
    fn accept_detected_fails_when_the_peer_stays_silent() {
        let (cert_pem, key_pem) = test_cert();
        let server_setup = TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_thread = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            matches!(
                accept_detected(stream, &server_setup),
                Err(TlsError::Io(_))
            )
        });
        // The client connects and closes without speaking.
        drop(TcpStream::connect(addr).unwrap());
        assert!(server_thread.join().unwrap());
    }

    // ---- Phase 44: dial-side bundleEID SAN enforcement ----

    use std::sync::atomic::{AtomicUsize, Ordering};

    static EID_DIRS: AtomicUsize = AtomicUsize::new(0);

    fn eid_temp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "dtn-tcpcl-eid-{}-{}-{}",
            tag,
            std::process::id(),
            EID_DIRS.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A server certificate issued by the local CA carrying `eid` as
    /// its bundleEID otherName SAN (RFC 9174 section 4.4.1).
    fn eid_cert(dir: &std::path::Path, eid: Option<&str>) -> (String, String) {
        let store = crate::v4_tls_ca::AutoCertStore::open(dir).unwrap();
        let issued = store.ensure_node_cert_eid("node-1", eid).unwrap();
        (issued.cert_chain_pem(), issued.key_pem.clone())
    }

    #[test]
    fn expected_eid_mismatch_fails_the_upgrade_closed() {
        let dir = eid_temp_dir("mismatch");
        let (cert_pem, key_pem) = eid_cert(&dir, Some("dtn://peer.example/"));
        let server_setup = Arc::new(TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap());
        let setup2 = server_setup.clone();
        let pin = cert_pin(&cert_pem).unwrap();

        // The matching EID upgrades and completes a TCPCLv4 session.
        let (c1, s1) = channel();
        let server = std::thread::spawn(move || {
            let tls = setup2.upgrade(s1).unwrap();
            let mut passive = Session::new(tls, "dtn://node-b", 30);
            passive.handshake(false).unwrap();
            passive.send_sess_term(0, crate::v4::TERM_OTHER).unwrap();
        });
        let tls = TlsClientSetup::from_pin(pin, "localhost")
            .unwrap()
            .with_expected_eid(Some("dtn://peer.example/".into()))
            .upgrade(c1)
            .unwrap();
        let mut active = Session::new(tls, "dtn://node-a", 30);
        active.handshake(true).unwrap();
        server.join().unwrap();

        // A DIFFERENT expected EID fails the upgrade closed.
        let setup3 = server_setup.clone();
        let (c2, s2) = channel();
        let server = std::thread::spawn(move || {
            let _ = setup3.upgrade(s2);
        });
        let err = TlsClientSetup::from_pin(pin, "localhost")
            .unwrap()
            .with_expected_eid(Some("dtn://impostor.example/".into()))
            .upgrade(c2)
            .unwrap_err();
        assert!(
            err.to_string().contains("bundleEID mismatch"),
            "unexpected error: {err}"
        );
        let _ = server.join();

        // No bundleEID SAN at all also fails when an EID is expected.
        let (plain_pem, plain_key) = test_cert();
        let plain_setup = Arc::new(TlsServerSetup::from_pem(&plain_pem, &plain_key).unwrap());
        let plain_pin = cert_pin(&plain_pem).unwrap();
        let (c3, s3) = channel();
        let server = std::thread::spawn(move || {
            let _ = plain_setup.upgrade(s3);
        });
        assert!(TlsClientSetup::from_pin(plain_pin, "localhost")
            .unwrap()
            .with_expected_eid(Some("dtn://peer.example/".into()))
            .upgrade(c3)
            .is_err());
        let _ = server.join();
    }

    #[test]
    fn tofu_upgrade_reports_and_enforces_the_peer_bundle_eid() {
        let dir = eid_temp_dir("tofu");
        let (cert_pem, key_pem) = eid_cert(&dir, Some("dtn://peer.example/"));
        let server_setup = Arc::new(TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap());

        // Learning (TOFU) surfaces the certificate's bundleEID.
        let setup2 = server_setup.clone();
        let (c1, s1) = channel();
        let server = std::thread::spawn(move || {
            let _ = setup2.upgrade(s1);
        });
        let up = TofuClientSetup::new("localhost").unwrap().upgrade(c1).unwrap();
        assert_eq!(up.peer_eid.as_deref(), Some("dtn://peer.example/"));
        server.join().unwrap();

        // The matching expectation is accepted...
        let setup3 = server_setup.clone();
        let (c2, s2) = channel();
        let server = std::thread::spawn(move || {
            let _ = setup3.upgrade(s2);
        });
        let up = TofuClientSetup::new("localhost")
            .unwrap()
            .with_expected_eid(Some("dtn://peer.example/".into()))
            .upgrade(c2)
            .unwrap();
        assert_eq!(up.peer_eid.as_deref(), Some("dtn://peer.example/"));
        server.join().unwrap();

        // ...and a different one fails the upgrade closed.
        let setup4 = server_setup.clone();
        let (c3, s3) = channel();
        let server = std::thread::spawn(move || {
            let _ = setup4.upgrade(s3);
        });
        let err = TofuClientSetup::new("localhost")
            .unwrap()
            .with_expected_eid(Some("dtn://impostor.example/".into()))
            .upgrade(c3)
            .unwrap_err();
        assert!(err.to_string().contains("bundleEID mismatch"));
        let _ = server.join();
    }
}
