//! dtn-daemon — a real TCP DTN node with optional BPSec security.
//!
//! Two contact protocols are supported:
//!   * TCPCL-lite (`exchange`, Phase 4): length-prefixed frames.
//!   * RFC 9174 TCPCLv4 (`exchange_v4`, Phase 7): full session
//!     handshake, keepalives, acknowledged transfers, SESS_TERM.
//!
//! Security (Phase 8): when a keyring is configured (`SecurityCtx`),
//! contacts additionally:
//!   * exchange Ed25519 public keys in the TCPCL-lite hello and
//!     trust-on-first-use (TOFU) learn them into the local keyring,
//!   * sign every outbound bundle with the node identity (BIB),
//!   * verify incoming signed bundles against the trusted key for the
//!     source EID and DROP bundles whose signature is Invalid.
//! Unsigned bundles and bundles from unknown sources are accepted
//! (logged); multiple-BIB malformed bundles are dropped.
//!
//! MITM hardening (Phase 17): `SecurityCtx::enforce_tofu` (default in
//! the daemon and CLI) makes a hello key that DIFFERS from the
//! trusted key fail the contact unless the peer presents a valid
//! SIGNED KEY ROTATION announcement (`dtn_keyring::KeyChange`, signed
//! by the previously trusted key) in the hello. A node that rotated
//! its identity key announces the change via
//! `SecurityCtx::pending_rotation`. In strict mode, signed bundles
//! from sources with no trusted key are also dropped instead of
//! accepted with a log line.
//!
//! Management (Phase 15): when `DaemonConfig::contact_log` is set,
//! every accepted (TCPCL-lite) connection and every sync attempt is
//! recorded into a dtn-diagnostics ContactLog — peer EID (or address
//! on failure), direction, outcome, per-contact bundle counters and
//! timestamp — for `dtn-link doctor` to report. The counted variants
//! (`exchange_counted`, `exchange_v4_counted`) return how many
//! bundles were sent and newly stored per contact; `exchange` and
//! `exchange_v4` remain the uncounted wrappers.
//!
//! TLS (Phase 30): with the cargo feature "tls" and a TLS config,
//! incoming contacts are accepted as TLS-wrapped TCPCLv4 sessions
//! (RFC 9174 section 4.4 order: TLS handshake, then contact header)
//! and outgoing contacts dial TLS with a pinned peer certificate;
//! a TLS config on a binary built without the feature fails closed.
//!
//! Mutual TLS (Phase 31): the accept side can require a client
//! certificate (TlsServerPem::client_pins — pinned SHA-256 leaf
//! fingerprints, mandatory client auth), and the dial side can
//! present a client certificate (TlsPeerPin::client_cert_pem +
//! client_key_pem) to such servers. A missing or unpinned client
//! certificate fails the handshake closed.
//!
//! Well-known-port TLS discovery + automated certificate issuance
//! (Phase 41): the CLI daemon accepts --tls-auto <dir>, which creates
//! a local CA and the node certificate on first start (RFC 9174
//! sections 4.4.2 + 4.4.5, the strict single-CA flow of 4.4.5) and
//! serves TLS with it; the discovery helpers
//! (dtn_tcpcl::v4_tls::{dial_discovered, accept_detected},
//! WELL_KNOWN_PORT) live in dtn-tcpcl.
//!
//! Persisted dial-side TOFU pin store (Phase 42): --tls-pin-store
//! <file> makes the daemon learn each well-known-port (4556) peer's
//! TLS certificate pin on first contact (TOFU, via TofuClientSetup)
//! and enforce the stored pin on every later contact, across
//! restarts; peers on other ports stay plaintext.
//!
//! Honest scope: hello-key TOFU learning is TCPCL-lite only; TLS
//! contacts are authenticated at the transport level by the
//! certificate pin and at the bundle level by BPSec. A rotation
//! announcement is only understood by peers on >= 0.16; announcing a
//! rotation to an older peer degrades that one contact (the frame is
//! not a valid bundle). A web-of-trust is future work.

use dtn_bpv7::{reassemble_from_prefix, Bundle, Eid};
use dtn_core::Node;
use dtn_diagnostics::{ContactLog, ContactRecord, Direction, Kind};
use dtn_keyring::{KeyChange, Keyring, KeyringVerifyOutcome, TofuCheck};
use dtn_routing::Strategy;
use dtn_tcpcl::v4::{Event, Session, SessionError, TERM_OTHER};
use dtn_tcpcl::{read_frame, write_end_of_batch, write_frame, FrameError};

/// Phase 42: persisted dial-side TOFU pin store (learn + enforce peer
/// TLS pins across restarts).
#[cfg(feature = "tls")]
pub mod pin_store;
#[cfg(feature = "tls")]
pub use pin_store::TofuPinStore;

#[cfg(feature = "tls")]
use dtn_tcpcl::v4_tls::{cert_pin, TofuClientSetup, TlsClientSetup, TlsServerSetup};

/// Accept-side TLS setup, when the cargo feature "tls" is compiled
/// in; an `Option<()>` stub keeps the daemon code feature-agnostic
/// otherwise.
#[cfg(feature = "tls")]
type TlsServerOpt = Option<Arc<TlsServerSetup>>;
#[cfg(not(feature = "tls"))]
type TlsServerOpt = Option<()>;

#[cfg(feature = "tls")]
type TlsClientOpt = Option<Arc<TlsClientSetup>>;
#[cfg(not(feature = "tls"))]
type TlsClientOpt = Option<()>;

/// Phase 42: the persisted dial-side TOFU pin store, when configured;
/// an `Option<()>` stub keeps the daemon code feature-agnostic
/// otherwise.
#[cfg(feature = "tls")]
type PinStoreOpt = Option<Arc<Mutex<TofuPinStore>>>;
#[cfg(not(feature = "tls"))]
type PinStoreOpt = Option<()>;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct DaemonConfig {
    pub listen: String,
    pub peers: Vec<String>,
    pub strategy: Strategy,
    pub sync_interval: Duration,
    pub db: PathBuf,
    /// SQLite keyring path. None = security disabled (plain contacts).
    pub keyring: Option<PathBuf>,
    /// SQLite contact-log path (dtn-diagnostics). None = no contact
    /// history recorded.
    pub contact_log: Option<PathBuf>,
    /// Phase 17: reject contacts whose hello key differs from the
    /// trusted key without a valid signed rotation (MITM hardening).
    pub enforce_tofu: bool,
    /// Phase 30: accept-side TLS (RFC 9174 section 4.4). When set,
    /// incoming contacts are TLS-wrapped TCPCLv4 sessions; requires
    /// the cargo feature "tls" (rejected at startup otherwise).
    pub tls_server: Option<TlsServerPem>,
    /// Phase 30: dial-side TLS for outgoing peer contacts — the
    /// pinned peer certificate and the TLS server name. Requires
    /// the cargo feature "tls".
    pub tls_client: Option<TlsPeerPin>,
    /// Phase 42: persisted dial-side TOFU pin store file. When set,
    /// peers configured on the well-known TCPCL port (4556) are
    /// dialed with TLS (RFC 9174 sections 4.4 + 8.1): a stored pin is
    /// enforced, an unknown peer is learned (TOFU) and its pin is
    /// persisted for every later contact, across restarts. Requires
    /// the cargo feature "tls" (rejected at startup otherwise).
    pub tls_pin_store: Option<PathBuf>,
    /// Phase 44: expected peer EID for TLS dials (RFC 9174 section
    /// 4.4.1). When set, every TLS-dialed peer certificate must carry
    /// this EID as its bundleEID otherName SAN; a certificate with a
    /// different or missing bundleEID fails the contact closed
    /// before any TCPCL traffic flows. Applies to both the explicit
    /// --tls-pin dial path and the Phase 42 pin-store dial path.
    /// Requires the cargo feature "tls".
    pub tls_expect_eid: Option<String>,
    /// Phase 45: per-peer expected peer EIDs for TLS dials (RFC 9174
    /// section 4.4.1) — "peer=eid" specs parsed with
    /// [`parse_peer_eid_spec`], where peer is a "host:port" dial
    /// address or a bare host. When a pin-store dial resolves to a
    /// peer with a per-peer expectation, the certificate's bundleEID
    /// otherName SAN must match it (an exact "host:port" match wins
    /// over a bare-host match); peers without their own expectation
    /// fall back to the daemon-wide `tls_expect_eid`. This is what
    /// multi-gateway deployments need: different gateways carry
    /// different EIDs while sharing one pin store. Requires the
    /// cargo feature "tls".
    pub tls_expect_peer_eid: Vec<(String, String)>,
}

/// Phase 45: parse a per-peer EID expectation spec "peer=eid" into
/// (peer, eid). The peer is a "host:port" dial address or a bare
/// host; the eid is the bundleEID otherName SAN the peer certificate
/// must carry (RFC 9174 section 4.4.1). Both sides must be non-empty
/// after trimming; only the FIRST '=' splits.
pub fn parse_peer_eid_spec(spec: &str) -> Result<(String, String), String> {
    let spec = spec.trim();
    let (peer, eid) = spec.split_once('=').ok_or_else(|| {
        "expected <peer>=<eid> (e.g. gateway.example.net:4556=dtn://gateway.example.net/)"
            .to_string()
    })?;
    let peer = peer.trim();
    let eid = eid.trim();
    if peer.is_empty() {
        return Err("empty peer address".to_string());
    }
    if eid.is_empty() {
        return Err("empty expected EID".to_string());
    }
    Ok((peer.to_string(), eid.to_string()))
}

/// Phase 45: resolve the expected EID for one dial: an exact
/// "host:port" match wins over a bare-host match; None when the peer
/// has no per-peer expectation (the caller falls back to the
/// daemon-wide default).
#[cfg(feature = "tls")]
fn expected_eid_for(
    expectations: &[(String, String)],
    addr: &str,
    host: &str,
) -> Option<String> {
    for (peer, eid) in expectations {
        if peer == addr {
            return Some(eid.clone());
        }
    }
    expectations
        .iter()
        .find(|(peer, _)| peer == host)
        .map(|(_, eid)| eid.clone())
}

/// Accept-side TLS configuration (RFC 9174 section 4.4): the PEM
/// certificate chain and private key served to incoming contacts.
#[derive(Clone)]
pub struct TlsServerPem {
    pub cert_chain_pem: String,
    pub key_pem: String,
    /// Phase 31: pin specs of the client certificates this daemon
    /// accepts (mutual TLS) — 64 hex characters or "@cert.pem" each,
    /// decoded with tls_pin_from_spec. Empty = no client auth.
    pub client_pins: Vec<String>,
}

/// Dial-side TLS configuration: the pin of the peer certificate —
/// 64 hex characters (SHA-256 of the leaf DER, see
/// [`tls_pin_from_spec`]) or "@path/to/cert.pem" — plus the TLS
/// server name used in the SNI extension.
#[derive(Clone)]
pub struct TlsPeerPin {
    pub pin_spec: String,
    pub server_name: String,
    /// Phase 31: PEM client certificate chain (+ key) presented to
    /// servers with mandatory client authentication (mutual TLS).
    pub client_cert_pem: Option<String>,
    pub client_key_pem: Option<String>,
    /// Phase 44: when set, the pinned peer certificate must carry
    /// this EID as its bundleEID otherName SAN (RFC 9174 section
    /// 4.4.1); a mismatch fails the contact closed.
    pub expected_eid: Option<String>,
}

/// Per-node security context: trusted keys + signing identity.
pub struct SecurityCtx {
    pub keyring: Arc<Mutex<Keyring>>,
    /// Sign outbound bundles with the node identity (BIB).
    pub sign_outbound: bool,
    /// Phase 17: enforce hello-key mismatch as a contact failure
    /// unless a valid signed rotation is presented.
    pub enforce_tofu: bool,
    /// Phase 17: a signed key-rotation announcement to send during
    /// the hello (set after this node rotated its identity key).
    pub pending_rotation: Option<KeyChange>,
}

/// Per-contact bundle counters, straight from the exchange loop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContactCounts {
    /// Bundles this node pushed to the peer.
    pub sent: usize,
    /// Bundles the peer pushed that this node newly stored
    /// (duplicates and rejects are not counted).
    pub received: usize,
}

/// Best-effort contact-log write; logging must never break a contact.
fn log_contact(
    log: &Option<Arc<Mutex<ContactLog>>>,
    peer: &str,
    direction: Direction,
    ok: bool,
    counts: ContactCounts,
    kind: Kind,
) {
    let Some(log) = log else { return };
    let rec = ContactRecord {
        peer: peer.to_string(),
        started_at: dtn_storage::now(),
        direction,
        sent: counts.sent,
        received: counts.received,
        ok,
        kind,
    };
    if let Err(e) = log.lock().unwrap().record(&rec) {
        eprintln!("[daemon] contact log write failed: {e}");
    }
}

/// Bridge a node-layer error into an io error: both transport
/// error types (FrameError, SessionError) carry an Io variant.
fn node_io(e: dtn_core::NodeError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
}

/// Phase 46: progressive v4 sends segment the wire encoding at this
/// many bytes per XFER_SEGMENT (per-segment acked, RFC 9174
/// section 5.2.2), so a mid-transfer link failure is known to the
/// byte.
const DAEMON_SEGMENT_SIZE: usize = 1300;

/// Phase 46: sequence numbers for freshly created reactive-fragment
/// bundles — unique per process, so two fragments created in the same
/// second never collide in the bundle store.
static FRAG_SEQ: AtomicU64 = AtomicU64::new(1);

/// Phase 46: retained wire prefixes of inbound transfers that ended
/// partway (per peer EID), so a reactive fragment received on a later
/// contact can complete them. Single-process daemon state; sessions
/// with the same peer are sequential.
static PARTIAL_PREFIXES: Mutex<Vec<(String, Vec<u8>)>> = Mutex::new(Vec::new());

/// Retain the wire prefix of a partial inbound transfer from `peer`
/// (replacing any older one), if the session carried one.
fn stash_partial_prefix(peer: &str, partial: Option<(u64, u64, Vec<u8>)>) {
    let Some((_, _, buf)) = partial else {
        return;
    };
    if buf.is_empty() {
        return;
    }
    let mut slots = PARTIAL_PREFIXES.lock().unwrap();
    match slots.iter_mut().find(|(p, _)| p == peer) {
        Some((_, existing)) => *existing = buf,
        None => slots.push((peer.to_string(), buf)),
    }
}

/// Take the retained wire prefix of a partial inbound transfer from
/// `peer`, if one is pending.
fn take_partial_prefix(peer: &str) -> Option<Vec<u8>> {
    let mut slots = PARTIAL_PREFIXES.lock().unwrap();
    let i = slots.iter().position(|(p, _)| p == peer)?;
    Some(slots.remove(i).1)
}

fn parse_eid(bytes: &[u8]) -> Eid {
    let s = String::from_utf8_lossy(bytes);
    Eid::dtn(s.trim().trim_start_matches("dtn://").trim_end_matches('/'))
}

/// TOFU-learn (or check) a peer's public key learned from hello.
/// Returns false when the contact must be rejected (enforced key
/// mismatch without a valid signed rotation).
fn learn_peer_key(
    sec: &SecurityCtx,
    peer_uri: &str,
    key: &ed25519_dalek::VerifyingKey,
    rotation_frame: Option<&[u8]>,
) -> bool {
    let mut kr = sec.keyring.lock().unwrap();
    match kr.check(peer_uri, key) {
        Ok(TofuCheck::New) => {
            let _ = kr.put(peer_uri, key);
            eprintln!("[daemon] TOFU: trusted new key for {peer_uri}");
            true
        }
        Ok(TofuCheck::Match) => true,
        Ok(TofuCheck::Mismatch) => {
            // A signed rotation announcement redeems a key change.
            if let Some(frame) = rotation_frame {
                match KeyChange::decode(frame) {
                    Ok(change)
                        if change.eid == peer_uri
                            && change.new_key.as_bytes() == key.as_bytes() =>
                    {
                        match kr.rotate(&change) {
                            Ok(dtn_keyring::KeyRotation::Rotated) => {
                                eprintln!("[daemon] accepted SIGNED key rotation for {peer_uri}");
                                return true;
                            }
                            Ok(other) => {
                                eprintln!(
                                    "[daemon] rotation for {peer_uri} not applied: {other:?}"
                                );
                            }
                            Err(e) => eprintln!("[daemon] keyring error during rotation: {e}"),
                        }
                    }
                    Ok(_) => eprintln!(
                        "[daemon] rotation announcement does not match the presented key/EID"
                    ),
                    Err(_) => eprintln!("[daemon] malformed rotation announcement"),
                }
            }
            if sec.enforce_tofu {
                eprintln!(
                    "[daemon] REJECTED: peer {peer_uri} presented a different key than the trusted one and no valid signed rotation was given"
                );
                false
            } else {
                eprintln!(
                    "[daemon] WARNING: peer {peer_uri} presented a different key than the trusted one (possible rotation or MITM); not enforcing"
                );
                true
            }
        }
        Err(e) => {
            eprintln!("[daemon] keyring error: {e}");
            // Fail closed under enforcement, open in legacy mode.
            !sec.enforce_tofu
        }
    }
}

/// Security-filtered receive: drops bundles whose BIB signature is
/// Invalid under the trusted key for the source EID. Unsigned bundles
/// are accepted. Signed bundles from unknown sources are accepted
/// with a log line — unless `enforce_tofu` (Phase 17 strict mode),
/// which drops them.
/// Returns Some(bundle) when a new bundle was stored.
fn secured_receive(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    wire: &[u8],
) -> Result<Option<Bundle>, dtn_core::NodeError> {
    let Some(sec) = sec else {
        return node.lock().unwrap().receive(wire);
    };
    let Ok(bundle) = Bundle::decode(wire) else {
        // Let Node::receive produce the proper protocol error.
        return node.lock().unwrap().receive(wire);
    };
    match dtn_keyring::verify_signed_bundle(&bundle, &sec.keyring.lock().unwrap()) {
        Ok(KeyringVerifyOutcome::Valid) => node.lock().unwrap().receive(wire),
        Ok(KeyringVerifyOutcome::Invalid) => {
            eprintln!(
                "[daemon] REJECTED: bundle from {} has an invalid signature",
                bundle.primary.source_node.as_uri()
            );
            Ok(None)
        }
        Ok(KeyringVerifyOutcome::MultipleIntegrityBlocks) => {
            eprintln!(
                "[daemon] REJECTED: malformed bundle from {} (multiple BIBs)",
                bundle.primary.source_node.as_uri()
            );
            Ok(None)
        }
        Ok(KeyringVerifyOutcome::UnknownSource) => {
            if sec.enforce_tofu {
                eprintln!(
                    "[daemon] REJECTED: signed bundle from unknown source {} (strict TOFU mode)",
                    bundle.primary.source_node.as_uri()
                );
                Ok(None)
            } else {
                eprintln!("[daemon] note: signed bundle from untrusted source {} accepted (TOFU it later or add a key)", bundle.primary.source_node.as_uri());
                node.lock().unwrap().receive(wire)
            }
        }
        Ok(KeyringVerifyOutcome::NoIntegrityBlock) => node.lock().unwrap().receive(wire),
        Err(e) => {
            eprintln!("[daemon] keyring error during verify: {e}");
            node.lock().unwrap().receive(wire)
        }
    }
}

/// Phase 46: fragment-aware receive. A reactive-fragment bundle is
/// stored like any bundle, and additionally — when this node retained
/// the wire prefix of a partial inbound transfer from this peer that
/// the fragment continues — the original bundle is reassembled and
/// stored, so a transfer interrupted mid-flight still completes.
fn secured_receive_fragment_aware(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    peer_eid: &str,
    wire: &[u8],
) -> Result<Option<Bundle>, dtn_core::NodeError> {
    let mut stored = false;
    if let Ok(frag) = Bundle::decode(wire) {
        if frag.fragment_info().is_some() {
            if let Some(prefix) = take_partial_prefix(peer_eid) {
                if let Some(full) = reassemble_from_prefix(&prefix, &frag) {
                    eprintln!(
                        "[daemon] reassembled a partially received bundle from a reactive fragment ({} + {} bytes)",
                        prefix.len(),
                        full.len() - prefix.len()
                    );
                    if secured_receive(node, sec, &full)?.is_some() {
                        stored = true;
                    }
                }
            }
        }
    }
    if secured_receive(node, sec, wire)?.is_some() {
        stored = true;
    }
    Ok(stored)
}

/// Encode an outbound bundle for the wire, optionally signing it (BIB)
/// with the node identity.
fn outbound_wire(node: &Arc<Mutex<Node>>, sec: Option<&SecurityCtx>, bundle: &Bundle) -> Vec<u8> {
    match sec {
        Some(s) if s.sign_outbound => {
            let n = node.lock().unwrap();
            dtn_bpsec::sign_bundle(bundle, &n.identity).encode()
        }
        _ => bundle.encode(),
    }
}

/// Exchange bundles with a connected peer stream (TCPCL-lite),
/// reporting how many bundles were sent and newly stored.
/// When security is enabled, hello = [EID frame][32-byte pubkey frame]
/// (+ an optional signed key-rotation announcement frame), keys are
/// TOFU-learned into the keyring, and an enforced key mismatch fails
/// the contact (Phase 17).
pub fn exchange_counted(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: &mut TcpStream,
) -> Result<(Eid, ContactCounts), FrameError> {
    let our_eid = node.lock().unwrap().eid();
    write_frame(stream, our_eid.as_uri().as_bytes())?;
    if let Some(sec) = sec {
        if sec.sign_outbound {
            let key = node.lock().unwrap().identity.public_key();
            write_frame(stream, key.as_bytes())?;
            // Phase 17: announce a pending key rotation, if any.
            if let Some(kc) = &sec.pending_rotation {
                write_frame(stream, &kc.encode())?;
            }
        }
    }
    let peer_raw = read_frame(stream)?;
    let peer = parse_eid(&peer_raw);
    let peer_uri = String::from_utf8_lossy(&peer_raw).trim().to_string();

    // Read the peer's hello key (and optional rotation announcement).
    // The frame AFTER the key frame may be (a) a rotation
    // announcement, (b) a first bundle (legacy peer / no rotation), or
    // (c) end-of-batch (peer has nothing to send). KeyChange frames
    // start with the DTNKC1 magic, so (a) and (b) are distinguishable.
    let mut rotation_frame: Option<Vec<u8>> = None;
    let mut preloaded: Option<Vec<u8>> = None;
    if let Some(sec) = sec {
        if sec.sign_outbound {
            let key_raw = read_frame(stream)?;
            if key_raw.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&key_raw);
                if let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&arr) {
                    // Peek the next frame to classify it.
                    match read_frame(stream) {
                        Ok(next) => match KeyChange::decode(&next) {
                            Ok(_) => rotation_frame = Some(next),
                            Err(_) => preloaded = Some(next),
                        },
                        Err(FrameError::Closed) => {} // nothing else in the hello
                        Err(e) => return Err(e),
                    }
                    if !learn_peer_key(sec, &peer_uri, &key, rotation_frame.as_deref()) {
                        return Err(FrameError::Protocol(
                            "hello key rejected (TOFU enforcement)",
                        ));
                    }
                }
            }
        }
    }

    let outbound = {
        let mut n = node.lock().unwrap();
        n.select_outbound(&peer).unwrap_or_default()
    };
    for ob in &outbound {
        write_frame(stream, &outbound_wire(node, sec, &ob.bundle))?;
    }
    write_end_of_batch(stream)?;
    stream.flush()?;

    let mut counts = ContactCounts {
        sent: outbound.len(),
        received: 0,
    };
    if let Some(bytes) = preloaded {
        if secured_receive(node, sec, &bytes)
            .map_err(node_io)?
            .is_some()
        {
            counts.received += 1;
        }
    }
    loop {
        match read_frame(stream) {
            Ok(bytes) => {
                if secured_receive(node, sec, &bytes)
                    .map_err(node_io)?
                    .is_some()
                {
                    counts.received += 1;
                }
            }
            Err(FrameError::Closed) => break,
            Err(e) => return Err(e),
        }
    }
    Ok((peer, counts))
}

/// Exchange bundles with a connected peer stream (TCPCL-lite).
/// Compatibility wrapper around [`exchange_counted`].
pub fn exchange(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: &mut TcpStream,
) -> Result<Eid, FrameError> {
    exchange_counted(node, sec, stream).map(|(peer, _)| peer)
}

/// Exchange bundles with a peer over a full RFC 9174 TCPCLv4 session:
/// contact handshake, acknowledged outbound transfers, inbound bundles
/// stored through the node engine, then clean SESS_TERM shutdown.
/// Returns the peer EID URI and per-contact bundle counters.
/// Security: bundles are signed/verified when a SecurityCtx is given,
/// but the v4 session EID carries no pubkey — key learning is
/// TCPCL-lite only (honest limitation).
pub fn exchange_v4_counted<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: S,
    active: bool,
) -> Result<(String, ContactCounts), SessionError> {
    let local_eid = node.lock().unwrap().eid();
    let local_uri = local_eid.as_uri();
    let mut sess = Session::new(stream, &local_uri, 30);
    sess.handshake(active)?;
    let peer_eid = String::from_utf8_lossy(&sess.peer_eid).into_owned();

    let peer = parse_eid(peer_eid.as_bytes());
    let outbound = {
        let mut n = node.lock().unwrap();
        n.select_outbound(&peer).unwrap_or_default()
    };
    let mut counts = ContactCounts {
        sent: 0,
        received: 0,
    };
    for ob in &outbound {
        let wire = outbound_wire(node, sec, &ob.bundle);
        match sess.send_bundle_progressive(&wire, DAEMON_SEGMENT_SIZE) {
            Ok(progress) => {
                if progress.complete() {
                    counts.sent += 1;
                }
            }
            Err(SessionError::PartialTransfer { acked, total, .. }) => {
                // Phase 46: automatic reactive-fragmentation resume —
                // the unacknowledged tail of the interrupted transfer
                // is stored back into the bundle store as a BPv7
                // fragment bundle (RFC 9171 section 4.2.1 style), so
                // a later contact retransmits only the lost bytes and
                // a fragment-aware receiver reassembles the original.
                eprintln!(
                    "[daemon] transfer interrupted at {acked}/{total} bytes; storing the unacked tail for resume"
                );
                let off = (acked as usize).min(wire.len());
                if off > 0 && off < wire.len() {
                    let seq = FRAG_SEQ.fetch_add(1, Ordering::Relaxed);
                    match ob.bundle.fragment_tail(&wire, off, seq, dtn_storage::now()) {
                        Ok(frag) => {
                            if let Err(e) = node.lock().unwrap().receive(&frag.encode()) {
                                eprintln!("[daemon] fragment store failed: {e}");
                            }
                        }
                        Err(e) => eprintln!("[daemon] reactive fragmentation failed: {e}"),
                    }
                }
                break;
            }
            Err(e) => return Err(e),
        }
        // Bundles the peer pushed while our transfer was in flight
        // (buffered by the session layer instead of dropped).
        for bytes in sess.take_deferred_inbound() {
            if secured_receive_fragment_aware(node, sec, &peer_eid, &bytes)
                .map_err(node_io)?
                .is_some()
            {
                counts.received += 1;
            }
        }
    }
    // Phase 46: always announce termination (best effort) so the
    // peer's drain loop ends even when it already terminated first.
    let _ = sess.send_sess_term(0, TERM_OTHER);

    loop {
        // The peer's SESS_TERM may already have been consumed inside a
        // progressive send (wait_segment_ack); once it is seen, the
        // peer has no more data on the wire (TCP ordering) and the
        // drain is done.
        if sess.peer_terminated {
            stash_partial_prefix(&peer_eid, sess.take_incoming_partial());
            break;
        }
        match sess.pump() {
            Ok(Some(Event::Bundle(bytes))) => {
                if secured_receive_fragment_aware(node, sec, &peer_eid, &bytes)
                    .map_err(node_io)?
                    .is_some()
                {
                    counts.received += 1;
                }
            }
            Ok(Some(Event::Terminated { .. })) => {
                // Retain a partial inbound transfer for a later
                // reactive-fragment resume (Phase 46).
                stash_partial_prefix(&peer_eid, sess.take_incoming_partial());
                break;
            }
            Ok(_) => {}
            Err(SessionError::Closed) => {
                stash_partial_prefix(&peer_eid, sess.take_incoming_partial());
                break;
            }
            Err(e) => {
                stash_partial_prefix(&peer_eid, sess.take_incoming_partial());
                return Err(e);
            }
        }
    }
    Ok((peer_eid, counts))
}

/// Exchange bundles over TCPCLv4 with optional contact logging
/// (kind Peer). Logging is best-effort and never fails the session.
pub fn exchange_v4_logged<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: S,
    active: bool,
    log: Option<&Arc<Mutex<ContactLog>>>,
) -> Result<String, SessionError> {
    let res = exchange_v4_counted(node, sec, stream, active);
    if let Some(log) = log {
        let log_opt = Some(log.clone());
        let direction = if active {
            Direction::Outgoing
        } else {
            Direction::Incoming
        };
        match &res {
            Ok((peer_eid, counts)) => {
                log_contact(&log_opt, peer_eid, direction, true, *counts, Kind::Peer);
            }
            Err(_) => {
                log_contact(
                    &log_opt,
                    "unknown",
                    direction,
                    false,
                    ContactCounts::default(),
                    Kind::Peer,
                );
            }
        }
    }
    res.map(|(peer_eid, _)| peer_eid)
}

/// Exchange bundles with a peer over a full RFC 9174 TCPCLv4 session.
/// Compatibility wrapper around [`exchange_v4_counted`].
pub fn exchange_v4<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: S,
    active: bool,
) -> Result<String, SessionError> {
    exchange_v4_counted(node, sec, stream, active).map(|(peer_eid, _)| peer_eid)
}

/// Phase 30: decode a TLS pin specification — either 64 hex
/// characters (the SHA-256 of the peer's leaf certificate DER) or
/// "@path/cert.pem" (the pin is computed from the PEM file). Used
/// by the CLI `--tls-pin` flag and `DaemonConfig::tls_client`.
#[cfg(feature = "tls")]
pub fn tls_pin_from_spec(spec: &str) -> Result<[u8; 32], String> {
    if let Some(path) = spec.strip_prefix('@') {
        let pem = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read TLS certificate {path}: {e}"))?;
        cert_pin(&pem).map_err(|e| format!("cannot pin certificate: {e}"))
    } else {
        let hex = spec.trim();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("TLS pin must be 64 hex characters or @cert.pem".to_string());
        }
        let mut pin = [0u8; 32];
        for i in 0..32 {
            pin[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
                .map_err(|_| "bad hex in TLS pin".to_string())?;
        }
        Ok(pin)
    }
}

/// Phase 31: build the dial-side TLS setup — pinned server
/// certificate, plus an optional client certificate chain + key for
/// servers with mandatory client authentication (mutual TLS). A
/// one-sided cert/key pair fails closed.
#[cfg(feature = "tls")]
fn tls_client_setup(
    pin: [u8; 32],
    server_name: &str,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&str>,
    expected_eid: Option<&str>,
) -> Result<TlsClientSetup, dtn_tcpcl::v4_tls::TlsError> {
    let expect = expected_eid.map(String::from);
    match (client_cert_pem, client_key_pem) {
        (Some(cert), Some(key)) => TlsClientSetup::from_pin_with_client_cert(
            pin, server_name, cert, key,
        )
        .map(|s| s.with_expected_eid(expect)),
        (Some(_), None) | (None, Some(_)) => Err(dtn_tcpcl::v4_tls::TlsError::Config(
            "client certificate requires both cert and key PEM",
        )),
        (None, None) => {
            TlsClientSetup::from_pin(pin, server_name).map(|s| s.with_expected_eid(expect))
        }
    }
}

/// Phase 41: automated certificate issuance (RFC 9174 sections 4.4.2
/// + 4.4.5) — load-or-create a local CA and this node's end-entity
/// certificate in `dir` (see dtn_tcpcl::v4_tls_ca::AutoCertStore) and
/// return the accept-side PEM configuration built from it. Peers pin
/// the issued leaf exactly like an operator-supplied certificate.
#[cfg(feature = "tls")]
pub fn tls_auto_server_pem(dir: &std::path::Path) -> std::io::Result<TlsServerPem> {
    tls_auto_server_pem_with_eid(dir, None)
}

/// Phase 43: like `tls_auto_server_pem`, but the issued node
/// certificate also carries `eid` as a bundleEID otherName SAN (RFC
/// 9174 section 4.4.1) next to the DNS SAN, binding the transport
/// certificate to the node's bundle-layer identity. The certificate
/// is cached per node name in the store, so the EID matters only on
/// the first issue.
#[cfg(feature = "tls")]
pub fn tls_auto_server_pem_with_eid(
    dir: &std::path::Path,
    eid: Option<&str>,
) -> std::io::Result<TlsServerPem> {
    let store = dtn_tcpcl::v4_tls_ca::AutoCertStore::open(dir).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("cannot open auto-cert store {}: {e}", dir.display()),
        )
    })?;
    let issued = store.ensure_node_cert_eid("node-1", eid).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("cannot issue the node certificate: {e}"),
        )
    })?;
    Ok(TlsServerPem {
        cert_chain_pem: issued.cert_chain_pem(),
        key_pem: issued.key_pem,
        client_pins: Vec::new(),
    })
}

/// Phase 30: serve one accepted stream as a TLS-wrapped TCPCLv4
/// contact (accept side). Logging mirrors the plain contact path.
#[cfg(feature = "tls")]
fn serve_tls_contact(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    setup: &TlsServerSetup,
    stream: TcpStream,
    log: &Option<Arc<Mutex<ContactLog>>>,
) {
    match setup.upgrade(stream) {
        Ok(tls) => match exchange_v4_counted(node, sec, tls, false) {
            Ok((peer, counts)) => {
                println!(
                    "[daemon] TLS contact from {peer}: sent={} received={}",
                    counts.sent, counts.received
                );
                log_contact(log, &peer, Direction::Incoming, true, counts, Kind::Peer);
            }
            Err(e) => {
                eprintln!("[daemon] TLS contact failed: {e}");
                log_contact(
                    log,
                    "unknown",
                    Direction::Incoming,
                    false,
                    ContactCounts::default(),
                    Kind::Peer,
                );
            }
        },
        Err(e) => {
            eprintln!("[daemon] TLS handshake failed: {e}");
            log_contact(
                log,
                "unknown",
                Direction::Incoming,
                false,
                ContactCounts::default(),
                Kind::Peer,
            );
        }
    }
}

/// Phase 30: run one outgoing contact over TLS (dial side).
#[cfg(feature = "tls")]
fn tls_sync_one(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    setup: &TlsClientSetup,
    stream: TcpStream,
    addr: &str,
    log: &Option<Arc<Mutex<ContactLog>>>,
) {
    match setup.upgrade(stream) {
        Ok(tls) => match exchange_v4_counted(node, sec, tls, true) {
            Ok((peer, counts)) => {
                println!(
                    "[daemon] TLS sync with {peer}: sent={} received={}",
                    counts.sent, counts.received
                );
                log_contact(log, &peer, Direction::Outgoing, true, counts, Kind::Peer);
            }
            Err(e) => {
                eprintln!("[daemon] TLS sync failed: {e}");
                log_contact(
                    log,
                    addr,
                    Direction::Outgoing,
                    false,
                    ContactCounts::default(),
                    Kind::Peer,
                );
            }
        },
        Err(e) => {
            eprintln!("[daemon] TLS handshake with {addr} failed: {e}");
            log_contact(
                log,
                addr,
                Direction::Outgoing,
                false,
                ContactCounts::default(),
                Kind::Peer,
            );
        }
    }
}

/// Phase 42: split a "host:port" peer address. Returns None for
/// anything that is not host:port with a numeric port.
#[cfg(feature = "tls")]
fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let (host, port) = addr.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    Some((host.to_string(), port))
}

/// Phase 42: run one outgoing contact through the persisted TOFU pin
/// store. The caller resolved `host` from `addr` with
/// `split_host_port` and confirmed the well-known TCPCL port (4556,
/// RFC 9174 section 8.1), so the peer is dialed with TLS per
/// sections 4.4 + 8.1:
///   * a stored pin is ENFORCED (`TlsClientSetup::from_pin` fails
///     the handshake closed against any other certificate),
///   * an unknown peer is learned with `TofuClientSetup` and the
///     learned pin is persisted for every later contact.
#[cfg(feature = "tls")]
fn tls_pin_store_sync(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: TcpStream,
    addr: &str,
    host: &str,
    store: &Arc<Mutex<TofuPinStore>>,
    log: &Option<Arc<Mutex<ContactLog>>>,
    expect_eid: Option<&str>,
) {
    let known = store.lock().ok().and_then(|s| s.pin_for(host));
    match known {
        Some(pin) => match TlsClientSetup::from_pin(pin, host)
            .map(|s| s.with_expected_eid(expect_eid.map(String::from)))
        {
            Ok(setup) => tls_sync_one(node, sec, &setup, stream, addr, log),
            Err(e) => {
                eprintln!("[daemon] TLS pin setup for {addr} failed: {e}");
                log_contact(
                    log,
                    addr,
                    Direction::Outgoing,
                    false,
                    ContactCounts::default(),
                    Kind::Peer,
                );
            }
        },
        None => {
            // First contact: learn (TOFU), then persist the pin.
            match TofuClientSetup::new(host)
                .map(|t| t.with_expected_eid(expect_eid.map(String::from)))
                .and_then(|t| t.upgrade(stream))
            {
                Ok(up) => {
                    let learned = up.peer_pin;
                    if let Some(eid) = &up.peer_eid {
                        println!("[daemon] TOFU: peer certificate bundleEID: {eid}");
                    }
                    match store.lock() {
                        Ok(mut s) => match s.learn(host, learned) {
                            Ok(true) => println!(
                                "[daemon] TOFU: learned TLS pin for {host} ({})",
                                pin_store::pin_hex(&learned)
                            ),
                            Ok(false) => {}
                            Err(e) => {
                                eprintln!("[daemon] could not persist TLS pin for {host}: {e}")
                            }
                        },
                        Err(_) => {
                            eprintln!("[daemon] TLS pin store poisoned; pin not persisted")
                        }
                    }
                    match exchange_v4_counted(node, sec, up.stream, true) {
                        Ok((peer, counts)) => {
                            println!(
                                "[daemon] TLS sync with {peer}: sent={} received={}",
                                counts.sent, counts.received
                            );
                            log_contact(
                                log,
                                &peer,
                                Direction::Outgoing,
                                true,
                                counts,
                                Kind::Peer,
                            );
                        }
                        Err(e) => {
                            eprintln!("[daemon] TLS sync failed: {e}");
                            log_contact(
                                log,
                                addr,
                                Direction::Outgoing,
                                false,
                                ContactCounts::default(),
                                Kind::Peer,
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[daemon] TLS TOFU handshake with {addr} failed: {e}");
                    log_contact(
                        log,
                        addr,
                        Direction::Outgoing,
                        false,
                        ContactCounts::default(),
                        Kind::Peer,
                    );
                }
            }
        }
    }
}

fn serve(
    node: Arc<Mutex<Node>>,
    sec: Option<Arc<SecurityCtx>>,
    listener: TcpListener,
    log: Option<Arc<Mutex<ContactLog>>>,
    _tls_server: TlsServerOpt,
) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let node = node.clone();
        let sec = sec.clone();
        let log = log.clone();
        std::thread::spawn(move || {
            let res = sec.as_ref().map(|s| s.as_ref());
            #[cfg(feature = "tls")]
            {
                if let Some(setup) = _tls_server.as_ref() {
                    serve_tls_contact(&node, res, setup, stream, &log);
                    return;
                }
            }
            let mut stream = stream;
            match exchange_counted(&node, res, &mut stream) {
                Ok((peer, counts)) => log_contact(
                    &log,
                    &peer.as_uri(),
                    Direction::Incoming,
                    true,
                    counts,
                    Kind::Peer,
                ),
                Err(e) => {
                    eprintln!("[daemon] contact failed: {e}");
                    log_contact(
                        &log,
                        "unknown",
                        Direction::Incoming,
                        false,
                        ContactCounts::default(),
                        Kind::Peer,
                    );
                }
            }
        });
    }
}

fn sync_peers(
    node: Arc<Mutex<Node>>,
    sec: Option<Arc<SecurityCtx>>,
    peers: Vec<String>,
    interval: Duration,
    log: Option<Arc<Mutex<ContactLog>>>,
    _tls_client: TlsClientOpt,
    _pin_store: PinStoreOpt,
    expect_eids: Vec<(String, String)>,
    _expect_eid: Option<String>,
) {
    loop {
        for addr in &peers {
            if let Ok(stream) = TcpStream::connect(addr) {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let res = sec.as_ref().map(|s| s.as_ref());
                #[cfg(feature = "tls")]
                {
                    if let Some(setup) = _tls_client.as_ref() {
                        tls_sync_one(&node, res, setup, stream, addr, &log);
                        continue;
                    }
                }
                #[cfg(feature = "tls")]
                if let Some(store) = _pin_store.as_ref() {
                    if let Some((host, port)) = split_host_port(addr) {
                        if dtn_tcpcl::v4_tls::is_tls_well_known_port(port) {
                            tls_pin_store_sync(
                                &node,
                                res,
                                stream,
                                addr,
                                &host,
                                store,
                                &log,
                                expected_eid_for(&expect_eids, addr, &host)
                                    .or(_expect_eid.as_deref()),
                            );
                            continue;
                        }
                    }
                }
                match exchange_counted(&node, res, &mut stream) {
                    Ok((peer, counts)) => log_contact(
                        &log,
                        &peer.as_uri(),
                        Direction::Outgoing,
                        true,
                        counts,
                        Kind::Peer,
                    ),
                    Err(e) => {
                        eprintln!("[daemon] sync with {addr} failed: {e}");
                        log_contact(
                            &log,
                            addr,
                            Direction::Outgoing,
                            false,
                            ContactCounts::default(),
                            Kind::Peer,
                        );
                    }
                }
            } else {
                log_contact(
                    &log,
                    addr,
                    Direction::Outgoing,
                    false,
                    ContactCounts::default(),
                    Kind::Peer,
                );
            }
        }
        std::thread::sleep(interval);
    }
}

pub fn run(cfg: DaemonConfig) -> std::io::Result<()> {
    let node = Node::open_persistent(1, &cfg.db, cfg.strategy)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let sec = match &cfg.keyring {
        Some(path) => {
            let kr = Keyring::open(path)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            Some(Arc::new(SecurityCtx {
                keyring: Arc::new(Mutex::new(kr)),
                sign_outbound: true,
                enforce_tofu: cfg.enforce_tofu,
                pending_rotation: None,
            }))
        }
        None => None,
    };
    let contact_log = match &cfg.contact_log {
        Some(path) => match ContactLog::open(path) {
            Ok(l) => Some(Arc::new(Mutex::new(l))),
            Err(e) => {
                eprintln!("[daemon] contact log disabled ({e})");
                None
            }
        },
        None => None,
    };
    #[cfg(feature = "tls")]
    let tls_server_opt: TlsServerOpt = match &cfg.tls_server {
        Some(pem) => {
            let mut client_pins = Vec::new();
            for spec in &pem.client_pins {
                match tls_pin_from_spec(spec) {
                    Ok(p) => client_pins.push(p),
                    Err(e) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("TLS client pin {spec}: {e}"),
                        ));
                    }
                }
            }
            let setup = if client_pins.is_empty() {
                TlsServerSetup::from_pem(&pem.cert_chain_pem, &pem.key_pem)
            } else {
                TlsServerSetup::from_pem_with_client_auth(
                    &pem.cert_chain_pem,
                    &pem.key_pem,
                    &client_pins,
                )
            };
            match setup {
                Ok(s) => Some(Arc::new(s)),
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("TLS server setup failed: {e}"),
                    ));
                }
            }
        }
        None => None,
    };
    #[cfg(feature = "tls")]
    let tls_client_opt: TlsClientOpt = match &cfg.tls_client {
        Some(pin) => match tls_pin_from_spec(&pin.pin_spec) {
            Ok(p) => match tls_client_setup(
                p,
                &pin.server_name,
                pin.client_cert_pem.as_deref(),
                pin.client_key_pem.as_deref(),
                pin.expected_eid.as_deref(),
            ) {
                Ok(s) => Some(Arc::new(s)),
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("TLS client setup failed: {e}"),
                    ));
                }
            },
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("TLS pin: {e}"),
                ));
            }
        },
        None => None,
    };
    #[cfg(feature = "tls")]
    let tls_pin_store_opt: PinStoreOpt = match &cfg.tls_pin_store {
        Some(path) => match TofuPinStore::open(path) {
            Ok(s) => Some(Arc::new(Mutex::new(s))),
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("cannot open TLS pin store {}: {e}", path.display()),
                ));
            }
        },
        None => None,
    };
    #[cfg(not(feature = "tls"))]
    let tls_server_opt: TlsServerOpt = {
        if cfg.tls_server.is_some() || cfg.tls_client.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TLS requested but this binary was built without the \"tls\" cargo feature",
            ));
        }
        None
    };
    #[cfg(not(feature = "tls"))]
    let tls_client_opt: TlsClientOpt = None;
    #[cfg(not(feature = "tls"))]
    let tls_pin_store_opt: PinStoreOpt = {
        if cfg.tls_pin_store.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TLS pin store requested but this binary was built without the \"tls\" cargo feature",
            ));
        }
        None
    };
    #[cfg(not(feature = "tls"))]
    if cfg.tls_expect_eid.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TLS EID enforcement requested but this binary was built without the \"tls\" cargo feature",
        ));
    }
    #[cfg(not(feature = "tls"))]
    if !cfg.tls_expect_peer_eid.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "per-peer TLS EID enforcement requested but this binary was built without the \"tls\" cargo feature",
        ));
    }

    let node = Arc::new(Mutex::new(node));
    let listener = TcpListener::bind(&cfg.listen)?;
    println!(
        "[daemon] listening on {} (security {}, TOFU enforcement {}, contact log {}, tls {})",
        cfg.listen,
        if sec.is_some() {
            "ON — sign + TOFU key learning + verify"
        } else {
            "OFF"
        },
        if sec.is_some() && cfg.enforce_tofu {
            "ON"
        } else {
            "OFF"
        },
        if contact_log.is_some() { "ON" } else { "OFF" },
        if tls_server_opt.is_some() || tls_client_opt.is_some() {
            "ON"
        } else {
            "off"
        }
    );

    {
        let sync_node = node.clone();
        let peers = cfg.peers.clone();
        let interval = cfg.sync_interval;
        let sec = sec.clone();
        let log = contact_log.clone();
        let pin_store = tls_pin_store_opt;
        let expect_eid = cfg.tls_expect_eid.clone();
        let expect_eids = cfg.tls_expect_peer_eid.clone();
        std::thread::spawn(move || {
            sync_peers(
                sync_node,
                sec,
                peers,
                interval,
                log,
                tls_client_opt,
                pin_store,
                expect_eids,
                expect_eid,
            )
        });
    }

    {
        let cleanup_node = node.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            if let Ok(mut n) = cleanup_node.lock() {
                let removed = n.cleanup_expired().unwrap_or(0);
                if removed > 0 {
                    println!("[daemon] expired {} bundles", removed);
                }
            }
        });
    }

    serve(node, sec, listener, contact_log, tls_server_opt);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sec_ctx() -> SecurityCtx {
        SecurityCtx {
            keyring: Arc::new(Mutex::new(Keyring::open_in_memory().unwrap())),
            sign_outbound: true,
            enforce_tofu: true,
            pending_rotation: None,
        }
    }

    #[test]
    fn parse_eid_frames() {
        let e = parse_eid(b"dtn://node42");
        assert_eq!(e.as_uri(), "dtn://node42");
        let e2 = parse_eid(b"node42");
        assert_eq!(e2.as_uri(), "dtn://node42");
    }

    #[test]
    fn contact_logging_records_outcomes() {
        let log = Some(Arc::new(Mutex::new(ContactLog::open_in_memory().unwrap())));
        log_contact(
            &log,
            "ipn:7.0",
            Direction::Incoming,
            true,
            ContactCounts {
                sent: 2,
                received: 1,
            },
            Kind::Peer,
        );
        log_contact(
            &log,
            "127.0.0.1:4556",
            Direction::Outgoing,
            false,
            ContactCounts::default(),
            Kind::Peer,
        );
        let l = log.as_ref().unwrap().lock().unwrap();
        assert_eq!(l.count().unwrap(), 2);
        let peers = l.summary().unwrap();
        assert_eq!(peers.len(), 2);
        let ok_peer = peers.iter().find(|p| p.peer == "ipn:7.0").unwrap();
        assert_eq!(ok_peer.successful, 1);
        assert_eq!(ok_peer.total_sent, 2);
        assert_eq!(ok_peer.total_received, 1);
        assert!(ok_peer.ever_succeeded());
        let failed = peers.iter().find(|p| p.peer == "127.0.0.1:4556").unwrap();
        assert!(failed.unreachable());
    }

    #[test]
    fn contact_logging_none_is_a_noop() {
        let log: Option<Arc<Mutex<ContactLog>>> = None;
        log_contact(
            &log,
            "ipn:7.0",
            Direction::Incoming,
            true,
            ContactCounts::default(),
            Kind::Peer,
        );
    }

    #[test]
    fn tcp_contact_delivers_bundle() {
        use std::sync::mpsc;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (mut stream, _) = listener.accept().unwrap();
            exchange(&node, None, &mut stream).unwrap();
            let n = node.lock().unwrap();
            tx.send(n.inbox().unwrap().len()).unwrap();
        });

        let client_node = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        client_node
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"over the wire".to_vec(), 3600)
            .unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        exchange(&client_node, None, &mut stream).unwrap();

        let delivered = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(delivered, 1, "bundle must be delivered over TCP");
        server.join().unwrap();
    }

    #[test]
    fn counted_contact_reports_bundle_counters() {
        // One bundle each way over one contact; both sides must report
        // sent=1 / received=1 from the real exchange loop.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"reply payload".to_vec(), 3600)
                .unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            exchange_counted(&node, None, &mut stream).unwrap()
        });

        let client_node = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        client_node
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"request payload".to_vec(), 3600)
            .unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        let (peer, counts) = exchange_counted(&client_node, None, &mut stream).unwrap();
        assert!(
            peer.as_uri().contains("ipn:2.0"),
            "peer EID comes from the hello"
        );
        assert_eq!(
            counts.sent, 1,
            "the one queued bundle must be counted as sent"
        );
        assert_eq!(
            counts.received, 1,
            "the server's bundle must be counted as received"
        );

        let (_, server_counts) = server.join().unwrap();
        assert_eq!(server_counts.sent, 1);
        assert_eq!(server_counts.received, 1);
    }

    #[test]
    fn counted_contact_logs_to_diagnostics() {
        // A real contact with a real log: the record must carry the
        // bundle counters and the Peer kind.
        let log = Arc::new(Mutex::new(ContactLog::open_in_memory().unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (mut stream, _) = listener.accept().unwrap();
            exchange_counted(&node, None, &mut stream).unwrap()
        });

        let client_node = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        client_node
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"logged bundle".to_vec(), 3600)
            .unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        let (peer, counts) = exchange_counted(&client_node, None, &mut stream).unwrap();
        let log_ref = Some(log.clone());
        log_contact(
            &log_ref,
            &peer.as_uri(),
            Direction::Outgoing,
            true,
            counts,
            Kind::Peer,
        );
        server.join().unwrap();

        let recs = log.lock().unwrap().contacts_since(0).unwrap();
        assert_eq!(recs.len(), 1);
        assert!(recs[0].peer.contains("ipn:2.0"));
        assert_eq!(recs[0].sent, 1);
        assert_eq!(recs[0].received, 1);
        assert_eq!(recs[0].kind, Kind::Peer);
        assert!(recs[0].ok);
    }

    #[test]
    fn tcp_multi_hop_delivery() {
        use std::sync::mpsc;
        let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let listener_c = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_c = listener_c.local_addr().unwrap();

        let node_b = Arc::new(Mutex::new(
            Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        let node_c = Arc::new(Mutex::new(
            Node::open(3, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));

        let (tx, rx) = mpsc::channel();
        let c_node = node_c.clone();
        let server_c = std::thread::spawn(move || {
            let (mut stream, _) = listener_c.accept().unwrap();
            exchange(&c_node, None, &mut stream).unwrap();
            let n = c_node.lock().unwrap();
            tx.send(n.inbox().unwrap().len()).unwrap();
        });
        let b_node = node_b.clone();
        let server_b = std::thread::spawn(move || {
            let (mut stream, _) = listener_b.accept().unwrap();
            exchange(&b_node, None, &mut stream).unwrap();
        });

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(3, 0), b"hop over tcp".to_vec(), 3600)
            .unwrap();
        let mut stream = TcpStream::connect(addr_b).unwrap();
        exchange(&node_a, None, &mut stream).unwrap();
        server_b.join().unwrap();

        let mut stream = TcpStream::connect(addr_c).unwrap();
        exchange(&node_b, None, &mut stream).unwrap();

        let delivered = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(delivered, 1, "multi-hop bundle must reach C over TCP");
        server_c.join().unwrap();
    }

    #[test]
    fn tcpclv4_session_delivers_bundle() {
        use std::sync::mpsc;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (stream, _) = listener.accept().unwrap();
            exchange_v4(&node, None, stream, false).unwrap();
            let n = node.lock().unwrap();
            tx.send(n.inbox().unwrap().len()).unwrap();
        });

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"tcpclv4 wire".to_vec(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        exchange_v4(&node_a, None, stream, true).unwrap();

        let delivered = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(delivered, 1, "bundle must be delivered over TCPCLv4");
        server.join().unwrap();
    }

    #[test]
    fn tcpclv4_session_two_way_exchange() {
        use std::sync::mpsc;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

