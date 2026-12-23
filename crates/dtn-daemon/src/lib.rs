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
use dtn_core::{Node, Outbound};
use dtn_diagnostics::{ContactLog, ContactRecord, Direction, Kind};
use dtn_keyring::{KeyChange, Keyring, KeyringVerifyOutcome, TofuCheck};
use dtn_routing::Strategy;
use dtn_tcpcl::v4::{Event, Session, SessionError, TERM_OTHER};
use dtn_tcpcl::{
    read_frame, read_frame_partial, write_end_of_batch, write_frame,
    write_frame_progressive, FrameError,
};

/// Phase 42: persisted dial-side TOFU pin store (learn + enforce peer
/// TLS pins across restarts).
#[cfg(feature = "tls")]
pub mod pin_store;
#[cfg(feature = "tls")]
pub use pin_store::TofuPinStore;

/// Phase 54: LoRa / serial radio-modem contacts - the KISS + MTU
/// exchange (`exchange_lora_counted`), the `lora://device[@baud]`
/// peer-address parsing and the serial dial path shared by the
/// daemon sync loop and the CLI.
pub mod lora;

/// Phase 55: Bluetooth / Wi-Fi Direct contacts - the `bt://` and
/// `wfd://` peer-address parsing, the length-prefixed Bluetooth
/// exchange, the Wi-Fi Direct TCP dial path and the contact helpers
/// shared by the daemon sync loop and the CLI.
pub mod bt_wfd;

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
    /// Phase 50: resume fragments stored during this contact —
    /// interrupted transfers whose unacked tail was saved as a
    /// reactive fragment for a later contact.
    pub resumes: usize,
    /// Phase 50: the contact ended mid-transfer; the counts are
    /// still reported, but the contact must be logged as failed.
    pub failed: bool,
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
        resumes: counts.resumes,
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

/// Phase 47: pending resume fragments per peer. When a transfer to a
/// peer is interrupted and its unacked tail is stored as a reactive
/// fragment, the ORIGINAL bundle is recorded here so the epidemic
/// policy withholds the full transfer on later contacts with that
/// peer (the fragment completes it instead). Entries are cleared when
/// the fragment transfer completes or when the full original gets
/// through anyway, and are keyed by peer so they never suppress
/// transfers to other peers.
struct PendingResume {
    peer: String,
    /// Original bundle identity: source EID URI + creation timestamp —
    /// exactly what a fragment's FragmentInfo::orig_ts names.
    orig_source: String,
    orig_ts: (u64, u64),
}

static PENDING_RESUMES: Mutex<Vec<PendingResume>> = Mutex::new(Vec::new());

/// The original-bundle identity a bundle (whole or fragment) refers
/// to: (source EID URI, creation timestamp). A fragment names the
/// ORIGINAL's creation timestamp in its payload record and shares the
/// original's source, so both map to the same key.
fn original_key(bundle: &Bundle) -> (String, (u64, u64)) {
    let ts = bundle
        .fragment_info()
        .map(|f| f.orig_ts)
        .unwrap_or(bundle.primary.creation_ts);
    (bundle.primary.source_node.as_uri(), ts)
}

/// Record that `original` has a pending resume fragment for `peer`
/// (deduplicated).
fn record_pending_resume(peer: &str, original: &Bundle) {
    let (source, ts) = original_key(original);
    let mut pend = PENDING_RESUMES.lock().unwrap();
    if pend
        .iter()
        .any(|p| p.peer == peer && p.orig_source == source && p.orig_ts == ts)
    {
        return;
    }
    pend.push(PendingResume {
        peer: peer.to_string(),
        orig_source: source,
        orig_ts: ts,
    });
}

/// Clear the pending resume entry for `peer` and the original bundle
/// identity (the fragment completed, or the full transfer succeeded).
fn clear_pending_resume(peer: &str, bundle: &Bundle) {
    let (source, ts) = original_key(bundle);
    PENDING_RESUMES
        .lock()
        .unwrap()
        .retain(|p| !(p.peer == peer && p.orig_source == source && p.orig_ts == ts));
}

fn has_pending_resume(peer: &str, bundle: &Bundle) -> bool {
    let (source, ts) = original_key(bundle);
    PENDING_RESUMES
        .lock()
        .unwrap()
        .iter()
        .any(|p| p.peer == peer && p.orig_source == source && p.orig_ts == ts)
}

/// Phase 49: store the tail of an interrupted transfer as a BPv7
/// reactive fragment and record the pending resume, so the original is
/// withheld for `peer` until the fragment completes the transfer.
/// Shared by the v4 path (Phase 46, per-segment acks) and the lite
/// path (Phase 49, progressive writes). No-op for offsets that cannot
/// split the transfer.
/// Returns true when the tail fragment was actually stored (so the
/// caller can count the resume, Phase 50).
fn store_resume_fragment(
    node: &Arc<Mutex<Node>>,
    peer: &str,
    bundle: &Bundle,
    wire: &[u8],
    off: usize,
) -> bool {
    if off == 0 || off >= wire.len() {
        return false;
    }
    let seq = FRAG_SEQ.fetch_add(1, Ordering::Relaxed);
    match bundle.fragment_tail(wire, off, seq, dtn_storage::now()) {
        Ok(frag) => match node.lock().unwrap().receive(&frag.encode()) {
            Ok(_) => {
                record_pending_resume(peer, bundle);
                true
            }
            Err(e) => {
                eprintln!("[daemon] fragment store failed: {e}");
                false
            }
        },
        Err(e) => {
            eprintln!("[daemon] reactive fragmentation failed: {e}");
            false
        }
    }
}

/// Phase 48: public surface of the pending-resume registry for the
/// gateway and federation paths (and their tests): record that
/// `original` has a pending resume fragment for `peer` (a peer EID
/// URI, as announced in the contact hello). The v4 transfer path
/// records entries automatically; this is the same registry, so a
/// recorded original is withheld on every contact path that talks to
/// that peer.
pub fn record_pending_resume_for(peer: &str, original: &Bundle) {
    record_pending_resume(peer, original);
}

/// Phase 48: is `bundle` (whole or fragment) currently withheld for
/// `peer` because a resume fragment is pending? See
/// [`record_pending_resume_for`].
pub fn pending_resume_for(peer: &str, bundle: &Bundle) -> bool {
    has_pending_resume(peer, bundle)
}

/// Phase 47: fragment-aware epidemic suppression. Whole bundles with
/// a pending resume fragment for this peer are withheld (only the
/// tail fragment is offered, which the fragment-aware receiver
/// reassembles); fragment bundles themselves are never withheld.
/// Returns the filtered selection and how many originals were
/// withheld.
fn suppress_withheld_originals<'a>(
    peer: &str,
    outbound: &'a [Outbound],
) -> (Vec<&'a Outbound>, usize) {
    let mut kept = Vec::new();
    let mut withheld = 0;
    for ob in outbound {
        if ob.bundle.fragment_info().is_none() && has_pending_resume(peer, &ob.bundle) {
            withheld += 1;
            eprintln!(
                "[daemon] withholding a full bundle for {peer}: a resume fragment is pending"
            );
        } else {
            kept.push(ob);
        }
    }
    (kept, withheld)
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
    // Phase 48: fragment-aware epidemic suppression on the TCPCL-lite
    // path too — every gateway and federation contact runs this
    // exchange, so satellite/inter-region contacts also withhold
    // originals that have a pending resume fragment for the contacted
    // peer and offer only the tail fragment.
    let (outbound, withheld) = suppress_withheld_originals(&peer_uri, &outbound);
    if withheld > 0 {
        eprintln!(
            "[daemon] {withheld} full bundle(s) withheld for {peer_uri}: resume fragment(s) pending"
        );
    }
    // Phase 50: the counters live from before the send loop, so an
    // interrupted transfer can still report what it achieved
    // (including a stored resume fragment). The peer's preloaded
    // hello bundle is taken before we start sending — both
    // directions are independent.
    let mut counts = ContactCounts {
        sent: 0,
        received: 0,
        resumes: 0,
        failed: false,
    };
    if let Some(bytes) = preloaded {
        if secured_receive_fragment_aware(node, sec, &peer_uri, &bytes)
            .map_err(node_io)?
            .is_some()
        {
            counts.received += 1;
        }
    }
    for ob in &outbound {
        let wire = outbound_wire(node, sec, &ob.bundle);
        // Phase 49: progressive send — a frame interrupted partway
        // reports the payload bytes already written, so the unacked
        // tail is stored for a later reactive-fragment resume instead
        // of restarting the whole transfer on the next contact.
        // Honest scope: the lite path has no per-segment acks, so the
        // written prefix is a best-effort estimate of the receiver-side
        // prefix; receiver-side reassembly validates the continuation
        // exactly, so a wrong guess only wastes one fragment and never
        // corrupts data.
        if let Err(e) = write_frame_progressive(stream, &wire) {
            if let FrameError::Partial { payload } = &e {
                eprintln!(
                    "[daemon] lite transfer interrupted after {} bytes; storing the unacked tail for resume",
                    payload.len()
                );
                if store_resume_fragment(node, &peer_uri, &ob.bundle, &wire, payload.len()) {
                    counts.resumes += 1;
                }
                // Phase 50: the contact is over, but the resume state
                // must still reach the contact log — report the counts
                // (flagged failed) instead of dropping them on the
                // error path.
                counts.failed = true;
                return Ok((peer, counts));
            }
            return Err(e);
        }
        // Phase 48: the frame got through, so stop withholding this
        // identity for the peer. A sent FRAGMENT names the original
        // through FragmentInfo::orig_ts (the fragment completed the
        // resume); a sent ORIGINAL clears itself (resume obsolete).
        clear_pending_resume(&peer_uri, &ob.bundle);
        counts.sent += 1;
    }
    write_end_of_batch(stream)?;
    stream.flush()?;

    loop {
        // Phase 49: partial-read aware receive — a frame that ends
        // partway keeps its wire prefix for a later reactive-fragment
        // resume, and fragment frames complete a stashed prefix
        // (fragment-aware receive, Phase 46/47 behavior on the lite
        // path too).
        match read_frame_partial(stream) {
            Ok(bytes) => {
                if secured_receive_fragment_aware(node, sec, &peer_uri, &bytes)
                    .map_err(node_io)?
                    .is_some()
                {
                    counts.received += 1;
                }
            }
            Err(FrameError::Closed) => break,
            Err(FrameError::Partial { payload }) if !payload.is_empty() => {
                eprintln!(
                    "[daemon] inbound lite frame ended after {} bytes; retaining the prefix for resume",
                    payload.len()
                );
                stash_partial_prefix(&peer_uri, Some((0, 0, payload)));
                break;
            }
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
        resumes: 0,
        failed: false,
    };
    // Phase 47: fragment-aware epidemic suppression — a full bundle
    // with a pending resume fragment for this peer is withheld; the
    // tail fragment completes the transfer instead.
    let (outbound, withheld) = suppress_withheld_originals(&peer_eid, &outbound);
    if withheld > 0 {
        eprintln!(
            "[daemon] {withheld} full bundle(s) withheld for {peer_eid}: resume fragment(s) pending"
        );
    }
    for ob in &outbound {
        let wire = outbound_wire(node, sec, &ob.bundle);
        match sess.send_bundle_progressive(&wire, DAEMON_SEGMENT_SIZE) {
            Ok(progress) => {
                if progress.complete() {
                    counts.sent += 1;
                    // Phase 47: the fragment completed the resume (or
                    // the full original got through), so the original
                    // is no longer withheld for this peer.
                    clear_pending_resume(&peer_eid, &ob.bundle);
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
                // Phase 49: the lite path shares this helper now.
                if store_resume_fragment(node, &peer_eid, &ob.bundle, &wire, off) {
                    counts.resumes += 1;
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
                    !counts.failed,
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
            // Phase 55: "bt://device[@baud]" and "wfd://host[:port]"
            // peer addresses dial Bluetooth SPP / Wi-Fi Direct links
            // through the same contact protocol, security context,
            // scheduling and contact logging as a TCP peer.
            let res = sec.as_ref().map(|s| s.as_ref());
            if let Some(peer) = bt_wfd::parse_radio_peer(addr) {
                bt_wfd::dial(&node, res, &peer, &log);
                continue;
            }
            // Phase 54: a "lora://device[@baud][?mtu=n]" peer address
            // dials a LoRa TNC / serial radio modem through the same
            // exchange protocol, security context, scheduling and
            // contact logging as a TCP peer.
            if let Some(link) = lora::parse_lora_peer(addr) {
                let res = sec.as_ref().map(|s| s.as_ref());
                lora::dial(&node, res, &link, &log);
                continue;
            }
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
                        !counts.failed,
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

        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"from b over v4".to_vec(), 3600)
                .unwrap();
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
            .send(Eid::ipn(2, 0), b"from a over v4".to_vec(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        exchange_v4(&node_a, None, stream, true).unwrap();

        let delivered = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(delivered, 1, "A's bundle must reach B over TCPCLv4");
        server.join().unwrap();
        assert_eq!(
            node_a.lock().unwrap().inbox().unwrap().len(),
            1,
            "B's bundle must reach A over TCPCLv4"
        );
    }

    #[test]
    fn tcpclv4_counted_session_reports_counters_and_logs() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::new(Mutex::new(ContactLog::open_in_memory().unwrap()));

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"v4 reply".to_vec(), 3600)
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            exchange_v4_counted(&node, None, stream, false).unwrap()
        });

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"v4 request".to_vec(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let (peer_eid, counts) = exchange_v4_counted(&node_a, None, stream, true).unwrap();
        assert_eq!(counts.sent, 1);
        assert_eq!(counts.received, 1, "the server's reply must be counted");

        let (_, server_counts) = server.join().unwrap();
        assert_eq!(server_counts.sent, 1);
        assert_eq!(server_counts.received, 1);

        // The logged variant records the same session into the log.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (stream, _) = listener2.accept().unwrap();
            exchange_v4(&node, None, stream, false).unwrap();
        });
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"v4 logged".to_vec(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr2).unwrap();
        let logged = Some(log.clone());
        exchange_v4_logged(&node_a, None, stream, true, logged.as_ref()).unwrap();
        srv.join().unwrap();

        let recs = log.lock().unwrap().contacts_since(0).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].peer, peer_eid);
        assert_eq!(recs[0].direction, Direction::Outgoing);
        assert_eq!(recs[0].sent, 1);
        assert_eq!(recs[0].kind, Kind::Peer);
    }

    // ---- Phase 8 security tests ----

    #[test]
    fn secured_contact_learns_keys_and_delivers_signed_bundle() {
        use std::sync::mpsc;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let sec_b = Arc::new(sec_ctx());
        let sec_b2 = sec_b.clone();
        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (mut stream, _) = listener.accept().unwrap();
            exchange(&node, Some(&sec_b2), &mut stream).unwrap();
            let n = node.lock().unwrap();
            let inbox = n.inbox().unwrap();
            tx.send(inbox).unwrap();
        });

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        let key_a = node_a.lock().unwrap().identity.public_key();
        let sec_a = Arc::new(sec_ctx());
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"signed over tcp".to_vec(), 3600)
            .unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        exchange(&node_a, Some(&sec_a), &mut stream).unwrap();

        let inbox = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(inbox.len(), 1);
        // B must have TOFU-learned A's key during hello.
        let kr_b = sec_b.keyring.lock().unwrap();
        let learned = kr_b
            .get("ipn:1.0")
            .unwrap()
            .expect("A's key must be learned");
        assert_eq!(learned, key_a);
        // Delivered bundle must carry a valid BIB under A's key.
        assert_eq!(
            dtn_bpsec::verify_bundle(&inbox[0], &key_a),
            dtn_bpsec::VerifyOutcome::Valid
        );
        // And A must have learned B's key too.
        drop(kr_b);
        let kr_a = sec_a.keyring.lock().unwrap();
        assert!(
            kr_a.get("ipn:2.0").unwrap().is_some(),
            "B's key must be learned by A"
        );
        server.join().unwrap();
    }

    #[test]
    fn tampered_signed_bundle_rejected_by_secured_receive() {
        let node_b = Arc::new(Mutex::new(
            Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        let key_a = node_a.lock().unwrap().identity.public_key();

        let sec_b = sec_ctx();
        {
            let mut kr = sec_b.keyring.lock().unwrap();
            kr.put("ipn:1.0", &key_a).unwrap();
        }

        let plain = {
            let mut a = node_a.lock().unwrap();
            a.send(Eid::ipn(2, 0), b"authentic".to_vec(), 3600).unwrap()
        };
        let signed = dtn_bpsec::sign_bundle(&plain, &node_a.lock().unwrap().identity);
        let mut tampered = signed.clone();
        if let Some(p) = tampered.blocks.iter_mut().find(|b| b.type_code == 1) {
            p.data = b"forged".to_vec();
        }

        // Tampered wire: rejected, not stored.
        assert!(secured_receive(&node_b, Some(&sec_b), &tampered.encode())
            .unwrap()
            .is_none());
        assert_eq!(node_b.lock().unwrap().store.count().unwrap(), 0);

        // Untampered signed wire: accepted.
        assert!(secured_receive(&node_b, Some(&sec_b), &signed.encode())
            .unwrap()
            .is_some());
        assert_eq!(node_b.lock().unwrap().store.count().unwrap(), 1);

        // Unsigned bundle: still accepted (policy).
        assert!(secured_receive(&node_b, Some(&sec_b), &plain.encode())
            .unwrap()
            .is_some());
    }

    // ---- Phase 17: MITM enforcement + signed key rotation ----

    /// A peer whose hello key differs from the trusted key (an
    /// impostor reusing the victim's EID) must fail the contact when
    /// enforcement is on, and nothing may be stored.
    #[test]
    fn enforced_mitm_key_switch_fails_the_contact() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // The victim's previously trusted key for ipn:1.0.
        let victim_old = dtn_identity::NodeIdentity::from_seed(1, [42u8; 32]);

        let sec_b = Arc::new(sec_ctx());
        {
            let mut kr = sec_b.keyring.lock().unwrap();
            kr.put("ipn:1.0", &victim_old.public_key()).unwrap();
        }
        let sec_b2 = sec_b.clone();

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (mut stream, _) = listener.accept().unwrap();
            exchange_counted(&node, Some(&sec_b2), &mut stream)
        });

        // The impostor: same EID, DIFFERENT key, no rotation proof.
        let node_imp = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_imp
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"i am the real node".to_vec(), 3600)
            .unwrap();
        let sec_imp = sec_ctx();

        let mut stream = TcpStream::connect(addr).unwrap();
        let imp_res = exchange_counted(&node_imp, Some(&sec_imp), &mut stream);
        let b_res = server.join().unwrap();

        assert!(b_res.is_err(), "B must reject the enforced key mismatch");
        // The impostor either errors out or completes an empty contact
        // after B hung up; what matters is that nothing was stored on
        // B and the trusted key is untouched.
        let _ = imp_res;
        // B's keyring must still trust the OLD key.
        let kr_b = sec_b.keyring.lock().unwrap();
        assert_eq!(
            kr_b.get("ipn:1.0").unwrap().unwrap(),
            victim_old.public_key()
        );
    }

    /// With enforcement off (legacy behavior) the same mismatch only
    /// warns; the contact completes but the impostor's forged bundle
    /// is still dropped by BIB verification against the OLD key.
    #[test]
    fn unenforced_mismatch_warns_and_still_drops_forgeries() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let victim_old = dtn_identity::NodeIdentity::from_seed(1, [42u8; 32]);
        let sec_b = Arc::new(SecurityCtx {
            keyring: Arc::new(Mutex::new(Keyring::open_in_memory().unwrap())),
            sign_outbound: true,
            enforce_tofu: false,
            pending_rotation: None,
        });
        {
            let mut kr = sec_b.keyring.lock().unwrap();
            kr.put("ipn:1.0", &victim_old.public_key()).unwrap();
        }
        let sec_b2 = sec_b.clone();

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (mut stream, _) = listener.accept().unwrap();
            exchange_counted(&node, Some(&sec_b2), &mut stream)
        });

        let node_imp = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_imp
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"forged payload".to_vec(), 3600)
            .unwrap();
        let sec_imp = sec_ctx();

        let mut stream = TcpStream::connect(addr).unwrap();
        let imp_res = exchange_counted(&node_imp, Some(&sec_imp), &mut stream);
        let b_res = server.join().unwrap();

        assert!(
            imp_res.is_ok(),
            "legacy (non-enforcing) mode completes the contact"
        );
        let (_, b_counts) = b_res.unwrap();
        assert_eq!(
            b_counts.received, 0,
            "the impostor's bundle must be BIB-rejected"
        );
    }

    /// A genuine rotation: the node presents its NEW key plus a
    /// rotation announcement signed by the OLD (trusted) key. The
    /// peer must accept the contact, update its keyring and store
    /// the newly signed bundle.
    #[test]
    fn signed_rotation_is_accepted_and_applied() {
        use ed25519_dalek::SigningKey;
        use std::sync::mpsc;

        let old = dtn_identity::NodeIdentity::from_seed(1, [42u8; 32]);
        let new = dtn_identity::NodeIdentity::from_seed(1, [43u8; 32]);
        assert_eq!(old.eid.as_uri(), new.eid.as_uri(), "same EID, new key");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let sec_b = Arc::new(sec_ctx());
        {
            let mut kr = sec_b.keyring.lock().unwrap();
            kr.put("ipn:1.0", &old.public_key()).unwrap();
        }
        let sec_b2 = sec_b.clone();

        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (mut stream, _) = listener.accept().unwrap();
            let res = exchange_counted(&node, Some(&sec_b2), &mut stream);
            let inbox = node.lock().unwrap().inbox().unwrap();
            tx.send((res, inbox)).unwrap();
        });

        // The rotating node: new identity, rotation signed by the old key.
        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a.lock().unwrap().identity = new.clone();
        let rotation = dtn_keyring::KeyChange::sign(
            "ipn:1.0",
            &SigningKey::from_bytes(&old.seed_bytes()),
            &new.public_key(),
            dtn_storage::now(),
        );
        let sec_a = SecurityCtx {
            keyring: Arc::new(Mutex::new(Keyring::open_in_memory().unwrap())),
            sign_outbound: true,
            enforce_tofu: true,
            pending_rotation: Some(rotation),
        };
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"signed by the new key".to_vec(), 3600)
            .unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        let (_, a_counts) = exchange_counted(&node_a, Some(&sec_a), &mut stream).unwrap();
        assert_eq!(a_counts.sent, 1);

        let (b_res, inbox) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(
            b_res.is_ok(),
            "a validly signed rotation must not fail the contact"
        );
        assert_eq!(
            inbox.len(),
            1,
            "the bundle signed by the NEW key must be stored"
        );
        let kr_b = sec_b.keyring.lock().unwrap();
        assert_eq!(
            kr_b.get("ipn:1.0").unwrap().unwrap(),
            new.public_key(),
            "the keyring must now trust the new key"
        );
        server.join().ok();
    }

    /// A rotation announcement signed by anything other than the
    /// currently trusted key must fail an enforced contact.
    #[test]
    fn forged_rotation_is_rejected() {
        use ed25519_dalek::SigningKey;

        let old = dtn_identity::NodeIdentity::from_seed(1, [42u8; 32]);
        let new = dtn_identity::NodeIdentity::from_seed(1, [43u8; 32]);
        let attacker = dtn_identity::NodeIdentity::generate(77);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let sec_b = Arc::new(sec_ctx());
        {
            let mut kr = sec_b.keyring.lock().unwrap();
            kr.put("ipn:1.0", &old.public_key()).unwrap();
        }
        let sec_b2 = sec_b.clone();

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let (mut stream, _) = listener.accept().unwrap();
            exchange_counted(&node, Some(&sec_b2), &mut stream)
        });

        let node_imp = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_imp.lock().unwrap().identity = new.clone();
        // Signed by the ATTACKER's key, not the trusted old key.
        let forged = dtn_keyring::KeyChange::sign(
            "ipn:1.0",
            &SigningKey::from_bytes(&attacker.seed_bytes()),
            &new.public_key(),
            dtn_storage::now(),
        );
        let sec_imp = SecurityCtx {
            keyring: Arc::new(Mutex::new(Keyring::open_in_memory().unwrap())),
            sign_outbound: true,
            enforce_tofu: true,
            pending_rotation: Some(forged),
        };

        let mut stream = TcpStream::connect(addr).unwrap();
        let _imp_res = exchange_counted(&node_imp, Some(&sec_imp), &mut stream);
        let b_res = server.join().unwrap();

        assert!(
            b_res.is_err(),
            "a forged rotation must fail the enforced contact"
        );
        let kr_b = sec_b.keyring.lock().unwrap();
        assert_eq!(
            kr_b.get("ipn:1.0").unwrap().unwrap(),
            old.public_key(),
            "the trusted key must be untouched"
        );
    }

    #[test]
    fn strict_mode_drops_unknown_source_bundles() {
        let node_b = Arc::new(Mutex::new(
            Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        let a = dtn_identity::NodeIdentity::generate(51);
        let b = dtn_bpv7::Bundle::new(a.eid.clone(), Eid::ipn(2, 0), b"hi".to_vec(), 3600, 1, 1);
        let signed = dtn_bpsec::sign_bundle(&b, &a);

        // Strict TOFU mode (empty keyring): dropped.
        let sec_strict = sec_ctx();
        assert!(
            secured_receive(&node_b, Some(&sec_strict), &signed.encode())
                .unwrap()
                .is_none(),
            "strict mode must drop signed bundles from unknown sources"
        );
        assert_eq!(node_b.lock().unwrap().store.count().unwrap(), 0);

        // Legacy mode still accepts them.
        let sec_lenient = SecurityCtx {
            enforce_tofu: false,
            ..sec_ctx()
        };
        assert!(
            secured_receive(&node_b, Some(&sec_lenient), &signed.encode())
                .unwrap()
                .is_some()
        );
    }
}

#[cfg(feature = "tls")]
mod tls_tests {
    use super::*;
    use dtn_tcpcl::v4_tls::cert_pin;

    /// Fresh self-signed certificate for "localhost" (test-only).
    fn test_cert() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn tls_contact_delivers_bundle_and_counts() {
        let (cert_pem, key_pem) = test_cert();
        let server_setup = Arc::new(TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap());
        let client_setup = TlsClientSetup::pinned(&cert_pem, "localhost").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"tls reply".to_vec(), 3600)
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            let tls = server_setup.upgrade(stream).unwrap();
            exchange_v4_counted(&node, None, tls, false).unwrap()
        });

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"tls request".to_vec(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let tls = client_setup.upgrade(stream).unwrap();
        let (peer, counts) = exchange_v4_counted(&node_a, None, tls, true).unwrap();
        assert!(
            peer.contains("ipn:2.0"),
            "peer EID comes from the TCPCLv4 handshake"
        );
        assert_eq!(counts.sent, 1);
        assert_eq!(counts.received, 1);

        let (_, server_counts) = server.join().unwrap();
        assert_eq!(server_counts.sent, 1);
        assert_eq!(server_counts.received, 1);
    }

    #[test]
    fn tls_contact_with_signed_bundles_and_keyring() {
        let (cert_pem, key_pem) = test_cert();
        let server_setup = Arc::new(TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap());
        let client_setup =
            TlsClientSetup::from_pin(cert_pin(&cert_pem).unwrap(), "localhost").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (ktx, krx) = std::sync::mpsc::channel::<Vec<u8>>();

        let server = std::thread::spawn(move || {
            let node_b = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            ktx.send(
                node_b
                    .lock()
                    .unwrap()
                    .identity
                    .public_key()
                    .as_bytes()
                    .to_vec(),
            )
            .unwrap();
            let a_key = krx.recv().unwrap();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&a_key);
            let a_vk = ed25519_dalek::VerifyingKey::from_bytes(&arr).unwrap();
            let sec_b = SecurityCtx {
                keyring: Arc::new(Mutex::new(Keyring::open_in_memory().unwrap())),
                sign_outbound: true,
                enforce_tofu: true,
                pending_rotation: None,
            };
            sec_b.keyring.lock().unwrap().put("ipn:1.0", &a_vk).unwrap();
            node_b
                .lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"signed over tls".to_vec(), 3600)
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            let tls = server_setup.upgrade(stream).unwrap();
            exchange_v4_counted(&node_b, Some(&sec_b), tls, false).unwrap()
        });

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"signed request".to_vec(), 3600)
            .unwrap();
        let b_key = krx.recv().unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&b_key);
        let b_vk = ed25519_dalek::VerifyingKey::from_bytes(&arr).unwrap();
        let sec_a = SecurityCtx {
            keyring: Arc::new(Mutex::new(Keyring::open_in_memory().unwrap())),
            sign_outbound: true,
            enforce_tofu: true,
            pending_rotation: None,
        };
        sec_a.keyring.lock().unwrap().put("ipn:2.0", &b_vk).unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let tls = client_setup.upgrade(stream).unwrap();
        let (_, counts) = exchange_v4_counted(&node_a, Some(&sec_a), tls, true).unwrap();
        assert_eq!(counts.sent, 1);
        assert_eq!(counts.received, 1);
        server.join().unwrap();
    }

    #[test]
    fn tls_wrong_pin_fails_closed() {
        let (cert_pem, key_pem) = test_cert();
        let (other_pem, _) = test_cert();
        let server_setup = Arc::new(TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            assert!(
                server_setup.upgrade(stream).is_err(),
                "the server must fail the handshake against a wrong pin"
            );
        });
        let client_setup = TlsClientSetup::pinned(&other_pem, "localhost").unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        assert!(
            client_setup.upgrade(stream).is_err(),
            "the client must fail closed against a certificate it did not pin"
        );
        server.join().unwrap();
    }

    #[test]
    fn tls_pin_spec_roundtrip() {
        let (cert_pem, _) = test_cert();
        let pin = cert_pin(&cert_pem).unwrap();
        let hex: String = pin.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(tls_pin_from_spec(&hex).unwrap(), pin);
        assert!(tls_pin_from_spec("zz").is_err());
        assert!(tls_pin_from_spec("").is_err());
    }

    #[test]
    fn tls_mutual_auth_contact_round_trip() {
        let (server_pem, server_key) = test_cert();
        let (client_pem, client_key) = test_cert();
        let server_setup = Arc::new(
            TlsServerSetup::from_pem_with_client_auth(
                &server_pem,
                &server_key,
                &[cert_pin(&client_pem).unwrap()],
            )
            .unwrap(),
        );
        let client_setup = TlsClientSetup::pinned_with_client_cert(
            &server_pem,
            "localhost",
            &client_pem,
            &client_key,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"mtls reply".to_vec(), 3600)
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            let tls = server_setup.upgrade(stream).unwrap();
            exchange_v4_counted(&node, None, tls, false).unwrap()
        });

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"mtls request".to_vec(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let tls = client_setup.upgrade(stream).unwrap();
        let (_, counts) = exchange_v4_counted(&node_a, None, tls, true).unwrap();
        assert_eq!(counts.sent, 1);
        assert_eq!(counts.received, 1);
        server.join().unwrap();
    }

    #[test]
    fn tls_client_setup_requires_cert_and_key_together() {
        let (server_pem, _) = test_cert();
        let (_, client_key) = test_cert();
        // key without cert fails closed at the config level
        assert!(tls_client_setup(
            cert_pin(&server_pem).unwrap(),
            "localhost",
            None,
            Some(client_key.as_str()),
            None
        )
        .is_err());
        // both present builds a working setup
        let (cpem, ckem) = test_cert();
        assert!(tls_client_setup(
            cert_pin(&server_pem).unwrap(),
            "localhost",
            Some(cpem.as_str()),
            Some(ckem.as_str()),
            None
        )
        .is_ok());
    }
}

#[cfg(feature = "tls")]
mod tls_auto_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "dtn-daemon-auto-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn auto_cert_pem_is_stable_and_serves_a_tls_contact() {
        let dir = temp_dir("stable-contact");
        let pem = tls_auto_server_pem(&dir).unwrap();
        let pem2 = tls_auto_server_pem(&dir).unwrap();
        // Second start reuses the issued certificate + key.
        assert_eq!(pem.cert_chain_pem, pem2.cert_chain_pem);
        assert_eq!(pem.key_pem, pem2.key_pem);
        assert!(pem.client_pins.is_empty());

        // The leaf pin for the dial side comes from the store.
        let leaf_pin = {
            let store = dtn_tcpcl::v4_tls_ca::AutoCertStore::open(&dir).unwrap();
            let issued = store.ensure_node_cert("node-1").unwrap();
            cert_pin(&issued.cert_pem).unwrap()
        };

        let server_setup =
            Arc::new(TlsServerSetup::from_pem(&pem.cert_chain_pem, &pem.key_pem).unwrap());
        let client_setup = TlsClientSetup::from_pin(leaf_pin, "localhost").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"auto cert reply".to_vec(), 3600)
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            let tls = server_setup.upgrade(stream).unwrap();
            exchange_v4_counted(&node, None, tls, false).unwrap()
        });

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"auto cert request".to_vec(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let tls = client_setup.upgrade(stream).unwrap();
        let (peer, counts) = exchange_v4_counted(&node_a, None, tls, true).unwrap();
        assert!(
            peer.contains("ipn:2.0"),
            "peer EID comes from the TCPCLv4 handshake"
        );
        assert_eq!(counts.sent, 1);
        assert_eq!(counts.received, 1);

        let (_, server_counts) = server.join().unwrap();
        assert_eq!(server_counts.sent, 1);
        assert_eq!(server_counts.received, 1);
    }
}


#[cfg(feature = "tls")]
mod pin_store_tests {
    use super::*;
    use dtn_tcpcl::v4_tls::{TofuClientSetup, cert_pin};

    /// Fresh self-signed certificate for "localhost" (test-only).
    fn test_cert() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "dtn-daemon-pintests-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn split_host_port_and_well_known_port_policy() {
        assert_eq!(
            split_host_port("example.net:4556"),
            Some(("example.net".to_string(), 4556))
        );
        assert_eq!(
            split_host_port("127.0.0.1:8080"),
            Some(("127.0.0.1".to_string(), 8080))
        );
        assert_eq!(split_host_port("noport"), None);
        assert_eq!(split_host_port("host:notaport"), None);
        assert_eq!(split_host_port(":4556"), None);
        assert!(dtn_tcpcl::v4_tls::is_tls_well_known_port(4556));
        assert!(!dtn_tcpcl::v4_tls::is_tls_well_known_port(8080));
    }

    /// The full Phase 42 flow against real TLS: the first contact
    /// learns the peer pin (TOFU) into a persistent store, a fresh
    /// store instance (a daemon restart) enforces the SAME pin on the
    /// second contact, and a different certificate on the same host
    /// (a MITM) fails the pinned handshake closed.
    #[test]
    fn tofu_pin_store_learns_enforces_and_fails_closed_on_mitm() {
        let (cert_pem, key_pem) = test_cert();
        let (other_pem, other_key) = test_cert();
        let server_setup = Arc::new(TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Server: two sequential contacts with certificate A.
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            for payload in [b"first contact".to_vec(), b"second contact".to_vec()] {
                node.lock().unwrap().send(Eid::ipn(1, 0), payload, 3600).unwrap();
                let (stream, _) = listener.accept().unwrap();
                let tls = server_setup.upgrade(stream).unwrap();
                exchange_v4_counted(&node, None, tls, false).unwrap();
            }
        });

        let dir = temp_dir("learn-enforce");
        let store_path = dir.join("tls-pins.txt");

        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"learn request".to_vec(), 3600)
            .unwrap();

        // First contact: learn the pin into the store.
        {
            let mut store = TofuPinStore::open(&store_path).unwrap();
            assert!(store.is_empty(), "a fresh store knows nobody");
            let stream = TcpStream::connect(addr).unwrap();
            let up = TofuClientSetup::new("localhost").unwrap().upgrade(stream).unwrap();
            let learned = up.peer_pin;
            assert!(store.learn("localhost", learned).unwrap());
            let (peer, counts) = exchange_v4_counted(&node_a, None, up.stream, true).unwrap();
            assert!(peer.contains("ipn:2.0"));
            assert_eq!(counts.received, 1);
        }

        // A fresh store instance (restart) has the pin persisted.
        let mut store = TofuPinStore::open(&store_path).unwrap();
        let pin = store.pin_for("localhost").expect("pin persisted across restart");
        assert_eq!(store.len(), 1);

        // Second contact: the stored pin is ENFORCED and succeeds
        // against the same certificate.
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"enforced request".to_vec(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let tls = TlsClientSetup::from_pin(pin, "localhost").unwrap().upgrade(stream).unwrap();
        let (_, counts) = exchange_v4_counted(&node_a, None, tls, true).unwrap();
        assert_eq!(counts.received, 1);
        server.join().unwrap();

        // MITM: a DIFFERENT certificate on the same host fails the
        // pinned handshake closed on both sides.
        let mitm_setup = Arc::new(TlsServerSetup::from_pem(&other_pem, &other_key).unwrap());
        let mitm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mitm_addr = mitm_listener.local_addr().unwrap();
        let mitm = std::thread::spawn(move || {
            let (stream, _) = mitm_listener.accept().unwrap();
            assert!(
                mitm_setup.upgrade(stream).is_err(),
                "the impostor server must fail the pinned client's handshake"
            );
        });
        let stream = TcpStream::connect(mitm_addr).unwrap();
        assert!(
            TlsClientSetup::from_pin(pin, "localhost").unwrap().upgrade(stream).is_err(),
            "the client must fail closed against a certificate it did not pin"
        );
        mitm.join().unwrap();
    }

    // ---- Phase 44: dial-side bundleEID enforcement over the pin
    // store dial path ----

    #[test]
    fn tls_expect_eid_enforced_on_pin_store_dials() {
        use dtn_tcpcl::v4_tls_ca::AutoCertStore;

        // Server certificate carrying dtn://peer.example/ as its
        // bundleEID otherName SAN (RFC 9174 section 4.4.1).
        let dir = temp_dir("expect-eid");
        let ca_store = AutoCertStore::open(&dir).unwrap();
        let issued = ca_store
            .ensure_node_cert_eid("peer-1", Some("dtn://peer.example/"))
            .unwrap();
        let cert_pem = issued.cert_chain_pem();
        let key_pem = issued.key_pem.clone();
        let server_setup = Arc::new(TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap());
        let setup2 = server_setup.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"eid-ok".to_vec(), 3600)
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            let tls = setup2.upgrade(stream).unwrap();
            exchange_v4_counted(&node, None, tls, false).unwrap();
            // Second leg: the impostor-expectation client fails its
            // own upgrade and drops the connection.
            let (stream2, _) = listener.accept().unwrap();
            let _ = setup2.upgrade(stream2);
        });

        let store_path = dir.join("tls-pins.txt");
        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"hello peer".to_vec(), 3600)
            .unwrap();
        let host = addr.ip().to_string();
        let addr_str = format!("{host}:{}", addr.port());

        // Matching expected EID: the TOFU dial succeeds and the pin
        // is persisted.
        {
            let store = Arc::new(Mutex::new(TofuPinStore::open(&store_path).unwrap()));
            let log: Option<Arc<Mutex<ContactLog>>> =
                Some(Arc::new(Mutex::new(ContactLog::open_in_memory().unwrap())));
            let stream = TcpStream::connect(addr).unwrap();
            tls_pin_store_sync(
                &node_a, None, stream, &addr_str, &host, &store, &log,
                Some("dtn://peer.example/"),
            );
            assert_eq!(store.lock().unwrap().len(), 1, "pin learned");
        }

        // An expected EID that does NOT match the certificate fails
        // the contact closed: the pin store is untouched and the
        // failed contact is logged.
        {
            let store = Arc::new(Mutex::new(TofuPinStore::open(&store_path).unwrap()));
            let log = Arc::new(Mutex::new(ContactLog::open_in_memory().unwrap()));
            let stream = TcpStream::connect(addr).unwrap();
            tls_pin_store_sync(
                &node_a, None, stream, &addr_str, &host, &store, &log,
                Some("dtn://impostor.example/"),
            );
            assert_eq!(store.lock().unwrap().len(), 1, "pin store untouched");
            assert_eq!(log.lock().unwrap().count().unwrap(), 1, "failed contact logged");
        }
        server.join().unwrap();
    }

    // ---- Phase 45: per-peer bundleEID expectations on the pin
    // store dial path ----

    #[test]
    fn parse_peer_eid_spec_accepts_and_rejects() {
        assert_eq!(
            parse_peer_eid_spec("gateway.example.net:4556=dtn://gateway.example.net/").unwrap(),
            (
                "gateway.example.net:4556".to_string(),
                "dtn://gateway.example.net/".to_string()
            )
        );
        // A bare host peer and surrounding whitespace are fine.
        assert_eq!(
            parse_peer_eid_spec(" gateway.example.net = dtn://gw/ ").unwrap(),
            ("gateway.example.net".to_string(), "dtn://gw".to_string())
        );
        // Only the FIRST '=' splits.
        assert_eq!(
            parse_peer_eid_spec("h:4556=eid=extra").unwrap(),
            ("h:4556".to_string(), "eid=extra".to_string())
        );
        assert!(parse_peer_eid_spec("gateway.example.net:4556").is_err());
        assert!(parse_peer_eid_spec("=dtn://gw/").is_err());
        assert!(parse_peer_eid_spec("gateway.example.net:4556=").is_err());
        assert!(parse_peer_eid_spec("  =  ").is_err());
    }

    #[test]
    fn expected_eid_resolution_prefers_exact_addr() {
        let exp = vec![
            ("10.0.0.8:4556".to_string(), "dtn://gw-a/".to_string()),
            ("10.0.0.8".to_string(), "dtn://gw-host/".to_string()),
        ];
        assert_eq!(
            expected_eid_for(&exp, "10.0.0.8:4556", "10.0.0.8").as_deref(),
            Some("dtn://gw-a/")
        );
        // Another port of the same host matches the bare-host entry.
        assert_eq!(
            expected_eid_for(&exp, "10.0.0.8:9999", "10.0.0.8").as_deref(),
            Some("dtn://gw-host/")
        );
        // An unlisted peer has no per-peer expectation.
        assert_eq!(expected_eid_for(&exp, "10.0.0.9:4556", "10.0.0.9"), None);
        assert!(expected_eid_for(&[], "a:4556", "a").is_none());
    }

    /// Two gateways behind ONE pin store: each dial address carries
    /// its own expected bundleEID. The exact-addr expectation passes
    /// against the matching certificate; the second dial (same host,
    /// different port) carries a per-peer expectation that does NOT
    /// match its certificate, so the contact fails closed before any
    /// TCPCL traffic and the failed contact is logged.
    #[test]
    fn tls_per_peer_expect_eid_on_pin_store_dials() {
        use dtn_tcpcl::v4_tls_ca::AutoCertStore;

        let dir = temp_dir("per-peer-eid");
        let ca_store = AutoCertStore::open(&dir).unwrap();
        let issued = ca_store
            .ensure_node_cert_eid("peer-1", Some("dtn://gw-a.example/"))
            .unwrap();
        let cert_pem = issued.cert_chain_pem();
        let key_pem = issued.key_pem.clone();
        let server_setup = Arc::new(TlsServerSetup::from_pem(&cert_pem, &key_pem).unwrap());
        let setup2 = server_setup.clone();

        // Two listeners on the same host, different ports: the
        // multi-gateway shape that per-peer expectations exist for.
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let a2 = l2.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), b"gw-a hello".to_vec(), 3600)
                .unwrap();
            let (stream, _) = l1.accept().unwrap();
            let tls = setup2.upgrade(stream).unwrap();
            exchange_v4_counted(&node, None, tls, false).unwrap();
            // Second leg: the mismatched per-peer expectation fails
            // the client's own upgrade; the server side is dropped.
            let (stream2, _) = l2.accept().unwrap();
            let _ = setup2.upgrade(stream2);
        });

        let store_path = dir.join("tls-pins.txt");
        let node_a = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"hello gw".to_vec(), 3600)
            .unwrap();
        let host = "127.0.0.1";
        let addr1 = format!("{host}:{}", a1.port());
        let addr2 = format!("{host}:{}", a2.port());
        let expectations = vec![
            (addr1.clone(), "dtn://gw-a.example/".to_string()),
            (addr2.clone(), "dtn://impostor.example/".to_string()),
        ];

        // Leg 1: exact-addr expectation matches the certificate —
        // the TOFU dial succeeds and the pin is persisted.
        {
            let store = Arc::new(Mutex::new(TofuPinStore::open(&store_path).unwrap()));
            let log = Arc::new(Mutex::new(ContactLog::open_in_memory().unwrap()));
            let stream = TcpStream::connect(a1).unwrap();
            tls_pin_store_sync(
                &node_a, None, stream, &addr1, host, &store, &log,
                expected_eid_for(&expectations, &addr1, host).as_deref(),
            );
            assert_eq!(store.lock().unwrap().len(), 1, "pin learned for leg 1");
        }

        // Leg 2: the per-peer expectation for the SECOND address does
        // not match the certificate — the contact fails closed and
        // the failed contact is logged.
        {
            let store = Arc::new(Mutex::new(TofuPinStore::open(&store_path).unwrap()));
            let log = Arc::new(Mutex::new(ContactLog::open_in_memory().unwrap()));
            let stream = TcpStream::connect(a2).unwrap();
            tls_pin_store_sync(
                &node_a, None, stream, &addr2, host, &store, &log,
                expected_eid_for(&expectations, &addr2, host).as_deref(),
            );
            assert_eq!(log.lock().unwrap().count().unwrap(), 1, "failed contact logged");
        }
        server.join().unwrap();
    }

    #[test]
    fn reactive_fragment_completes_a_partial_transfer() {
        let node = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        let b = Bundle::new(
            Eid::dtn("origin-node"),
            Eid::ipn(2, 0),
            b"payload for fragment reassembly".to_vec(),
            3600,
            7,
            dtn_storage::now(),
        );
        let wire = outbound_wire(&node, None, &b);
        let cut = wire.len() / 2;
        let frag = b.fragment_tail(&wire, cut, 1, dtn_storage::now()).unwrap();
        let peer = "dtn://reactive-fragment-peer";
        // Without a retained prefix the fragment is stored as itself.
        assert!(
            secured_receive_fragment_aware(&node, None, peer, &frag.encode())
                .unwrap()
                .is_some()
        );
        assert_eq!(node.lock().unwrap().store.count().unwrap(), 1);
        // With the retained prefix the original is reassembled and stored.
        stash_partial_prefix(peer, Some((0, wire.len() as u64, wire[..cut].to_vec())));
        assert!(
            secured_receive_fragment_aware(&node, None, peer, &frag.encode())
                .unwrap()
                .is_some()
        );
        let n = node.lock().unwrap();
        assert_eq!(n.store.count().unwrap(), 2, "original + fragment stored");
        let found = n
            .store
            .all()
            .unwrap()
            .iter()
            .any(|r| Bundle::decode(&r.data).map(|d| d.id() == b.id()).unwrap_or(false));
        assert!(found, "reassembled original bundle is in the store");
    }

    #[test]
    fn partial_prefixes_are_keyed_by_peer() {
        let x = "dtn://partial-test-x";
        let y = "dtn://partial-test-y";
        assert!(take_partial_prefix(x).is_none());
        stash_partial_prefix(x, Some((1, 4, b"abc".to_vec())));
        stash_partial_prefix(x, Some((1, 5, b"abcd".to_vec())));
        stash_partial_prefix(y, Some((1, 2, b"z".to_vec())));
        assert_eq!(take_partial_prefix(x).unwrap(), b"abcd");
        assert_eq!(take_partial_prefix(y).unwrap(), b"z");
        assert!(take_partial_prefix(x).is_none());
        // Empty and absent partials are not stashed.
        stash_partial_prefix(x, None);
        stash_partial_prefix(x, Some((1, 0, Vec::new())));
        assert!(take_partial_prefix(x).is_none());
    }

    #[test]
    fn v4_contact_delivers_large_bundle_progressively() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let node = Arc::new(Mutex::new(
                Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
            ));
            let eid = node.lock().unwrap().eid().as_uri();
            let (stream, _) = listener.accept().unwrap();
            let peer = exchange_v4(&node, None, stream, false).unwrap();
            (eid, peer, node)
        });
        let node = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        let payload: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        node.lock()
            .unwrap()
            .send(Eid::ipn(2, 0), payload.clone(), 3600)
            .unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let peer = exchange_v4(&node, None, stream, true).unwrap();
        let (server_eid, expected_peer, server_node) = server.join().unwrap();
        assert_eq!(peer, server_eid, "peer EID comes from the v4 handshake");
        assert_eq!(expected_peer, node.lock().unwrap().eid().as_uri());
        // The bundle crossed the link in per-segment-acked pieces and
        // is intact in the receiver's store.
        let stored = server_node.lock().unwrap().store.all().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            Bundle::decode(&stored[0].data).unwrap().payload().unwrap(),
            payload.as_slice()
        );
    }

    #[test]
    fn pending_resume_registry_keys_by_peer_and_original() {
        let original = Bundle::new(
            Eid::dtn("origin"),
            Eid::ipn(3, 0),
            b"resume payload".to_vec(),
            3600,
            9,
            dtn_storage::now(),
        );
        let other = Bundle::new(
            Eid::dtn("origin"),
            Eid::ipn(3, 0),
            b"other payload".to_vec(),
            3600,
            10,
            dtn_storage::now(),
        );
        let peer = "dtn://suppress-peer-a";
        assert!(!has_pending_resume(peer, &original));
        record_pending_resume(peer, &original);
        record_pending_resume(peer, &original); // deduplicated
        assert!(has_pending_resume(peer, &original));
        // A different peer and a different original are unaffected.
        assert!(!has_pending_resume("dtn://suppress-peer-b", &original));
        assert!(!has_pending_resume(peer, &other));
        clear_pending_resume(peer, &original);
        assert!(!has_pending_resume(peer, &original));
        clear_pending_resume(peer, &original); // clearing twice is fine
    }

    #[test]
    fn resume_suppression_hides_the_original_until_the_fragment_completes() {
        let original = Bundle::new(
            Eid::dtn("origin"),
            Eid::ipn(4, 0),
            b"payload whose transfer was interrupted".to_vec(),
            3600,
            11,
            dtn_storage::now(),
        );
        let wire = original.encode();
        let frag = original
            .fragment_tail(&wire, wire.len() / 2, 1, dtn_storage::now())
            .unwrap();
        let peer = "dtn://suppress-peer-c";
        record_pending_resume(peer, &original);

        let outbound = vec![
            Outbound {
                bundle: original.clone(),
                decision: dtn_routing::Decision {
                    forward: true,
                    reason: "epidemic: replicate to encountered peer".into(),
                },
            },
            Outbound {
                bundle: frag.clone(),
                decision: dtn_routing::Decision {
                    forward: true,
                    reason: "epidemic: replicate to encountered peer".into(),
                },
            },
        ];
        // The full original is withheld; the fragment itself is never
        // withheld (it is what completes the transfer).
        let (kept, withheld) = suppress_withheld_originals(peer, &outbound);
        assert_eq!(withheld, 1, "the full original is withheld");
        assert_eq!(kept.len(), 1);
        assert!(kept[0].bundle.fragment_info().is_some());

        // The fragment transfer completes: the original is offered
        // again. Clearing via the FRAGMENT names the original through
        // FragmentInfo::orig_ts.
        clear_pending_resume(peer, &frag);
        let (kept, withheld) = suppress_withheld_originals(peer, &outbound);
        assert_eq!(withheld, 0);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn epidemic_select_outbound_suppression_roundtrip() {
        let mut a = Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap();
        let peer = Eid::dtn("fragment-peer");
        let original = Bundle::new(
            a.eid(),
            Eid::ipn(9, 0),
            b"big interrupted payload".to_vec(),
            3600,
            1,
            dtn_storage::now(),
        );
        let wire = original.encode();
        let frag = original
            .fragment_tail(&wire, wire.len() / 2, 1, dtn_storage::now())
            .unwrap();
        a.receive(&original.encode()).unwrap();
        a.receive(&frag.encode()).unwrap();

        let daemon_peer = peer.as_uri();
        record_pending_resume(&daemon_peer, &original);
        let outbound = a.select_outbound(&peer).unwrap();
        assert_eq!(outbound.len(), 2, "plain epidemic offers original + fragment");
        let (kept, withheld) = suppress_withheld_originals(&daemon_peer, &outbound);
        assert_eq!(withheld, 1);
        assert_eq!(kept.len(), 1);
        assert!(
            kept[0].bundle.fragment_info().is_some(),
            "only the resume fragment is offered"
        );
        // The fragment completes: the original is no longer withheld.
        clear_pending_resume(&daemon_peer, &frag);
        let (kept, withheld) = suppress_withheld_originals(&daemon_peer, &outbound);
        assert_eq!(withheld, 0);
        assert_eq!(kept.len(), 2);
    }
    #[test]
    fn lite_contact_suppresses_pending_resume_for_the_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let far = Arc::new(Mutex::new(
            Node::open(2, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        // The suppression peer key is the peer's hello EID URI.
        let far_uri = far.lock().unwrap().eid().as_uri();
        let srv = far.clone();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = exchange(&srv, None, &mut stream);
                }
            }
        });

        let node = Arc::new(Mutex::new(
            Node::open(1, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ));
        let local_eid = node.lock().unwrap().eid();
        let original = Bundle::new(
            local_eid,
            Eid::ipn(9, 0),
            b"lite suppression payload".to_vec(),
            3600,
            21,
            1_700_000_000,
        );
        let wire = original.encode();
        let frag = original
            .fragment_tail(&wire, wire.len() / 2, 21, 1_700_000_001)
            .unwrap();
        node.lock().unwrap().receive(&original.encode()).unwrap();
        node.lock().unwrap().receive(&frag.encode()).unwrap();
        record_pending_resume_for(&far_uri, &original);
        assert!(pending_resume_for(&far_uri, &original));

        // First contact: only the resume fragment may cross; the full
        // original is withheld for this peer.
        {
            let mut stream = TcpStream::connect(addr).unwrap();
            let (peer, counts) = exchange_counted(&node, None, &mut stream).unwrap();
            assert_eq!(peer.as_uri(), far_uri);
            assert_eq!(counts.sent, 1, "only the resume fragment is sent");
        }
        {
            let f = far.lock().unwrap();
            let stored = f.store.all().unwrap();
            assert_eq!(stored.len(), 1, "the withheld original must not cross");
            assert!(
                Bundle::decode(&stored[0].data).unwrap().fragment_info().is_some(),
                "the fragment itself crossed"
            );
        }
        // Sending the fragment cleared the pending entry.
        assert!(!pending_resume_for(&far_uri, &original));

        // Second contact: the original rides normally again.
        {
            let mut stream = TcpStream::connect(addr).unwrap();
            let (_, counts) = exchange_counted(&node, None, &mut stream).unwrap();
            assert_eq!(counts.sent, 2, "original + fragment are offered again");
        }
        let f = far.lock().unwrap();
        assert_eq!(f.store.count().unwrap(), 2, "the original is now stored");
        let stored = f.store.all().unwrap();
        assert!(stored.iter().any(|row| {
            Bundle::decode(&row.data).unwrap().payload().unwrap() == b"lite suppression payload".as_slice()
        }));
    }
}
}


#[cfg(test)]
mod phase49_tests {
    use super::*;

    fn phase49_db(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("dtn-daemon-test-{name}-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn node_arc(name: &str, num: u64) -> Arc<Mutex<Node>> {
        Arc::new(Mutex::new(
            Node::open(num, &phase49_db(name), Strategy::Epidemic).unwrap(),
        ))
    }

    #[test]
    fn store_resume_fragment_records_pending_and_stores_tail() {
        let node = node_arc("resume-helper", 22);
        let peer = "dtn://fragment-peer";
        let b = Bundle::new(
            Eid::dtn("fsrc"),
            Eid::dtn("fdst"),
            vec![9u8; 2048],
            3600,
            1,
            7000,
        );
        let wire = b.encode();
        node.lock().unwrap().receive(&wire).unwrap().unwrap();

        // An offset that cannot split the transfer is a no-op.
        assert!(!pending_resume_for(peer, &b));
        assert!(!store_resume_fragment(&node, peer, &b, &wire, 0));
        assert!(!pending_resume_for(peer, &b));

        // A real split stores the fragment and records the pending
        // resume, so suppression withholds the original for this peer.
        assert!(store_resume_fragment(&node, peer, &b, &wire, wire.len() / 2));
        assert!(pending_resume_for(peer, &b));
        let sel = node
            .lock()
            .unwrap()
            .select_outbound(&Eid::dtn("fdst"))
            .unwrap();
        assert_eq!(sel.len(), 2, "original + fragment in the store");
        let (kept, withheld) = suppress_withheld_originals(peer, &sel);
        assert_eq!(withheld, 1, "the original is withheld");
        assert_eq!(kept.len(), 1);
        assert!(kept[0].bundle.fragment_info().is_some());

        // Another peer is not suppressed (entries are peer-keyed).
        let (_, withheld_other) =
            suppress_withheld_originals("dtn://other-peer", &sel);
        assert_eq!(withheld_other, 0);
    }

    #[test]
    fn contact_log_records_resume_counters() {
        // Phase 50: a contact whose transfer was interrupted mid-flight
        // still reports its counters (flagged failed), and the resume
        // counter reaches the contact log instead of being dropped on
        // the error path.
        let log = ContactLog::open_in_memory().unwrap();
        let log = Arc::new(Mutex::new(log));
        log_contact(
            &Some(log.clone()),
            "dtn://resume-peer",
            Direction::Outgoing,
            false,
            ContactCounts {
                sent: 2,
                received: 0,
                resumes: 1,
                failed: true,
            },
            Kind::Peer,
        );
        let peers = log.lock().unwrap().summary().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].total_resumes, 1);
        assert_eq!(peers[0].total_sent, 2);
        assert_eq!(peers[0].successful, 0);
        assert!(peers[0].unreachable());

        // Default counts carry no resumes and no failure.
        let def = ContactCounts::default();
        assert_eq!(def.resumes, 0);
        assert!(!def.failed);
    }

    #[test]
    fn lite_truncated_frame_resumes_with_a_fragment() {
        let node = node_arc("resume-e2e", 23);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let original = Bundle::new(
            Eid::dtn("resume-src"),
            Eid::dtn("resume-dst"),
            vec![7u8; 4096],
            3600,
            3,
            5000,
        );
        let wire = original.encode();
        let cut = wire.len() / 2;

        // Contact 1: hello, then a bundle frame cut in half; the
        // connection drops before the payload completes.
        let wire_c = wire.clone();
        let cli1 = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).unwrap(); // the node's hello EID length
            let mut buf = vec![0u8; u32::from_be_bytes(hdr) as usize];
            s.read_exact(&mut buf).unwrap();
            let eid = b"dtn://resume-peer";
            s.write_all(&(eid.len() as u32).to_be_bytes()).unwrap();
            s.write_all(eid).unwrap();
            s.read_exact(&mut hdr).unwrap(); // end of the node's batch
            s.write_all(&(wire_c.len() as u32).to_be_bytes()).unwrap();
            s.write_all(&wire_c[..cut]).unwrap();
            drop(s);
        });
        let (mut sock1, _) = listener.accept().unwrap();
        let (peer1, counts1) = exchange_counted(&node, None, &mut sock1).unwrap();
        cli1.join().unwrap();
        assert_eq!(peer1.as_uri(), "dtn://resume-peer");
        assert_eq!(counts1.received, 0);

        // Contact 2: the reactive fragment completes the transfer and
        // the original is reassembled into the store.
        let frag = original.fragment_tail(&wire, cut, 77, 6000).unwrap();
        let frag_wire = frag.encode();
        let cli2 = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).unwrap();
            let mut buf = vec![0u8; u32::from_be_bytes(hdr) as usize];
            s.read_exact(&mut buf).unwrap();
            let eid = b"dtn://resume-peer";
            s.write_all(&(eid.len() as u32).to_be_bytes()).unwrap();
            s.write_all(eid).unwrap();
            s.read_exact(&mut hdr).unwrap();
            s.write_all(&(frag_wire.len() as u32).to_be_bytes()).unwrap();
            s.write_all(&frag_wire).unwrap();
            s.write_all(&0u32.to_be_bytes()).unwrap();
        });
        let (mut sock2, _) = listener.accept().unwrap();
        let (peer2, counts2) = exchange_counted(&node, None, &mut sock2).unwrap();
        cli2.join().unwrap();
        assert_eq!(peer2.as_uri(), "dtn://resume-peer");
        assert_eq!(counts2.received, 1, "the reassembled original counts as stored");

        let stored = node.lock().unwrap().store.all().unwrap();
        let decoded: Vec<Bundle> = stored
            .iter()
            .filter_map(|r| Bundle::decode(&r.data).ok())
            .collect();
        assert!(
            decoded.contains(&original),
            "the reassembled original must be in the store"
        );
        assert!(
            decoded.iter().any(|b| b.fragment_info().is_some()),
            "the fragment itself is stored as an ordinary bundle"
        );
    }
}

