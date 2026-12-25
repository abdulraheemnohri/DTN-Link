successfully downloaded text file (SHA: 515543dd142d7177e0698104ce2134a7b29922fd)//! Phase 54: LoRa / serial radio-modem contacts in the daemon and CLI.
//!
//! A LoRa link is not a TCP socket: it is a slow, half-duplex,
//! small-frame byte stream (a LoRa TNC or a serial radio modem). The
//! daemon already has contact scheduling, security (hello-key TOFU +
//! signed bundles) and contact logging for TCP peers; this module
//! puts serial radio links on exactly the same path:
//!
//! * [exchange_lora_counted] runs the TCPCL-lite contact protocol
//!   (EID greeting, optional Ed25519 hello key + signed rotation
//!   announcement, TOFU learning, epidemic suppression, counted send
//!   and receive loops) over KISS framing with MTU segmentation
//!   ([dtn_transport::mtu::MtuCodec]), so any bundle size crosses a
//!   222-byte radio payload budget.
//! * [parse_lora_peer] recognizes `lora://<device>[@<baud>][?mtu=n]`
//!   peer addresses, so the existing daemon `--peers` list (and its
//!   sync scheduling) dials radio links without new configuration
//!   plumbing.
//! * [dial] opens the serial port (cargo feature "lora") and runs
//!   one contact with the standard contact-log write.
//! * [lora_contact_logged] is the one-contact entry point shared by
//!   the daemon loop and the CLI `dtn-link lora` command.
//!
//! Honest scope: the radio path has no per-segment acknowledgements
//! and no progressive-write accounting, so an interrupted transfer is
//! not stored as a reactive-fragment resume here (the TCP-lite and
//! TCPCLv4 paths keep that behavior); the peer engine dedups on
//! (source EID, creation timestamp), so a repeated full send is safe.
//! Both sides of a contact must agree on security configuration,
//! exactly as on the TCPCL-lite path (a secured node talking to a
//! plaintext node loses the peer's first frame, by protocol design).

use crate::{
    clear_pending_resume, learn_peer_key, log_contact, node_io, outbound_wire, parse_eid,
    secured_receive_fragment_aware, suppress_withheld_originals, ContactCounts, SecurityCtx,
};
use dtn_bpv7::Eid;
use dtn_core::Node;
use dtn_diagnostics::{ContactLog, Direction, Kind};
use dtn_keyring::KeyChange;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

/// Default serial baud rate for a LoRa TNC / radio modem link.
pub const DEFAULT_BAUD: u32 = 115200;

/// Default per-transmission payload budget for LoRa radios (222
/// bytes), re-exported from the transport layer.
pub const DEFAULT_MTU: usize = dtn_transport::lora::DEFAULT_MTU;

/// One LoRa TNC / serial radio-modem link the daemon dials on every
/// sync interval (the cargo feature "lora" adds real serial-port
/// opening; the exchange itself is feature-independent and testable
/// over in-memory links).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoraLink {
    /// OS serial device path (/dev/ttyUSB0, COM3, ...).
    pub device: String,
    /// Serial baud rate.
    pub baud: u32,
    /// Per-transmission payload budget in bytes (KISS frame payload).
    pub mtu: usize,
}

impl LoraLink {
    /// A link on `device` with the default baud rate and radio MTU.
    pub fn new(device: impl Into<String>) -> Self {
        LoraLink {
            device: device.into(),
            baud: DEFAULT_BAUD,
            mtu: DEFAULT_MTU,
        }
    }
}

/// Parse a `lora://<device>[@<baud>][?mtu=<n>]` peer address into a
/// [LoraLink]. The device is an OS serial path (it may contain
/// slashes); the baud and MTU are optional. Returns None for every
/// other address shape, so plain TCP peers are unaffected.
pub fn parse_lora_peer(addr: &str) -> Option<LoraLink> {
    let rest = addr.strip_prefix("lora://")?;
    let (devpart, query) = match rest.split_once('?') {
        Some((d, q)) => (d, Some(q)),
        None => (rest, None),
    };
    // The baud, when present, follows the LAST '@' (device paths do
    // not contain '@', but stay conservative with rsplit).
    let (device, baud) = match devpart.rsplit_once('@') {
        Some((d, b)) => (d, b.parse::<u32>().ok()),
        None => (devpart, None),
    };
    let device = device.trim();
    if device.is_empty() {
        return None;
    }
    let mut link = LoraLink {
        device: device.to_string(),
        baud: baud.unwrap_or(DEFAULT_BAUD),
        mtu: DEFAULT_MTU,
    };
    if let Some(q) = query {
        for kv in q.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k == "mtu" {
                    if let Ok(mtu) = v.trim().parse::<usize>() {
                        if mtu >= dtn_transport::mtu::MIN_MTU {
                            link.mtu = mtu;
                        }
                    }
                }
            }
        }
    }
    Some(link)
}

/// Append one frame to the stream through the codec (KISS + MTU
/// segmentation).
fn write_frame_codec<S: Read + Write>(
    stream: &mut S,
    codec: &mut dyn dtn_transport::FrameCodec,
    payload: &[u8],
) -> Result<(), dtn_tcpcl::FrameError> {
    let mut out = Vec::new();
    codec.encode(payload, &mut out);
    stream.write_all(&out)?;
    stream.flush()?;
    Ok(())
}

/// Read one frame from the stream through the codec. The peer's
/// end-of-batch marker (an empty KISS frame) reports as
/// [dtn_tcpcl::FrameError::Closed], matching the TCP-lite exchange
/// semantics.
fn read_frame_codec<S: Read + Write>(
    stream: &mut S,
    codec: &mut dyn dtn_transport::FrameCodec,
) -> Result<Vec<u8>, dtn_tcpcl::FrameError> {
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(dtn_tcpcl::FrameError::Closed);
        }
        for &b in &buf[..n] {
            let frame = codec
                .push_byte(b)
                .map_err(|e| match e {
                    dtn_transport::TransportError::Io(io) => dtn_tcpcl::FrameError::Io(io),
                    dtn_transport::TransportError::TooLarge(n) => {
                        dtn_tcpcl::FrameError::TooLarge(n)
                    }
                    dtn_transport::TransportError::Closed => dtn_tcpcl::FrameError::Closed,
                    dtn_transport::TransportError::Malformed(m) => {
                        dtn_tcpcl::FrameError::Protocol(m)
                    }
                })?;
            if let Some(frame) = frame {
                if frame.is_empty() {
                    return Err(dtn_tcpcl::FrameError::Closed);
                }
                return Ok(frame);
            }
        }
    }
}

/// Exchange bundles with a peer over a LoRa / serial radio link,
/// reporting how many bundles were sent and newly stored. The
/// protocol is the TCPCL-lite exchange ([crate::exchange_counted])
/// carried over KISS frames with MTU segmentation; security (hello
/// key TOFU learning, signed bundles, enforced mismatch, signed key
/// rotation) behaves identically.
pub fn exchange_lora_counted<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: &mut S,
    mtu: usize,
) -> Result<(Eid, ContactCounts), dtn_tcpcl::FrameError> {
    let mut codec = dtn_transport::mtu::MtuCodec::new(
        Box::new(dtn_transport::KissCodec::new()),
        mtu,
    )
    .map_err(|_| {
        dtn_tcpcl::FrameError::Protocol("lora mtu below the segmentation minimum")
    })?;

    let our_eid = node.lock().unwrap().eid();
    write_frame_codec(stream, &mut *codec, our_eid.as_uri().as_bytes())?;
    if let Some(sec) = sec {
        if sec.sign_outbound {
            let key = node.lock().unwrap().identity.public_key();
            write_frame_codec(stream, &mut *codec, key.as_bytes())?;
            if let Some(kc) = &sec.pending_rotation {
                write_frame_codec(stream, &mut *codec, &kc.encode())?;
            }
        }
    }

    let peer_raw = read_frame_codec(stream, &mut *codec)?;
    let peer = parse_eid(&peer_raw);
    let peer_uri = String::from_utf8_lossy(&peer_raw).trim().to_string();

    // Read the peer's hello key (and optional rotation announcement),
    // exactly as the TCP-lite exchange does. The frame after the key
    // frame is (a) a rotation announcement, (b) a first bundle, or
    // (c) end-of-batch; KeyChange frames start with the DTNKC1 magic,
    // so (a) and (b) are distinguishable.
    let mut rotation_frame: Option<Vec<u8>> = None;
    let mut preloaded: Option<Vec<u8>> = None;
    if let Some(sec) = sec {
        if sec.sign_outbound {
            let key_raw = read_frame_codec(stream, &mut *codec)?;
            if key_raw.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&key_raw);
                if let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&arr) {
                    match read_frame_codec(stream, &mut *codec) {
                        Ok(next) => match KeyChange::decode(&next) {
                            Ok(_) => rotation_frame = Some(next),
                            Err(_) => preloaded = Some(next),
                        },
                        Err(dtn_tcpcl::FrameError::Closed) => {}
                        Err(e) => return Err(e),
                    }
                    if !learn_peer_key(sec, &peer_uri, &key, rotation_frame.as_deref()) {
                        return Err(dtn_tcpcl::FrameError::Protocol(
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
    // Phase 48 fragment-aware epidemic suppression applies to radio
    // contacts too: originals with a pending resume fragment for this
    // peer are withheld, only the tail fragment is offered.
    let (outbound, withheld) = suppress_withheld_originals(&peer_uri, &outbound);
    if withheld > 0 {
        eprintln!(
            "[daemon] {withheld} full bundle(s) withheld for {peer_uri}: resume fragment(s) pending"
        );
    }

    let mut counts = ContactCounts::default();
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
        write_frame_codec(stream, &mut *codec, &wire)?;
        // The frame got through whole (no partial writes on the
        // codec path), so a sent fragment or original clears the
        // pending-resume entry as on the TCP paths.
        clear_pending_resume(&peer_uri, &ob.bundle);
        counts.sent += 1;
    }
    // End of batch: an empty KISS frame the peer reads as link end.
    let mut out = Vec::new();
    codec.end_of_batch(&mut out);
    stream.write_all(&out)?;
    stream.flush()?;

    loop {
        match read_frame_codec(stream, &mut *codec) {
            Ok(bytes) => {
                if secured_receive_fragment_aware(node, sec, &peer_uri, &bytes)
                    .map_err(node_io)?
                    .is_some()
                {
                    counts.received += 1;
                }
            }
            Err(dtn_tcpcl::FrameError::Closed) => break,
            Err(e) => return Err(e),
        }
    }
    Ok((peer, counts))
}

/// Exchange bundles with a peer over a LoRa / serial radio link
/// (uncounted wrapper around [exchange_lora_counted]).
pub fn exchange_lora<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: &mut S,
    mtu: usize,
) -> Result<Eid, dtn_tcpcl::FrameError> {
    exchange_lora_counted(node, sec, stream, mtu).map(|(peer, _)| peer)
}

/// One LoRa / serial contact with the standard contact-log write
/// (peer EID, direction, outcome and counters), shared by the daemon
/// sync loop and the CLI `dtn-link lora` command. The contact log is
/// never allowed to break the contact.
pub fn lora_contact_logged<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: &mut S,
    mtu: usize,
    log: &Option<Arc<Mutex<ContactLog>>>,
) -> Result<(Eid, ContactCounts), dtn_tcpcl::FrameError> {
    match exchange_lora_counted(node, sec, stream, mtu) {
        Ok((peer, counts)) => {
            log_contact(
                log,
                &peer.as_uri(),
                Direction::Outgoing,
                !counts.failed,
                counts,
                Kind::Lora,
            );
            Ok((peer, counts))
        }
        Err(e) => {
            log_contact(
                log,
                "unknown",
                Direction::Outgoing,
                false,
                ContactCounts::default(),
                Kind::Lora,
            );
            Err(e)
        }
    }
}

/// Open the serial device and run one dial-side contact (cargo
/// feature "lora"). Built without the feature, the link is skipped
/// with a fail-closed log entry instead of silently pretending to
/// dial.
pub fn dial(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    link: &LoraLink,
    log: &Option<Arc<Mutex<ContactLog>>>,
) {
    #[cfg(feature = "lora")]
    {
        match dtn_transport::serial::open(&link.device, link.baud) {
            Ok(mut port) => {
                if let Err(e) = lora_contact_logged(node, sec, &mut port, link.mtu, log) {
                    eprintln!("[daemon] lora contact with {} failed: {e}", link.device);
                }
            }
            Err(e) => {
                eprintln!("[daemon] lora device {} unavailable: {e}", link.device);
                log_contact(
                    log,
                    &link.device,
                    Direction::Outgoing,
                    false,
                    ContactCounts::default(),
                    Kind::Lora,
                );
            }
        }
        return;
    }
    #[cfg(not(feature = "lora"))]
    {
        let _ = (node, sec);
        eprintln!(
            "[daemon] lora device {} skipped: this binary was built without the \"lora\" cargo feature",
            link.device
        );
        log_contact(
            log,
            &link.device,
            Direction::Outgoing,
            false,
            ContactCounts::default(),
            Kind::Lora,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtn_bpv7::Bundle;
    use dtn_keyring::Keyring;
    use dtn_routing::Strategy;
    use dtn_transport::duplex;
    use std::path::PathBuf;

    fn mem_node(n: u64) -> Arc<Mutex<Node>> {
        Arc::new(Mutex::new(
            Node::open(n, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ))
    }

    fn sec_ctx() -> SecurityCtx {
        SecurityCtx {
            keyring: Arc::new(Mutex::new(Keyring::open_in_memory().unwrap())),
            sign_outbound: true,
            enforce_tofu: true,
            pending_rotation: None,
        }
    }

    fn big_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn parse_lora_peer_specs() {
        let l = parse_lora_peer("lora:///dev/ttyUSB0").unwrap();
        assert_eq!(l.device, "/dev/ttyUSB0");
        assert_eq!(l.baud, DEFAULT_BAUD);
        assert_eq!(l.mtu, DEFAULT_MTU);

        let l = parse_lora_peer("lora:///dev/ttyUSB0@9600").unwrap();
        assert_eq!(l.device, "/dev/ttyUSB0");
        assert_eq!(l.baud, 9600);
        assert_eq!(l.mtu, DEFAULT_MTU);

        let l = parse_lora_peer("lora:///dev/ttyAMA0@115200?mtu=64").unwrap();
        assert_eq!(l.device, "/dev/ttyAMA0");
        assert_eq!(l.baud, 115200);
        assert_eq!(l.mtu, 64);

        // A below-minimum MTU request keeps the default (fail-closed
        // segmentation would reject the contact otherwise).
        let l = parse_lora_peer("lora://COM3?mtu=2").unwrap();
        assert_eq!(l.device, "COM3");
        assert_eq!(l.mtu, DEFAULT_MTU);

        // Non-lora addresses and empty devices never parse.
        assert!(parse_lora_peer("127.0.0.1:4556").is_none());
        assert!(parse_lora_peer("tcp://host:4556").is_none());
        assert!(parse_lora_peer("lora://").is_none());
        assert!(parse_lora_peer("lora://@9600").is_none());
    }

    #[test]
    fn lora_exchange_rejects_invalid_mtu_before_any_io() {
        let node = mem_node(1);
        let (mut a_side, _b_side) = duplex::pair();
        let err = exchange_lora_counted(&node, None, &mut a_side, 4).unwrap_err();
        assert!(matches!(
            err,
            dtn_tcpcl::FrameError::Protocol("lora mtu below the segmentation minimum")
        ));
    }

    #[test]
    fn lora_exchange_two_way_over_memory_link() {
        let (mut a_side, mut b_side) = duplex::pair();
        let node_a = mem_node(1);
        let node_b = mem_node(2);
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"lora a to b".to_vec(), 3600)
            .unwrap();
        node_b
            .lock()
            .unwrap()
            .send(Eid::ipn(1, 0), b"lora b to a".to_vec(), 3600)
            .unwrap();
        let b_eid = node_b.lock().unwrap().eid().as_uri();
        let a_eid = node_a.lock().unwrap().eid().as_uri();

        let na = node_a.clone();
        let nb = node_b.clone();
        let sa = std::thread::spawn(move || exchange_lora_counted(&na, None, &mut a_side, 64));
        let sb = std::thread::spawn(move || exchange_lora_counted(&nb, None, &mut b_side, 64));
        let (peer_a, counts_a) = sa.join().unwrap().unwrap();
        let (peer_b, counts_b) = sb.join().unwrap().unwrap();

        assert_eq!(peer_a.as_uri(), b_eid, "A greeted B");
        assert_eq!(peer_b.as_uri(), a_eid, "B greeted A");
        assert_eq!(counts_a.sent, 1);
        assert_eq!(counts_a.received, 1);
        assert_eq!(counts_b.sent, 1);
        assert_eq!(counts_b.received, 1);
        assert_eq!(node_a.lock().unwrap().inbox().unwrap().len(), 1);
        assert_eq!(node_b.lock().unwrap().inbox().unwrap().len(), 1);
    }

    #[test]
    fn lora_exchange_carries_multi_mtu_bundles_with_counts() {
        // A 600-byte bundle over a 48-byte radio MTU must cross the
        // daemon's KISS + MTU path intact (segmented, reassembled),
        // and the exchange must report the counters.
        let (mut a_side, mut b_side) = duplex::pair();
        let node_a = mem_node(1);
        let node_b = mem_node(2);
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), big_payload(600), 3600)
            .unwrap();
        let b_eid = node_b.lock().unwrap().eid().as_uri();

        let na = node_a.clone();
        let nb = node_b.clone();
        let sa = std::thread::spawn(move || exchange_lora_counted(&na, None, &mut a_side, 48));
        let sb = std::thread::spawn(move || exchange_lora_counted(&nb, None, &mut b_side, 48));
        let (peer_a, counts_a) = sa.join().unwrap().unwrap();
        let (_peer_b, counts_b) = sb.join().unwrap().unwrap();

        assert_eq!(peer_a.as_uri(), b_eid);
        assert_eq!(counts_a.sent, 1);
        assert_eq!(counts_a.received, 0);
        assert_eq!(counts_b.sent, 0);
        assert_eq!(counts_b.received, 1);
        let inbox = node_b.lock().unwrap().inbox().unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].payload().unwrap().len(), 600);
    }

    #[test]
    fn lora_exchange_secured_tofu_both_sides() {
        // Both nodes sign their bundles and enforce TOFU; the contact
        // completes, keys are learned in both hello directions and
        // both bundles verify and store.
        let (mut a_side, mut b_side) = duplex::pair();
        let node_a = mem_node(1);
        let node_b = mem_node(2);
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"signed a to b".to_vec(), 3600)
            .unwrap();
        node_b
            .lock()
            .unwrap()
            .send(Eid::ipn(1, 0), b"signed b to a".to_vec(), 3600)
            .unwrap();

        let sec_a = sec_ctx();
        let sec_b = sec_ctx();
        let na = node_a.clone();
        let nb = node_b.clone();
        let sa = std::thread::spawn(move || {
            exchange_lora_counted(&na, Some(&sec_a), &mut a_side, 64)
        });
        let sb = std::thread::spawn(move || {
            exchange_lora_counted(&nb, Some(&sec_b), &mut b_side, 64)
        });
        let _ = sa.join().unwrap().unwrap();
        let _ = sb.join().unwrap().unwrap();

        assert_eq!(node_a.lock().unwrap().inbox().unwrap().len(), 1);
        assert_eq!(node_b.lock().unwrap().inbox().unwrap().len(), 1);
    }

    #[test]
    fn lora_contact_logged_records_outcome() {
        let (mut a_side, mut b_side) = duplex::pair();
        let node_a = mem_node(1);
        let node_b = mem_node(2);
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"logged over lora".to_vec(), 3600)
            .unwrap();
        let log = Some(Arc::new(Mutex::new(
            ContactLog::open_in_memory().unwrap(),
        )));

        let na = node_a.clone();
        let nb = node_b.clone();
        let sa = std::thread::spawn(move || {
            lora_contact_logged(&na, None, &mut a_side, 64, &None)
        });
        let sb = std::thread::spawn(move || {
            lora_contact_logged(&nb, None, &mut b_side, 64, &log)
        });
        let _ = sa.join().unwrap().unwrap();
        let _ = sb.join().unwrap().unwrap();

        let peers = log.as_ref().unwrap().lock().unwrap().summary().unwrap();
        assert_eq!(peers.len(), 1, "the outgoing contact was recorded");
        assert_eq!(peers[0].contacts, 1);
        assert_eq!(peers[0].successful, 1);
        assert_eq!(peers[0].total_received, 1);
        assert_eq!(peers[0].total_sent, 0);
        // Phase 57: the contact is tagged with the LoRa link family.
        let totals = log.as_ref().unwrap().lock().unwrap().kind_totals().unwrap();
        let lora_row = totals.iter().find(|(k, _, _)| *k == Kind::Lora).unwrap();
        assert_eq!((lora_row.1, lora_row.2), (1, 1));
        let peer_row = totals.iter().find(|(k, _, _)| *k == Kind::Peer).unwrap();
        assert_eq!((peer_row.1, peer_row.2), (0, 0));
    }
}
