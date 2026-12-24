//! Phase 55: Bluetooth / Wi-Fi Direct contacts in the daemon and CLI.
//!
//! Bluetooth SPP and Wi-Fi Direct links are not abstract transports:
//! an OS-paired Bluetooth SPP device is a plain Read + Write byte
//! stream (/dev/rfcomm0, a Windows SPP COM port), and a Wi-Fi Direct
//! group is an ordinary IP network whose group owner listens on TCP.
//! The daemon already has contact scheduling, security (hello-key
//! TOFU + signed bundles) and contact logging for TCP peers; this
//! module puts both radio link families on exactly the same path:
//!
//! * [exchange_bt_counted] runs the TCPCL-lite contact protocol
//!   (EID greeting, optional Ed25519 hello key + signed rotation
//!   announcement, TOFU learning, epidemic suppression, counted send
//!   and receive loops, fragment-aware receive) over length-prefixed
//!   frames ([dtn_transport::LengthPrefixCodec]) on any Bluetooth
//!   SPP / RFCOMM byte stream.
//! * [parse_radio_peer] recognizes `bt://<device>[@<baud>]` and
//!   `wfd://<host>[:<port>]` peer addresses, so the existing daemon
//!   `--peers` list (and its sync scheduling) dials both link
//!   families without new configuration plumbing.
//! * [wifi_direct_contact] connects the group owner's TCP port and
//!   runs the plain daemon TCP exchange ([crate::exchange_counted]),
//!   so the Wi-Fi Direct path is wire-identical to the TCP path.
//! * [bluetooth_contact] opens the serial device (cargo feature
//!   "bt") and runs one contact with the standard contact-log write.
//! * [dial] is the sync-loop entry point for both address forms;
//!   the CLI `dtn-link bt` / `dtn-link wfd` commands share the
//!   same contact helpers.
//!
//! Honest scope: the Bluetooth path has no progressive-write
//! accounting, so an interrupted transfer is not stored as a
//! reactive-fragment resume here (the TCP-lite and TCPCLv4 paths
//! keep that behavior); the peer engine dedups on (source EID,
//! creation timestamp), so a repeated full send is safe. Both sides
//! of a contact must agree on security configuration, exactly as on
//! the TCPCL-lite path. Group formation (WPS pairing, group-owner
//! election) belongs to the OS; the group owner side is the normal
//! `dtn-link daemon --listen` on the p2p address of the owner.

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

/// Conventional baud rate for an OS-provided Bluetooth SPP serial
/// port. The SPP link is virtual, so the value only paces the OS
/// serial driver.
pub const DEFAULT_BT_BAUD: u32 = 115200;

/// Default TCP port of a Wi-Fi Direct group-owner DTN listener (the
/// RFC 9174 well-known DTN port), re-exported from the transport
/// layer.
pub const DEFAULT_WFD_PORT: u16 = dtn_transport::wifi_direct::DEFAULT_PORT;

/// One OS-paired Bluetooth SPP / RFCOMM serial link the daemon dials
/// on every sync interval (the cargo feature "bt" adds real
/// serial-port opening; the exchange itself is feature-independent
/// and testable over in-memory links).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BluetoothLink {
    /// OS serial device path (/dev/rfcomm0, COM4, ...).
    pub device: String,
    /// Serial baud rate.
    pub baud: u32,
}

/// One Wi-Fi Direct group owner: the address of the owner on the p2p
/// interface plus the DTN port it listens on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiDirectPeer {
    /// Group-owner host (IP or hostname on the p2p interface).
    pub host: String,
    /// DTN port on the group owner (default [DEFAULT_WFD_PORT]).
    pub port: u16,
}

impl WifiDirectPeer {
    /// Resolve the peer to the first socket address the OS reports.
    pub fn socket_addr(&self) -> Result<std::net::SocketAddr, String> {
        use std::net::ToSocketAddrs;
        (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {}:{}: {e}", self.host, self.port))?
            .next()
            .ok_or_else(|| format!("{}:{} resolved to no address", self.host, self.port))
    }
}

/// A non-TCP peer address the daemon dials: a Bluetooth SPP serial
/// device or a Wi-Fi Direct group owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadioPeer {
    Bluetooth(BluetoothLink),
    WifiDirect(WifiDirectPeer),
}

/// Parse a `bt://<device>[@<baud>]` or `wfd://<host>[:<port>]` peer
/// address into a [RadioPeer]. Returns None for every other address
/// shape, so plain TCP peers are unaffected.
pub fn parse_radio_peer(addr: &str) -> Option<RadioPeer> {
    if let Some(rest) = addr.strip_prefix("bt://") {
        let (device, baud) = match rest.rsplit_once('@') {
            Some((d, b)) => (d, b.parse::<u32>().ok()),
            None => (rest, None),
        };
        let device = device.trim();
        if device.is_empty() {
            return None;
        }
        return Some(RadioPeer::Bluetooth(BluetoothLink {
            device: device.to_string(),
            baud: baud.unwrap_or(DEFAULT_BT_BAUD),
        }));
    }
    if let Some(rest) = addr.strip_prefix("wfd://") {
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()),
            None => (rest, None),
        };
        let host = host.trim();
        if host.is_empty() {
            return None;
        }
        return Some(RadioPeer::WifiDirect(WifiDirectPeer {
            host: host.to_string(),
            port: port.unwrap_or(DEFAULT_WFD_PORT),
        }));
    }
    None
}

/// Append one length-prefixed frame to the stream through the codec.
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

/// Read one length-prefixed frame from the stream through the codec.
/// The peer's end-of-batch marker (an empty frame) reports as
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

/// Exchange bundles with a peer over a Bluetooth SPP / RFCOMM byte
/// stream, reporting how many bundles were sent and newly stored.
/// The protocol is the TCPCL-lite exchange ([crate::exchange_counted])
/// carried over length-prefixed frames; security (hello key TOFU
/// learning, signed bundles, enforced mismatch, signed key rotation,
/// fragment-aware receive) behaves identically.
pub fn exchange_bt_counted<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: &mut S,
) -> Result<(Eid, ContactCounts), dtn_tcpcl::FrameError> {
    let mut codec = dtn_transport::LengthPrefixCodec::new();

    let our_eid = node.lock().unwrap().eid();
    write_frame_codec(stream, &mut codec, our_eid.as_uri().as_bytes())?;
    if let Some(sec) = sec {
        if sec.sign_outbound {
            let key = node.lock().unwrap().identity.public_key();
            write_frame_codec(stream, &mut codec, key.as_bytes())?;
            if let Some(kc) = &sec.pending_rotation {
                write_frame_codec(stream, &mut codec, &kc.encode())?;
            }
        }
    }

    let peer_raw = read_frame_codec(stream, &mut codec)?;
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
            let key_raw = read_frame_codec(stream, &mut codec)?;
            if key_raw.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&key_raw);
                if let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&arr) {
                    match read_frame_codec(stream, &mut codec) {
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
        write_frame_codec(stream, &mut codec, &wire)?;
        // The frame got through whole (no partial writes on the
        // codec path), so a sent fragment or original clears the
        // pending-resume entry as on the TCP paths.
        clear_pending_resume(&peer_uri, &ob.bundle);
        counts.sent += 1;
    }
    // End of batch: an empty length-prefixed frame the peer reads as
    // link end.
    let mut out = Vec::new();
    codec.end_of_batch(&mut out);
    stream.write_all(&out)?;
    stream.flush()?;

    loop {
        match read_frame_codec(stream, &mut codec) {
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

/// Exchange bundles over a Bluetooth SPP / RFCOMM byte stream
/// (uncounted wrapper around [exchange_bt_counted]).
pub fn exchange_bt<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: &mut S,
) -> Result<Eid, dtn_tcpcl::FrameError> {
    exchange_bt_counted(node, sec, stream).map(|(peer, _)| peer)
}

/// One Bluetooth contact over an already-open byte stream with the
/// standard contact-log write (peer EID, direction, outcome and
/// counters), shared by the daemon sync loop and the CLI. The
/// contact log is never allowed to break the contact.
pub fn bluetooth_contact_logged<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    stream: &mut S,
    log: &Option<Arc<Mutex<ContactLog>>>,
) -> Result<(Eid, ContactCounts), dtn_tcpcl::FrameError> {
    match exchange_bt_counted(node, sec, stream) {
        Ok((peer, counts)) => {
            log_contact(
                log,
                &peer.as_uri(),
                Direction::Outgoing,
                !counts.failed,
                counts,
                Kind::Bluetooth,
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
                Kind::Bluetooth,
            );
            Err(e)
        }
    }
}

/// One Bluetooth SPP / RFCOMM contact: open the OS-paired serial
/// device (cargo feature "bt") and run the contact with the standard
/// contact-log write. Built without the feature, the link is
/// reported as failed (fail-closed) instead of silently pretending
/// to dial.
pub fn bluetooth_contact(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    link: &BluetoothLink,
    log: &Option<Arc<Mutex<ContactLog>>>,
) -> Result<(Eid, ContactCounts), String> {
    #[cfg(feature = "bt")]
    {
        let mut port = match dtn_transport::serial::open(&link.device, link.baud) {
            Ok(p) => p,
            Err(e) => {
                log_contact(
                    log,
                    &link.device,
                    Direction::Outgoing,
                    false,
                    ContactCounts::default(),
                    Kind::Bluetooth,
                );
                return Err(format!("bluetooth device {} unavailable: {e}", link.device));
            }
        };
        bluetooth_contact_logged(node, sec, &mut port, log)
            .map_err(|e| format!("bluetooth contact with {} failed: {e}", link.device))
    }
    #[cfg(not(feature = "bt"))]
    {
        let _ = (node, sec);
        log_contact(
            log,
            &link.device,
            Direction::Outgoing,
            false,
            ContactCounts::default(),
            Kind::Bluetooth,
        );
        Err(format!(
            "bluetooth device {} skipped: this binary was built without the \"bt\" cargo feature",
            link.device
        ))
    }
}

/// One Wi-Fi Direct group-owner contact: connect the owner TCP port
/// and run the plain daemon TCP exchange ([crate::exchange_counted]),
/// so the path is wire-identical to a TCP peer contact, with the
/// standard contact-log write. Group formation belongs to the OS.
pub fn wifi_direct_contact(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    peer: &WifiDirectPeer,
    log: &Option<Arc<Mutex<ContactLog>>>,
) -> Result<(Eid, ContactCounts), String> {
    let addr = peer.socket_addr()?;
    let mut stream = std::net::TcpStream::connect(addr).map_err(|e| {
        log_contact(
            log,
            &format!("{}:{}", peer.host, peer.port),
            Direction::Outgoing,
            false,
            ContactCounts::default(),
            Kind::WifiDirect,
        );
        format!("wfd group owner {}:{} unavailable: {e}", peer.host, peer.port)
    })?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    match crate::exchange_counted(node, sec, &mut stream) {
        Ok((eid, counts)) => {
            log_contact(
                log,
                &eid.as_uri(),
                Direction::Outgoing,
                !counts.failed,
                counts,
                Kind::WifiDirect,
            );
            Ok((eid, counts))
        }
        Err(e) => {
            log_contact(
                log,
                "unknown",
                Direction::Outgoing,
                false,
                ContactCounts::default(),
                Kind::WifiDirect,
            );
            Err(format!("wfd contact with {addr} failed: {e}"))
        }
    }
}

/// Dial one parsed radio peer (Bluetooth or Wi-Fi Direct) with the
/// standard contact-log write; the daemon sync loop calls this on
/// every interval for `bt://` and `wfd://` peer addresses.
pub fn dial(
    node: &Arc<Mutex<Node>>,
    sec: Option<&SecurityCtx>,
    peer: &RadioPeer,
    log: &Option<Arc<Mutex<ContactLog>>>,
) {
    match peer {
        RadioPeer::Bluetooth(link) => match bluetooth_contact(node, sec, link, log) {
            Ok((eid, counts)) => eprintln!(
                "[daemon] bt contact with {} ({} baud): peer {}, sent {}, received {}",
                link.device,
                link.baud,
                eid.as_uri(),
                counts.sent,
                counts.received
            ),
            Err(e) => eprintln!("[daemon] bt contact failed: {e}"),
        },
        RadioPeer::WifiDirect(p) => match wifi_direct_contact(node, sec, p, log) {
            Ok((eid, counts)) => eprintln!(
                "[daemon] wfd contact with {}:{}: peer {}, sent {}, received {}",
                p.host,
                p.port,
                eid.as_uri(),
                counts.sent,
                counts.received
            ),
            Err(e) => eprintln!("[daemon] wfd contact failed: {e}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn parse_radio_peer_specs() {
        let p = parse_radio_peer("bt:///dev/rfcomm0").unwrap();
        match p {
            RadioPeer::Bluetooth(l) => {
                assert_eq!(l.device, "/dev/rfcomm0");
                assert_eq!(l.baud, DEFAULT_BT_BAUD);
            }
            other => panic!("unexpected peer: {other:?}"),
        }

        let p = parse_radio_peer("bt://COM4@9600").unwrap();
        match p {
            RadioPeer::Bluetooth(l) => {
                assert_eq!(l.device, "COM4");
                assert_eq!(l.baud, 9600);
            }
            other => panic!("unexpected peer: {other:?}"),
        }

        let p = parse_radio_peer("wfd://192.168.49.1").unwrap();
        match p {
            RadioPeer::WifiDirect(w) => {
                assert_eq!(w.host, "192.168.49.1");
                assert_eq!(w.port, DEFAULT_WFD_PORT);
            }
            other => panic!("unexpected peer: {other:?}"),
        }

        let p = parse_radio_peer("wfd://192.168.49.1:4557").unwrap();
        match p {
            RadioPeer::WifiDirect(w) => {
                assert_eq!(w.port, 4557);
            }
            other => panic!("unexpected peer: {other:?}"),
        }

        // Non-radio addresses and empty specs never parse.
        assert!(parse_radio_peer("127.0.0.1:4556").is_none());
        assert!(parse_radio_peer("lora:///dev/ttyUSB0").is_none());
        assert!(parse_radio_peer("tcp://host:4556").is_none());
        assert!(parse_radio_peer("bt://").is_none());
        assert!(parse_radio_peer("wfd://").is_none());
    }

    #[test]
    fn bt_exchange_two_way_over_memory_link() {
        let (mut a_side, mut b_side) = duplex::pair();
        let node_a = mem_node(1);
        let node_b = mem_node(2);
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"bt a to b".to_vec(), 3600)
            .unwrap();
        node_b
            .lock()
            .unwrap()
            .send(Eid::ipn(1, 0), b"bt b to a".to_vec(), 3600)
            .unwrap();
        let b_eid = node_b.lock().unwrap().eid().as_uri();
        let a_eid = node_a.lock().unwrap().eid().as_uri();

        let na = node_a.clone();
        let nb = node_b.clone();
        let sa = std::thread::spawn(move || exchange_bt_counted(&na, None, &mut a_side));
        let sb = std::thread::spawn(move || exchange_bt_counted(&nb, None, &mut b_side));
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
    fn bt_exchange_secured_tofu_both_sides() {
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
        let sa =
            std::thread::spawn(move || exchange_bt_counted(&na, Some(&sec_a), &mut a_side));
        let sb =
            std::thread::spawn(move || exchange_bt_counted(&nb, Some(&sec_b), &mut b_side));
        let _ = sa.join().unwrap().unwrap();
        let _ = sb.join().unwrap().unwrap();

        assert_eq!(node_a.lock().unwrap().inbox().unwrap().len(), 1);
        assert_eq!(node_b.lock().unwrap().inbox().unwrap().len(), 1);
    }

    #[test]
    fn bt_contact_logged_records_outcome() {
        let (mut a_side, mut b_side) = duplex::pair();
        let node_a = mem_node(1);
        let node_b = mem_node(2);
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"logged over bt".to_vec(), 3600)
            .unwrap();
        let log = Some(Arc::new(Mutex::new(
            ContactLog::open_in_memory().unwrap(),
        )));

        let na = node_a.clone();
        let nb = node_b.clone();
        let la = log.clone();
        let sa = std::thread::spawn(move || {
            bluetooth_contact_logged(&na, None, &mut a_side, &la)
        });
        let sb = std::thread::spawn(move || {
            bluetooth_contact_logged(&nb, None, &mut b_side, &None)
        });
        let _ = sa.join().unwrap().unwrap();
        let _ = sb.join().unwrap().unwrap();

        let peers = log.as_ref().unwrap().lock().unwrap().summary().unwrap();
        assert_eq!(peers.len(), 1, "the outgoing contact was recorded");
        assert_eq!(peers[0].contacts, 1);
        assert_eq!(peers[0].successful, 1);
        assert_eq!(peers[0].total_received, 1);
        assert_eq!(peers[0].total_sent, 0);
        // Phase 56: the record carries the Bluetooth link kind.
        let recs = log
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .contacts_since(0)
            .unwrap();
        assert_eq!(recs[0].kind, Kind::Bluetooth);
    }

    #[test]
    fn wfd_contact_over_real_loopback_tcp() {
        // A Wi-Fi Direct group is an ordinary IP network: the
        // group-owner side is the plain daemon TCP exchange and the
        // member side dials wfd:// and gets the same contact.
        let node_a = mem_node(1);
        let node_b = mem_node(2);
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), b"wfd a to b".to_vec(), 3600)
            .unwrap();
        node_b
            .lock()
            .unwrap()
            .send(Eid::ipn(1, 0), b"wfd b to a".to_vec(), 3600)
            .unwrap();
        let log = Some(Arc::new(Mutex::new(
            ContactLog::open_in_memory().unwrap(),
        )));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let nb = node_b.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            crate::exchange_counted(&nb, None, &mut stream).map(|(e, _)| e)
        });

        let peer = WifiDirectPeer {
            host: "127.0.0.1".to_string(),
            port,
        };
        let (eid, counts) = wifi_direct_contact(&node_a, None, &peer, &log).unwrap();
        assert_eq!(eid.as_uri(), node_b.lock().unwrap().eid().as_uri());
        assert_eq!(counts.sent, 1);
        assert_eq!(counts.received, 1);
        let served = server.join().unwrap().unwrap();
        assert_eq!(served.as_uri(), node_a.lock().unwrap().eid().as_uri());
        assert_eq!(node_a.lock().unwrap().inbox().unwrap().len(), 1);
        assert_eq!(node_b.lock().unwrap().inbox().unwrap().len(), 1);

        let peers = log.as_ref().unwrap().lock().unwrap().summary().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].successful, 1);
        assert_eq!(peers[0].total_sent, 1);
        // Phase 56: the record carries the Wi-Fi Direct link kind.
        let recs = log
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .contacts_since(0)
            .unwrap();
        assert_eq!(recs[0].kind, Kind::WifiDirect);
    }

    #[test]
    fn wfd_contact_failure_is_logged_fail_closed() {
        // Grab a free port nobody listens on: the dial fails, the
        // failure is recorded in the contact log and nothing is
        // stored.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let node = mem_node(1);
        let log = Some(Arc::new(Mutex::new(
            ContactLog::open_in_memory().unwrap(),
        )));
        let peer = WifiDirectPeer {
            host: "127.0.0.1".to_string(),
            port,
        };
        let err = wifi_direct_contact(&node, None, &peer, &log).unwrap_err();
        assert!(err.contains("unavailable"), "unexpected error: {err}");

        let peers = log.as_ref().unwrap().lock().unwrap().summary().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].successful, 0);
        assert_eq!(node.lock().unwrap().inbox().unwrap().len(), 0);
        // The failed dial is still tagged as a Wi-Fi Direct contact.
        let recs = log
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .contacts_since(0)
            .unwrap();
        assert_eq!(recs[0].kind, Kind::WifiDirect);
    }

    #[test]
    fn bt_dial_without_feature_fails_closed_and_logs() {
        // Without the "bt" cargo feature the Bluetooth dial must not
        // pretend to open a device: it reports failure and logs a
        // failed contact.
        let node = mem_node(1);
        let link = BluetoothLink {
            device: "/dev/rfcomm0".to_string(),
            baud: DEFAULT_BT_BAUD,
        };
        let log = Some(Arc::new(Mutex::new(
            ContactLog::open_in_memory().unwrap(),
        )));
        let err = bluetooth_contact(&node, None, &link, &log).unwrap_err();
        assert!(
            err.contains("skipped") || err.contains("unavailable") || err.contains("failed"),
            "unexpected error: {err}"
        );
        let peers = log.as_ref().unwrap().lock().unwrap().summary().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].successful, 0);
        // The failed dial is still tagged as a Bluetooth contact.
        let recs = log
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .contacts_since(0)
            .unwrap();
        assert_eq!(recs[0].kind, Kind::Bluetooth);
    }
}
