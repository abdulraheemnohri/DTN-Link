//! LoRa radio / serial radio-modem transport glue.
//!
//! A LoRa link is a slow, half-duplex, small-frame byte stream: the
//! radio accepts only a few hundred bytes per transmission. The
//! generic contact exchange ([crate::exchange_framed]) runs over it
//! unchanged when every KISS data frame stays inside the radio's
//! payload limit — which is exactly what [crate::mtu::MtuCodec]
//! provides on top of [crate::KissCodec].
//!
//! * exchange_mtu / exchange — one full contact over any byte stream
//!   carrying KISS frames, every bundle segmented to the radio's MTU
//!   and reassembled by the peer.
//! * retry — shared with the Bluetooth adapter: radios drift in and
//!   out of range, so connection-level failures are retried while
//!   protocol-level errors are reported immediately. A retried
//!   contact cannot duplicate bundles: the node engine dedups on
//!   (source EID, creation timestamp).
//! * (cargo feature "serial") contact / contact_with_retry — real
//!   serial ports via the serialport crate: a LoRa TNC or radio
//!   modem on /dev/ttyUSB0 or any OS serial device.

use crate::mtu::MtuCodec;
use crate::{exchange_framed, TransportError};
use dtn_bpv7::Eid;
use dtn_core::Node;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

/// Default per-transmission payload budget for LoRa radios: 222
/// bytes, the largest payload most LoRa TNCs accept per frame.
pub const DEFAULT_MTU: usize = crate::mtu::DEFAULT_MTU;

/// Retry helper for intermittent radio links (shared with the
/// Bluetooth adapter): connection-level failures are retried up to
/// 'attempts' times with 'delay' between attempts; protocol-level
/// errors are returned immediately.
pub use crate::bluetooth::retry;

/// Run one full contact exchange over any byte stream that carries
/// KISS frames (a LoRa TNC, a serial radio modem, a pty in tests).
/// Every bundle larger than 'mtu' payload bytes is segmented into
/// MTU-sized KISS frames and reassembled by the peer (see
/// [crate::mtu]).
pub fn exchange_mtu<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    stream: &mut S,
    mtu: usize,
) -> Result<Eid, TransportError> {
    let inner = Box::new(crate::KissCodec::new());
    let mut codec = MtuCodec::new(inner, mtu)?;
    exchange_framed(node, stream, &mut codec)
}

/// Same contact over the default LoRa MTU ([DEFAULT_MTU]).
pub fn exchange<S: Read + Write>(
    node: &Arc<Mutex<Node>>,
    stream: &mut S,
) -> Result<Eid, TransportError> {
    exchange_mtu(node, stream, DEFAULT_MTU)
}

/// One KISS + MTU-aware contact over a real serial port (cargo
/// feature "serial"): a LoRa TNC or radio modem on 'path' at 'baud'.
#[cfg(feature = "serial")]
pub fn contact(node: &Arc<Mutex<Node>>, path: &str, baud: u32) -> Result<Eid, TransportError> {
    let mut port = crate::serial::open(path, baud)?;
    exchange(node, &mut port)
}

/// Serial contact with retry — radios are intermittent by nature; a
/// missed contact now is a delivered bundle later.
#[cfg(feature = "serial")]
pub fn contact_with_retry(
    node: &Arc<Mutex<Node>>,
    path: &str,
    baud: u32,
    attempts: u32,
    delay: std::time::Duration,
) -> Result<Eid, TransportError> {
    retry(attempts, delay, || contact(node, path, baud))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::duplex;
    use dtn_core::Strategy;
    use std::path::PathBuf;

    fn mem_node(n: u64) -> Arc<Mutex<Node>> {
        Arc::new(Mutex::new(
            Node::open(n, &PathBuf::from(":memory:"), Strategy::Epidemic).unwrap(),
        ))
    }

    fn big_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn two_way_delivery_with_multi_mtu_bundles_over_memory_link() {
        // A 500-byte bundle over a 32-byte radio MTU: both sides
        // segment and reassemble through the real contact exchange.
        let (mut a_side, mut b_side) = duplex::pair();
        let node_a = mem_node(1);
        let node_b = mem_node(2);
        let big = big_payload(500);
        node_a
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), big.clone(), 3600)
            .unwrap();
        node_b
            .lock()
            .unwrap()
            .send(Eid::ipn(1, 0), big.clone(), 3600)
            .unwrap();

        let na = node_a.clone();
        let nb = node_b.clone();
        let sa = std::thread::spawn(move || exchange_mtu(&na, &mut a_side, 32));
        let sb = std::thread::spawn(move || exchange_mtu(&nb, &mut b_side, 32));
        sa.join().unwrap().unwrap();
        sb.join().unwrap().unwrap();

        let in_a = node_a.lock().unwrap().inbox().unwrap();
        let in_b = node_b.lock().unwrap().inbox().unwrap();
        assert_eq!(in_a.len(), 1);
        assert_eq!(in_b.len(), 1);
        // Both received bundles decode to a 500-byte payload.
        assert_eq!(in_a[0].payload().unwrap().len(), 500);
        assert_eq!(in_b[0].payload().unwrap().len(), 500);
        // _big marks the payloads that crossed the segmented link.
        let _ = big;
    }

    #[test]
    fn default_mtu_exchange_two_way_over_real_tcp() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let node = mem_node(2);
            node.lock()
                .unwrap()
                .send(Eid::ipn(1, 0), big_payload(700), 3600)
                .unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            exchange(&node, &mut stream).unwrap();
            tx.send(node.lock().unwrap().inbox().unwrap().len()).unwrap();
        });

        let client_node = mem_node(1);
        client_node
            .lock()
            .unwrap()
            .send(Eid::ipn(2, 0), big_payload(700), 3600)
            .unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        exchange(&client_node, &mut stream).unwrap();

        let delivered = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        assert_eq!(delivered, 1);
        assert_eq!(client_node.lock().unwrap().inbox().unwrap().len(), 1);
        server.join().unwrap();
    }
}
