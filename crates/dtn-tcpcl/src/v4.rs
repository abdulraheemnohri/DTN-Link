//! RFC 9174 — TCP Convergence-Layer Protocol version 4 (Phase 7).
//!
//! Wire-level implementation of the TCPCLv4 session protocol:
//!
//! * Contact header validation: magic "dtn!" + version 4, with
//!   SESS_REFUSE sent back on version mismatch.
//! * SESS_INIT / SESS_ACK handshake exchanging contact flags, the
//!   negotiated keepalive interval (minimum of the peers' offers) and
//!   session EIDs.
//! * KEEPALIVE upkeep messages.
//! * MSG_REJECT for unknown message types.
//! * Acknowledged bundle transfer: XFER_INIT announces transfer id and
//!   total length, one or more XFER_SEGMENT messages carry the data
//!   (first segment START, last segment END), XFER_ACK confirms
//!   reception, XFER_REFUSE rejects a transfer.
//! * SESS_TERM session termination with reason codes.
//!
//! Segmentation (Phase 28): `send_bundle` keeps RFC 9174 section 3.6's
//! "minimum overhead" single-segment policy; `send_bundle_chunked`
//! applies the section 3.6 "Predictable Message Sizing" policy,
//! splitting a transfer into segments no larger than a fixed size.
//! Each XFER_SEGMENT encodes its data length as an SDNV before the
//! data octets, so the receiver reassembles segments without assuming
//! the remainder of the announced length (the length field of
//! section 5.2.2). Extension items (Phase 40): session extension
//! blocks (SEBs) per RFC 9174 section 4.8 (carried in the contact
//! header, before SESS_INIT) and 5.2.5 (appended to XFER_SEGMENT),
//! with critical-item refusal. Honest scope: TLS (section 4.4) is
//! not offered (CAN_TLS is never set).

use super::sdnv;
use std::io::{ErrorKind, Read, Write};

/// Contact header magic: ASCII "dtn!".
pub const MAGIC: [u8; 4] = [0x64, 0x74, 0x6e, 0x21];
/// TCPCL protocol version implemented here.
pub const VERSION: u8 = 0x04;

/// TCPCLv4 message types (RFC 9174 message type registry).
pub const MSG_SESS_INIT: u8 = 0x01;
pub const MSG_SESS_ACK: u8 = 0x02;
pub const MSG_SESS_REFUSE: u8 = 0x03;
pub const MSG_KEEPALIVE: u8 = 0x04;
pub const MSG_MSG_REJECT: u8 = 0x05;
pub const MSG_XFER_INIT: u8 = 0x06;
pub const MSG_XFER_REFUSE: u8 = 0x07;
pub const MSG_XFER_ACK: u8 = 0x08;
pub const MSG_XFER_SEGMENT: u8 = 0x09;
pub const MSG_SESS_TERM: u8 = 0x0a;

/// Message header flag: first segment of a transfer.
pub const FLAG_SEG_START: u8 = 0x01;
/// Message header flag: final segment of a transfer.
pub const FLAG_SEG_END: u8 = 0x02;

/// Cap on a single XFER_SEGMENT data length accepted from the wire
/// (backed by the framing layer's 16 MiB frame limit).
pub const MAX_SEGMENT: u64 = 16 * 1024 * 1024;

/// Contact flag: entity can upgrade to TLS.
pub const CF_CAN_TLS: u64 = 0x01;
/// Contact flag: entity can refuse bundles.
pub const CF_BUNDLE_REFUSAL: u64 = 0x02;
/// Contact flag: entity acknowledges segments (XFER_ACK).
pub const CF_SEGMENT_ACK: u64 = 0x04;

/// SESS_REFUSE reason: unspecified.
pub const REFUSE_UNKNOWN: u8 = 0x00;
/// SESS_REFUSE reason: unsupported contact version.
pub const REFUSE_VERSION: u8 = 0x01;
/// SESS_REFUSE reason: unacceptable session EID.
pub const REFUSE_EID: u8 = 0x02;

/// MSG_REJECT reason: unknown message type.
pub const REJECT_UNKNOWN_TYPE: u8 = 0x00;
/// MSG_REJECT reason: malformed message.
pub const REJECT_MALFORMED: u8 = 0x01;

/// SESS_TERM reason: unspecified.
pub const TERM_UNKNOWN: u8 = 0x00;
/// SESS_TERM reason: idle timeout.
pub const TERM_IDLE_TIMEOUT: u8 = 0x01;
/// SESS_TERM reason: local policy / other.
pub const TERM_OTHER: u8 = 0x02;

/// XFER_REFUSE reason: unspecified.
pub const XFER_REFUSE_UNKNOWN: u8 = 0x00;
/// XFER_REFUSE reason: the transfer was already completed.
pub const XFER_REFUSE_COMPLETED: u8 = 0x01;
/// XFER_REFUSE reason: no primary application is registered to
/// receive the bundle.
pub const XFER_REFUSE_NO_RECEIVER: u8 = 0x02;
/// XFER_REFUSE reason: remote resources are exhausted.
pub const XFER_REFUSE_RESOURCE_EXHAUSTED: u8 = 0x03;

/// Extension item flag: the receiving entity must understand the
/// extension item to process the message or transfer it is attached
/// to (RFC 9174 sections 4.8 and 5.2.5).
pub const SEB_FLAG_CRITICAL: u8 = 0x01;
/// Extension item flag: the last extension item of the chain.
pub const SEB_FLAG_END_OF_EXTENSIONS: u8 = 0x02;

/// Errors produced by the TCPCLv4 session layer.
#[derive(Debug)]
pub enum SessionError {
    Io(std::io::Error),
    /// The peer closed the connection.
    Closed,
    /// The contact header magic was not "dtn!".
    BadMagic([u8; 4]),
    /// The peer speaks a different TCPCL version.
    UnsupportedVersion(u8),
    /// The peer refused the session (reason code inside).
    Refused(u8),
    /// The peer sent an unknown message type.
    UnknownMessageType(u8),
    /// A protocol violation was detected.
    Protocol(&'static str),
    /// A progressive transfer ended before every byte was acknowledged
    /// (reactive fragmentation, RFC 9174 section 5.2.2): the peer had
    /// acknowledged `acked` of `total` bytes when the link failed.
    PartialTransfer {
        transfer_id: u64,
        acked: u64,
        total: u64,
    },
    /// The peer sent a critical extension item (RFC 9174 sections 4.8
    /// and 5.2.5) this implementation cannot process.
    UnsupportedExtension(u64),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Io(e) => write!(f, "io error: {e}"),
            SessionError::Closed => write!(f, "session closed"),
            SessionError::BadMagic(m) => write!(f, "bad contact magic: {m:02x?}"),
            SessionError::UnsupportedVersion(v) => write!(f, "unsupported TCPCL version: {v}"),
            SessionError::Refused(r) => write!(f, "session refused (reason {r})"),
            SessionError::UnknownMessageType(t) => write!(f, "unknown message type: {t:#04x}"),
            SessionError::Protocol(msg) => write!(f, "protocol violation: {msg}"),
            SessionError::PartialTransfer {
                transfer_id,
                acked,
                total,
            } => write!(
                f,
                "transfer {transfer_id} partially acknowledged: {acked}/{total} bytes"
            ),
            SessionError::UnsupportedExtension(t) => {
                write!(f, "unsupported critical extension item (type {t})")
            }
        }
    }
}

impl std::error::Error for SessionError {}

fn map_io(e: std::io::Error) -> SessionError {
    if e.kind() == ErrorKind::UnexpectedEof {
        SessionError::Closed
    } else {
        SessionError::Io(e)
    }
}

/// One TCPCLv4 extension item (RFC 9174 sections 4.8 and 5.2.5): an
/// extension type with optional data octets and the critical flag.
/// Session extension items extend the session and are carried in the
/// contact header (after the version octet, before SESS_INIT);
/// transfer extension items extend a single transfer and are appended
/// to XFER_SEGMENT messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionItem {
    /// The extension type (the IANA "TCPCL Session Extension Types" /
    /// "TCPCL Transfer Extension Types" registries).
    pub ext_type: u64,
    /// True when the receiving entity must understand the extension.
    pub critical: bool,
    /// Extension data octets (possibly empty).
    pub data: Vec<u8>,
}

impl ExtensionItem {
    pub fn new(ext_type: u64, critical: bool, data: &[u8]) -> Self {
        ExtensionItem {
            ext_type,
            critical,
            data: data.to_vec(),
        }
    }
}

/// Encode one extension item in the full SEB form: flags octet, SDNV
/// extension type, SDNV data length, data octets. `end_of_extensions`
/// sets the END-OF-EXTENSIONS flag, which the last item of a chain
/// carries.
pub fn encode_extension_item(item: &ExtensionItem, end_of_extensions: bool, out: &mut Vec<u8>) {
    let mut flags = 0u8;
    if item.critical {
        flags |= SEB_FLAG_CRITICAL;
    }
    if end_of_extensions {
        flags |= SEB_FLAG_END_OF_EXTENSIONS;
    }
    out.push(flags);
    sdnv::encode_into(item.ext_type, out);
    sdnv::encode_into(item.data.len() as u64, out);
    out.extend_from_slice(&item.data);
}

/// Encode a chain of extension items, setting END-OF-EXTENSIONS on the
/// last item. An empty chain encodes nothing.
pub fn encode_extension_chain(items: &[ExtensionItem], out: &mut Vec<u8>) {
    for (i, item) in items.iter().enumerate() {
        encode_extension_item(item, i + 1 == items.len(), out);
    }
}

/// Decode one extension item from the front of `buf`; returns the item
/// and the number of octets consumed.
pub fn decode_extension_item(buf: &[u8]) -> Result<(ExtensionItem, usize), SessionError> {
    if buf.is_empty() {
        return Err(SessionError::Protocol("empty extension item"));
    }
    let flags = buf[0];
    if flags & !(SEB_FLAG_CRITICAL | SEB_FLAG_END_OF_EXTENSIONS) != 0 {
        return Err(SessionError::Protocol("unknown extension item flags"));
    }
    let (ext_type, rest) = split_sdnv(&buf[1..])?;
    let (dlen, rest) = split_sdnv(rest)?;
    let dlen = dlen as usize;
    let head = buf.len() - rest.len();
    if rest.len() < dlen {
        return Err(SessionError::Protocol("short extension item data"));
    }
    Ok((
        ExtensionItem {
            ext_type,
            critical: flags & SEB_FLAG_CRITICAL != 0,
            data: rest[..dlen].to_vec(),
        },
        head + dlen,
    ))
}

/// Decode a whole chain of extension items from `buf`.
pub fn decode_extension_chain(buf: &[u8]) -> Result<Vec<ExtensionItem>, SessionError> {
    let mut items = Vec::new();
    let mut rest = buf;
    while !rest.is_empty() {
        let (item, used) = decode_extension_item(rest)?;
        items.push(item);
        rest = &rest[used..];
    }
    Ok(items)
}

/// One decoded TCPCLv4 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Contact flags, offered keepalive interval, session EID.
    SessInit {
        flags: u64,
        keepalive: u16,
        eid: Vec<u8>,
    },
    /// Mirrors SESS_INIT with the acknowledging entity's parameters.
    SessAck {
        flags: u64,
        keepalive: u16,
        eid: Vec<u8>,
    },
    SessRefuse {
        reason: u8,
    },
    /// No payload; session upkeep ping.
    Keepalive,
    MsgReject {
        reason: u8,
    },
    XferInit {
        transfer_id: u64,
        length: u64,
    },
    XferRefuse {
        transfer_id: u64,
        reason: u8,
    },
    XferAck {
        transfer_id: u64,
        ack_flags: u8,
        received: u64,
    },
    XferSegment {
        transfer_id: u64,
        flags: u8,
        data: Vec<u8>,
    },
    SessTerm {
        flags: u8,
        reason: u8,
    },
}

impl Message {
    pub fn message_type(&self) -> u8 {
        match self {
            Message::SessInit { .. } => MSG_SESS_INIT,
            Message::SessAck { .. } => MSG_SESS_ACK,
            Message::SessRefuse { .. } => MSG_SESS_REFUSE,
            Message::Keepalive => MSG_KEEPALIVE,
            Message::MsgReject { .. } => MSG_MSG_REJECT,
            Message::XferInit { .. } => MSG_XFER_INIT,
            Message::XferRefuse { .. } => MSG_XFER_REFUSE,
            Message::XferAck { .. } => MSG_XFER_ACK,
            Message::XferSegment { .. } => MSG_XFER_SEGMENT,
            Message::SessTerm { .. } => MSG_SESS_TERM,
        }
    }

    /// The flag nibble of the message header octet.
    pub fn header_flags(&self) -> u8 {
        match self {
            Message::XferSegment { flags, .. } => flags & (FLAG_SEG_START | FLAG_SEG_END),
            Message::XferAck { ack_flags, .. } => ack_flags & (FLAG_SEG_START | FLAG_SEG_END),
            Message::SessTerm { flags, .. } => flags & 0x01,
            _ => 0,
        }
    }

    /// Encode the complete message, header octet included.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((self.message_type() << 4) | (self.header_flags() & 0x0f));
        match self {
            Message::SessInit {
                flags,
                keepalive,
                eid,
            }
            | Message::SessAck {
                flags,
                keepalive,
                eid,
            } => {
                out.extend_from_slice(&flags.to_be_bytes());
                out.extend_from_slice(&keepalive.to_be_bytes());
                sdnv::encode_into(eid.len() as u64, &mut out);
                out.extend_from_slice(eid);
            }
            Message::SessRefuse { reason } | Message::MsgReject { reason } => out.push(*reason),
            Message::Keepalive => {}
            Message::XferInit {
                transfer_id,
                length,
            } => {
                sdnv::encode_into(*transfer_id, &mut out);
                sdnv::encode_into(*length, &mut out);
            }
            Message::XferRefuse {
                transfer_id,
                reason,
            } => {
                sdnv::encode_into(*transfer_id, &mut out);
                out.push(*reason);
            }
            Message::XferAck {
                transfer_id,
                received,
                ..
            } => {
                sdnv::encode_into(*transfer_id, &mut out);
                sdnv::encode_into(*received, &mut out);
            }
            Message::XferSegment {
                transfer_id, data, ..
            } => {
                sdnv::encode_into(*transfer_id, &mut out);
                sdnv::encode_into(data.len() as u64, &mut out);
                out.extend_from_slice(data);
            }
            Message::SessTerm { reason, .. } => out.push(*reason),
        }
        out
    }

    /// Decode exactly one message from a complete buffer.
    pub fn decode(buf: &[u8]) -> Result<Message, SessionError> {
        if buf.is_empty() {
            return Err(SessionError::Protocol("empty message"));
        }
        Self::decode_body(buf[0], &buf[1..])
    }

    fn decode_body(header: u8, body: &[u8]) -> Result<Message, SessionError> {
        let mtype = header >> 4;
        let flags = header & 0x0f;
        Ok(match mtype {
            MSG_SESS_INIT | MSG_SESS_ACK => {
                if body.len() < 10 {
                    return Err(SessionError::Protocol("short session message"));
                }
                let contact_flags =
                    u64::from_be_bytes(body[0..8].try_into().expect("fixed 8 octets"));
                let keepalive = u16::from_be_bytes(body[8..10].try_into().expect("fixed 2 octets"));
                let (elen, rest) = split_sdnv(&body[10..])?;
                let eid_len = elen as usize;
                if rest.len() < eid_len {
                    return Err(SessionError::Protocol("short session EID"));
                }
                let eid = rest[..eid_len].to_vec();
                if mtype == MSG_SESS_INIT {
                    Message::SessInit {
                        flags: contact_flags,
                        keepalive,
                        eid,
                    }
                } else {
                    Message::SessAck {
                        flags: contact_flags,
                        keepalive,
                        eid,
                    }
                }
            }
            MSG_SESS_REFUSE => Message::SessRefuse { reason: body[0] },
            MSG_KEEPALIVE => Message::Keepalive,
            MSG_MSG_REJECT => Message::MsgReject { reason: body[0] },
            MSG_XFER_INIT => {
                let (transfer_id, rest) = split_sdnv(body)?;
                let (length, _) = split_sdnv(rest)?;
                Message::XferInit {
                    transfer_id,
                    length,
                }
            }
            MSG_XFER_REFUSE => {
                let (transfer_id, rest) = split_sdnv(body)?;
                match rest.first() {
                    Some(&r) => Message::XferRefuse {
                        transfer_id,
                        reason: r,
                    },
                    None => return Err(SessionError::Protocol("short XFER_REFUSE")),
                }
            }
            MSG_XFER_ACK => {
                let (transfer_id, rest) = split_sdnv(body)?;
                let (received, _) = split_sdnv(rest)?;
                Message::XferAck {
                    transfer_id,
                    ack_flags: flags,
                    received,
                }
            }
            MSG_XFER_SEGMENT => {
                let (transfer_id, rest) = split_sdnv(body)?;
                let (dlen, rest) = split_sdnv(rest)?;
                if rest.len() as u64 != dlen {
                    return Err(SessionError::Protocol("segment length mismatch"));
                }
                Message::XferSegment {
                    transfer_id,
                    flags,
                    data: rest.to_vec(),
                }
            }
            MSG_SESS_TERM => match body.first() {
                Some(&r) => Message::SessTerm { flags, reason: r },
                None => return Err(SessionError::Protocol("short SESS_TERM")),
            },
            other => return Err(SessionError::UnknownMessageType(other)),
        })
    }
}

fn split_sdnv(buf: &[u8]) -> Result<(u64, &[u8]), SessionError> {
    let (v, n) = sdnv::decode(buf).map_err(|_| SessionError::Protocol("malformed SDNV"))?;
    Ok((v, &buf[n..]))
}

/// Session-level events surfaced by `Session::pump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A complete incoming transfer (bundle bytes).
    Bundle(Vec<u8>),
    /// The peer acknowledged our transfer.
    Acked { transfer_id: u64, received: u64 },
    /// The peer refused our transfer.
    Refused { transfer_id: u64, reason: u8 },
    /// A KEEPALIVE arrived.
    Keepalive,
    /// The peer terminated the session.
    Terminated { flags: u8, reason: u8 },
    /// The peer rejected one of our messages.
    Rejected { reason: u8 },
}

/// A TCPCLv4 session driving any `Read + Write` transport.
///
/// In-progress incoming transfer state: (transfer id, announced total
/// length, accumulated bytes). Segments are reassembled in arrival
/// order: the first must carry START, the transfer completes on the
/// segment carrying END, and no segment may overshoot the announced
/// length.
pub struct Session<S: Read + Write> {
    stream: S,
    pub local_eid: Vec<u8>,
    pub peer_eid: Vec<u8>,
    pub local_contact_flags: u64,
    pub peer_contact_flags: u64,
    /// Keepalive interval in seconds, negotiated as the minimum of the
    /// peers' offers.
    pub negotiated_keepalive: u16,
    next_transfer_id: u64,
    incoming: Option<(u64, u64, Vec<u8>)>,
    /// Extension items offered in our contact header (session
    /// extensions, RFC 9174 section 4.8).
    session_extensions: Vec<ExtensionItem>,
    /// Extension items received from the peer's contact header.
    pub peer_session_extensions: Vec<ExtensionItem>,
    /// Transfer extension items received with the most recent
    /// XFER_SEGMENT (RFC 9174 section 5.2.5). For a completed transfer
    /// these are the items attached to its final segment.
    pub last_transfer_extensions: Vec<ExtensionItem>,
    /// One decoded-ahead octet: the first octet after an extension
    /// chain, which begins the next message and must not be consumed
    /// by the chain parser.
    lookahead: Option<u8>,
    /// Inbound bundles that arrived while a progressive transfer was
    /// in flight: buffered here instead of dropped, so the caller can
    /// store them once the transfer settles.
    deferred_inbound: Vec<Vec<u8>>,
    /// True once the peer sent SESS_TERM. A graceful termination
    /// announced while a progressive transfer is in flight does not
    /// fail the transfer: the peer's receive loop may still be
    /// accepting and acking segments (Phase 46).
    pub peer_terminated: bool,
}

impl<S: Read + Write> Session<S> {
    pub fn new(stream: S, local_eid: &str, keepalive_secs: u16) -> Self {
        Session {
            stream,
            local_eid: local_eid.as_bytes().to_vec(),
            peer_eid: Vec::new(),
            local_contact_flags: CF_SEGMENT_ACK,
            peer_contact_flags: 0,
            negotiated_keepalive: keepalive_secs,
            next_transfer_id: 1,
            incoming: None,
            session_extensions: Vec::new(),
            peer_session_extensions: Vec::new(),
            last_transfer_extensions: Vec::new(),
            lookahead: None,
            deferred_inbound: Vec::new(),
            peer_terminated: false,
        }
    }

    /// Offer session extension items in our contact header (RFC 9174
    /// section 4.8). A peer that cannot process a critical item
    /// refuses the session.
    pub fn with_session_extensions(mut self, items: Vec<ExtensionItem>) -> Self {
        self.session_extensions = items;
        self
    }

    pub fn send_keepalive(&mut self) -> Result<(), SessionError> {
        self.write_msg(&Message::Keepalive)
    }

    pub fn send_reject(&mut self, reason: u8) -> Result<(), SessionError> {
        self.write_msg(&Message::MsgReject { reason })
    }

    pub fn send_sess_term(&mut self, flags: u8, reason: u8) -> Result<(), SessionError> {
        self.write_msg(&Message::SessTerm { flags, reason })
    }

    /// Send one bundle as a transfer; returns the transfer id used.
    ///
    /// Single-segment policy: XFER_INIT announces the length, then one
    /// XFER_SEGMENT carries all bytes with START and END both set.
    pub fn send_bundle(&mut self, data: &[u8]) -> Result<u64, SessionError> {
        self.send_bundle_chunked(data, usize::MAX)
    }

    /// Send one bundle as a transfer split into segments of at most
    /// `segment_size` bytes (RFC 9174 section 3.6 "Predictable Message
    /// Sizing"): the first segment carries START, the last carries END,
    /// a middle segment carries neither, and the receiver answers with
    /// one XFER_ACK covering the full transfer. A zero segment size is
    /// refused; an empty payload is sent as one START|END segment
    /// without data octets.
    pub fn send_bundle_chunked(
        &mut self,
        data: &[u8],
        segment_size: usize,
    ) -> Result<u64, SessionError> {
        self.send_bundle_with_extensions(data, segment_size, &[])
    }

    /// Send one bundle as a transfer split into segments of at most
    /// `segment_size` bytes, appending the given transfer extension
    /// items (RFC 9174 section 5.2.5) to the final (END) segment: the
    /// extension chain travels with the segment that completes the
    /// bundle, so the receiver associates the items with the received
    /// bundle. An empty chain encodes nothing and the wire format is
    /// then identical to `send_bundle_chunked`.
    pub fn send_bundle_with_extensions(
        &mut self,
        data: &[u8],
        segment_size: usize,
        extensions: &[ExtensionItem],
    ) -> Result<u64, SessionError> {
        if segment_size == 0 {
            return Err(SessionError::Protocol("segment size must be non-zero"));
        }
        let transfer_id = self.next_transfer_id;
        self.next_transfer_id += 1;
        self.write_msg(&Message::XferInit {
            transfer_id,
            length: data.len() as u64,
        })?;
        let mut send_segment = |flags: u8, chunk: &[u8]| -> Result<(), SessionError> {
            let mut seg = Message::XferSegment {
                transfer_id,
                flags,
                data: chunk.to_vec(),
            }
            .encode();
            if flags & FLAG_SEG_END != 0 {
                encode_extension_chain(extensions, &mut seg);
            }
            self.write_all_raw(&seg)
        };
        if data.is_empty() {
            send_segment(FLAG_SEG_START | FLAG_SEG_END, &[])?;
            return Ok(transfer_id);
        }
        let mut offset = 0usize;
        loop {
            let end = offset.saturating_add(segment_size).min(data.len());
            let mut flags = 0u8;
            if offset == 0 {
                flags |= FLAG_SEG_START;
            }
            if end == data.len() {
                flags |= FLAG_SEG_END;
            }
            send_segment(flags, &data[offset..end])?;
            offset = end;
            if offset >= data.len() {
                break;
            }
        }
        Ok(transfer_id)
    }

    /// Result of a progressive (per-segment-acked) transfer: how much
    /// of the announced length the peer had acknowledged when the
    /// transfer completed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TransferProgress {
        pub transfer_id: u64,
        pub total: u64,
        pub acked: u64,
    }

    impl TransferProgress {
        /// True when every announced byte was acknowledged.
        pub fn complete(&self) -> bool {
            self.acked >= self.total
        }

        /// The not-yet-acknowledged tail of `data`, ready to be
        /// re-queued as a fresh transfer (reactive fragmentation, RFC
        /// 9174 section 5.2.2).
        pub fn unacked_tail<'a>(&self, data: &'a [u8]) -> &'a [u8] {
            let off = (self.acked as usize).min(data.len());
            &data[off..]
        }
    }

    /// Send one bundle split into segments of at most `segment_size`
    /// bytes, waiting for the peer's XFER_ACK after each segment (RFC
    /// 9174 section 5.2.2): at any interruption point the sender knows
    /// exactly how many bytes reached the receiver, which is what makes
    /// reactive fragmentation possible.
    ///
    /// Requires the peer to acknowledge segments (the segment-ack
    /// contact flag): for a peer that only acks the transfer-completing
    /// segment this simply degrades to one ack per transfer. The plain
    /// single-call sender remains `send_bundle_chunked`.
    ///
    /// Returns the transfer progress. A peer refusal raises
    /// `SessionError::Refused`; a mid-transfer link failure raises
    /// `SessionError::PartialTransfer` carrying the acknowledged
    /// prefix, so the caller can retransmit the unacked tail over a
    /// fresh session with `send_bundle_resumed`.
    pub fn send_bundle_progressive(
        &mut self,
        data: &[u8],
        segment_size: usize,
    ) -> Result<TransferProgress, SessionError> {
        if segment_size == 0 {
            return Err(SessionError::Protocol("segment size must be non-zero"));
        }
        let total = data.len() as u64;
        let transfer_id = self.next_transfer_id;
        self.next_transfer_id += 1;
        self.write_msg(&Message::XferInit {
            transfer_id,
            length: total,
        })?;
        let mut acked: u64 = 0;
        let mut offset = 0usize;
        loop {
            let last = data.is_empty() || offset.saturating_add(segment_size) >= data.len();
            let mut flags = 0u8;
            if offset == 0 {
                flags |= FLAG_SEG_START;
            }
            if last {
                flags |= FLAG_SEG_END;
            }
            let chunk: &[u8] = if data.is_empty() {
                &[]
            } else {
                let end = offset.saturating_add(segment_size).min(data.len());
                &data[offset..end]
            };
            self.write_msg(&Message::XferSegment {
                transfer_id,
                flags,
                data: chunk.to_vec(),
            })?;
            acked = self.wait_segment_ack(transfer_id, acked, total)?;
            if data.is_empty() || offset >= data.len() {
                break;
            }
            offset = offset.saturating_add(segment_size).min(data.len());
        }
        Ok(TransferProgress {
            transfer_id,
            total,
            acked,
        })
    }

    /// Pump events until the given transfer's acknowledgment arrives,
    /// skipping unrelated events (keepalives, inbound bundles, acks of
    /// other transfers). A refusal raises `SessionError::Refused`; a
    /// link failure raises `SessionError::PartialTransfer` unless the
    /// transfer was already fully acknowledged.
    fn wait_segment_ack(
        &mut self,
        transfer_id: u64,
        acked: u64,
        total: u64,
    ) -> Result<u64, SessionError> {
        loop {
            let event = match self.pump() {
                Ok(event) => event,
                Err(SessionError::Closed) | Err(SessionError::Io(_)) => {
                    if acked >= total {
                        return Ok(acked);
                    }
                    return Err(SessionError::PartialTransfer {
                        transfer_id,
                        acked,
                        total,
                    });
                }
                Err(e) => return Err(e),
            };
            match event {
                Some(Event::Bundle(buf)) => {
                    // Inbound bundles interleaved with the progressive
                    // transfer are buffered, not dropped, so the
                    // caller can store them after the transfer
                    // settles.
                    self.deferred_inbound.push(buf);
                }
                Some(Event::Acked {
                    transfer_id: id,
                    received,
                }) if id == transfer_id => return Ok(received.max(acked)),
                Some(Event::Refused {
                    transfer_id: id,
                    reason,
                }) if id == transfer_id => return Err(SessionError::Refused(reason)),
                Some(Event::Terminated { .. }) => {
                    self.peer_terminated = true;
                    if acked >= total {
                        return Ok(acked);
                    }
                    // Phase 46: a graceful SESS_TERM announced while a
                    // progressive transfer is in flight does not fail
                    // the transfer — the peer's receive loop may still
                    // be accepting and acking segments. The transfer
                    // only fails when the link actually closes.
                }
                _ => {}
            }
        }
    }

    /// Resume an interrupted transfer after a partial acknowledgment
    /// (reactive fragmentation, RFC 9174 section 5.2.2): the unacked
    /// tail (see `TransferProgress::unacked_tail`) is retransmitted as
    /// a fresh transfer over a new session, with its own XFER_INIT and
    /// transfer id, START on its first segment and END on its last, so
    /// only the lost remainder crosses the re-established link while
    /// the receiver reassembles it like any other bundle.
    pub fn send_bundle_resumed(
        &mut self,
        tail: &[u8],
        segment_size: usize,
    ) -> Result<TransferProgress, SessionError> {
        self.send_bundle_progressive(tail, segment_size)
    }

    /// Inbound bundles that arrived while a progressive transfer was
    /// in flight (buffered instead of dropped, see
    /// `deferred_inbound`); the caller stores them after the
    /// transfer settles.
    pub fn take_deferred_inbound(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.deferred_inbound)
    }

    /// The in-progress incoming transfer's state (transfer id,
    /// announced length, bytes received so far), if any — used to
    /// retain a partial transfer across a failed session for
    /// reactive-fragmentation reassembly (RFC 9174 section 5.2.2).
    pub fn take_incoming_partial(&mut self) -> Option<(u64, u64, Vec<u8>)> {
        self.incoming
            .take()
            .filter(|(_, _, buf)| !buf.is_empty())
    }

    /// Perform the session establishment handshake. The active side
    /// (which opened the TCP connection) sends its contact header first.
    pub fn handshake(&mut self, active: bool) -> Result<(), SessionError> {
        if active {
            self.send_contact()?;
        }
        self.read_contact()?;
        if !active {
            self.send_contact()?;
        }
        self.write_msg(&Message::SessAck {
            flags: self.local_contact_flags,
            keepalive: self.negotiated_keepalive,
            eid: self.local_eid.clone(),
        })?;
        match self.read_message()? {
            Message::SessAck {
                flags, keepalive, ..
            } => {
                self.peer_contact_flags = flags;
                let _ = keepalive; // already negotiated from SESS_INIT
                Ok(())
            }
            Message::SessRefuse { reason } => Err(SessionError::Refused(reason)),
            _ => Err(SessionError::Protocol("expected SESS_ACK")),
        }
    }

    /// Contact header + SESS_INIT, per RFC 9174 section 4.2.
    fn send_contact(&mut self) -> Result<(), SessionError> {
        let init = Message::SessInit {
            flags: self.local_contact_flags,
            keepalive: self.negotiated_keepalive,
            eid: self.local_eid.clone(),
        };
        let mut out = Vec::with_capacity(16 + self.local_eid.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        encode_extension_chain(&self.session_extensions, &mut out);
        out.extend_from_slice(&init.encode());
        self.stream.write_all(&out).map_err(SessionError::Io)?;
        self.stream.flush().map_err(SessionError::Io)
    }

    /// Refuse a session after receiving a bad contact header.
    pub fn send_refusal(&mut self, reason: u8) -> Result<(), SessionError> {
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&Message::SessRefuse { reason }.encode());
        self.stream.write_all(&out).map_err(SessionError::Io)?;
        self.stream.flush().map_err(SessionError::Io)
    }

    /// Read and validate the peer's contact header and first message.
    fn read_contact(&mut self) -> Result<(), SessionError> {
        let head = self.read_exact_n(5)?;
        if head[0..4] != MAGIC[..] {
            return Err(SessionError::BadMagic([head[0], head[1], head[2], head[3]]));
        }
        if head[4] != VERSION {
            let _ = self.send_refusal(REFUSE_VERSION);
            return Err(SessionError::UnsupportedVersion(head[4]));
        }
        // Session extension items (RFC 9174 section 4.8) may follow
        // the contact header, before the first message. The chain is
        // sent in the same flush as the SESS_INIT that follows it, so
        // this parse never waits on a future message.
        self.peer_session_extensions = self.read_extension_chain()?;
        // A critical session extension this entity cannot process
        // fails the session (RFC 9174 section 4.8).
        let critical_type = self
            .peer_session_extensions
            .iter()
            .find(|e| e.critical)
            .map(|e| e.ext_type);
        if let Some(ext_type) = critical_type {
            let _ = self.send_refusal(REFUSE_UNKNOWN);
            return Err(SessionError::UnsupportedExtension(ext_type));
        }
        let header = self.read_u8()?;
        let mtype = header >> 4;
        if mtype == MSG_SESS_REFUSE {
            let reason = self.read_u8()?;
            return Err(SessionError::Refused(reason));
        }
        if mtype != MSG_SESS_INIT {
            return Err(SessionError::Protocol(
                "expected SESS_INIT as first message",
            ));
        }
        match self.read_message_body(header)? {
            Message::SessInit {
                flags,
                keepalive,
                eid,
            } => {
                self.peer_contact_flags = flags;
                self.peer_eid = eid;
                self.negotiated_keepalive = self.negotiated_keepalive.min(keepalive);
                Ok(())
            }
            _ => Err(SessionError::Protocol("expected SESS_INIT body")),
        }
    }

    /// Read one message from the stream.
    pub fn read_message(&mut self) -> Result<Message, SessionError> {
        let header = self.read_u8()?;
        self.read_message_body(header)
    }

    fn read_message_body(&mut self, header: u8) -> Result<Message, SessionError> {
        let mtype = header >> 4;
        let flags = header & 0x0f;
        Ok(match mtype {
            MSG_SESS_INIT | MSG_SESS_ACK => {
                let fixed = self.read_exact_n(10)?;
                let contact_flags =
                    u64::from_be_bytes(fixed[0..8].try_into().expect("fixed 8 octets"));
                let keepalive =
                    u16::from_be_bytes(fixed[8..10].try_into().expect("fixed 2 octets"));
                let elen = self.read_sdnv()? as usize;
                let eid = self.read_exact_n(elen)?;
                if mtype == MSG_SESS_INIT {
                    Message::SessInit {
                        flags: contact_flags,
                        keepalive,
                        eid,
                    }
                } else {
                    Message::SessAck {
                        flags: contact_flags,
                        keepalive,
                        eid,
                    }
                }
            }
            MSG_SESS_REFUSE => Message::SessRefuse {
                reason: self.read_u8()?,
            },
            MSG_KEEPALIVE => Message::Keepalive,
            MSG_MSG_REJECT => Message::MsgReject {
                reason: self.read_u8()?,
            },
            MSG_XFER_INIT => {
                let transfer_id = self.read_sdnv()?;
                let length = self.read_sdnv()?;
                Message::XferInit {
                    transfer_id,
                    length,
                }
            }
            MSG_XFER_REFUSE => {
                let transfer_id = self.read_sdnv()?;
                Message::XferRefuse {
                    transfer_id,
                    reason: self.read_u8()?,
                }
            }
            MSG_XFER_ACK => {
                let transfer_id = self.read_sdnv()?;
                let received = self.read_sdnv()?;
                Message::XferAck {
                    transfer_id,
                    ack_flags: flags,
                    received,
                }
            }
            MSG_XFER_SEGMENT => {
                let transfer_id = self.read_sdnv()?;
                let dlen = self.read_sdnv()?;
                if dlen > MAX_SEGMENT {
                    return Err(SessionError::Protocol(
                        "segment data length exceeds the limit",
                    ));
                }
                let data = self.read_exact_n(dlen as usize)?;
                self.last_transfer_extensions = self.read_extension_chain()?;
                Message::XferSegment {
                    transfer_id,
                    flags,
                    data,
                }
            }
            MSG_SESS_TERM => {
                let reason = self.read_u8()?;
                Message::SessTerm { flags, reason }
            }
            other => return Err(SessionError::UnknownMessageType(other)),
        })
    }

    /// Read one message and apply session behavior:
    ///
    /// * XFER_INIT registers the incoming transfer.
    /// * XFER_SEGMENT accumulates data (single-segment policy) and, once
    ///   the announced length is reached, emits `Event::Bundle` and
    ///   sends an XFER_ACK back to the peer; with the segment-ack
    ///   contact flag negotiated, every accepted segment is also
    ///   acknowledged immediately (RFC 9174 section 5.2.2) so a sender
    ///   can reactively fragment on a partially-acked transfer.
    ///
    /// Returns `None` for messages with no external effect.
    pub fn pump(&mut self) -> Result<Option<Event>, SessionError> {
        let header = self.read_u8()?;
        let msg = self.read_message_body(header)?;
        Ok(match msg {
            Message::XferInit {
                transfer_id,
                length,
            } => {
                self.incoming = Some((transfer_id, length, Vec::new()));
                None
            }
            Message::XferSegment {
                transfer_id,
                flags,
                data,
            } => {
                // RFC 9174 section 5.2.5: a critical transfer
                // extension this entity cannot process must cause the
                // transfer to be refused.
                let critical_type = self
                    .last_transfer_extensions
                    .iter()
                    .find(|e| e.critical)
                    .map(|e| e.ext_type);
                if let Some(ext_type) = critical_type {
                    self.incoming = None;
                    self.write_msg(&Message::XferRefuse {
                        transfer_id,
                        reason: XFER_REFUSE_UNKNOWN,
                    })?;
                    return Err(SessionError::UnsupportedExtension(ext_type));
                }
                let (id, length, have) = match self.incoming.as_ref() {
                    Some((id, length, buf)) => (*id, *length, buf.len()),
                    None => {
                        return Err(SessionError::Protocol(
                            "XFER_SEGMENT without a matching XFER_INIT",
                        ))
                    }
                };
                if id != transfer_id {
                    return Err(SessionError::Protocol("XFER_SEGMENT for unknown transfer"));
                }
                let mut received = have as u64;
                if flags & FLAG_SEG_START != 0 {
                    if have > 0 {
                        return Err(SessionError::Protocol(
                            "START flag set on a non-initial segment",
                        ));
                    }
                } else if have == 0 {
                    return Err(SessionError::Protocol("first segment lacks the START flag"));
                }
                received += data.len() as u64;
                if received > length {
                    return Err(SessionError::Protocol(
                        "segment data exceeds the announced transfer length",
                    ));
                }
                if let Some((_, _, buf)) = self.incoming.as_mut() {
                    buf.extend_from_slice(&data);
                }
                if flags & FLAG_SEG_END != 0 {
                    if received < length {
                        return Err(SessionError::Protocol(
                            "final segment ends the transfer before the announced length",
                        ));
                    }
                    let (_, _, buf) = self.incoming.take().expect("incoming transfer");
                    // Acknowledge the full transfer (RFC 9174 section 5.2.3).
                    self.write_msg(&Message::XferAck {
                        transfer_id: id,
                        ack_flags: FLAG_SEG_START | FLAG_SEG_END,
                        received: length,
                    })?;
                    Some(Event::Bundle(buf))
                } else if received == length {
                    return Err(SessionError::Protocol(
                        "transfer data complete but no END segment arrived",
                    ));
                } else {
                    // Per-segment acknowledgment (RFC 9174 section
                    // 5.2.2): when the sender negotiated the segment-ack
                    // contact flag, every accepted segment is
                    // acknowledged immediately with the cumulative
                    // received count and the segment's own flags.
                    if self.peer_contact_flags & CF_SEGMENT_ACK != 0 {
                        self.write_msg(&Message::XferAck {
                            transfer_id: id,
                            ack_flags: flags & (FLAG_SEG_START | FLAG_SEG_END),
                            received,
                        })?;
                    }
                    None
                }
            }
            Message::XferAck {
                transfer_id,
                received,
                ..
            } => Some(Event::Acked {
                transfer_id,
                received,
            }),
            Message::XferRefuse {
                transfer_id,
                reason,
            } => Some(Event::Refused {
                transfer_id,
                reason,
            }),
            Message::Keepalive => Some(Event::Keepalive),
            Message::SessTerm { flags, reason } => Some(Event::Terminated { flags, reason }),
            Message::MsgReject { reason } => Some(Event::Rejected { reason }),
            Message::SessRefuse { reason } => return Err(SessionError::Refused(reason)),
            Message::SessInit { .. } | Message::SessAck { .. } => {
                return Err(SessionError::Protocol("unexpected SESS_INIT/SESS_ACK"))
            }
        })
    }

    fn write_msg(&mut self, msg: &Message) -> Result<(), SessionError> {
        self.write_all_raw(&msg.encode())
    }

    fn write_all_raw(&mut self, bytes: &[u8]) -> Result<(), SessionError> {
        self.stream.write_all(bytes).map_err(SessionError::Io)?;
        self.stream.flush().map_err(SessionError::Io)
    }

    fn read_u8(&mut self) -> Result<u8, SessionError> {
        if let Some(b) = self.lookahead.take() {
            return Ok(b);
        }
        let mut b = [0u8; 1];
        match self.stream.read(&mut b) {
            Ok(0) => Err(SessionError::Closed),
            Ok(_) => Ok(b[0]),
            Err(e) => Err(map_io(e)),
        }
    }

    fn read_exact_n(&mut self, n: usize) -> Result<Vec<u8>, SessionError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut buf = Vec::with_capacity(n);
        if let Some(b) = self.lookahead.take() {
            buf.push(b);
        }
        if buf.len() < n {
            let mut rest = vec![0u8; n - buf.len()];
            match self.stream.read_exact(&mut rest) {
                Ok(()) => {}
                Err(e) => return Err(map_io(e)),
            }
            buf.extend_from_slice(&rest);
        }
        Ok(buf)
    }

    /// Read a chain of extension items (RFC 9174 sections 4.8 and
    /// 5.2.5). The first octet of an extension item is its flags
    /// octet (0x00-0x03); no valid TCPCL message starts with such an
    /// octet (message type 0 is unassigned), so a larger octet ends
    /// the chain and is pushed back as the one-octet lookahead for the
    /// next message read.
    fn read_extension_chain(&mut self) -> Result<Vec<ExtensionItem>, SessionError> {
        let mut items = Vec::new();
        loop {
            let flags = self.read_u8()?;
            if flags > SEB_FLAG_END_OF_EXTENSIONS {
                // Not an extension flags octet: the chain is over and
                // this octet starts the next message.
                self.lookahead = Some(flags);
                break;
            }
            if flags & !(SEB_FLAG_CRITICAL | SEB_FLAG_END_OF_EXTENSIONS) != 0 {
                return Err(SessionError::Protocol("unknown extension item flags"));
            }
            let ext_type = self.read_sdnv()?;
            let dlen = self.read_sdnv()? as usize;
            let data = self.read_exact_n(dlen)?;
            let end = flags & SEB_FLAG_END_OF_EXTENSIONS != 0;
            items.push(ExtensionItem {
                ext_type,
                critical: flags & SEB_FLAG_CRITICAL != 0,
                data,
            });
            if end {
                break;
            }
        }
        Ok(items)
    }

    /// Read one SDNV octet by octet.
    fn read_sdnv(&mut self) -> Result<u64, SessionError> {
        let mut value: u128 = 0;
        let mut count = 0u8;
        loop {
            let b = self.read_u8()?;
            count += 1;
            if count > 10 {
                return Err(SessionError::Protocol("SDNV too long"));
            }
            value = (value << 7) | u128::from(b & 0x7f);
            if b & 0x80 == 0 {
                if value > u64::MAX as u128 {
                    return Err(SessionError::Protocol("SDNV overflows u64"));
                }
                return Ok(value as u64);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// A connected loopback socket pair.
    fn channel() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn message_roundtrips() {
        let msgs = vec![
            Message::SessInit {
                flags: CF_SEGMENT_ACK,
                keepalive: 30,
                eid: b"dtn://node-a".to_vec(),
            },
            Message::SessAck {
                flags: CF_BUNDLE_REFUSAL,
                keepalive: 15,
                eid: b"ipn:2.0".to_vec(),
            },
            Message::SessRefuse {
                reason: REFUSE_VERSION,
            },
            Message::Keepalive,
            Message::MsgReject {
                reason: REJECT_UNKNOWN_TYPE,
            },
            Message::XferInit {
                transfer_id: 7,
                length: 0x1234,
            },
            Message::XferRefuse {
                transfer_id: 7,
                reason: 0x03,
            },
            Message::XferAck {
                transfer_id: 7,
                ack_flags: FLAG_SEG_START | FLAG_SEG_END,
                received: 0x1234,
            },
            Message::XferSegment {
                transfer_id: 7,
                flags: FLAG_SEG_START | FLAG_SEG_END,
                data: b"payload bytes".to_vec(),
            },
            Message::SessTerm {
                flags: 0,
                reason: TERM_OTHER,
            },
        ];
        for m in &msgs {
            assert_eq!(&Message::decode(&m.encode()).unwrap(), m);
        }
    }

    #[test]
    fn unknown_message_type_is_rejected() {
        assert!(matches!(
            Message::decode(&[0xf0]),
            Err(SessionError::UnknownMessageType(0x0f))
        ));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.write_all(&[0xf0]).unwrap();
        let (sock, _) = listener.accept().unwrap();
        let mut sess = Session::new(sock, "dtn://x", 0);
        match sess.read_message() {
            Err(SessionError::UnknownMessageType(0x0f)) => {}
            other => panic!("expected UnknownMessageType, got {other:?}"),
        }
    }

    #[test]
    fn bad_contact_version_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut raw = TcpStream::connect(addr).unwrap();
        let mut head = Vec::new();
        head.extend_from_slice(&MAGIC);
        head.push(VERSION + 1);
        head.push(MSG_SESS_INIT << 4);
        raw.write_all(&head).unwrap();
        let (sock, _) = listener.accept().unwrap();
        let mut sess = Session::new(sock, "dtn://x", 0);
        match sess.read_contact() {
            Err(SessionError::UnsupportedVersion(v)) => assert_eq!(v, VERSION + 1),
            other => panic!("expected UnsupportedVersion, got {other:?}"),
        }
    }

    #[test]
    fn full_session_bundle_transfer() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 30);
        let mut passive = Session::new(p_sock, "dtn://node-b", 45);

        let passive_thread = std::thread::spawn(move || {
            passive.handshake(false).unwrap();
            assert_eq!(passive.peer_eid.as_slice(), b"dtn://node-a");
            assert_eq!(passive.negotiated_keepalive, 30);
            let bundle = loop {
                if let Some(ev) = passive.pump().unwrap() {
                    match ev {
                        Event::Bundle(b) => break b,
                        _ => continue,
                    }
                }
            };
            assert_eq!(bundle, b"first bundle");
            passive.send_bundle(b"reply bundle").unwrap();
            passive.send_sess_term(0, TERM_OTHER).unwrap();
        });

        active.handshake(true).unwrap();
        assert_eq!(active.peer_eid.as_slice(), b"dtn://node-b");
        assert_eq!(active.negotiated_keepalive, 30);

        let tid = active.send_bundle(b"first bundle").unwrap();
        let mut acked = false;
        while !acked {
            match active.pump().unwrap() {
                Some(Event::Acked {
                    transfer_id,
                    received,
                }) => {
                    assert_eq!(transfer_id, tid);
                    assert_eq!(received, b"first bundle".len() as u64);
                    acked = true;
                }
                Some(_) => {}
                None => {}
            }
        }

        let reply = loop {
            match active.pump().unwrap() {
                Some(Event::Bundle(b)) => break b,
                _ => continue,
            }
        };
        assert_eq!(reply, b"reply bundle");

        let reason = loop {
            match active.pump().unwrap() {
                Some(Event::Terminated { reason, .. }) => break reason,
                _ => continue,
            }
        };
        assert_eq!(reason, TERM_OTHER);
        passive_thread.join().unwrap();
    }

    #[test]
    fn keepalive_roundtrip() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://a", 30);
        let mut passive = Session::new(p_sock, "dtn://b", 30);

        let passive_thread = std::thread::spawn(move || {
            passive.handshake(false).unwrap();
            match passive.pump().unwrap() {
                Some(Event::Keepalive) => {}
                other => panic!("expected keepalive, got {other:?}"),
            }
            passive.send_keepalive().unwrap();
        });

        active.handshake(true).unwrap();
        active.send_keepalive().unwrap();
        match active.pump().unwrap() {
            Some(Event::Keepalive) => {}
            other => panic!("expected keepalive, got {other:?}"),
        }
        passive_thread.join().unwrap();
    }

    #[test]
    fn multi_segment_transfer() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 5);
        let passive = Session::new(p_sock, "dtn://node-b", 5);

        let data: Vec<u8> = (0..25000u32).map(|i| (i % 251) as u8).collect();
        let data_clone = data.clone();

        let passive_thread = std::thread::spawn(move || {
            let mut passive = passive;
            passive.handshake(false).unwrap();
            let bundle = loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    _ => continue,
                }
            };
            bundle
        });

        active.handshake(true).unwrap();
        // 25000 bytes in segments of 1000 -> 25 segments; the receiver
        // must reassemble them byte-for-byte and ack the full length.
        let tid = active.send_bundle_chunked(&data_clone, 1000).unwrap();
        let bundle = passive_thread.join().unwrap();
        assert_eq!(bundle, data);

        let mut acked = false;
        while !acked {
            match active.pump().unwrap() {
                Some(Event::Acked {
                    transfer_id,
                    received,
                }) => {
                    assert_eq!(transfer_id, tid);
                    assert_eq!(received, data.len() as u64);
                    acked = true;
                }
                _ => continue,
            }
        }
    }

    #[test]
    fn chunked_empty_transfer_is_one_start_end_segment() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 5);
        let mut passive = Session::new(p_sock, "dtn://node-b", 5);

        let passive_thread = std::thread::spawn(move || {
            passive.handshake(false).unwrap();
            let bundle = loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    _ => continue,
                }
            };
            bundle
        });

        active.handshake(true).unwrap();
        let tid = active.send_bundle_chunked(b"", 64).unwrap();
        assert_eq!(tid, 1);
        assert_eq!(passive_thread.join().unwrap(), b"");
        let mut acked = false;
        while !acked {
            match active.pump().unwrap() {
                Some(Event::Acked { received, .. }) => {
                    assert_eq!(received, 0);
                    acked = true;
                }
                _ => continue,
            }
        }
    }

    #[test]
    fn chunked_zero_segment_size_is_refused() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://a", 0);
        let _passive = Session::new(p_sock, "dtn://b", 0);
        assert!(matches!(
            active.send_bundle_chunked(b"hi", 0),
            Err(SessionError::Protocol(_))
        ));
    }

    /// Pump `count` messages, returning every outcome in order.
    fn pump_count(
        reader: &mut Session<TcpStream>,
        count: usize,
    ) -> Vec<Result<Option<Event>, SessionError>> {
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(reader.pump());
        }
        out
    }

    fn expect_protocol(err: Result<Option<Event>, SessionError>) {
        match err {
            Err(SessionError::Protocol(_)) => {}
            other => panic!("expected Protocol error, got {other:?}"),
        }
    }

    #[test]
    fn first_segment_without_start_flag_is_rejected() {
        let (a_sock, p_sock) = channel();
        let reader = Session::new(p_sock, "dtn://b", 0);
        let mut writer = Session::new(a_sock, "dtn://a", 0);
        let th = std::thread::spawn(move || {
            let mut reader = reader;
            reader.handshake(false).unwrap();
            pump_count(&mut reader, 3)
        });
        writer.handshake(true).unwrap();
        for m in [
            Message::XferInit {
                transfer_id: 1,
                length: 6,
            },
            Message::XferSegment {
                transfer_id: 1,
                flags: 0,
                data: b"abc".to_vec(),
            },
            Message::XferSegment {
                transfer_id: 1,
                flags: FLAG_SEG_END,
                data: b"def".to_vec(),
            },
        ] {
            writer.write_msg(&m).unwrap();
        }
        let results = th.join().unwrap();
        expect_protocol(results.remove(1));
    }

    #[test]
    fn start_flag_on_middle_segment_is_rejected() {
        let (a_sock, p_sock) = channel();
        let reader = Session::new(p_sock, "dtn://b", 0);
        let mut writer = Session::new(a_sock, "dtn://a", 0);
        let th = std::thread::spawn(move || {
            let mut reader = reader;
            reader.handshake(false).unwrap();
            pump_count(&mut reader, 3)
        });
        writer.handshake(true).unwrap();
        for m in [
            Message::XferInit {
                transfer_id: 2,
                length: 6,
            },
            Message::XferSegment {
                transfer_id: 2,
                flags: FLAG_SEG_START,
                data: b"abc".to_vec(),
            },
            Message::XferSegment {
                transfer_id: 2,
                flags: FLAG_SEG_START,
                data: b"def".to_vec(),
            },
        ] {
            writer.write_msg(&m).unwrap();
        }
        let results = th.join().unwrap();
        assert_eq!(results.remove(1).unwrap(), None);
        expect_protocol(results.remove(1));
    }

    #[test]
    fn segment_overshoot_is_rejected() {
        let (a_sock, p_sock) = channel();
        let reader = Session::new(p_sock, "dtn://b", 0);
        let mut writer = Session::new(a_sock, "dtn://a", 0);
        let th = std::thread::spawn(move || {
            let mut reader = reader;
            reader.handshake(false).unwrap();
            pump_count(&mut reader, 3)
        });
        writer.handshake(true).unwrap();
        for m in [
            Message::XferInit {
                transfer_id: 3,
                length: 5,
            },
            Message::XferSegment {
                transfer_id: 3,
                flags: FLAG_SEG_START,
                data: b"abcd".to_vec(),
            },
            Message::XferSegment {
                transfer_id: 3,
                flags: 0,
                data: b"xx".to_vec(),
            },
        ] {
            writer.write_msg(&m).unwrap();
        }
        let results = th.join().unwrap();
        assert_eq!(results.remove(1).unwrap(), None);
        expect_protocol(results.remove(1));
    }

    #[test]
    fn final_segment_short_of_length_is_rejected() {
        let (a_sock, p_sock) = channel();
        let reader = Session::new(p_sock, "dtn://b", 0);
        let mut writer = Session::new(a_sock, "dtn://a", 0);
        let th = std::thread::spawn(move || {
            let mut reader = reader;
            reader.handshake(false).unwrap();
            pump_count(&mut reader, 3)
        });
        writer.handshake(true).unwrap();
        for m in [
            Message::XferInit {
                transfer_id: 4,
                length: 10,
            },
            Message::XferSegment {
                transfer_id: 4,
                flags: FLAG_SEG_START,
                data: b"abcde".to_vec(),
            },
            Message::XferSegment {
                transfer_id: 4,
                flags: FLAG_SEG_END,
                data: b"xy".to_vec(),
            },
        ] {
            writer.write_msg(&m).unwrap();
        }
        let results = th.join().unwrap();
        assert_eq!(results.remove(1).unwrap(), None);
        expect_protocol(results.remove(1));
    }

    #[test]
    fn complete_transfer_without_end_segment_is_rejected() {
        let (a_sock, p_sock) = channel();
        let reader = Session::new(p_sock, "dtn://b", 0);
        let mut writer = Session::new(a_sock, "dtn://a", 0);
        let th = std::thread::spawn(move || {
            let mut reader = reader;
            reader.handshake(false).unwrap();
            pump_count(&mut reader, 3)
        });
        writer.handshake(true).unwrap();
        for m in [
            Message::XferInit {
                transfer_id: 5,
                length: 6,
            },
            Message::XferSegment {
                transfer_id: 5,
                flags: FLAG_SEG_START,
                data: b"abc".to_vec(),
            },
            Message::XferSegment {
                transfer_id: 5,
                flags: 0,
                data: b"def".to_vec(),
            },
        ] {
            writer.write_msg(&m).unwrap();
        }
        let results = th.join().unwrap();
        assert_eq!(results.remove(1).unwrap(), None);
        expect_protocol(results.remove(1));
    }

    #[test]
    fn segment_wire_layout_carries_data_length() {
        let m = Message::XferSegment {
            transfer_id: 9,
            flags: FLAG_SEG_START,
            data: b"abcdef".to_vec(),
        };
        let enc = m.encode();
        // header octet + SDNV transfer id (1 byte for 9) + SDNV length
        // (1 byte for 6) + data.
        assert_eq!(enc[0], (MSG_XFER_SEGMENT << 4) | FLAG_SEG_START);
        assert_eq!(enc[1], 9);
        assert_eq!(enc[2], 6);
        assert_eq!(&enc[3..], b"abcdef");
        assert_eq!(&Message::decode(&enc).unwrap(), &m);
    }

    #[test]
    fn transfer_progress_tail_semantics() {
        let full = TransferProgress { transfer_id: 3, total: 10, acked: 10 };
        assert!(full.complete());
        assert!(full.unacked_tail(&[0u8; 10]).is_empty());
        let partial = TransferProgress { transfer_id: 3, total: 10, acked: 4 };
        assert!(!partial.complete());
        assert_eq!(partial.unacked_tail(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]), &[4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn per_segment_acks_are_sent_when_negotiated() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 5);
        let passive = Session::new(p_sock, "dtn://node-b", 5);

        let data: Vec<u8> = (0..5000u32).map(|i| (i % 97) as u8).collect();

        let passive_thread = std::thread::spawn(move || {
            let mut passive = passive;
            passive.handshake(false).unwrap();
            let bundle = loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    _ => continue,
                }
            };
            bundle
        });

        active.handshake(true).unwrap();
        let tid = active.send_bundle_chunked(&data, 1000).unwrap();
        // One XFER_ACK per accepted segment: five segments -> five
        // acks with monotonically advancing cumulative counts.
        let mut acks = Vec::new();
        while acks.len() < 5 {
            match active.pump().unwrap() {
                Some(Event::Acked {
                    transfer_id, received,
                }) if transfer_id == tid => acks.push(received),
                _ => continue,
            }
        }
        assert_eq!(acks, vec![1000, 2000, 3000, 4000, 5000]);
        assert_eq!(passive_thread.join().unwrap(), data);
    }

    /// Stream wrapper failing after `fail_on` write calls, simulating
    /// a link that drops mid-transfer.
    struct Breaky<S> {
        inner: S,
        writes: usize,
        fail_on: usize,
    }

    impl<S: std::io::Read + std::io::Write> std::io::Read for Breaky<S> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl<S: std::io::Read + std::io::Write> std::io::Write for Breaky<S> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            if self.writes >= self.fail_on {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "link down",
                ))
            } else {
                self.inner.write(buf)
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    /// The unacknowledged tail of `data` after `acked` bytes.
    fn active_tail(data: &[u8], acked: u64) -> Vec<u8> {
        let p = TransferProgress {
            transfer_id: 0,
            total: data.len() as u64,
            acked,
        };
        p.unacked_tail(data).to_vec()
    }

    #[test]
    fn progressive_transfer_survives_mid_transfer_link_failure() {
        let (a_sock, p_sock) = channel();
        let mut passive = Session::new(p_sock, "dtn://node-b", 5);
        let data: Vec<u8> = (0..10000u32).map(|i| (i % 251) as u8).collect();

        let passive_thread = std::thread::spawn(move || {
            passive.handshake(false).unwrap();
            // Receive as much as arrives; the transfer never completes.
            loop {
                match passive.pump() {
                    Ok(Some(Event::Bundle(_))) => panic!("transfer must not complete"),
                    Ok(_) => continue,
                    Err(SessionError::Closed) => break,
                    Err(e) => panic!("receiver failed: {e:?}"),
                }
            }
        });

        let mut active = Session::new(
            Breaky {
                inner: a_sock,
                writes: 0,
                fail_on: 5,
            },
            "dtn://node-a",
            5,
        );
        active.handshake(true).unwrap();
        // Writes so far: contact header (1), SESS_ACK (2). The failure
        // hits XFER_SEGMENT #2 (XFER_INIT 3, segment 1: 4, segment 2:
        // 5) after segment 1 was acknowledged.
        let err = active.send_bundle_progressive(&data, 1000).unwrap_err();
        let (acked, total) = match err {
            SessionError::PartialTransfer { acked, total, .. } => (acked, total),
            other => panic!("expected PartialTransfer, got {other:?}"),
        };
        assert_eq!(total, 10000);
        assert_eq!(acked, 1000);

        // Reactive fragmentation: the unacked tail becomes a fresh
        // transfer over a new session.
        let tail = active_tail(&data, acked);
        assert_eq!(tail.len(), 9000);
        drop(active); // break the receiver's read so it can exit
        passive_thread.join().unwrap();

        let (a2, p2) = channel();
        let mut resumed_peer = Session::new(p2, "dtn://node-b", 5);
        let tail_clone = tail.clone();
        let resumed_thread = std::thread::spawn(move || {
            resumed_peer.handshake(false).unwrap();
            let bundle = loop {
                match resumed_peer.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    _ => continue,
                }
            };
            (bundle, tail_clone)
        });
        let mut active2 = Session::new(a2, "dtn://node-a", 5);
        active2.handshake(true).unwrap();
        let prog = active2.send_bundle_resumed(&tail, 1000).unwrap();
        assert!(prog.complete());
        assert_eq!(prog.acked, 9000);
        let (got, expected) = resumed_thread.join().unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn progressive_transfer_surfaces_refusal() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 5);
        let mut passive = Session::new(p_sock, "dtn://node-b", 5);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let passive_thread = std::thread::spawn(move || {
            passive.handshake(false).unwrap();
            passive
                .write_msg(&Message::XferRefuse {
                    transfer_id: 1,
                    reason: 3,
                })
                .unwrap();
            let _ = rx.recv();
        });
        active.handshake(true).unwrap();
        match active.send_bundle_progressive(b"refuse me", 4) {
            Err(SessionError::Refused(3)) => {}
            other => panic!("expected Refused(3), got {other:?}"),
        }
        let _ = tx.send(());
        passive_thread.join().unwrap();
    }

    #[test]
    fn extension_item_roundtrip() {
        let items = vec![
            ExtensionItem::new(0x01, true, b"metadata"),
            ExtensionItem::new(0x8000_0001, false, &[]),
        ];
        let mut buf = Vec::new();
        encode_extension_chain(&items, &mut buf);
        assert_eq!(buf[0], SEB_FLAG_CRITICAL);
        let decoded = decode_extension_chain(&buf).unwrap();
        assert_eq!(decoded, items);
        // The multi-octet SDNV extension type survives the wire.
        assert_eq!(decoded[1].ext_type, 0x8000_0001);
    }

    #[test]
    fn extension_chain_flags_and_malformed_input() {
        // A single-item chain carries END-OF-EXTENSIONS; a critical
        // single item carries both flag bits.
        let mut buf = Vec::new();
        encode_extension_chain(&[ExtensionItem::new(7, false, &[])], &mut buf);
        assert_eq!(buf[0], SEB_FLAG_END_OF_EXTENSIONS);
        buf.clear();
        encode_extension_chain(&[ExtensionItem::new(7, true, &[])], &mut buf);
        assert_eq!(buf[0], SEB_FLAG_CRITICAL | SEB_FLAG_END_OF_EXTENSIONS);
        // Reserved flag bits are a protocol violation.
        assert!(decode_extension_item(&[0x04, 7, 0]).is_err());
        // Truncated item data is a protocol violation.
        let mut truncated = Vec::new();
        encode_extension_item(&ExtensionItem::new(1, false, b"abcd"), true, &mut truncated);
        assert!(decode_extension_item(&truncated[..truncated.len() - 1]).is_err());
        // An empty chain encodes nothing.
        let mut empty = Vec::new();
        encode_extension_chain(&[], &mut empty);
        assert!(empty.is_empty());
    }

    #[test]
    fn session_extension_items_roundtrip() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 5)
            .with_session_extensions(vec![ExtensionItem::new(0x10, false, b"v1")]);
        let mut passive = Session::new(p_sock, "dtn://node-b", 5);
        let th = std::thread::spawn(move || {
            passive.handshake(false).unwrap();
            passive.peer_session_extensions.clone()
        });
        active.handshake(true).unwrap();
        assert!(active.peer_session_extensions.is_empty());
        let peer_exts = th.join().unwrap();
        assert_eq!(peer_exts, vec![ExtensionItem::new(0x10, false, b"v1")]);
    }

    #[test]
    fn critical_session_extension_fails_handshake() {
        let (a_sock, p_sock) = channel();
        let passive = Session::new(p_sock, "dtn://node-b", 5)
            .with_session_extensions(vec![ExtensionItem::new(0x7f, true, &[])]);
        let th = std::thread::spawn(move || {
            let mut passive = passive;
            // The peer refuses the session; the failure mode on this
            // side is irrelevant, the active side's error is asserted.
            let _ = passive.handshake(false);
        });
        let mut active = Session::new(a_sock, "dtn://node-a", 5);
        match active.handshake(true) {
            Err(SessionError::UnsupportedExtension(0x7f)) => {}
            other => panic!("expected UnsupportedExtension, got {other:?}"),
        }
        drop(active);
        th.join().unwrap();
    }

    #[test]
    fn transfer_extension_items_roundtrip() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 5);
        let passive = Session::new(p_sock, "dtn://node-b", 5);
        let exts = vec![
            ExtensionItem::new(0x21, false, b"sha256:abcd"),
            ExtensionItem::new(0x22, false, &[]),
        ];
        let exts_clone = exts.clone();
        let th = std::thread::spawn(move || {
            let mut passive = passive;
            passive.handshake(false).unwrap();
            let bundle = loop {
                match passive.pump().unwrap() {
                    Some(Event::Bundle(b)) => break b,
                    _ => continue,
                }
            };
            (bundle, passive.last_transfer_extensions.clone())
        });
        active.handshake(true).unwrap();
        let data = b"bundle with transfer extensions";
        let tid = active.send_bundle_with_extensions(data, 7, &exts).unwrap();
        assert_eq!(tid, 1);
        let (got, got_exts) = th.join().unwrap();
        assert_eq!(got, data);
        assert_eq!(got_exts, exts_clone);
    }

    #[test]
    fn critical_transfer_extension_is_refused() {
        let (a_sock, p_sock) = channel();
        let mut sender = Session::new(a_sock, "dtn://node-a", 5);
        let receiver = Session::new(p_sock, "dtn://node-b", 5);
        let th = std::thread::spawn(move || {
            let mut receiver = receiver;
            receiver.handshake(false).unwrap();
            loop {
                match receiver.pump() {
                    Ok(None) => continue,
                    Ok(Some(_)) => continue,
                    Err(SessionError::UnsupportedExtension(0x33)) => break,
                    Err(e) => panic!("expected UnsupportedExtension, got {e:?}"),
                }
            }
        });
        sender.handshake(true).unwrap();
        sender
            .write_msg(&Message::XferInit {
                transfer_id: 1,
                length: 1,
            })
            .unwrap();
        let mut seg = Message::XferSegment {
            transfer_id: 1,
            flags: FLAG_SEG_START | FLAG_SEG_END,
            data: b"x".to_vec(),
        }
        .encode();
        encode_extension_chain(&[ExtensionItem::new(0x33, true, &[])], &mut seg);
        sender.stream.write_all(&seg).unwrap();
        sender.stream.flush().unwrap();
        let refused = loop {
            match sender.pump().unwrap() {
                Some(Event::Refused { transfer_id, reason }) => {
                    break (transfer_id, reason);
                }
                _ => continue,
            }
        };
        assert_eq!(refused, (1, XFER_REFUSE_UNKNOWN));
        th.join().unwrap();
    }

    #[test]
    fn xfer_refuse_reason_codes() {
        assert_eq!(XFER_REFUSE_UNKNOWN, 0x00);
        assert_eq!(XFER_REFUSE_COMPLETED, 0x01);
        assert_eq!(XFER_REFUSE_NO_RECEIVER, 0x02);
        assert_eq!(XFER_REFUSE_RESOURCE_EXHAUSTED, 0x03);
        let m = Message::XferRefuse {
            transfer_id: 11,
            reason: XFER_REFUSE_RESOURCE_EXHAUSTED,
        };
        assert_eq!(Message::decode(&m.encode()).unwrap(), m);
    }

    #[test]
    fn progressive_send_buffers_inbound_bundles() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 5);
        let mut passive = Session::new(p_sock, "dtn://node-b", 5);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let passive_thread = std::thread::spawn(move || {
            passive.handshake(false).unwrap();
            // Push one bundle to the active side while it is
            // mid-transfer; the active side's pump accepts it inside
            // wait_segment_ack and acks it back.
            let _tid = passive.send_bundle(b"interleaved inbound", 1000).unwrap();
            // Hold the session open until the active side finished.
            let _ = rx.recv();
        });
        active.handshake(true).unwrap();
        let data = vec![7u8; 5000];
        let prog = active.send_bundle_progressive(&data, 1000).unwrap();
        assert!(prog.complete());
        // The peer's bundle arrived during our transfer and was
        // buffered instead of dropped.
        assert_eq!(
            active.take_deferred_inbound(),
            vec![b"interleaved inbound".to_vec()]
        );
        assert!(active.take_deferred_inbound().is_empty());
        let _ = tx.send(());
        passive_thread.join().unwrap();
    }

    #[test]
    fn incoming_partial_is_retained_after_the_link_fails() {
        let (a_sock, p_sock) = channel();
        let mut active = Session::new(a_sock, "dtn://node-a", 5);
        let mut passive = Session::new(p_sock, "dtn://node-b", 5);
        active.handshake(true).unwrap();
        passive.handshake(false).unwrap();
        // Push a partial transfer into the passive side, then cut the
        // link before the transfer completes.
        active
            .write_msg(&Message::XferInit {
                transfer_id: 4,
                length: 10,
            })
            .unwrap();
        active
            .write_msg(&Message::XferSegment {
                transfer_id: 4,
                flags: FLAG_SEG_START,
                data: b"abc".to_vec(),
            })
            .unwrap();
        for _ in 0..2 {
            passive.pump().unwrap();
        }
        drop(active);
        match passive.pump() {
            Err(SessionError::Closed) => {}
            other => panic!("expected Closed, got {other:?}"),
        }
        let (id, total, buf) = passive.take_incoming_partial().unwrap();
        assert_eq!(id, 4);
        assert_eq!(total, 10);
        assert_eq!(buf, b"abc");
        // The partial is consumed by the take.
        assert!(passive.take_incoming_partial().is_none());
    }
}
