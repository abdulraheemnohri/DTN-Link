//! MTU-aware segmentation for constrained links (LoRa radios, slow
//! serial modems).
//!
//! A LoRa radio accepts only a few hundred bytes per transmission,
//! while a bundle's wire encoding is routinely larger. This module
//! wraps any [crate::FrameCodec] so the contact exchange keeps
//! running unchanged: payloads that fit inside the link MTU travel
//! as a single unsegmented frame; larger payloads are split into a
//! first / more* / last sequence of MTU-sized frames, each carrying
//! a one-byte segmentation tag and a per-payload sequence number,
//! and are reassembled on the receive side before the exchange sees
//! them.
//!
//! Frame layout inside the wrapped codec's payload:
//!
//!     [tag] [seq] [payload bytes...]
//!
//! * tag 0x00 (SEG_SINGLE): the whole payload, no reassembly needed.
//! * tag 0x01 (SEG_FIRST): first fragment, starts reassembly.
//! * tag 0x02 (SEG_MORE): continuation fragment.
//! * tag 0x03 (SEG_LAST): final fragment; reassembly completes.
//!
//! The MTU bounds the *payload* the wrapped codec receives per link
//! frame. The wrapped codec's own framing overhead still applies on
//! the wire (KISS delimiters and escaping), so size the MTU with
//! headroom below the radio's hard frame limit.
//!
//! Fail-closed rules: a continuation or final fragment without a
//! matching first fragment, a second segmentation started while one
//! is in flight, a sequence mismatch, an unknown tag, a frame
//! shorter than the two-byte header, or a reassembly exceeding the
//! configured ceiling are all reported as
//! [crate::TransportError::Malformed] — the exchange aborts instead
//! of delivering half a bundle. A completed reassembly resets the
//! state, so back-to-back segmented payloads stream cleanly.

use crate::{FrameCodec, TransportError};

/// Default payload budget per link frame: the largest payload most
/// LoRa TNCs accept per transmission (222 bytes).
pub const DEFAULT_MTU: usize = 222;

/// Smallest usable MTU: a fragment frame must fit its two-byte
/// header plus a few payload bytes.
pub const MIN_MTU: usize = 8;

/// Tag: the whole payload travels in this link frame.
pub const SEG_SINGLE: u8 = 0x00;
/// Tag: first fragment of a segmented payload.
pub const SEG_FIRST: u8 = 0x01;
/// Tag: continuation fragment.
pub const SEG_MORE: u8 = 0x02;
/// Tag: final fragment; reassembly completes.
pub const SEG_LAST: u8 = 0x03;

const HEADER_LEN: usize = 2;

/// In-flight receive-side reassembly state.
struct Assembly {
    seq: u8,
    buf: Vec<u8>,
}

/// MTU-aware framing: wraps any codec so no link frame carries more
/// than 'mtu' payload bytes, reassembling segmented payloads on the
/// receive side.
pub struct MtuCodec {
    inner: Box<dyn FrameCodec>,
    mtu: usize,
    max_total: usize,
    tx_seq: u8,
    rx: Option<Assembly>,
}

impl MtuCodec {
    /// Wrap 'inner' with segmentation to 'mtu' payload bytes per
    /// link frame. Fails closed when the MTU is below [MIN_MTU].
    pub fn new(inner: Box<dyn FrameCodec>, mtu: usize) -> Result<Self, TransportError> {
        if mtu < MIN_MTU {
            return Err(TransportError::Malformed(
                "mtu below the segmentation header leaves no room for payload",
            ));
        }
        Ok(MtuCodec {
            inner,
            mtu,
            max_total: crate::MAX_FRAME as usize,
            tx_seq: 0,
            rx: None,
        })
    }

    /// Override the reassembly ceiling in bytes (tests use small
    /// ceilings; production defaults to [crate::MAX_FRAME]).
    pub fn with_max_total(mut self, max_total: usize) -> Self {
        self.max_total = max_total;
        self
    }

    /// The configured per-frame payload budget.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    fn assembling(&self) -> bool {
        self.rx.is_some()
    }
}

impl FrameCodec for MtuCodec {
    fn encode(&mut self, payload: &[u8], out: &mut Vec<u8>) {
        let budget = self.mtu - HEADER_LEN;
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        if payload.len() <= budget {
            let mut frame = Vec::with_capacity(payload.len() + HEADER_LEN);
            frame.push(SEG_SINGLE);
            frame.push(seq);
            frame.extend_from_slice(payload);
            self.inner.encode(&frame, out);
            return;
        }
        let chunks: Vec<&[u8]> = payload.chunks(budget).collect();
        let n = chunks.len();
        for (i, chunk) in chunks.iter().enumerate() {
            let tag = if i == 0 {
                SEG_FIRST
            } else if i + 1 == n {
                SEG_LAST
            } else {
                SEG_MORE
            };
            let mut frame = Vec::with_capacity(chunk.len() + HEADER_LEN);
            frame.push(tag);
            frame.push(seq);
            frame.extend_from_slice(chunk);
            self.inner.encode(&frame, out);
        }
    }

    fn push_byte(&mut self, byte: u8) -> Result<Option<Vec<u8>>, TransportError> {
        let Some(frame) = self.inner.push_byte(byte)? else {
            return Ok(None);
        };
        if frame.is_empty() {
            // The wrapped codec's end-of-batch marker passes through.
            return Ok(Some(Vec::new()));
        }
        if frame.len() < HEADER_LEN {
            return Err(TransportError::Malformed(
                "segmentation frame shorter than its header",
            ));
        }
        let (tag, seq) = (frame[0], frame[1]);
        let data = &frame[HEADER_LEN..];
        match tag {
            SEG_SINGLE => {
                if self.assembling() {
                    return Err(TransportError::Malformed(
                        "unsegmented frame inside a segmented payload",
                    ));
                }
                Ok(Some(data.to_vec()))
            }
            SEG_FIRST => {
                if self.assembling() {
                    return Err(TransportError::Malformed(
                        "new segmented payload started mid-reassembly",
                    ));
                }
                self.rx = Some(Assembly {
                    seq,
                    buf: data.to_vec(),
                });
                Ok(None)
            }
            SEG_MORE => {
                let assembly = self.rx.as_mut().ok_or(TransportError::Malformed(
                    "continuation fragment without a first fragment",
                ))?;
                if assembly.seq != seq {
                    return Err(TransportError::Malformed(
                        "continuation fragment belongs to another segmented payload",
                    ));
                }
                assembly.buf.extend_from_slice(data);
                if assembly.buf.len() > self.max_total {
                    return Err(TransportError::Malformed(
                        "segmented payload exceeds the reassembly ceiling",
                    ));
                }
                Ok(None)
            }
            SEG_LAST => {
                let mut assembly = self.rx.take().ok_or(TransportError::Malformed(
                    "final fragment without a first fragment",
                ))?;
                if assembly.seq != seq {
                    return Err(TransportError::Malformed(
                        "final fragment belongs to another segmented payload",
                    ));
                }
                assembly.buf.extend_from_slice(data);
                Ok(Some(assembly.buf))
            }
            _ => Err(TransportError::Malformed("unknown segmentation tag")),
        }
    }

    fn end_of_batch(&mut self, out: &mut Vec<u8>) {
        self.inner.end_of_batch(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LengthPrefixCodec;

    /// Feed a whole wire stream through the codec byte by byte.
    fn collect(codec: &mut MtuCodec, wire: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        let mut payloads = Vec::new();
        for &b in wire {
            if let Some(p) = codec.push_byte(b)? {
                payloads.push(p);
            }
        }
        Ok(payloads)
    }

    /// Encode one payload with a fresh codec and return the wire.
    fn wire_for(mtu: usize, payload: &[u8]) -> Vec<u8> {
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), mtu).unwrap();
        let mut wire = Vec::new();
        codec.encode(payload, &mut wire);
        wire
    }

    /// Split a length-prefixed wire stream back into link frames.
    fn lp_frames(wire: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        let mut i = 0;
        while i < wire.len() {
            let len =
                u32::from_be_bytes([wire[i], wire[i + 1], wire[i + 2], wire[i + 3]]) as usize;
            frames.push(wire[i + 4..i + 4 + len].to_vec());
            i += 4 + len;
        }
        frames
    }

    /// Wrap one link frame in length-prefix framing and feed it.
    fn feed_frame(codec: &mut MtuCodec, frame: &[u8]) -> Result<Option<Vec<u8>>, TransportError> {
        let mut wire = Vec::new();
        wire.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        wire.extend_from_slice(frame);
        let mut last = None;
        for &b in &wire {
            if let Some(p) = codec.push_byte(b)? {
                last = Some(p);
            }
        }
        Ok(last)
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn small_payload_travels_unsegmented() {
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap();
        let mut wire = Vec::new();
        codec.encode(b"hello", &mut wire);
        // One link frame: 4-byte length + [SINGLE, seq, payload].
        assert_eq!(&wire[0..4], &7u32.to_be_bytes());
        assert_eq!(wire[4], SEG_SINGLE);
        let got = collect(
            &mut MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap(),
            &wire,
        )
        .unwrap();
        assert_eq!(got, vec![b"hello".to_vec()]);
    }

    #[test]
    fn fragmented_payload_splits_and_reassembles_exactly() {
        let big = payload(200);
        let wire = wire_for(64, &big);
        let frames = lp_frames(&wire);
        // budget = 64 - 2 = 62 -> 62+62+62+14 = 200 in four frames.
        assert_eq!(frames.len(), 4);
        let got = collect(
            &mut MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap(),
            &wire,
        )
        .unwrap();
        assert_eq!(got, vec![big]);
    }

    #[test]
    fn fragmented_wire_respects_the_mtu() {
        let big = payload(200);
        let frames = lp_frames(&wire_for(64, &big));
        let mut tags = Vec::new();
        for f in &frames {
            assert!(f.len() <= 64, "link frame exceeds the MTU: {}", f.len());
            tags.push(f[0]);
        }
        assert_eq!(tags, vec![SEG_FIRST, SEG_MORE, SEG_MORE, SEG_LAST]);
        // One per-payload sequence number across the whole segment.
        let seq = frames[0][1];
        assert!(frames.iter().all(|f| f[1] == seq));
        let reassembled = frames
            .iter()
            .map(|f| f[2..].to_vec())
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(reassembled, big);
    }

    #[test]
    fn back_to_back_segmented_payloads_reassemble() {
        let p1 = payload(150);
        let p2 = payload(90);
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap();
        let mut wire = Vec::new();
        codec.encode(&p1, &mut wire);
        codec.encode(&p2, &mut wire);
        codec.end_of_batch(&mut wire);
        let got = collect(
            &mut MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap(),
            &wire,
        )
        .unwrap();
        assert_eq!(got, vec![p1, p2, Vec::new()]);
    }

    #[test]
    fn end_of_batch_marker_passes_through() {
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap();
        let mut wire = Vec::new();
        codec.end_of_batch(&mut wire);
        let got = collect(
            &mut MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap(),
            &wire,
        )
        .unwrap();
        assert_eq!(got, vec![Vec::new()]);
    }

    #[test]
    fn orphan_continuation_is_rejected() {
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap();
        let err = feed_frame(&mut codec, &[SEG_MORE, 1, b'x']).unwrap_err();
        assert!(matches!(err, TransportError::Malformed(_)));
    }

    #[test]
    fn double_first_is_rejected() {
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap();
        feed_frame(&mut codec, &[SEG_FIRST, 1, b'a', b'b']).unwrap();
        let err = feed_frame(&mut codec, &[SEG_FIRST, 2, b'c']).unwrap_err();
        assert!(matches!(err, TransportError::Malformed(_)));
    }

    #[test]
    fn sequence_mismatch_is_rejected() {
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap();
        feed_frame(&mut codec, &[SEG_FIRST, 1, b'a', b'b']).unwrap();
        let err = feed_frame(&mut codec, &[SEG_MORE, 2, b'c']).unwrap_err();
        assert!(matches!(err, TransportError::Malformed(_)));
    }

    #[test]
    fn unknown_tag_and_short_frame_are_rejected() {
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap();
        let err = feed_frame(&mut codec, &[0x07, 0, b'x']).unwrap_err();
        assert!(matches!(err, TransportError::Malformed(_)));
        let err = feed_frame(&mut codec, &[SEG_SINGLE]).unwrap_err();
        assert!(matches!(err, TransportError::Malformed(_)));
    }

    #[test]
    fn reassembly_ceiling_is_enforced() {
        let mut codec =
            MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64)
                .unwrap()
                .with_max_total(16);
        feed_frame(&mut codec, &[SEG_FIRST, 1, &payload(10)[..]]).unwrap();
        let err = feed_frame(&mut codec, &[SEG_MORE, 1, &payload(10)[..]]).unwrap_err();
        assert!(matches!(err, TransportError::Malformed(_)));
    }

    #[test]
    fn reassembly_resets_after_completion() {
        let mut codec = MtuCodec::new(Box::new(LengthPrefixCodec::new()), 64).unwrap();
        feed_frame(&mut codec, &[SEG_FIRST, 1, b'a', b'b']).unwrap();
        feed_frame(&mut codec, &[SEG_LAST, 1, b'c']).unwrap();
        // State reset: a lone continuation is again an orphan error.
        let err = feed_frame(&mut codec, &[SEG_MORE, 1, b'x']).unwrap_err();
        assert!(matches!(err, TransportError::Malformed(_)));
    }

    #[test]
    fn kiss_inner_roundtrips_escaped_payload() {
        // Payload full of bytes KISS must escape, segmented small.
        let mut big = payload(100);
        big[10] = 0xC0; // FEND
        big[20] = 0xDB; // FESC
        big[30] = 0xC0;
        let mut codec = MtuCodec::new(Box::new(crate::KissCodec::new()), 32).unwrap();
        let mut wire = Vec::new();
        codec.encode(&big, &mut wire);
        let got = collect(
            &mut MtuCodec::new(Box::new(crate::KissCodec::new()), 32).unwrap(),
            &wire,
        )
        .unwrap();
        assert_eq!(got, vec![big]);
    }

    #[test]
    fn mtu_below_the_minimum_fails_closed() {
        let err = MtuCodec::new(Box::new(LengthPrefixCodec::new()), MIN_MTU - 1).unwrap_err();
        assert!(matches!(err, TransportError::Malformed(_)));
    }
}
