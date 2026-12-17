successfully downloaded text file (SHA: 279e35bb79a87a33ba33060815ee93c1f7a856a5)//! dtn-tcpcl — convergence-layer transports for DTN-Link.
//!
//! Three transports live here:
//!
//! * TCPCL-lite (the frame helpers below): a simple length-prefixed
//!   protocol used by the Phase 4 daemon; kept for compatibility.
//! * RFC 9174 TCPCLv4 (the `v4` module): the full IETF session
//!   protocol — contact negotiation, keepalives, acknowledged
//!   transfers and session termination (Phase 7).
//! * TLS session security for TCPCLv4 (the `v4_tls` module, cargo
//!   feature `tls`): RFC 9174 section 4.4 TLS channel + TOFU-style
//!   certificate pinning (Phase 29), well-known-port TLS discovery +
//!   TOFU dial-side pin learning (Phase 41).
//!
//! * Automated certificate issuance (the `v4_tls_ca` module, cargo
//!   feature `tls`): a local CA + end-entity node certificate created
//!   once and reused (RFC 9174 sections 4.4.2 + 4.4.5, Phase 41).
//! * bundleEID otherName SAN codec + dial-side EID enforcement (the
//!   `v4_tls_eid` module, RFC 9174 section 4.4.1, Phases 43-44).

pub mod sdnv;
pub mod v4;

#[cfg(feature = "tls")]
pub mod v4_tls;

#[cfg(feature = "tls")]
pub mod v4_tls_ca;

/// Phase 43/44: the bundleEID otherName SAN codec (RFC 9174 section
/// 4.4.1) — encode, decode, and the dial-side EID matching used by
/// v4_tls.
#[cfg(feature = "tls")]
pub mod v4_tls_eid;

use std::io::{Read, Write};
use std::net::TcpStream;

pub const MAX_FRAME: u32 = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum FrameError {
    Io(std::io::Error),
    TooLarge(u32),
    Closed,
    /// Protocol-level refusal detected by a caller of the framing
    /// helpers (e.g. Phase 17 TOFU enforcement rejecting a hello key).
    Protocol(&'static str),
    /// Phase 49: a frame write/read ended partway. `payload` holds the
    /// payload bytes confirmed written (send side) or read (receive
    /// side) before the failure, so callers can resume or retain them
    /// instead of losing the prefix.
    Partial { payload: Vec<u8> },
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "io error: {e}"),
            FrameError::TooLarge(n) => write!(f, "frame too large: {n}"),
            FrameError::Closed => write!(f, "connection closed"),
            FrameError::Protocol(m) => write!(f, "protocol error: {m}"),
            FrameError::Partial { payload } => {
                write!(f, "partial frame transfer ({} bytes)", payload.len())
            }
        }
    }
}
impl std::error::Error for FrameError {}
impl From<std::io::Error> for FrameError {
    fn from(e: std::io::Error) -> Self {
        FrameError::Io(e)
    }
}

pub type FrameResult<T> = Result<T, FrameError>;

pub fn write_frame(stream: &mut TcpStream, bytes: &[u8]) -> FrameResult<()> {
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)?;
    Ok(())
}

/// Phase 49: progressive frame write for reactive-fragmentation
/// resume — writes the 4-byte length header, then the payload, and on
/// a failure reports exactly how many payload bytes were already
/// written ([FrameError::Partial]) instead of losing the prefix. The
/// header is small enough to be all-or-nothing; only the payload
/// prefix is tracked. Works over any writer (TCP, TLS streams, test
/// doubles).
pub fn write_frame_progressive<W: Write>(stream: &mut W, bytes: &[u8]) -> FrameResult<()> {
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .map_err(|_| FrameError::Partial { payload: Vec::new() })?;
    let mut written = 0usize;
    while written < bytes.len() {
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err(FrameError::Partial { payload: bytes[..written].to_vec() }),
            Ok(n) => written += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(FrameError::Partial { payload: bytes[..written].to_vec() }),
        }
    }
    Ok(())
}

/// Phase 49: partial-read aware frame read — like [read_frame], but a
/// payload that ends partway (EOF or IO error mid-frame) is reported
/// as [FrameError::Partial] carrying the bytes read so far, instead
/// of being discarded, so a reactive-fragment receiver can retain the
/// wire prefix of a transfer that was interrupted mid-flight.
pub fn read_frame_partial(stream: &mut TcpStream) -> FrameResult<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    let n = stream.read(&mut len_buf)?;
    if n == 0 {
        return Err(FrameError::Closed);
    }
    if n < 4 {
        return Err(FrameError::Partial { payload: Vec::new() });
    }
    let len = u32::from_be_bytes(len_buf);
    if len == 0 {
        return Err(FrameError::Closed);
    }
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut buf = vec![0u8; len as usize];
    let mut got = 0usize;
    while got < buf.len() {
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err(FrameError::Partial { payload: buf[..got].to_vec() }),
            Ok(n) => got += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(FrameError::Partial { payload: buf[..got].to_vec() }),
        }
    }
    Ok(buf)
}

pub fn read_frame(stream: &mut TcpStream) -> FrameResult<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    let n = stream.read(&mut len_buf)?;
    if n == 0 {
        return Err(FrameError::Closed);
    }
    let len = u32::from_be_bytes(len_buf);
    if len == 0 {
        return Err(FrameError::Closed);
    }
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn write_end_of_batch(stream: &mut TcpStream) -> FrameResult<()> {
    stream.write_all(&0u32.to_be_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtn_bpv7::{Bundle, Eid};
    use std::net::TcpListener;

    #[test]
    fn loopback_bundle_transfer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let got = read_frame(&mut sock).unwrap();
            write_end_of_batch(&mut sock).unwrap();
            got
        });
        let mut client = TcpStream::connect(addr).unwrap();
        let bundle = Bundle::new(
            Eid::dtn("a"),
            Eid::dtn("b"),
            b"over tcp".to_vec(),
            3600,
            1,
            1,
        );
        write_frame(&mut client, &bundle.encode()).unwrap();
        write_end_of_batch(&mut client).unwrap();
        let received = server.join().unwrap();
        assert_eq!(Bundle::decode(&received).unwrap(), bundle);
    }

    #[test]
    fn rejects_oversized_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.write_all(&(MAX_FRAME + 1).to_be_bytes()).unwrap();
            read_frame(&mut sock)
        });
        let mut client = TcpStream::connect(addr).unwrap();
        let _ = client.write_all(&[0u8; 8]);
        assert!(server.join().unwrap().is_err());
    }

    #[test]
    fn protocol_error_renders() {
        let e = FrameError::Protocol("hello key rejected");
        assert_eq!(e.to_string(), "protocol error: hello key rejected");
    }
}

#[cfg(test)]
mod phase49_tests {
    use super::*;

    struct FaultyWriter {
        allow: usize,
        written: usize,
    }
    impl std::io::Write for FaultyWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.written >= self.allow {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "fault injected",
                ));
            }
            let n = buf.len().min(self.allow - self.written);
            self.written += n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn progressive_write_reports_the_written_prefix_on_failure() {
        let mut w = FaultyWriter { allow: 10, written: 0 };
        let err = write_frame_progressive(&mut w, &[0u8; 100]).unwrap_err();
        match err {
            FrameError::Partial { payload } => {
                // 4-byte length header + 6 payload bytes before the fault.
                assert_eq!(payload.len(), 6);
                assert_eq!(payload, &[0u8; 6]);
            }
            other => panic!("expected Partial, got {other:?}"),
        }
    }

    #[test]
    fn progressive_write_completes_when_the_writer_succeeds() {
        let mut w = FaultyWriter { allow: 1000, written: 0 };
        write_frame_progressive(&mut w, &[7u8; 50]).unwrap();
        assert_eq!(w.written, 54);
    }

    #[test]
    fn partial_read_keeps_the_wire_prefix() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let (mut s, _) = listener.accept().unwrap();
        s.write_all(&32u32.to_be_bytes()).unwrap();
        s.write_all(&[5u8; 16]).unwrap();
        drop(s);
        match read_frame_partial(&mut client) {
            Ok(bytes) => panic!("expected a partial frame, got {} bytes", bytes.len()),
            Err(FrameError::Partial { payload }) => assert_eq!(payload.len(), 16),
            Err(other) => panic!("expected Partial, got {other}"),
        }
    }

    #[test]
    fn partial_frame_error_renders() {
        let e = FrameError::Partial { payload: vec![1, 2, 3] };
        assert_eq!(e.to_string(), "partial frame transfer (3 bytes)");
    }
}
