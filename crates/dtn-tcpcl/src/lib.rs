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
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "io error: {e}"),
            FrameError::TooLarge(n) => write!(f, "frame too large: {n}"),
            FrameError::Closed => write!(f, "connection closed"),
            FrameError::Protocol(m) => write!(f, "protocol error: {m}"),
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
