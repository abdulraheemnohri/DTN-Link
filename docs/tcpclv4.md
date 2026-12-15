# TCPCLv4 (RFC 9174) — session protocol

DTN-Link implements the TCP convergence-layer protocol version 4 at the
wire level in `crates/dtn-tcpcl/src/v4.rs`, with an SDNV codec in
`crates/dtn-tcpcl/src/sdnv.rs`.

## Implemented

- Contact header (RFC 9174 section 4.2): magic "dtn!" + version 4.
- SESS_INIT / SESS_ACK handshake (section 4.6): contact flags,
  keepalive interval (negotiated as the minimum of both offers) and
  session EIDs.
- SESS_REFUSE: sent when an unsupported contact version arrives.
- KEEPALIVE (section 5.1.1).
- MSG_REJECT (section 5.1.2) for unknown message types.
- Bundle transfers (section 5.2): XFER_INIT announces the transfer id
  and total length, one or more XFER_SEGMENTs carry the data — a
  single START/END segment with the RFC's minimum-overhead policy
  (section 3.6) or chunked segmentation with `send_bundle_chunked`;
  every XFER_SEGMENT carries its data length as an SDNV between the
  transfer id and the data octets (section 5.2.2); the receiver
  reassembles the segments and answers one XFER_ACK for the full
  transfer. XFER_REFUSE is decoded and surfaced as an event.
- SESS_TERM (section 6.1) with reason codes.

## Segmentation (Phase 28)

    // RFC 9174 section 3.6 "Predictable Message Sizing" policy:
    let tid = sess.send_bundle_chunked(&bytes, 1400)?; // ~MTU-sized segments
    // first segment carries START, the last carries END, the receiver
    // answers one XFER_ACK covering the full transfer. Session::pump
    // reassembles in arrival order and enforces: START only on the
    // first segment, exactly one END, no overshoot of the announced
    // length, and the END segment landing exactly on it.

`send_bundle` keeps the section 3.6 minimum-overhead single-segment
policy. The data-length SDNV in XFER_SEGMENT is a framing detail of
this crate: both sides of a session always come from the same code,
and each side ignores what it does not send.

## TLS session security (Phase 29)

RFC 9174 section 4.4 is implemented in
`crates/dtn-tcpcl/src/v4_tls.rs` behind the cargo feature `tls`
(rustls + rustls-pemfile + sha2; rcgen as a test-only dependency):

    cargo test -p dtn-tcpcl --features tls

Per the RFC, the TLS handshake completes immediately after the TCP
connection is established and BEFORE the contact header; the whole
TCPCLv4 session then runs inside the TLS channel.

- `TlsServerSetup::from_pem(cert_chain_pem, key_pem)` — accept-side
  setup (PEM chain + private key, no client auth). `upgrade(tcp)`
  wraps an accepted stream and completes the handshake, yielding a
  `TlsServerStream`.
- `TlsClientSetup::pinned(cert_pem, server_name)` — dial-side setup
  with TOFU-style certificate pinning: the SHA-256 fingerprint of the
  peer's leaf certificate DER (`cert_pin(cert_pem)`) is the only
  accepted certificate. TLS-level handshake signatures stay fully
  verified by rustls; only the web-PKI trust decision is replaced by
  the pin, so an impostor without the pinned certificate's private key
  cannot complete the handshake, and any re-issued certificate changes
  the pin and fails closed.
- The TLS streams implement `Read + Write`, so they plug straight
  into `v4::Session::new` — the full session protocol (handshake,
  keepalives, acked transfers incl. chunked segmentation, SESS_TERM)
  runs unchanged inside TLS, and `send_bundle_chunked` is exercised
  over TLS in the tests.

Trust model: the pin replaces the web-PKI chain decision only; it is
the transport-level analogue of the keyring's trust-on-first-use pin
of an Ed25519 key. Bundle-layer authentication (BPSec BIB over the
keyring) remains the application-level identity check.

## Daemon and CLI wiring (Phase 30)

The daemon consumes the TLS layer directly, behind the cargo feature
`tls` (enable with `cargo build -p dtn-link-cli --features tls`):

    # Node B — accept TLS contacts (PEM certificate chain + key)
    dtn-link daemon --listen 0.0.0.0:4556 --tls-cert node-b.pem --tls-key node-b-key.pem

    # Node A — dial B over TLS, pinning B's certificate
    dtn-link daemon --listen 0.0.0.0:4557 --peers node-b.example.net:4556 \
        --tls-pin 9f86d081884c7d65... --tls-name node-b.example.net

- `--tls-cert <pem>` + `--tls-key <pem>` — accept side: every
  incoming contact is upgraded to TLS before the contact header
  (RFC 9174 section 4.4) and runs as a full TCPCLv4 session.
- `--tls-pin <hex|@cert.pem>` — dial side: outgoing contacts dial
  TLS and pin the peer certificate to the SHA-256 fingerprint (64
  hex characters, or `@cert.pem` to compute the pin from a PEM
  file; `dtn_daemon::tls_pin_from_spec`). `--tls-name` sets the
  TLS server name (SNI), defaulting to `localhost`.
- Fail closed: TLS flags on a binary built without the `tls`
  feature abort the daemon instead of silently downgrading the
  contacts to plain TCP.

## Mutual TLS client certificates (Phase 31)

The TLS layer now supports client-certificate authentication in the
same pin-per-certificate style as the server pin:

- Accept side: `TlsServerSetup::from_pem_with_client_auth(chain_pem,
  key_pem, client_pins)` builds a rustls `ServerConfig` with a
  custom `ClientCertVerifier` (`PinnedClientVerifier`). Client auth
  is MANDATORY (rustls default `client_auth_mandatory = true`): a
  contact without a client certificate fails the handshake, and so
  does a certificate whose leaf DER does not match one of the pinned
  SHA-256 fingerprints. TLS-level handshake signatures remain fully
  verified by rustls; only the chain-of-trust decision is replaced
  by the pin.
- Dial side: `TlsClientSetup::pinned_with_client_cert(server_pem,
  name, client_chain_pem, client_key_pem)` (or
  `from_pin_with_client_cert` with a raw 32-byte pin) presents the
  client certificate chain + key while still pinning the server
  certificate exactly as in Phase 29.

Daemon wiring (feature `tls`):

    # Node B — accept TLS contacts, requiring a pinned client certificate
    dtn-link daemon --listen 0.0.0.0:4556 \
        --tls-cert node-b.pem --tls-key node-b-key.pem \
        --tls-client-pin 9f86d081...        # repeatable; @cert.pem also allowed

    # Node A — dial B over TLS and present OUR client certificate
    dtn-link daemon --listen 0.0.0.0:4557 --peers 127.0.0.1:4556 \
        --tls-pin 6d1f3a55... --tls-name localhost \
        --tls-client-cert node-a.pem --tls-client-key node-a-key.pem

Fail-closed rules: client auth configured without at least one pin
is a config error; a dial-side `--tls-client-cert` without
`--tls-client-key` (or vice versa) aborts at startup; a missing or
unpinned client certificate fails the TLS handshake on both sides.

## Well-known-port discovery + automated certificate issuance (Phase 41)

The last two open TCPCLv4 TLS items are implemented in
`dtn-tcpcl::v4_tls` + `dtn-tcpcl::v4_tls_ca` (cargo feature `tls`):

- Well-known-port TLS discovery (RFC 9174 sections 4.4 + 8.1):
  `WELL_KNOWN_PORT` (4556) + `is_tls_well_known_port` tell a dialing
  entity when TLS is expected; `dial_discovered(host, port,
  DialSecurity::Plain|Pinned|Tofu)` connects and secures the stream,
  yielding a `DiscoveredStream` (plain or TLS, Read + Write) that
  drops into `Session::new`. `TofuClientSetup::new(name)
  .upgrade(stream)` completes the handshake accepting the server
  certificate (TLS signatures still fully verified) and reports its
  `peer_pin` so the second contact can be pinned with
  `TlsClientSetup::from_pin`. On the accept side,
  `accept_detected(stream, &setup)` peeks the first octet (a TLS
  ClientHello starts 0x16) and serves TLS and plaintext peers on the
  same port.
- Automated certificate issuance (RFC 9174 sections 4.4.2 + 4.4.5):
  `AutoCertStore::open(dir)` creates a local CA (self-signed,
  unconstrained) plus the node's end-entity certificate (CN = node
  name, DNS SAN, signed by the CA) on first start, persisting
  ca-cert.pem / ca-key.pem / <node>-cert.pem / <node>-key.pem with
  atomic writes, and reuses them afterwards;
  `IssuedCert::cert_chain_pem()` is a ready
  `TlsServerSetup::from_pem` chain. The
  `dtn-link daemon --tls-auto <dir>` flag wires this into the accept
  side; peers pin the issued leaf exactly like an operator-supplied
  certificate.

## Not implemented yet (honest scope)

- Certificate revocation and automated CA distribution: the CA key
  lives next to the node certificate (single-node trust anchor,
  matching the per-node TOFU keyring model); peers learn the leaf
  pin out of band or via TofuClientSetup on the first contact.
- RFC 9174 section 4.4.1's bundleEID otherName SAN form is not
  emitted (rcgen has no otherName support); the node EID continues
  to travel in the SESS_INIT and the certificate authenticates the
  transport.

## Using the session driver

    use dtn_tcpcl::v4::{Event, Session};

    let mut sess = Session::new(stream, "dtn://node-1", 30);
    sess.handshake(true)?;            // active side; passive uses false
    let tid = sess.send_bundle(&bundle_bytes)?;
    while let Some(event) = sess.pump()? {
        match event {
            Event::Acked { transfer_id, .. } if transfer_id == tid => break,
            Event::Bundle(bytes) => { /* store via the node engine */ }
            _ => {}
        }
    }
    sess.send_sess_term(0, 0)?;

The daemon uses this via `exchange_v4()`, which performs the full
contact: handshake, acked outbound transfers selected by the routing
engine, inbound bundles stored through the node engine, and a clean
SESS_TERM shutdown.

Over TLS (feature `tls`), pass the upgraded stream to `Session::new`
instead of the raw TCP stream:

    let tls = TlsClientSetup::pinned(&peer_cert_pem, "gateway.example.net")?
        .upgrade(tcp_stream)?;
    let mut sess = Session::new(tls, "dtn://node-1", 30);
## Per-segment acknowledgments and reactive fragmentation (Phase 39)

The receiver now acknowledges every accepted segment, not only the
transfer-completing one, whenever the sender negotiated the
segment-ack contact flag (RFC 9174 section 5.2.2): each XFER_ACK
carries the cumulative received count and the flags of the segment it
acknowledges. A sender that only waits for the final ack is
unaffected, so the daemon's `exchange_v4()` loop is unchanged.

Senders that want interruption-safe transfers use
`Session::send_bundle_progressive`, which waits for each segment's
XFER_ACK before sending the next:

    let prog = sess.send_bundle_progressive(&bytes, 1400)?; // ~MTU segments
    assert!(prog.complete());

If the link fails midway, the call fails with
`SessionError::PartialTransfer { transfer_id, acked, total }` instead
of a plain I/O error, and `TransferProgress::unacked_tail(&data)`
yields the bytes the peer never acknowledged. Those bytes are
retransmitted as a fresh transfer over a new session with
`Session::send_bundle_resumed(&tail, 1400)` (reactive fragmentation,
RFC 9174 section 5.2.2): only the lost remainder crosses the
re-established link, and the receiver reassembles it like any other
bundle. A peer refusal surfaces as `SessionError::Refused`.

Honest scope: the daemon keeps the plain per-contact `send_bundle`
loop (resuming a partial transfer is the caller's decision, because
re-queueing the tail into the storage engine is a routing-policy
choice); per-segment acks are emitted only when the sender negotiated
the segment-ack contact flag, so older peers are unaffected.

## Session and transfer extension items (Phase 40)

RFC 9174 sections 4.8 and 5.2.5 extension items are implemented in
`dtn_tcpcl::v4`:

- `ExtensionItem` models one session extension block (SEB): an SDNV
  extension type, optional data octets and the CRITICAL flag.
  `encode_extension_item` / `encode_extension_chain` emit the full SEB
  form (flags octet, SDNV type, SDNV length, data) with
  END-OF-EXTENSIONS set on the last item of a chain;
  `decode_extension_item` / `decode_extension_chain` parse them back,
  rejecting reserved flag bits and truncated data.
- Session extensions (section 4.8) ride in the contact header, after
  the version octet and before SESS_INIT:
  `Session::with_session_extensions` offers them and the peer's chain
  lands in `Session::peer_session_extensions`. The chain is sent in
  the same flush as the SESS_INIT that follows it, so the receiver's
  parse never blocks on a future message. A critical item the
  receiving entity cannot process fails the session with
  `SessionError::UnsupportedExtension` after a SESS_REFUSE.
- Transfer extensions (section 5.2.5) are appended to the final (END)
  XFER_SEGMENT by `Session::send_bundle_with_extensions(data,
  segment_size, &items)`; the receiver exposes the chain of the most
  recent segment as `Session::last_transfer_extensions` (for a
  completed transfer, the items that traveled with the bundle). A
  critical item the receiver cannot process refuses the transfer with
  XFER_REFUSE (reason 0, `XFER_REFUSE_UNKNOWN`) and raises
  `SessionError::UnsupportedExtension`; non-critical unknown items are
  kept and surfaced to the application.
- XFER_REFUSE reason codes (section 5.2.4 / the IANA registry):
  `XFER_REFUSE_UNKNOWN` (0), `XFER_REFUSE_COMPLETED` (1),
  `XFER_REFUSE_NO_RECEIVER` (2), `XFER_REFUSE_RESOURCE_EXHAUSTED` (3).
- An empty chain encodes nothing: sessions and transfers that do not
  use extensions have the exact Phase 39 wire format.

Honest scope: no extension type is registered or interpreted by
DTN-Link itself (the IANA extension-type registries are empty); the
machinery is the interoperable framing plus the critical-item refusal
policy. A peer that never sends SEBs is fully compatible.

## Persisted dial-side TOFU pin store (Phase 42)

Phase 41 taught the dial side to LEARN a peer certificate pin
(`TofuClientSetup`), but nothing persisted it. Phase 42 closes that
half of TOFU in the daemon (`dtn-daemon::pin_store`):

- `TofuPinStore::open(path)` loads (or creates) a line-based store:
  one `host pin-hex` entry per line, `#` comments allowed, malformed
  lines skipped on load (never fatal).
- `learn(host, pin)` persists atomically (temporary file + rename,
  like the Phase 41 AutoCertStore), so a crash never loses trust
  data; `pin_for(host)` is the enforcement lookup;
  `remove(host)` forgets.
- Dial policy (`sync_peers` + `tls_pin_store_sync`): peers on the
  well-known TCPCL port 4556 (RFC 9174 sections 4.4 + 8.1) are
  dialed with TLS — a stored pin is ENFORCED
  (`TlsClientSetup::from_pin` fails the handshake closed against any
  other certificate, so a MITM with a different certificate fails),
  an unknown peer is learned with `TofuClientSetup` and its pin is
  persisted for every later contact, across restarts. Peers on any
  other port stay plaintext, so existing non-TLS deployments are
  unaffected. An explicit `--tls-pin` (Phase 30) always wins.

The CLI wires it with:

    dtn-link daemon --listen 0.0.0.0:4556 \
      --peers gateway.example.net:4556 \
      --tls-pin-store ~/.dtn-link/tls-pins.txt

Honest scope: pins are keyed by the dial host (the peer EID is only
known after the TCPCLv4 handshake, which already rides inside the
TLS session); Phase 43 adds the `dtn-link tls pins list` and
`dtn-link tls pins remove` management commands over the same store. The store trusts
the local disk exactly like the keyring does.

## bundleEID otherName certificates + TLS pin management (Phase 43)

RFC 9174 section 4.4.1 defines how a TLS certificate binds a
bundle-protocol EID: the EID URI travels in a subjectAltName
GeneralName of the otherName form, typed by id-on-bundleEID
(1.3.6.1.5.5.7.8.10) and valued as an IA5String. Phase 43 closes the
last open TCPCLv4 item with a small, dependency-free codec:

- `dtn-tcpcl::v4_tls_eid` (feature "tls"):
  `san_extension_value(dns, eid)` encodes the GeneralNames SEQUENCE
  (optional dNSName + the bundleEID otherName) that an issuer drops
  into the subjectAltName extension value;
  `bundle_eid_other_name(eid)` encodes the otherName GeneralName
  itself; `san_from_cert_der` walks an X.509 certificate with a
  hand-rolled DER TLV walker (no x509 parser dependency) and returns
  the certificate's dNSName SANs and bundleEID SAN;
  `bundle_eid_from_cert_pem` is the PEM convenience wrapper.
- `dtn-tcpcl::v4_tls_ca::AutoCertStore::ensure_node_cert_eid` issues
  the local-CA node certificate with the combined dNSName +
  bundleEID otherName SAN (rcgen has no otherName SAN type, so the
  whole GeneralNames value is supplied as a custom extension).
  `ensure_node_cert` keeps the DNS-only form for compatibility.
- `dtn_daemon::tls_auto_server_pem_with_eid(dir, eid)` binds the
  daemon's node EID into the auto-issued certificate; the CLI
  `--tls-auto` path reads the node EID and passes it, so a
  certificate issued after `dtn-link init` carries the node's
  bundle-layer identity. The certificate is cached per node name, so
  the EID matters only on the first issue.

The pin store gained its management commands:

    dtn-link tls pins list [--pin-store file]
    dtn-link tls pins remove <host> [--pin-store file]

(default store: ~/.dtn-link/tls-pins.txt, the documented daemon
example; fail-closed without the cargo feature "tls").

Honest scope: the codec recovers the peer's bundleEID from its
certificate, but nothing yet ENFORCES a match against the expected
peer EID — the Phase 44 dial-side enforcement closes that gap (below). Both features
require the cargo feature "tls".

## Dial-side bundleEID SAN enforcement (Phase 44)

Phase 43 recovered the peer's bundleEID from its certificate but
nothing enforced it. Phase 44 closes that: the dial side can require
the peer certificate to carry the expected EID as its bundleEID
otherName SAN (RFC 9174 section 4.4.1), and the check runs inside the
TLS upgrade itself — after the handshake completes, before the stream
is handed back and before any TCPCL contact header is exchanged, so a
peer presenting a different (or no) bundleEID never reaches the
bundle layer:

    let tls = TlsClientSetup::from_pin(pin, "gateway.example.net")?
        .with_expected_eid(Some("dtn://gateway.example.net/".into()))
        .upgrade(tcp_stream)?;

A mismatch fails the upgrade with
`TlsError::EidMismatch { expected, presented }` (presented is the
certificate's bundleEID, None when it carries none). The TOFU dial
side enforces the same way (`TofuClientSetup::with_expected_eid`), and
`TofuUpgrade::peer_eid` reports the certificate's bundleEID so the
caller can record it.

The daemon wires this on both TLS dial paths:

    dtn-link daemon --peers gateway.example.net:4556 \\
      --tls-pin-store ~/.dtn-link/tls-pins.txt \\
      --tls-expect-eid dtn://gateway.example.net/

- an explicit `--tls-pin` dial enforces `TlsPeerPin::expected_eid`,
- the pin-store dial path enforces the daemon-wide
  `--tls-expect-eid` on both legs: the first-contact TOFU learn (a
  wrong certificate is refused before any pin is persisted) and every
  stored-pin contact afterwards; failed contacts land in the contact
  log.

Honest scope: the expectation is per daemon (one EID for all
TLS-dialed peers), matching the single-gateway deployment the pin
store documents; Phase 45 (below) adds per-peer expectations.
Without `--tls-expect-eid` the dial side behaves exactly as before.
Both features require the cargo feature "tls".

## Per-peer bundleEID expectations (Phase 45)

Phase 44 enforced one EID for every TLS dial of a daemon. Phase 45
makes the expectation per peer (RFC 9174 section 4.4.1), which is
what a multi-gateway deployment needs: one persisted pin store
(`--tls-pin-store`), several gateways behind it, each carrying a
DIFFERENT bundleEID in its certificate.

The daemon takes repeatable specs:

    dtn-link daemon \
      --peers gw-a.example.net:4556,gw-b.example.net:4556 \
      --tls-pin-store ~/.dtn-link/tls-pins.txt \
      --tls-expect-peer-eid gw-a.example.net:4556=dtn://gw-a.example/ \
      --tls-expect-peer-eid gw-b.example.net:4556=dtn://gw-b.example/

Resolution per dial (dtn_daemon::expected_eid_for):

- an exact "host:port" match wins,
- otherwise a bare-host spec ("gw-a.example.net=dtn://gw-a.example/")
  applies to every port of that host,
- otherwise the daemon-wide `--tls-expect-eid` applies,
- otherwise no bundleEID is enforced (the pin still is).

The check stays inside the TLS upgrade — a peer presenting a
different (or no) bundleEID never reaches the TCPCL contact header,
its pin is never persisted on a TOFU learn, and the failed contact
lands in the contact log. Fail-closed without the cargo feature
"tls".

Honest scope: per-peer expectations apply to the pin-store dial path
(the multi-gateway shape); an explicit `--tls-pin` dial is by
construction a single peer and keeps `--tls-expect-eid`. The pin
store itself is host-keyed, so two ports of the same host share one
pin while their expectations are resolved per dial address.

## Automatic reactive-fragmentation resume (Phase 46)

Phase 39 gave the session layer per-segment XFER_ACKs and the
`send_bundle_progressive` / `send_bundle_resumed` pair; Phase 46 wires
them into the daemon's real contact loop so a transfer interrupted
mid-flight resumes from storage instead of restarting from zero.

Sender side (`dtn-daemon::exchange_v4_counted`):

- every outbound bundle now crosses the link with
  `send_bundle_progressive` at `DAEMON_SEGMENT_SIZE` (1300 bytes per
  XFER_SEGMENT, per-segment acked, RFC 9174 section 5.2.2);
- inbound bundles the peer pushes while a transfer is in flight are
  buffered by the session layer (`Session::take_deferred_inbound`)
  instead of being dropped;
- when a transfer ends with `SessionError::PartialTransfer`, the
  unacknowledged tail of the wire encoding is stored back into the
  bundle store as a BPv7 reactive-fragment bundle
  (`dtn-bpv7::Bundle::fragment_tail`, RFC 9171 section 4.2.1 style:
  the payload block carries `[crc-type, [offset, total], tail,
  [orig-creation-ts]]`), and the contact continues with the remaining
  bundles instead of failing whole.

Receiver side:

- an inbound transfer that ends partway (peer terminated or the link
  died) is retained by the daemon per peer EID
  (`Session::take_incoming_partial` + the daemon's partial-prefix
  store);
- when a reactive fragment from that peer later continues the
  retained prefix exactly (offset and total must match, the
  reassembled bytes must decode as a complete bundle —
  `dtn-bpv7::reassemble_from_prefix`), the original bundle is
  reassembled and stored through the normal security filter.

Honest scope: the original bundle stays queued under the epidemic
policy, so the next contact may still resend it in full alongside the
tail fragment (the receiver deduplicates); Phase 47 below withholds the full transfer for a peer with a pending resume fragment. Fragment metadata rides in the fragment
bundle's payload block, so fragment bundles are ordinary signed/
verified bundles for BPSec and the store.


## Fragment-aware epidemic suppression (Phase 47)

Phase 46 left one inefficiency open: under plain epidemic, a later
contact with a peer that has a pending resume fragment is still
offered BOTH the tail fragment and the full original (correct, but the
receiver already holds the wire prefix and reassembles from the
fragment alone).

Sender side (`dtn-daemon::exchange_v4_counted`):

- when a transfer is interrupted and its unacked tail is stored as a
  reactive fragment, the original bundle's identity (source EID +
  creation timestamp) is recorded in a per-peer pending-resume
  registry;
- on every later contact with that peer, `suppress_withheld_originals`
  filters the epidemic selection: whole bundles whose identity has a
  pending resume fragment are withheld and logged, only the tail
  fragment crosses the link, and the fragment-aware receiver
  reassembles the original from its retained prefix;
- fragment bundles themselves are never withheld — they are what
  completes the transfer.

Clearing the suppression:

- the fragment transfer completing clears the entry (the fragment's
  `FragmentInfo::orig_ts` names the original, so either side of the
  record/clear pair resolves the same identity);
- the full original getting through anyway (a peer that never retained
  a prefix, or an older implementation) also clears the entry, so the
  resume is considered obsolete;
- entries are peer-keyed: suppression for one contact never withholds
  the bundle from other peers, and cross-contact duplication to OTHER
  peers stays plain epidemic.

Honest scope: the registry is in-process daemon state; restarting the
daemon forgets pending entries and falls back to plain epidemic
(correct, only wasteful). The gateway and federation sweep paths do
not suppress yet (the roadmap's next item).
