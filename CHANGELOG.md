## 0.56.0 (2026-12-25)

Phase 57 — LoRa link-kind diagnostics coverage: lora:// radio
contacts are now a first-class kind, completing the radio-link
diagnostics family (bt / wfd / lora).

- dtn-diagnostics: ContactLog Kind gains the Lora ("lora") link
  family; kind_totals() reports it zero-filled like every other
  family; the kind-totals test pins the new family and its counts.
- dtn-daemon::lora: lora_contact_logged and the dial-side
  fail-closed paths tag their contact-log writes with Kind::Lora
  (previously Kind::Peer), so the doctor and the management
  snapshots can tell LoRa radio traffic from TCP traffic.
- dtn-management: NodeSnapshot::scan_node publishes contacts_lora
  from the contact log (present, zero, even without radio contacts).
- CLI: dtn-link doctor "Contacts by link kind" now lists lora.
- Updated tests (kind totals + contact-logged kind assertion);
  docs/diagnostics.md; architecture.md roadmap; workspace 0.56.0.

successfully downloaded text file (SHA: 610bae3705548e329832e54685f489ac29d74cf7)## 0.55.0 (2026-12-24)

Phase 56 — radio-link diagnostics coverage: bt:// and wfd://
contacts are now a first-class kind in the diagnostics and
management planes.

- dtn-diagnostics: ContactLog Kind gains the Bluetooth ("bt") and
  WifiDirect ("wfd") link families; ContactLog::kind_totals()
  reports per-kind (contacts, successful) totals in declaration
  order, zero-filled so every family is always visible.
- dtn-daemon::bt_wfd: bluetooth_contact_logged / bluetooth_contact /
  wifi_direct_contact now tag their contact-log writes with the
  Bluetooth / Wi-Fi Direct kind on the success and failure paths
  alike, so the doctor and the management snapshots can tell radio
  traffic from TCP traffic.
- dtn-management: NodeSnapshot::scan_node publishes contacts_bt and
  contacts_wfd metrics from the contact log (present, zero, even
  without radio contacts), so inventory totals stay aligned.
- CLI: dtn-link doctor prints a "Contacts by link kind" section.
- 5 new tests; docs/diagnostics.md; architecture.md roadmap;
  workspace 0.55.0.

## 0.54.0 (2026-12-23)

Phase 55 — Bluetooth / Wi-Fi Direct contacts in the daemon and CLI:
platform radio links now dial through the same contact path as TCP
and LoRa peers.

- dtn-daemon::bt_wfd: `exchange_bt_counted` runs the full TCPCL-lite
  contact protocol (EID greeting, optional Ed25519 hello-key TOFU
  learning + signed key-rotation announcement, epidemic suppression,
  counted send/receive loops, fragment-aware receive) over
  length-prefixed frames on any Bluetooth SPP / RFCOMM byte stream.
- `bt://<device>[@<baud>]` and `wfd://<host>[:<port>]` peer
  addresses parse into RadioPeer (Bluetooth / Wi-Fi Direct group
  owner); daemon `--peers` entries in either form dial on the normal
  sync schedule through `bt_wfd::dial` with the standard contact-log
  write. A `wfd://` contact is the plain TCP daemon exchange over a
  connected socket (a Wi-Fi Direct group is an ordinary IP network).
- CLI: `dtn-link bt <device>[@baud] [--insecure]` and
  `dtn-link wfd <host>[:port] [--insecure]` one-shot contacts
  through the shared bluetooth_contact / wifi_direct_contact entry
  points.
- Fail-closed: without the `bt` cargo feature the Bluetooth dial
  logs a failed contact instead of pretending to open a device.
- 7 new tests over in-memory links and real loopback TCP;
  docs/adapters.md; architecture.md roadmap; workspace 0.54.0.
## 0.53.0 (2026-12-22)

Phase 54 — LoRa contacts in the daemon and CLI: off-grid nodes now
dial serial radio links through the same contact path as TCP peers.

- dtn-daemon::lora: `exchange_lora_counted` runs the full TCPCL-lite
  contact protocol (EID greeting, optional Ed25519 hello-key TOFU
  learning + signed key-rotation announcement, epidemic suppression,
  counted send/receive loops, fragment-aware receive) over KISS
  framing with MTU segmentation (dtn-transport::mtu::MtuCodec), so
  any bundle size crosses a 222-byte radio payload budget.
- `lora://<device>[@<baud>][?mtu=<n>]` peer addresses: parse_lora_peer
  recognizes radio links in the existing daemon `--peers` list, so
  the sync scheduling, contact logging and peer-identity handling
  dial radios with no new configuration plumbing. A below-minimum
  MTU keeps the default (fail-closed); empty devices and non-lora
  addresses never parse.
- `dial` opens the real serial port under the cargo feature "lora";
  built without it the link is skipped with a fail-closed log entry
  instead of silently pretending to dial.
- `lora_contact_logged` is the shared daemon/CLI one-contact entry
  point with the standard contact-log write (peer EID, direction,
  outcome, counters); a failed contact is logged as failed and never
  breaks on log errors.
- CLI: `dtn-link lora <device>[@baud] [mtu] [--insecure]` parses the
  same link spec, opens the serial port, runs one secured (keyring +
  TOFU) or plaintext contact and prints the peer EID with the
  sent/received counters; fail-closed without the lora feature.
- Honest scope: the radio path has no per-segment acknowledgements
  and no progressive-write accounting, so an interrupted transfer is
  not stored as a reactive-fragment resume here (the TCP-lite and
  TCPCLv4 paths keep that behavior); the peer engine dedups on
  (source EID, creation timestamp), so a repeated full send is safe.
- Tests (6): link-spec parsing (device paths, baud, mtu, minimum,
  rejects), invalid-MTU rejection before any I/O, two-way bundle
  exchange over an in-memory link, multi-MTU segmentation with
  counted totals, hello-key TOFU on both sides, and the contact-log
  outcome write (success and failure).

## 0.52.0 (2026-12-21)

Phase 53 — MTU-aware LoRa/serial transport: off-grid nodes without
TCP/IP now carry full bundles over small-frame radios.

- dtn-transport::mtu: `MtuCodec` wraps any FrameCodec so no link
  frame exceeds the radio's payload budget — payloads that fit
  travel unsegmented; larger ones split into first/more/last frames
  tagged with a per-payload sequence number and are reassembled on
  the receive side before the exchange sees them. Fail-closed:
  fragment protocol violations (orphan continuation,
  mid-reassembly restart, sequence mismatch, unknown tag, short
  frame, oversized reassembly) abort the exchange instead of
  delivering half a bundle; the reassembly ceiling defaults to
  MAX_FRAME and resets after each completed payload.
- dtn-transport::lora: `exchange_mtu` / `exchange` run the
  standard KISS contact over any byte stream carrying KISS frames
  with every bundle segmented to the radio MTU (default 222 bytes);
  `retry` re-exported for intermittent radios; with the "serial"
  feature, `contact` / `contact_with_retry` open real LoRa TNC /
  radio-modem serial ports.
- 14 new tests (codec segmentation/reassembly over KISS and
  length-prefix inners, wire MTU bounds, fail-closed fragment
  rules, back-to-back payloads, end-of-batch passthrough, two-way
  LoRa contacts with multi-MTU bundles over memory and real TCP
  links).
- docs/adapters.md MTU + LoRa sections; architecture roadmap Done/
  Next; workspace 0.52.0.

## 0.51.0 (2026-12-20)

Phase 52 — the Phase 51 transfer-resume dashboard wired into the
platform shells, so the resume state actually renders on every
frontend:

- Android shell: `Native.transferStats` JNI declaration (matching the
  Phase 51 jni_shim symbol), `DtnFfi.transferStats(logPath)` on the
  safe handle wrapper, and `Messages.parseTransferStats` with the
  typed `TransferStat` model over the exact FFI JSON shape (peer,
  contacts, successful, last_contact, sent, received, resumes,
  unreachable); JVM tests for the shape, ordering, the empty-array
  case and fail-closed malformed input.
- iOS shell: the CDtnFfi copy of dtn_app_ffi.h synced with the Phase
  51 `dtn_app_transfer_stats` declaration, `TransferStat` in
  DtnModels (strict decoding, fails closed),
  `DtnFfi.transferStats(logPath:)` over the C ABI with the usual
  `dtn_string_free` discipline, Swift model tests mirroring the
  Android suite.
- Desktop shell: `dtn-shell /stats <contacts.db>` renders the
  per-peer contact/transfer/resume table (unreachable peers marked);
  the dtn-ffi self test covers the new ABI surface (missing log = [],
  NULL log path = recorded error).
- docs/apps.md Phase 52 section; workspace 0.51.0.

## 0.50.0 (2026-12-19)

Phase 51 — transfer-resume dashboard over the app engine and the FFI:

- dtn-app: `TransferStat` + `App::transfer_stats(log_path)` /
  `render_transfer_stats` read the daemon contact log (Phase 50
  per-peer contact + resume counters, most recently contacted first);
  a missing log file is an empty dashboard, the log is never written
  through this surface.
- dtn-ffi: `dtn_app_transfer_stats(handle, log_path)` C ABI entry
  point (JSON array, `dtn_app_ffi.h` declared) with JNI shim parity
  (`Native.transferStats`); dtn-ffi gains the dtn-diagnostics
  dependency. Two new C-ABI tests over a real contact log.

## 0.49.0 (2026-12-18)

Phase 50 — transfer-resume state surfaced in the management plane:
operators can now see how much traffic reactive fragmentation is
saving on satellite and inter-region links.

- dtn-diagnostics: ContactRecord carries a `resumes` counter
  (reactive-fragment resume transfers recorded during the contact)
  with a SQLite migration for older contact databases; PeerSummary
  aggregates it as `total_resumes`.
- dtn-daemon: ContactCounts gains `resumes` and `failed`; the shared
  `store_resume_fragment` helper reports whether the tail was stored,
  the v4 PartialTransfer arm counts the stored resume, and the
  TCPCL-lite exchange now reports its counters (including the stored
  resume) even when the contact ends mid-transfer instead of dropping
  them on the error path — such contacts are logged as failed via
  `failed` (serve and sync paths honour the flag).
- dtn-gateway: gateway contacts log the resume counter and honour the
  failed flag.
- dtn-management: NodeSnapshot::scan_node publishes `resumes_stored`
  from the contact log, so `dtn-link manage publish` snapshots carry
  the resume totals into the network inventory (and network totals).
- cli: `dtn-link doctor` shows the per-peer resume counter.
- Tests: resume-counter aggregation and the pre-resumes database
  migration in dtn-diagnostics, the management scan surfacing
  `resumes_stored` (encode/decode round trip included), the daemon
  contact-log resume write with failed counts, and the
  `store_resume_fragment` return contract.

## 0.48.0 (2026-12-17)

Phase 49 — reactive-fragmentation resume on the TCPCL-lite path: an
interrupted satellite/inter-region transfer no longer restarts from
zero on the gateway and federation contact paths.

- dtn-tcpcl: `write_frame_progressive` reports the payload bytes
  already written when a frame send fails partway
  (FrameError::Partial), and `read_frame_partial` reports the bytes
  read so far when an inbound frame ends partway, instead of
  discarding them. Both work over any writer/reader where applicable.
- dtn-daemon: `exchange_counted` (the TCPCL-lite exchange every
  gateway and federation contact runs) now sends with progressive
  writes — a transfer interrupted mid-flight stores its unacked tail
  back into the bundle store as a BPv7 reactive fragment through the
  shared `store_resume_fragment` helper and records the pending
  resume, so the next contact retransmits only the lost bytes.
- dtn-daemon: the lite receive loop retains the wire prefix of frames
  that ended partway per peer and reassembles a continuing fragment
  into the original (fragment-aware receive on the lite path,
  preloaded hello frame included). The v4 PartialTransfer arm now
  uses the same shared helper (no behavior change).
- Tests: progressive-write accounting against a faulting writer,
  partial-read prefix retention over a real socket, a real-TCP
  truncated-frame stash + fragment resume round trip, and the shared
  fragment-store helper (pending resume recorded, suppression
  withholds the original, other peers unaffected).

## 0.47.0 (2026-12-16)

Phase 48 — fragment-aware suppression on the gateway and federation
sweep paths: satellite/inter-region contacts no longer re-offer full
originals that have a pending resume fragment for the contacted peer.

- dtn-daemon: `exchange_counted` (the TCPCL-lite exchange every
  gateway and federation contact runs) now applies the Phase 47
  `suppress_withheld_originals` filter after the peer hello: whole
  bundles with a pending resume fragment for the contacted peer are
  withheld, only the tail fragment is offered, and a completed send
  clears the pending entry (a sent fragment clears the original via
  `FragmentInfo::orig_ts`, a sent original clears itself).
- dtn-daemon: the pending-resume registry gains a small public surface
  (`record_pending_resume_for`, `pending_resume_for`) over the same
  registry the v4 transfer path records into, so gateway and
  federation tooling can inspect and seed the suppression state.
- Tests: a two-contact TCPCL-lite loopback (only the fragment on the
  first contact, original + fragment on the next), a gateway
  `contact_counted` suppression round trip, and a federation sweep
  that pushes only the resume fragment to the contacted gateway peer.

## 0.46.0 (2026-12-15)

Phase 47 — fragment-aware epidemic suppression: a peer with a pending
resume fragment is no longer offered the full original alongside it.

- dtn-daemon: when a transfer to a peer is interrupted and its unacked
  tail is stored as a reactive fragment (Phase 46), the original
  bundle identity is recorded in a per-peer pending-resume registry.
  On later contacts with that peer, `exchange_v4_counted` withholds
  whole bundles whose identity has a pending resume fragment
  (`suppress_withheld_originals`) and offers only the tail fragment,
  which the fragment-aware receiver reassembles into the original.
- The pending entry is cleared when the fragment transfer completes
  (matched through `FragmentInfo::orig_ts`, so the receiver-side
  fragment names the original) and when the full original gets through
  anyway (resume obsolete). Entries are peer-keyed, so suppression
  never affects other peers, and fragment bundles themselves are never
  withheld.
- Tests: registry keying by peer/original with dedup, suppression
  round trip over a hand-built epidemic selection (original withheld,
  fragment offered, cleared via the fragment), and a store-level
  `select_outbound` + suppression round trip over real bundles.

## 0.45.0 (2026-12-14)

Phase 46 — automatic reactive-fragmentation resume: a v4 transfer
interrupted mid-flight now resumes from storage instead of restarting
from zero.

- dtn-bpv7: `Bundle::fragment_tail` builds a reactive-fragment bundle
  (RFC 9171 section 4.2.1 style) — a fresh, self-contained bundle
  addressed like the original whose payload block carries
  `[crc-type, [offset, total], tail, [orig-creation-ts]]` with the
  tail of the original transfer's wire encoding;`Bundle::fragment_info`
  recovers the metadata, and `reassemble_from_prefix` reassembles the
  original wire encoding when a fragment continues a retained prefix
  exactly (offset + total must match, the result must decode).
- dtn-tcpcl::v4: bundles the peer pushes while a progressive transfer
  is in flight are buffered (`Session::take_deferred_inbound`) instead
  of dropped, and the state of an in-progress inbound transfer survives
  a failed session (`Session::take_incoming_partial`).
- dtn-daemon: `exchange_v4_counted` sends every outbound bundle with
  `send_bundle_progressive` (1300-byte per-segment-acked XFER_SEGMENTs,
  RFC 9174 section 5.2.2); on `SessionError::PartialTransfer` the
  unacked tail is stored back into the bundle store as a fragment
  bundle and the contact continues with the remaining bundles; the
  receiver retains the wire prefix of partial inbound transfers per
  peer EID and reassembles the original through the normal security
  filter when a continuing fragment arrives.
- Tests: fragment codec roundtrip + bad offsets + reassembly
  match/mismatch (dtn-bpv7), deferred-inbound buffering and
  partial-transfer retention across a link failure (dtn-tcpcl),
  fragment-completes-partial-transfer store path, per-peer prefix
  retention and a 50 KB progressive loopback transfer (dtn-daemon).

## 0.44.0 (2026-12-13)

Phase 45 — per-peer dial-side bundleEID expectations (RFC 9174
section 4.4.1) for multi-gateway pin-store deployments.

- dtn-daemon: DaemonConfig::tls_expect_peer_eid holds "peer=eid"
  specs parsed with the new public dtn_daemon::parse_peer_eid_spec
  (peer = a host:port dial address or a bare host; both sides must
  be non-empty; only the first '=' splits). The Phase 42 pin-store
  dial path resolves the expectation per contact with the new
  expected_eid_for helper — an exact host:port match wins over a
  bare-host match — and falls back to the daemon-wide
  DaemonConfig::tls_expect_eid for unlisted peers, so one pin store
  can front gateways with different bundleEIDs. The enforcement
  itself is unchanged Phase 44 machinery inside the TLS upgrade: a
  mismatching or missing bundleEID SAN fails the contact closed
  before any TCPCL traffic, a TOFU learn never persists such a pin,
  and the failed contact is logged. Fail-closed without the tls
  feature.
- cli: `dtn-link daemon --tls-expect-peer-eid <peer=eid>`
  (repeatable, rejected at startup without the tls feature).
- Tests: parse_peer_eid_spec accept/reject cases, exact-addr-over-
  host resolution, and a live two-port loopback dial test (matching
  expectation delivers and learns the pin; a mismatching per-peer
  expectation fails the contact closed and is logged).

## 0.43.0 (2026-12-12)

Phase 44 — dial-side bundleEID SAN enforcement (RFC 9174 section
4.4.1): a TLS peer's certificate must now match the expected peer
EID before any TCPCL traffic flows.

- dtn-tcpcl::v4_tls: TlsClientSetup::with_expected_eid and
  TofuClientSetup::with_expected_eid enforce the certificate's
  bundleEID otherName SAN inside `upgrade`, after the handshake
  completes and before the stream is returned; a different or missing
  SAN fails the upgrade closed with the new
  TlsError::EidMismatch { expected, presented }. TofuUpgrade also
  reports the certificate's bundleEID as `peer_eid`.
- dtn-tcpcl: the Phase 43 v4_tls_eid codec is now declared as a
  public module (it existed as a source file but was never reachable
  from the crate root, so its code and tests never compiled).
- dtn-daemon: DaemonConfig::tls_expect_eid and
  TlsPeerPin::expected_eid wire the enforcement into both the
  explicit --tls-pin dial path and the Phase 42 pin-store dial path
  (TOFU learning included: a wrong certificate is refused before any
  pin is persisted); the TOFU dial prints the learned certificate
  bundleEID; fail-closed without the tls feature.
- cli: `dtn-link daemon --tls-expect-eid <EID>` (rejected at startup
  without the tls feature).
- Tests: matching/mismatching/missing bundleEID SAN on the dial side,
  TOFU peer_eid reporting + enforcement, and pin-store dial legs with
  a matching and an impostor expected EID (pin store untouched, the
  failed contact logged).

successfully downloaded text file (SHA: 9bd5986ff8f6a2f10b36ae11afad432e4a74813f)## 0.42.0 (2026-12-11)

Phase 43 — bundleEID otherName certificates (RFC 9174 section 4.4.1)
and TLS pin management, closing the last open TCPCLv4 item.

- dtn-tcpcl::v4_tls_eid (feature "tls"): a dependency-free DER codec
  for the subjectAltName bundleEID otherName — san_extension_value
  encodes the GeneralNames value (optional dNSName + otherName typed
  by id-on-bundleEID 1.3.6.1.5.5.7.8.10, IA5String EID URI),
  san_from_cert_der walks a certificate with a hand-rolled TLV
  walker (no x509 parser dependency) and recovers the dNSName SANs
  and the bundleEID; bundle_eid_from_cert_pem is the PEM wrapper.
- dtn-tcpcl::v4_tls_ca: AutoCertStore::ensure_node_cert_eid issues
  the local-CA node certificate with the combined dNSName +
  bundleEID otherName SAN (rcgen has no otherName SAN type, so the
  whole GeneralNames value rides as a custom extension);
  ensure_node_cert keeps the DNS-only form for compatibility.
- dtn-daemon: tls_auto_server_pem_with_eid(dir, eid) binds the
  daemon's node EID into the auto-issued certificate.
- cli: the daemon --tls-auto path reads the node EID and passes it;
  new management commands `dtn-link tls pins list` / `remove`
  over the Phase 42 TOFU pin store (default ~/.dtn-link/tls-pins.txt,
  --pin-store to override, fail-closed without the tls feature).
- Tests: six v4_tls_eid tests (rcgen-issued certificates decode to
  the exact EID, EID-only SAN, no-SAN None, dNSName-only None,
  malformed DER rejection, empty-SAN encode panic).
- Docs: README status + component table, docs/tcpclv4.md Phase 43
  section, docs/architecture.md roadmap. Workspace 0.42.0.

## 0.41.0 (2026-12-10)

Phase 42 — persisted dial-side TOFU pin store: the daemon now LEARNS
each well-known-port (4556) peer's TLS certificate pin on the first
contact and ENFORCES the stored pin on every later contact, across
restarts, closing the Phase 41 honest-scope item ("the learned pin
lived only in the caller's hands").

- dtn-daemon::pin_store (feature "tls"): TofuPinStore — a persisted,
  host-keyed store of peer certificate pins (one `host pin-hex` line
  per peer, `#` comments, malformed lines skipped on load), atomic
  temporary-file + rename persistence (a crash never loses trust
  data, like the Phase 41 AutoCertStore), learn/pin_for/remove/
  entries and a 64-hex pin codec.
- DaemonConfig::tls_pin_store + sync_peers dial policy
  (split_host_port + tls_pin_store_sync): peers configured on the
  well-known TCPCL port 4556 (RFC 9174 sections 4.4 + 8.1) are
  dialed with TLS — a stored pin is enforced (TlsClientSetup::
  from_pin fails the handshake closed against any other
  certificate, so a MITM with a different certificate fails), an
  unknown peer is learned via TofuClientSetup (Phase 41) and its
  pin persisted for every later contact. Peers on any other port
  stay plaintext, so existing non-TLS deployments are unaffected;
  an explicit --tls-pin (Phase 30) always wins; the daemon fails
  closed when a pin store is requested without the tls feature.
- cli: `dtn-link daemon --tls-pin-store <file>` (mutually exclusive
  with --tls-pin, rejected without the tls feature), usage text.
- Tests: pin store persistence / no-op re-learn / remove /
  malformed-line tolerance / hex round-trip; host:port +
  well-known-port policy; and a full TLS loopback — first contact
  learns the pin, a restarted store enforces the same pin on the
  second contact, and a different certificate on the same host
  (MITM) fails the pinned handshake closed on both sides.
- Docs: README status + component table, docs/tcpclv4.md Phase 42
  section, docs/architecture.md roadmap. Workspace 0.41.0.

## 0.40.0 (2026-12-09)

Phase 41 — well-known-port TLS discovery (RFC 9174 sections 4.4 +
8.1) and automated certificate issuance (RFC 9174 sections 4.4.2 +
4.4.5), closing the last two open items of the TCPCLv4 honest-scope
note.

- dtn-tcpcl::v4_tls (feature "tls"): WELL_KNOWN_PORT (4556) +
  is_tls_well_known_port; looks_like_tls detects a TLS ClientHello
  first octet (0x16); TofuClientSetup completes the dial-side
  handshake accepting the server certificate (TLS-level signatures
  still fully verified by rustls) and reports the learned leaf pin
  (TofuUpgrade.peer_pin) so later contacts can pin it with
  TlsClientSetup::from_pin; dial_discovered(host, port,
  Plain|Pinned|Tofu) yields a DiscoveredStream (Read + Write) that
  drops into Session::new; accept_detected(stream, &setup) peeks
  the first octet and serves TLS and plaintext peers on the same
  port.
- dtn-tcpcl::v4_tls_ca (feature "tls"): AutoCertStore::open(dir)
  creates a local self-signed CA and the node's end-entity
  certificate (CN = node name, DNS SAN, signed by the CA) on first
  start, persisting ca-cert.pem / ca-key.pem / <node>-cert.pem /
  <node>-key.pem with atomic writes and reusing them afterwards;
  IssuedCert::cert_chain_pem() is a ready TlsServerSetup::from_pem
  chain; peers pin the issued leaf exactly like an
  operator-supplied certificate.
- CLI/daemon: `dtn-link daemon --tls-auto <dir>` issues and serves
  the auto-generated certificate on the accept side (cargo feature
  "tls"; fails closed without it; mutually exclusive with
  --tls-cert/--tls-key).
- 13 new tests: TOFU pin learning, learned-pin second contact,
  accept_detected plain/TLS split + silent-peer failure,
  well-known-port + octet detection; CA create-once/reuse,
  corrupted-CA regeneration, node certificate issued-once/reuse,
  name sanitization, corrupted-key issuance failure, and a full
  TCPCLv4 session over auto-issued certificates; the daemon
  --tls-auto path issues a stable PEM pair and serves a full
  counted TLS contact.
- docs/tcpclv4.md honest-scope note updated (only revocation /
  CA-distribution and the bundleEID otherName SAN form remain
  open).
## 0.39.0 (2026-12-07)

Phase 40 — TCPCLv4 session/transfer extension items (RFC 9174
sections 4.8 and 5.2.5, the "Next" item of the Phase 39 roadmap).

- dtn-tcpcl::v4::ExtensionItem models one session extension block
  (SEB): SDNV extension type, optional data octets, CRITICAL flag.
  encode_extension_item/encode_extension_chain emit the full SEB form
  with END-OF-EXTENSIONS on the last chain item;
  decode_extension_item/decode_extension_chain parse chains back and
  reject reserved flag bits and truncated data.
- Session extensions (section 4.8) ride in the contact header, after
  the version octet and before SESS_INIT (Session::
  with_session_extensions / Session::peer_session_extensions). The
  chain is flushed together with the SESS_INIT that follows it, so
  the receiving parse never blocks on a future message. A critical
  item the entity cannot process fails the session with
  SessionError::UnsupportedExtension after a SESS_REFUSE.
- Transfer extensions (section 5.2.5) are appended to the final (END)
  XFER_SEGMENT by Session::send_bundle_with_extensions(data,
  segment_size, &items); the receiver surfaces the chain of the most
  recent segment as Session::last_transfer_extensions. A critical
  item the receiver cannot process refuses the transfer with
  XFER_REFUSE (reason 0, XFER_REFUSE_UNKNOWN) and raises
  SessionError::UnsupportedExtension; non-critical unknown items are
  kept.
- XFER_REFUSE reason codes named per the RFC registry:
  XFER_REFUSE_UNKNOWN/COMPLETED/NO_RECEIVER/RESOURCE_EXHAUSTED.
- An empty chain encodes nothing, so sessions and transfers that do
  not use extensions keep the exact Phase 39 wire format; the daemon
  and CLI are unchanged.
- 7 new tests: SEB codec round-trip (incl. multi-octet SDNV types),
  flag/malformed-input semantics, session-extension round trip over
  real loopback TCP, critical session extension failing the
  handshake, transfer-extension round trip, critical transfer
  extension refused with the unknown reason code, and the
  XFER_REFUSE reason-code constants.
- docs: tcpclv4.md Phase 40 section (moved out of honest scope);
  architecture.md Phase 40 section + roadmap; README status + rows +
  standards; workspace 0.39.0. Also fixed duplicated test lines in
  the dtn-tcpcl test module.
## 0.38.0 (2026-12-06)

Phase 39 — per-segment XFER_ACKs and reactive fragmentation on
partially-acked TCPCLv4 transfers (RFC 9174 section 5.2.2, the "Next"
item of the Phase 38 roadmap).

- Receiver side: `Session::pump` now acknowledges every accepted
  XFER_SEGMENT as soon as the sender negotiated the segment-ack
  contact flag — each XFER_ACK carries the cumulative received count
  and the acknowledged segment's flags; senders that only wait for
  the transfer-completing ack are unaffected.
- Sender side: `Session::send_bundle_progressive(data, segment_size)`
  waits for each segment's XFER_ACK before sending the next and
  returns a `TransferProgress { transfer_id, total, acked }`.
- Interruption safety: a mid-transfer link failure fails with
  `SessionError::PartialTransfer { transfer_id, acked, total }`
  instead of a plain I/O error; `TransferProgress::unacked_tail`
  yields the unacknowledged bytes and `Session::send_bundle_resumed`
  retransmits them as a fresh transfer over a new session (reactive
  fragmentation), so only the lost remainder crosses the
  re-established link. Peer refusals surface as
  `SessionError::Refused`.
- 4 new tests: the per-segment ack sequence over real loopback TCP, a
  progressive transfer that survives a simulated mid-transfer link
  drop and resumes the unacked tail over a fresh session, refusal
  surfacing, and the progress/tail semantics.
- docs: tcpclv4.md Phase 39 section (moved out of honest scope);
  architecture.md Phase 39 section + roadmap; README status +
  component row + standards; workspace 0.38.0.
## 0.37.0 (2026-12-05)

Phase 38 — pass planning: link scheduling across the gateway
transports (the "Next" item of the Phase 37 roadmap).

- New dtn-gateway::pass_plan on top of the validated SGP4/SDP4
  predictor:
  - SatPass — one fleet entry (element set + ground station + peer
    address), with TLE parsing and station validation up front.
  - PassSchedule::build — runs the full predictor for every entry over
    the requested horizon and merges every window into one
    start-ordered schedule tagged with the NORAD id and station
    address; windows from different satellites may overlap (different
    stations dial independently). Fails closed on an empty fleet, a
    non-positive horizon, an unparsable element set or an invalid
    station.
  - Scheduling decisions: action(now) = Contact(open, de-duplicated
    addresses) / Wait(seconds to the next pass) / Idle;
    open_addrs/next_event expose the same state for custom drivers.
  - contact_plan() — the schedule as an ordinary ContactPlan
    (parse/to_text round-trip verified identical to the predictor's
    own plan bridge), so a generated schedule is also a plan file for
    SatelliteGateway.
  - render_text() — a NORAD-tagged pass table for the CLI.
- PassScheduler drives real contacts: step(now) contacts every station
  whose window is open through the ordinary dtn_gateway::contact
  (per-station failure isolation; node-engine dedup makes retried
  windows harmless); run(clock, sleep) walks the whole schedule with an
  injectable clock and never busy-loops inside a live pass.
- cli: `dtn-link tle schedule <tle-file> <lat> <lon> <peer-addr:port>
  [min-elevation-deg] [hours]` — prints the pass table plus the ready
  ContactPlan; usage text updated.
- 9 new tests: schedule/predictor window agreement, ordering and
  non-overlap within one satellite, fail-closed build inputs, plan-file
  round-trip, action states (before/inside/after the windows),
  multi-satellite merging with per-entry tagging, a live scheduled
  contact over real loopback TCP (queued bundle delivered inside the
  predicted window), failure isolation for a dead station, and the
  deterministic run-driver walk contacting every scheduled pass (plus
  exhaustion without a listener).
- docs: gateways.md pass-planning section; architecture.md Phase 38
  section + roadmap advanced; README status + component row + satellite
  quick start; workspace 0.37.0.
- Honest scope: a schedule is a snapshot built from the element sets
  given to it — regenerate from a fresh TLE for horizons beyond a few
  days (tle_feed automates the fetch); the scheduler contacts the
  peers the schedule names and creates no transports of its own.

## 0.36.0 (2026-12-04)

Phase 37 — SDP4 cross-validation against the published Vallado
reference vectors.

- dtn-gateway::sdp4 is now cross-validated against the published
  SGP4/SDP4 verification corpus (Vallado tcppver.out, as distributed
  with python-sgp4 and satellite-js): two deep-space element sets,
  thirteen 120-minute-spaced TEME vectors each over a full day —
  ITALSAT 2 (24208, synchronous one-day resonance) and XM-3 (28626,
  near-equatorial deep-space). The port reproduces all 26 reference
  vectors within 0.7 km position and 5e-5 km/s velocity (the residual
  is the corpus's 8-decimal rounding amplified by the resonant
  integration), asserted per component in
  sdp4_matches_published_reference_vectors.
- The implementation was additionally verified term-by-term against
  the reference python-sgp4 propagation.py (dscom solar/lunar z and
  sz coefficient chains, the dpper Lyddane branch, dsinit irez 1/2
  resonance setup, the dspace 12-hour-step integrator and the
  deep-space short-periodic finish); no defects were found — the
  port was already faithful.
- Workspace 0.36.0.
## 0.35.0 (2026-12-03)

Phase 36 — SDP4 deep-space propagation, the "Next" item of the
Phase 35 roadmap.

- New dtn-gateway::sdp4: the SDP4 half of the Vallado 2006 General
  Perturbations model, ported from the reference python-sgp4
  propagation.py — dscom (solar + lunar ds-computation and the
  secular gravity-coefficient chain), dpper (lunar-solar long-period
  periodics incl. the low-inclination Lyddane fix), dsinit + dspace
  (earth resonance: the one-day synchronous del1..del3/fasx terms
  for GEO-class orbits and the half-day d2201..d5433 tesseral chain,
  stepped in 12-hour integration chunks) and the deep-space
  short-periodic finish.
- Predictor routes deep-space element sets (orbital period >= 225
  minutes, e.g. GEO) through SDP4 instead of the mean-element
  fallback; the mean-element model remains only for decayed or
  failed propagations. The geostationary elevation test now anchors
  its slot via GMST instead of assuming the slot sits on lon 0.
- Tests: GEO altitude/longitude hold over a sidereal day, one-day
  resonance detection, finite 30-day sweeps at 1.0 and 4.0 rev/day
  and at zero inclination, negative-time propagation, the 2-day GEO
  radius envelope, near-earth rejection and predictor wiring. All
  numerics were validated against a line-for-line TypeScript
  prototype before the Rust port.
- docs, workspace 0.35.0.

## 0.34.0 (2026-12-02)

Phase 35 — background sync services and push notifications on the
mobile shells (the second "Next" item of the Phase 33 roadmap; SDP4
deep-space propagation remains the other one).

- Shared policy (mirrored 1:1 on both platforms, no Android/FFI/UIKit
  imports, fully unit-tested):
  - SyncPolicy — poll cadence 30 s foreground / 5 min background;
    exponential failure backoff (initial 60 s, doubling, 30 min cap,
    never below the base cadence); impossible configurations rejected.
  - SyncPlanner — at most one summary notification per sync: inbound
    messages only, only while backgrounded, only newer than the
    persisted watermark (dedupe), whitespace-collapsed 80-char body
    preview; nextWatermark advances even when nothing notifies, so a
    foreground poll never suppresses later background alerts.
- Android shell (link.dtn.shell):
  - BackgroundSync: one sync = a real DtnFfi.open on the node database
    + a real poll; success resets the failure counter and advances the
    watermark, failures schedule the next attempt with backoff. State
    (watermark, failures, foreground flag) lives in SharedPreferences.
  - SyncScheduler chains AlarmManager.setAndAllowWhileIdle alarms (no
    repeating alarm: every completed sync re-arms with the fresh
    interval); SyncReceiver runs each sync off the main thread via
    goAsync; BootReceiver re-arms the chain after ACTION_BOOT_COMPLETED.
  - Notifier: a "New messages" notification channel; one summary
    notification (count + distinct senders + newest-body preview,
    BigTextStyle) tapping into MainActivity; a denied POST_NOTIFICATIONS
    (Android 13+) silences alerts only — the sync keeps running.
    minSdk 26, so no legacy builder branch.
  - MainActivity: onPause arms the chain, onResume cancels it (the UI
    polls while visible).
  - SyncPolicyTest: JVM tests over interval/backoff math, planner rules
    (foreground silence, outbound silence, watermark dedupe, batch
    summary, preview cap/blank) and watermark advancement.
- iOS shell (DtnModels + DtnShell):
  - SyncPolicy.swift in DtnModels (pure Foundation, XCTest-covered).
  - BackgroundSync.swift in DtnShell: BackgroundSyncController wraps a
    real poll closure — BGAppRefreshTask registration + submission at
    the policy interval, expiration-aware completion, and one
    UNUserNotificationCenter summary notification per sync
    (identifier "dtn.sync.<latest-id>"). UIKit/BackgroundTasks/
    UserNotifications stay behind canImport(UIKit), so the DtnModels
    suite still runs without Apple UI frameworks.
  - The Info.plist keys an integrating app needs are documented in
    docs/ios.md.
- docs/android.md + docs/ios.md + shells/android/README.md; README
  status/component rows; architecture.md roadmap; workspace 0.34.0.

Honest scope: the background sync drives the app-engine poll (delivery
the store already holds); it does not open new transport contacts —
bundle exchange still happens through the daemon/adapters/gateway, so
a background sync surfaces what contacts have carried in. Android
alarms are inexact under Doze by design (setAndAllowWhileIdle has a
system-imposed minimum cadence); iOS delivery of BGAppRefresh depends
on the system budget. Notification permission is user-granted and its
denial is a silent (not failed) sync.

## 0.33.0 (2026-12-02)

Phase 34 — full SGP4 propagation for near-earth orbits (the first
"Next" item of the Phase 33 roadmap).

- New module dtn-gateway::sgp4:
  - Faithful near-earth SGP4 port (Vallado/Crawford/Hujsak/Kelso
    2006, the Spacetrack Report #3 revision, WGS-72 constants):
    Brouwer mean-element recovery (un-Kozai'd mean motion via
    initl), secular J2/J4 rates of mean anomaly / argument of
    perigee / ascending node, the complete atmospheric-drag chain
    (B* through cc1..cc5, d2..d4 and the t2..t5 time-polynomial
    coefficients, omgcof/xmcof/delmo mean-anomaly drag terms) and
    the full short-periodic correction block for position and
    velocity, with Kepler's equation solved on the eccentricity
    vector by the reference damped Newton iteration.
  - Errors instead of guesses: non-positive mean motion,
    out-of-range propagated eccentricity, negative semi-latus
    rectum and a decayed (below-surface) propagation are hard
    errors.
  - Deep-space element sets (period >= 225 min, e.g. GEO) are
    rejected: SDP4's lunar-solar periodics and earth-resonance
    terms are not modeled; the predictor keeps the mean-element
    model for those.
- dtn-gateway::tle:
  - Tle now parses the B* drag term (line-1 implied-exponential
    field, e.g. " 30777-3" -> 3.0777e-4).
  - Predictor::sat_ecef routes every near-earth orbit through SGP4
    (TEME rotated to earth-fixed by GMST); deep-space element sets
    and decayed/failed propagations fall back to the Phase 27/32
    mean-element model, so elevation_at, passes_between,
    to_contact_plan and the satellite gateway all run on the better
    model unchanged.
- Tests: B* field decode (positive/zero/negative), ISS initial
  state against orbital invariants (altitude ~417 km, speed
  ~7.66 km/s, osculating vs Brouwer semi-major axis), measurable
  B* decay of the mean altitude over 20 days against a no-drag
  twin, SGP4-vs-mean-element agreement for a clean LEO orbit,
  perigee/apogee radii of an eccentric orbit through SGP4 (the
  tolerance now documents the Brouwer-vs-Kepler O(J2) gap),
  deep-space rejection, finite/error-checked propagation and the
  simplified low-perigee (isimp) drag path.
- docs/gateways.md + docs/architecture.md; README status/component
  row; workspace 0.33.0.

Honest scope: SGP4 near-earth only (no SDP4 yet); TEME is treated
as ECI (nutation/polar-motion corrections are below the accuracy a
contact plan needs); the 15-second pass-scan step is unchanged.

## 0.32.0 (2026-12-01)

Phase 33 — network-wide management plane (the second "Next" item of
the Phase 32 roadmap).

- New crate dtn-management:
  - DTNM1 snapshot wire format: [magic "DTNM1"][u16 BE eid
    length][eid UTF-8][u64 BE reported-at][u16 BE metric count][per
    metric: u16 BE key length][key UTF-8][u64 BE value]; strict
    decode (exact lengths, no trailing bytes, bounded EID/keys, at
    most 64 metrics, duplicate metric keys rejected).
  - NodeSnapshot::scan_node builds a snapshot from the real node:
    HealthReport totals (stored/delivered/pending/expired/expiring/
    corrupt/store-bytes) plus ContactLog aggregates (contacts,
    successful contacts, bundles sent/received).
  - Inventory: SQLite collector database keyed by node EID;
    monotonic ingest (only a strictly newer reported_at replaces a
    row), nodes()/stale_ids()/totals() aggregation and a text
    rendering for the CLI.
- dtn-link CLI:
  - "manage publish <collector-eid> [lifetime]" — scan the local node
    and send the DTNM1 snapshot as a store-carry-forward bundle.
  - "manage collect" — drain the collector's pending inbox, ingest
    every DTNM1 payload into mgmt.db (malformed payloads are
    reported and skipped, never guessed).
  - "manage show [max-age-seconds]" — render the network inventory
    with per-node freshness ([STALE] flags) and network-wide totals.
- docs/management.md; README status/component rows; workspace 0.32.0.

Honest scope: snapshots travel as ordinary bundles under whatever
routing the network runs; collection happens when "manage collect"
runs (by hand or from a timer), not from a long-running management
service. Snapshots are unauthenticated at the collector — sign them
with BPSec BIB when attribution matters.

## 0.31.0 (2026-11-29)

Phase 32 — eccentric Kepler TLE propagation and automated TLE feed
fetching (the first "Next" item of the Phase 31 roadmap).

- dtn-gateway::tle:
  - Kepler's equation is now solved exactly (Newton-Raphson) instead
    of the near-circular argp+M fold: mean -> eccentric -> true
    anomaly and the orbit-equation radius, so eccentric element sets
    are propagated correctly; the accepted eccentricity cap rises
    from 0.05 to 0.25 (higher sets are still rejected, not silently
    mispredicted).
  - Secular J2 regression is applied to the ascending node, the
    argument of perigee and the mean anomaly (sun-synchronous
    elements regress ~0.94 deg/day eastward, test-verified; prograde
    LEO regresses westward). Honest scope: drag (B*), deep-space
    resonance and short-periodic terms remain future work (full
    SGP4).
- dtn-gateway::tle_feed (cargo feature "fetch"):
  - TleFeed::celestrak(norad) — CelesTrak GP API feed for one NORAD
    id; any https:// URL template with a {norad} marker is accepted
    (validate() rejects plain HTTP with a clear error).
  - fetch_raw/fetch — 30 s agent timeout, HTTP-status check, 1 MiB
    body cap, parsing via the unchanged Tle::parse with NORAD-id
    enforcement.
  - fetch_to_file / fetch_if_stale — atomic (write-then-rename)
    on-disk cache as a plain TLE file; a cached element set within
    max_age seconds of its epoch is reused without the network;
    foreign-NORAD or unparsable caches never are.
- cli: `dtn-link tle fetch <norad-id> [--url <template>] [--out
  <file>] [--max-age <seconds>]` (fail-closed without the feature);
  the tle usage text lists the new subcommand.
- CI: test + clippy jobs for `dtn-gateway --features fetch`.
- 10 new tests: Kepler round-trips, the eccentric apogee/perigee
  span, sun-synchronous node regression, e = 0.25 acceptance with
  e > 0.25 rejection, feed URL templating, HTTPS-only validation,
  Celestrak body parsing with NORAD-id enforcement, fresh-cache
  reuse without the network, atomic cache writes, and element-age
  reporting.
- docs: gateways.md TLE feed section, README status + component row
  + build section, architecture.md roadmap; workspace bumped to
  0.31.0.

## 0.30.0 (2026-11-28)

Phase 31 — mutual TLS: client-certificate authentication for the
RFC 9174 TCPCLv4 TLS session (the first "Next" item of the Phase 30
roadmap). Everything stays behind the cargo feature `tls`.

- dtn-tcpcl::v4_tls:
  - TlsServerSetup::from_pem_with_client_auth(cert_chain_pem,
    key_pem, client_pins) — accept side with MANDATORY client auth:
    a new PinnedClientVerifier (rustls ClientCertVerifier) accepts
    exactly the client certificates whose leaf DER matches one of
    the pinned SHA-256 fingerprints; a missing client certificate
    fails the handshake closed (client_auth_mandatory defaults to
    true), and so does an unpinned one. TLS-level signature
    verification stays with the rustls provider.
  - TlsClientSetup::pinned_with_client_cert(cert_pem, server_name,
    client_cert_chain_pem, client_key_pem) and
    from_pin_with_client_cert(...) — dial side presents a client
    certificate chain + key while still pinning the server
    certificate; from_pin/pinned were refactored over a shared
    build() helper.
  - load_certs_and_key() shared PEM loader for both accept-side
    setups.
- dtn-daemon:
  - TlsServerPem::client_pins (pin specs, decoded with
    tls_pin_from_spec) — startup builds the accept side with
    mandatory client auth when pins are configured.
  - TlsPeerPin::client_cert_pem + client_key_pem — the dial side
    presents a client certificate; a one-sided cert/key pair is a
    startup error (tls_client_setup helper, fail closed).
- cli: dtn-link daemon gains --tls-client-pin (repeatable, accept
  side), --tls-client-cert + --tls-client-key (dial side); usage
  text updated.
- 6 new feature-gated tests over real loopback TLS: an mTLS
  TCPCLv4 session, a contact without a client certificate failing
  closed, an unpinned client certificate failing closed, a no-pins
  config rejected, a full two-node daemon contact round trip over
  mutual TLS, and the cert/key pair-together config check.
- docs: tcpclv4.md mutual TLS section, README status + standards
  + component row, architecture.md Phase 31 section + roadmap;
  workspace bumped to 0.30.0.
- Honest scope: well-known-port TLS discovery and an automated CA /
  certificate issuance flow remain future work (operators pin
  certificate fingerprints out of band, as with the keyring).

## 0.29.0 (2026-11-27)

Phase 30 — daemon/CLI wiring of TLS contacts (RFC 9174 section
4.4), the first "Next" item of the Phase 29 roadmap. Everything
stays behind the cargo feature `tls`.

- dtn-daemon:
  - DaemonConfig::tls_server (TlsServerPem: PEM certificate chain
    + private key) — accepted incoming contacts are TLS-wrapped
    TCPCLv4 sessions (TLS handshake first, contact header second).
  - DaemonConfig::tls_client (TlsPeerPin: pin spec + server name)
    — outgoing peer contacts dial TLS with a pinned certificate.
    The pin spec is 64 hex characters (SHA-256 of the peer leaf
    DER) or "@cert.pem" (computed from a PEM file); helper
    dtn_daemon::tls_pin_from_spec.
  - The v4 exchange functions are now generic over the stream
    type, so the same contact code drives plain TCP, TLS streams
    and any other Read + Write transport.
  - Fail closed: TLS config on a binary built without the "tls"
    feature is a startup error, not a silent downgrade.
- dtn-tcpcl::v4_tls: TlsClientSetup::from_pin(raw 32-byte pin,
  name) for operators who record the fingerprint out of band;
  pinned() is now a thin wrapper over it.
- cli: dtn-link daemon gains --tls-cert/--tls-key (accept side)
  and --tls-pin/--tls-name (dial side); usage text updated.
- 4 new feature-gated tests over real loopback TLS: a full TLS
  contact with counted bundles both ways, a signed-bundle contact
  with pre-exchanged keyring keys, a wrong-pin contact failing
  closed on both sides, and pin-spec round-tripping.
- CI: dtn-daemon tests + clippy now also run with --features tls.
- docs: tcpclv4.md daemon/CLI wiring section, README status +
  build + standards lines + TLS quick start, architecture.md
  Phase 30 + roadmap; workspace bumped to 0.29.0.
- Honest scope: mutual TLS (client certificates) and
  well-known-port TLS discovery remain future work.

## 0.28.0 (2026-11-26)

Phase 29 — TLS session security for the RFC 9174 TCPCLv4 session
(section 4.4): the first "Next" item of the Phase 28 roadmap. New
optional dependencies, behind the cargo feature `tls`.

- dtn-tcpcl::v4_tls (new module, feature-gated):
  - TlsServerSetup::from_pem(cert_chain_pem, key_pem) — accept-side
    TLS setup (rustls ServerConfig over a PEM chain + private key,
    no client auth); upgrade(tcp) wraps an accepted TCP stream and
    completes the handshake, yielding a TlsServerStream.
  - TlsClientSetup::pinned(cert_pem, server_name) — dial-side TLS
    setup with TOFU-style certificate pinning: a custom
    ServerCertVerifier accepts exactly the certificate whose DER
    matches the pinned SHA-256 fingerprint (cert_pin()). TLS-level
    handshake signatures (TLS 1.2 and 1.3) remain fully verified by
    the rustls provider's standard algorithm set; only the web-PKI
    chain-of-trust decision is replaced by the pin — an impostor
    without the pinned certificate's private key cannot complete the
    handshake and a re-issued certificate changes the pin (fails
    closed). This is the transport-level analogue of the keyring's
    TOFU pin of an Ed25519 key.
  - Per RFC 9174 section 4.4 the TLS handshake completes BEFORE the
    TCPCL contact header; the resulting streams implement Read+Write,
    so v4::Session::new takes them unchanged and the full session
    protocol (handshake, keepalives, acked transfers, SESS_TERM)
    runs inside TLS.
- dtn-tcpcl: `tls` cargo feature (rustls 0.23, rustls-pemfile 2,
  sha2 0.10; rcgen 0.13 as a test-only dependency). Without the
  feature nothing changes — the crate and its dependents build and
  test exactly as before.
- 7 new tests (cfg(feature = "tls"), all live over real loopback TLS
  with freshly generated self-signed certificates): a full two-way
  TCPCLv4 session inside TLS (handshake, acked transfer, reply,
  SESS_TERM), the Phase 28 chunked multi-segment policy exercised
  over TLS (20,000 bytes in ~1400-byte segments reassembled
  byte-for-byte), wrong-pin handshake failing closed on both sides,
  pin determinism + discrimination between certificates, empty-PEM
  rejections, a certificate/private-key mismatch rejection, and error
  rendering.
- CI: tcpcl tests + clippy now also run with `--features tls`.
- docs: tcpclv4.md gains the TLS section (setup, pinning, trust
  model, usage) with the honest scope updated; README status line
  1-29 + TLS row + build block + RFC 9174 standards line;
  architecture.md gains the Phase 29 section and advances the
  roadmap; workspace bumped to 0.28.0.
- Honest scope: well-known-port TLS discovery and client-certificate
  (mutual TLS) authentication are future work; the layer is consumed
  programmatically — daemon/CLI wiring of TLS contacts is the next
  step. Full SGP4 propagation, automated TLE feed fetching, a
  network-wide management plane and mobile background sync also
  remain future work.

## 0.27.0 (2026-11-25)

Phase 28 — full multi-segment transfers over the RFC 9174 TCPCLv4
session (sections 3.6 "Predictable Message Sizing" and 5.2.2): the
next "Next" item of the Phase 27 roadmap. No new dependencies.

- dtn-tcpcl::v4:
  - Session::send_bundle_chunked(data, segment_size) — the RFC's
    "Predictable Message Sizing" policy: the transfer is split into
    segments no larger than segment_size, the first carries START,
    the last carries END, and the receiver answers with one XFER_ACK
    covering the full transfer. A zero segment size is refused; an
    empty payload is one START|END segment without data octets.
    send_bundle is unchanged (minimum-overhead single segment).
  - XFER_SEGMENT wire framing now carries its data length as an SDNV
    between the transfer id and the data octets (the length field of
    RFC 9174 section 5.2.2), so the receiver reassembles segments
    without assuming "everything until the announced length" — the
    previous framing froze the receiver into the single-segment
    policy. The wire change is internal to this crate (both sides
    come from the same code).
  - The receiver (Session::pump) reassembles XFER_SEGMENTs in arrival
    order and enforces the full segment grammar: the first segment
    must carry START, exactly one segment carries END, no segment may
    overshoot the announced transfer length, and the END segment must
    land exactly on the announced length. Typed
    SessionError::Protocol violations: START on a non-initial
    segment, missing START on the first segment, overshoot, short
    final segment, and a completed buffer without its END segment.
- 7 new tests over real loopback sessions (plus an exact wire-layout
  pin): a 25-segment 25,000-byte transfer reassembled byte-for-byte
  with the full-length ack, an empty transfer as one START|END
  segment, zero segment-size refusal, the four protocol-violation
  paths (missing START on the first segment, START mid-transfer,
  length overshoot, short final segment) and complete-without-END.
- docs: tcpclv4.md documents the segmentation policies and the
  chunked usage; architecture.md contact protocol updated and the
  roadmap advanced; README TCPCLv4 rows updated; workspace bumped to
  0.27.0.
- Honest scope: TLS (RFC 9174 section 4.4) and session/transfer
  extension items remain future work; the receiver acknowledges only
  the transfer-completing segment — per-segment XFER_ACKs and
  reactive fragmentation on partially-acked transfers are also
  future work (the XFER_ACK semantics the daemon and benchmarks rely
  on are unchanged).

## 0.26.0 (2026-11-24)

Phase 27 — TLE-driven satellite pass prediction: the first "Next" item of
the Phase 26 roadmap. Contact windows for satellite peers are now
computed from real NORAD two-line element sets instead of
hand-maintained files, with no new dependencies.

- dtn-gateway::tle (new module):
  - Tle::parse — standard TLE parsing (with or without the name line):
    NORAD id matched across both element lines, the YYDDD.ddddddd UTC
    epoch converted to unix seconds with integer-exact calendar math,
    inclination, RAAN, eccentricity (implicit decimal point),
    argument of perigee, mean anomaly, mean motion. Element sets the
    model cannot honor honestly are rejected: mean motion outside
    [1.0, 22.0] rev/day, eccentricity above 0.05 (near-circular
    model), inclination outside [0, 180], junk numbers, mismatched
    NORAD ids, missing lines.
  - Kepler layer: mean motion in rad/s, semi-major axis from Kepler's
    third law (mu = 398600.4418 km^3/s^2), circular-equivalent
    altitude, orbital period — the ISS element set yields ~420 km and
    ~92.7 min.
  - GroundStation — lat/lon/altitude + minimum acceptable elevation
    (default 10 deg), validated geometry.
  - Predictor — deterministic near-circular propagation: argument of
    latitude at the mean-motion rate, ECI -> ECEF via IAU-1982 GMST,
    topocentric elevation over the station. elevation_at(t) is finite
    and in range before and after the epoch.
  - passes_between(from, hours) — non-overlapping, ascending windows
    where elevation >= the station minimum, boundaries refined by 32
    iterations of bisection to sub-second precision, each carrying its
    maximum elevation; a pass already live at 'from' starts there and
    a pass still live at the horizon ends there; zero-horizon yields
    no passes. next_pass(from) is the first pass within a 72 h search.
  - to_contact_plan(addr, from, hours) — the bridge: one windowed
    PlannedContact per pass, a ready ContactPlan that
    SatelliteGateway runs unchanged.
- cli: dtn-link tle passes <tle-file> <lat> <lon> [min-elev] [hours]
  (pass windows with durations and max elevation, plus the time to the
  next pass) and dtn-link tle plan <tle-file> <lat> <lon> <peer-addr>
  [min-elev] [hours] (a ready ContactPlan on stdout). Usage text and
  version string updated (0.26.0).
- 14 new tests: real-ISS parsing with the published field values, the
  epoch converted against the known UTC time, the Kepler
  altitude/period for the ISS orbit, seven malformed-element
  rejection classes, constant elevation for a synthetic geostationary
  satellite, an equatorial orbit never seen from lat 60N, ordered
  non-overlapping sun-synchronous windows with plausible durations,
  plausible ISS-over-Berlin pass counts within 48 h, deterministic
  predictions, next_pass agreement, zero/negative horizons, finite
  elevations before and after the epoch, station validation, and the
  ContactPlan bridge round-tripping through the text format into the
  satellite gateway (next_pass_in matches next_pass exactly).
- docs: gateways.md gains the TLE section (parser, model, CLI, model
  honesty) and an updated honest scope + test inventory; README gains
  the TLE row, a satellite quick start and the remaining doc links;
  architecture.md gains the Phase 27 section and advances the
  roadmap; workspace bumped to 0.26.0.
- Honest scope: this is a mean-element propagator, not full SGP4 —
  the B* drag term, second/third-derivative elements and secular J2
  node regression are not applied, and a pass shorter than the
  15-second coarse scan step can be missed; for a ~400 km circular
  orbit the schedule holds well within a minute over a few days from
  the element epoch. TLE files are fetched by the operator
  (Space-Track/Celestrak automation is future work).

## 0.25.0 (2026-11-23)

Phase 26 — FFI receipts + attachments surface: the two platform-shell
gaps the Phase 23/24 honest-scope notes called out, over the dtn-ffi
C ABI with no new dependencies.

- dtn-ffi (new C ABI entry points, header updated, existing JSON
  shapes unchanged):
  - `dtn_app_send_read_receipts(handle, peer, lifetime)` acknowledges
    every inbound message of the peer not yet receipted (Phase 24
    engine semantics); returns the acknowledged count, 0 when nothing
    is pending (no bundle created).
  - `dtn_app_message_confirmed(handle, id)` exposes per-row
    confirmed-read state as 1 / 0 (-1 on error).
  - `dtn_app_poll_inbox_with_receipts(handle)` drains the inbox and
    returns `{"messages":[...],"receipts":[{"from":..,"acked_at":..,
    "confirmed":..}]}`; receipts are applied to the conversations and
    never become chat rows; spoofed or foreign keys confirm nothing.
  - `dtn_app_send_file(handle, peer, path, lifetime)` queues a real
    file as one DTNA1 bundle (Phase 23 semantics) and returns the
    message row id (readable file, validated filename, 8 MiB cap).
  - `dtn_app_extract_attachment(handle, id, dest_dir)` writes the
    stored bytes byte-for-byte into dest_dir (stored filename
    re-validated) and returns the written path.
- JNI shim parity: sendReadReceipts / pollInboxWithReceipts /
  messageConfirmed / sendFile / extractAttachment exported over the
  same C ABI calls, so the Android shell adopts the surface without
  new native logic.
- 3 new C-ABI tests over the real node engine: the full two-node
  receipt cycle through the ABI (deliver, read, acknowledge,
  idempotent second ack, combined poll reporting "confirmed": 2,
  per-message confirmed state, no receipt chat rows), file send +
  extract through the ABI (byte-identical content, unknown-id error,
  no-attachment error message), and the NULL handle/string error
  protocol of all five new entry points (no crashes).
- docs: ffi.md JSON shapes + honest scope updated; architecture.md
  Phase 26 section + roadmap advanced; workspace bumped to 0.25.0.
- Honest scope: the desktop shell (json.c) is unchanged and keeps
  parsing the flat message shapes (the new entry points are opt-in);
  the Kotlin/iOS wrappers adopt the surface through the mirrored
  exports without logic changes; per-hop delivery state and FFI-side
  transport progress reporting remain future work.

## 0.24.0 (2026-11-22)

Phase 25 — web-of-trust key introductions (the next "Next" item of
the Phase 24 roadmap).

- dtn-keyring::wot (new module): the DTNWI1 introduction announcement
  wire format — [magic "DTNWI1"][u16 BE introducer len + introducer
  EID][u16 BE target len + introduced EID][32-byte introduced key]
  [u64 BE signed_at][64-byte Ed25519 signature by the introducer] —
  with strict decode: exact field lengths, no trailing bytes,
  non-empty EIDs, valid Ed25519 key point.
- WebOfTrust: SQLite-backed web of trust with operator roots
  (wot_roots) and verified introduction edges (wot_intros).
  record() checks the INTRODUCER's trust BEFORE verifying the
  signature (no unauthenticated crypto work on unknown introducers),
  rejects signed_at == 0, and returns typed outcomes: Applied{depth},
  Duplicate, Conflict, UnknownIntroducer, InvalidSignature,
  DepthExceeded. The first verified key per EID wins — conflicting
  introductions never overwrite existing trust. Trust depths are
  recomputed by BFS/fixed-point from the roots on every query, so
  remove_introduction()/untrust() automatically cascade-distrust
  every key that was only reachable through them.
- verify_signed_bundle_over_wot(): verifies a signed bundle against
  the wot-trusted key for its source EID (bridging to
  dtn_bpsec::verify_bundle), so introduced keys work end to end.
- cli: dtn-link keyring wot add-root|list|introduce|record|untrust
  (wot.db in the DTN home directory) — sign/emit DTNWI1 hex
  announcements, apply received ones, list the trusted set by depth,
  withdraw root trust.
- 14 new tests over the real module: DTNWI1 codec roundtrip incl.
  exact wire layout and u64::MAX stamps, every rejection path
  (truncated header/body, bad magic, empty/invalid-UTF-8 EIDs,
  invalid key point, trailing bytes, zero signed_at), trust chains
  up to and beyond the depth limit, cascade distrust after edge and
  root removal, duplicate and conflicting introductions (first
  verified key wins), signature rejection under a trusted-but-wrong
  introducer, persistence across reopen, and the
  signed-bundle-over-wot bridge (valid, tampered, unknown source,
  unsigned).
- Honest scope: this is reachability trust ("a key I trust at depth
  d vouches for that key"), not identity proof; no expiry, decay or
  operator-confirmed pinning yet.


## 0.23.0 (2026-11-21)

Phase 24 — remote read receipts over the DTN message channel (the
second "Next" item of the Phase 23 roadmap).

- dtn-app::receipts (new module): the DTNR1 read-receipt payload
  format — [magic "DTNR1"][u16 BE entry count][per entry: u16 BE
  bundle-key len + key bytes][u64 BE ack timestamp] — with strict
  decode: exact lengths, no trailing bytes, entry count capped at
  256, every bundle key non-empty, at most 256 bytes and valid UTF-8
  with no control characters. Receipts never become conversation
  rows.
- dtn-app: App::send_read_receipts(peer, lifetime) acknowledges every
  inbound message of the peer that carries no receipt yet (one
  receipt bundle, nothing created when the list is empty) and flips
  local ack bookkeeping so nothing is acknowledged twice. Reading
  itself stays the existing mark_read; acknowledging is this
  separate, explicit step over the DTN. poll_inbox_with_receipts()
  decodes arriving DTNR1 payloads before the attachment path,
  confirms exactly the outbound conversation rows whose bundle_key
  matches an acknowledged key (the `source|creation-ts|seq`
  correlation strings stored since Phase 18 — no clock agreement
  needed, spoofed/foreign keys confirm nothing) and returns the
  ReceivedReceipts; poll_inbox() keeps its exact old signature and
  behavior for callers that do not care. db: new confirmed_read
  column on messages, migrated in place on old databases (fresh
  schemas carry it from CREATE TABLE); message_confirmed(id)
  exposes per-row state to frontends. render_history() renders
  confirmed outbound rows with a [✓read] badge.
- 13 new tests: DTNR1 codec roundtrip (incl. the 256-entry cap and
  u64::MAX timestamps), exact wire layout, all rejections (short
  header, bad magic, over-cap entry count before allocation,
  zero-length/over-long/non-UTF-8/control-character keys, truncated
  key/count/timestamp bytes, trailing bytes), full two-node receipt
  cycle over the real node engine (2 messages, one receipt both ways,
  idempotent second ack, no receipt chat rows, both rows confirmed,
  [✓read] rendering), single-message receipt confirming exactly one
  row, spoofed/foreign keys confirming nothing, a malformed receipt
  payload degrading to lossy chat text, receipts and attachments
  routing independently in one poll, receipt state persisting across
  reopen, and the empty-ack fast path creating no bundle.
- docs: apps.md gains the read-receipts section (wire format,
  send/receive example, CLI note) with the honest scope updated;
  architecture.md application layer + roadmap advanced (Phase 24);
  README status row added; workspace bumped to 0.23.0.
- Honest scope: a receipt says the peer READ the messages, nothing
  about per-hop delivery; the acknowledgement is engine-level — the
  dtn-ffi JSON surface does not expose confirmed-read state yet
  (the CLI's chat list shows the [✓read] badges; an
  dtn_app_message_confirmed entry point is the natural next step),
  and the mobile shells pick the badges up through the FFI once that
  lands.


## 0.22.0 (2026-11-20)

Phase 23 — file attachments over the DTN message channel (the first
"Next" item of the Phase 22 roadmap).

- dtn-app::attachments (new module): the DTNA1 attachment payload
  format — [magic "DTNA1"][u16 BE filename len][filename][u64 BE
  content len][content] — with strict decode: exact lengths, no
  trailing bytes, filename capped at 255 bytes and validated safe
  (no path separators, no "..", no control or NUL bytes, non-UTF-8
  fails closed), content length must match the remaining bytes
  exactly, and an 8 MiB content cap enforced on the declared length
  before any allocation (a single attachment can never push one
  bundle past the 16 MiB transport frame limit).
- dtn-app: App::send_file(peer, path, lifetime) reads a real file,
  validates the filename, encodes a DTNA1 payload and hands it to the
  node engine as a normal bundle (store-carry-forward, BPSec,
  gateways — every existing transport carries it unchanged); the
  conversation records the standard "~BT[attachment: name (N bytes)]~BT"
  marker. poll_inbox decodes DTNA1 payloads on delivery and persists
  the bytes in a new attachments table (message_id -> filename +
  content BLOB) next to the conversation rows. App::attachment_for
  exposes the bytes to frontends; App::extract_attachment writes
  them byte-for-byte into a destination directory, re-validating the
  stored filename so nothing can escape the directory. Plain text is
  never misread as an attachment (magic mismatch falls back to lossy
  text), and non-attachment behavior is unchanged.
- cli: dtn-link chat send-file <alias|eid> <path> [lifetime] and
  dtn-link chat extract <message-id> <dest-dir>; usage text updated,
  version string 0.22.0.
- 19 new tests: DTNA1 codec roundtrip (binary-safe incl. zero bytes,
  empty content), exact wire layout, all rejections (short header,
  bad magic, truncated filename length/filename, missing length
  bytes, short/overshooting content, over-cap declared length before
  allocation, non-UTF-8 filename), filename validation matrix
  (unicode and .hidden accepted; "..", separators, NUL, control
  chars, 256 bytes rejected), marker format, full two-node file
  delivery over the real node engine with byte-identical extraction,
  extract refusing an unsafe stored name without writing, missing
  attachment rows, attachment persistence across reopen, and plain
  text never being misread as an attachment.
- docs: apps.md gains the attachments section + CLI lines and honest
  scope update; architecture.md application layer updated (Phase 23)
  and roadmap advanced; README status line 1-23 with the
  attachments row; workspace bumped to 0.22.0.
- Honest scope: one attachment = one bundle (no chunked multi-bundle
  resume for multi-MB files; the 8 MiB cap keeps single-bundle
  delivery off the too-large path), no MIME type metadata yet, and
  the dtn-ffi JSON surface does not carry attachment bytes yet — the
  platform shells receive the "~BT[attachment: ...]~BT" marker text and
  use extract via the CLI; an FFI attachment API is the natural next
  step.


## 0.21.0 (2026-11-19)

Phase 22 — the iOS (Swift bridge) shell: the third consumer of the
dtn-ffi C ABI, completing the three-platform shell set (desktop C,
Android JNI, iOS Swift).

- shells/ios (new): a SwiftPM Swift 5.7 package embedding the real
  libdtn_ffi on iOS — no Swift-side protocol reimplementation, the
  exact `dtn_app_*` C ABI from dtn_app_ffi.h:
  - `Sources/CDtnFfi`: C target (module.modulemap + header copy kept
    in sync with crates/dtn-ffi/include).
  - `Sources/DtnModels`: typed Message / Conversation /
    MessageDirection models over the exact flat JSON array shapes
    dtn-ffi emits — missing or wrongly-typed fields throw
    DtnJsonError (malformed input fails closed); ordering preserved;
    depends on nothing but Foundation, so the test suite runs without
    the native library.
  - `Sources/DtnShell/DtnFfi.swift`: the safe handle wrapper — typed
    DtnFfiErrors carrying the native dtn_app_last_error message,
    open/close lifecycle with an owning deinit (no leaked handles;
    close() idempotent), send / poll / conversations / history /
    unread / mark-read / add+resolve contacts; every
    library-allocated string released with dtn_string_free;
    unknown-alias resolve reported as nil instead of an engine error.
  - `Sources/DtnShell/ChatController.swift`: @MainActor
    ObservableObject over the bridge — startup catch-up poll,
    conversation list with unread badges, per-peer history,
    alias/raw recipient resolution (dtn://, ipn:, dtn:none,
    bare names) and status text (errors surfaced, never crashes).
  - `Example/ios/Views`: SwiftUI chat app — ShellApp entry point
    (node opens in Application Support/DTNLink, DTN_NODE_NUMBER env
    override) and ChatView: conversation list, unread badge
    capsules, compose bar with alias/EID field, poll button and an
    add-contact sheet.
  - `Tests/DtnShellTests` (XCTest): 11 tests pinning the FFI JSON
    contract — full message shape with null and present bundle keys,
    ordering preservation, empty arrays, missing-field /
    unknown-direction / null-body / garbage-JSON failing closed,
    conversation shape + recency ordering, and stable error
    descriptions.
  - `build.sh`: iOS static-lib build driver (rustup targets
    aarch64-apple-ios + aarch64-apple-ios-sim, cargo build -p
    dtn-ffi --release per triple, archives staged under
    shells/ios/.build/ios).
- docs: new docs/ios.md (components, build steps, wire-shape
  contract, error protocol, honest scope); README status line 1-22,
  iOS table row marked implemented + Swift build block + docs link;
  architecture.md marks Phase 22 (layer 11 third consumer), the
  current-implementation box and the roadmap; workspace bumped to
  0.21.0.
- Honest scope: the DtnFfi bridge needs a live native library and an
  Apple toolchain, so its wire/storage behavior underneath is
  verified by the Rust-side dtn-ffi tests and the desktop self test
  (as for the Android JNI shim); the model/JSON layer is covered by
  the XCTest suite. Background sync service, notifications,
  attachments and remote read receipts remain future work on the
  same ABI.

## 0.20.0 (2026-11-18)

Phase 21 — the first mobile platform shell: Android on the FFI boundary.

- dtn-ffi: new cargo feature `jni` — `src/jni_shim.rs` exports the JNI
  entry points the Kotlin object `link.dtn.shell.Native` binds to
  (`Java_link_dtn_shell_Native_open/close/eid/send/pollInbox/
  conversations/history/unreadTotal/markRead/addContact/resolveContact/
  lastError`). The shim adds no logic of its own: it converts Java
  strings (JNI → CString, with the conventional last-error recorded on
  conversion failures or interior NULs) and the handle transport long
  (address or 0 = NULL) into the exact `dtn_app_*` C ABI functions, so
  NULL handling, the thread-local `dtn_app_last_error` protocol and
  `dtn_string_free` ownership re-use the tested Phase 19/20 behaviors
  verbatim. Malformed node numbers / lifetimes clamp instead of
  wrapping; the plain C ABI is unchanged without the feature.
- shells/android (new): a minimal but fully functional Kotlin chat app
  embedding the real engine — no Java protocol reimplementation, no
  fake transports:
  - `Native.kt`: the direct JNI surface (`System.loadLibrary` +
    mirrored `external fun`s and the strategy constants from
    `dtn_app_ffi.h`).
  - `DtnFfi.kt`: the safe handle wrapper — typed `DtnFfiException`s
    carrying the native last-error message, open/close lifecycle,
    send (by raw EID; alias resolution in the app), poll, conversations,
    history, unreadTotal, markRead, add/resolve contacts; implements
    AutoCloseable and refuses use-after-close.
  - `Messages.kt`: typed `DtnMessage` / `Conversation` models over the
    exact flat JSON array shapes dtn-ffi emits (the same shapes the
    desktop shell's `json.c` reads); malformed input fails closed.
  - `MainActivity.kt`: functional chat UI — node opens on a background
    thread (SQLite + Ed25519 keygen), status shows the local EID,
    offline catch-up poll on startup, contact registration,
    sending, poll with unread totals, conversation list (unread
    badges) and per-peer history (opened via the FFI-resolved alias,
    marked read after rendering). Transport/engine errors are
    surfaced as status text, never crashes.
  - `app/src/test/.../MessagesTest.kt` (5 JVM unit tests,
    `./gradlew :app:testDebugUnitTest`): poll parse with null and
    present bundle keys, history with escapes + FFIs oldest-first
    ordering preserved, conversation-list counts and ordering, empty
    arrays, malformed-JSON failure. The JVM-side tests use
    `org.json:json` since org.json ships only in Android.
  - Gradle setup (settings/root/app build files, AndroidManifest) and
    shells/android/README.md: `cargo ndk -t ... -o
    app/src/main/jniLibs build --release -p dtn-ffi --features jni`
    builds per-ABI `libdtn_ffi.so`; then normal assemble/install.
- docs: new docs/android.md (components, native build, app build/test,
  honest scope); README status table gains the Android-shell row
  (iOS marked next phase) and gains the Android build block;
  architecture.md marks Phase 21 (layer 11 consumer on mobile) and
  updates the roadmap; workspace bumped to 0.20.0.
- Honest scope: the JNI shim itself needs a live JVM (device/emulator),
  so its wire/storage behavior underneath is verified by the
  Rust-side dtn-ffi tests and the desktop self test; background sync
  service, notifications, attachments and the iOS (Swift bridge)
  shell remain future work on the same ABI.

## 0.19.0 (2026-11-17)

Phase 20 — the first platform UI shell: the desktop C shell on the FFI boundary.

- shells/desktop (new): `dtn-shell`, a dependency-free interactive
  POSIX C11 terminal chat that embeds the dtn-app engine through the
  real `libdtn_ffi` C ABI — no Rust, no new crates, the exact ABI from
  `dtn_app_ffi.h`:
  - Lifecycle + identity on startup (`dtn_app_open` / `dtn_app_eid`),
    offline catch-up poll of delivered bundles.
  - Commands: /me, /list, /chat (open a conversation, prints history),
    /back, /msg, /add, /read, `/unread`, /poll, /quit; inside a
    conversation a bare line sends. Aliases resolve via
    `dtn_app_resolve_contact`; raw dtn://, ipn:, dtn:none and bare
    node names are accepted directly.
  - Messages leave through `dtn_app_send` as real BPv7 bundles in the
    real SQLite store and are carried out by daemon/gateway/adapter
    contacts; delivery returns through `dtn_app_poll_inbox` with
    unread badges from `dtn_app_conversations`.
  - `json.c`: a small reader for exactly the flat JSON array shapes
    dtn-ffi emits (full string-escape decoding incl. \uXXXX surrogate
    pairs); malformed input fails closed, never crashes.
- shells/desktop/dtn_ffi_selftest.c + Makefile: `make test` builds
  against the real `target/release/libdtn_ffi.so`(-.dylib) and walks
  the ABI end to end — NULL-argument error protocol (no crashes),
  lifecycle + EIDs, contacts (created/updated/unknown alias), send by
  EID and by alias, invalid-URI rejection, conversation/unread state,
  poll idempotency, close/free no-ops, and persistence across reopen.
  Exit != 0 on any failed check.
- docs: new docs/shell.md (build/run, command-to-FFI mapping, self-test
  inventory, honest scope); shells/desktop README; README status table
  gains the desktop-shell row; architecture.md marks Phase 20
  (layer 11 now has a working consumer) and updates the roadmap;
  docs/apps.md + docs/ffi.md point to the shell as the reference FFI
  consumer; workspace bumped to 0.19.0.
- Honest scope: this is the desktop/terminal shell. Android (JNI) and
  iOS (Swift bridge) shells, GUI toolkits, attachments and remote read
  receipts remain future work on the same ABI. Inbound delivery is
  covered by the Rust-side dtn-ffi tests (the ABI alone cannot carry a
  live bundle between two engines).


## 0.18.0 (2026-11-16)

Phase 19 — the C ABI / FFI boundary for the platform UI shells.

- dtn-ffi (new crate): a plain C ABI over the dtn-app messaging
  engine, the stable boundary Android (JNI), iOS (Swift bridge) and
  Windows/Linux/macOS shells compile against. Crate type
  cdylib + rlib; ships `include/dtn_app_ffi.h`.
  - Lifecycle: `dtn_app_open(node_number, db_path, strategy)` /
    `dtn_app_close` over an opaque handle (internally `Mutex<App>`,
    so any entry point is callable from any thread; calls serialize).
  - Messaging: `dtn_app_send` (EID URI, `ipn:n.s`, `dtn:none` or bare
    node name accepted; the bundle is queued in the node store),
    `dtn_app_poll_inbox` (drains the real node inbox into
    conversations, marks consumed bundles delivered, idempotent),
    `dtn_app_conversations` / `dtn_app_history` (JSON arrays),
    `dtn_app_unread_total` / `dtn_app_mark_read` (badge data).
  - Contacts: `dtn_app_add_contact` (1 = created, 0 = updated)
    and `dtn_app_resolve_contact`.
  - Error protocol: every fallible entry point returns -1/NULL and
    records a thread-local message retrievable via
    `dtn_app_last_error`; NULL handle/string arguments are reported
    as errors, never dereferenced. Returned strings are released with
    `dtn_string_free` (the last-error pointer is library-owned).
  - JSON is emitted by a small internal escaper (quotes, backslash,
    control characters as \uXXXX) — no new dependencies.
- 7 new tests, all exercising the C ABI functions directly: EID-URI
  parsing (dtn/ipn/bare/null/invalid forms), JSON escaping, a full
  two-node chat over the C ABI with delivery through the real node
  engine (send → wire carry → poll → unread → conversations →
  mark-read idempotency → empty second poll), contact add/resolve with
  unknown-alias error reporting, bare-name send + invalid-URI
  rejection, the NULL-handle/NULL-string error protocol (no crashes),
  bad-database-path failure, and unknown-strategy fallback to
  epidemic.
- docs: new docs/ffi.md (platform table, build artifacts, calling
  convention, JSON shapes, minimal C usage, honest scope); README
  status table gains the FFI row, corrects signed key rotation to
  implemented (Phase 17) and re-scopes the GUI-shell row to
  "next phase (FFI implemented)"; workspace bumped to 0.18.0.
- Honest scope: the FFI covers the chat/app engine surface. GUI
  toolkits, mobile packaging (Gradle/Xcode), attachments and remote
  read receipts are future work; this crate is the stable boundary
  they build on.


## 0.17.0 (2026-11-15)

Phase 18 — platform application layer (Phases 7-9 foundation).

- dtn-app (new crate): the embeddable messaging-app engine that
  platform frontends (Android, iOS, Windows, Linux, macOS) build on.
  It sits on the dtn-core node engine and persists app state in a
  sidecar SQLite database (`<node-db>.app`):
  - Contacts — human aliases mapped to EID URIs (add/update with
    ON CONFLICT re-pointing, resolve, list).
  - Conversations — per-peer message threads with direction (in/out),
    body, timestamp, read state and the carrying bundle's identity key
    for status correlation.
  - Unread tracking — per-conversation and total unread counters plus
    mark_read per peer (idempotent), the notification-badge data.
  - Poll-based inbox — App::poll_inbox() drains the node engine's
    pending inbox into conversation rows and marks the consumed
    bundles delivered in the bundle store; idempotent across polls
    (node-engine dedup + delivered flag). Non-UTF-8 payloads are
    recorded lossily instead of dropped.
  - Text renderers — render_conversations / render_history for text
    frontends (unread badges, per-message [you]/[them] lines).
- cli: new `dtn-link chat` command group — chat contacts add/list,
  chat send <alias|eid> <message> [lifetime] (aliases resolved from
  the contact table, raw dtn:// and ipn: URIs accepted), chat poll
  (prints new messages + unread total) and chat list [alias|eid]
  (conversation list with unread badges, or one conversation which is
  marked read). Usage text + version string updated (0.17.0).
- 10 new tests: outbox recording with bundle keys, two-node delivery
  with unread counting over the real node engine, reply flow +
  idempotent mark-read, contact alias resolution and re-pointing,
  conversation-list ordering by activity, app-state persistence across
  reopen (messages + contacts), text renderings, direction round-trip,
  lossy non-UTF-8 payloads, and poll idempotency.
- docs: new docs/apps.md (engine guide, CLI walkthrough, embedding
  example, honest scope); architecture.md marks the application layer
  implemented (Phase 18) and updates the roadmap; README status table
  gains the app engine + chat CLI rows; workspace bumped to 0.17.0.
- Honest scope: this is the shared engine, not the platform UI shells
  — FFI bindings, GUI toolkits, mobile packaging, attachments and
  remote read receipts are future work.


## 0.16.0 (2026-11-14)

Phase 17 — MITM enforcement + signed key rotation.

- dtn-keyring: `Keyring::check` classifies a presented hello key as
  TofuCheck::New / Match / Mismatch against the trusted key (no store
  mutation). New signed key-rotation record `KeyChange` — wire format
  `[DTNKC1][u16 eid len][eid][32-byte new key][u64 rotated_at][64-byte
  Ed25519 signature]`, signed by the PREVIOUSLY trusted (old) key over
  `eid || new_key || rotated_at`; strict `decode` (exact lengths, no
  trailing bytes, valid Ed25519 point) and `Keyring::rotate`, which
  applies the change only when the signature verifies against the key
  currently trusted for the EID (Rotated / UnknownKey /
  InvalidSignature; the store is untouched on rejection).
- dtn-identity: `signing_key()` accessor — the OLD identity key must
  sign the rotation announcement before being retired.
- dtn-tcpcl: new `FrameError::Protocol(&'static str)` variant so
  callers of the framing helpers can refuse a contact at the protocol
  level (used by TOFU enforcement).
- dtn-daemon: `SecurityCtx::enforce_tofu` (plus
  `DaemonConfig::enforce_tofu`) — a hello key that differs from the
  trusted key FAILS the contact (FrameError::Protocol) unless the peer
  presents a valid `KeyChange` announcement in the hello, which is
  verified against the currently trusted key and applied via rotate.
  `SecurityCtx::pending_rotation` lets a rotated node announce its
  new key during the hello. In strict (enforcing) mode, signed bundles
  from sources with no trusted key are DROPPED instead of accepted
  with a log line.
- cli: daemon gains `--no-enforce-tofu` (legacy warn-only behavior;
  enforcement is the default); the federation sweep SecurityCtx uses
  enforcement; usage text + version string updated (0.16.0).
- 14 new tests: TOFU classification, KeyChange sign/verify (old key
  only), wire roundtrip, strict decode rejections (truncated /
  trailing / wrong magic), rotate success / forged / unknown-EID,
  enforced MITM key-switch fails the live contact with the trusted
  key untouched, legacy warn-mode completes but still BIB-rejects the
  impostor's bundle, signed rotation accepted + applied + new-key
  bundle delivered over real loopback TCP, forged rotation rejected,
  strict-mode unknown-source drop vs legacy acceptance, signing-key
  accessor, FrameError::Protocol rendering.
- docs: architecture.md gains the Phase 17 section; roadmap updated.
- Honest scope: a rotation announcement is only understood by peers on
  >= 0.16 (announcing to an older peer degrades that one contact);
  web-of-trust and operator-confirmed key pinning remain future work;
  TLS (RFC 9174 §4.4) unchanged.

## 0.15.0 (2026-11-13)

Phase 16 — RFC 9173 default security context identifiers.

- dtn-bpsec::rfc9173 (new module): the two RFC 9173 context ids are
  now carried on the wire. BIB-HMAC-SHA2 (context id 1): HMAC-SHA256
  over the payload with a shared symmetric key, block data
  [0x01][key_id u32 BE][32-byte tag], constant-time verification;
  sign_hmac / verify_hmac with typed outcomes (Valid /
  NoIntegrityBlock / MultipleIntegrityBlocks / UnknownContext /
  Invalid). Validated against the RFC 4231 test case 1 vector.
- BCB-AES-GCM (context id 2): AES-256-GCM payload encryption with the
  AAD scope covering the CBOR-encoded primary block (RFC 9173
  section 4.2.2.1) — swapping the destination (or any primary-block
  field) after encryption fails decryption. Block data
  [0x02][12-byte nonce][ciphertext || 16-byte tag];
  encrypt_aes_gcm / decrypt_aes_gcm with typed errors.
- Legacy Phase 5/6 formats unchanged and coexisting: the context id
  byte distinguishes the families; the HMAC BIB uses block number 4
  so a bundle can carry both integrity contexts; each verifier
  refuses mixed bundles instead of mis-verifying.
- 17 new tests: roundtrips (incl. wire), context-id / key-id / nonce
  wire layout, RFC 4231 vector, tampered payload / ciphertext /
  nonce, wrong keys, AAD-bound primary-block swap, unknown contexts,
  malformed lengths, multi-block refusal, re-encryption replacement,
  combined HMAC+GCM pipeline with plaintext never on the wire, and
  legacy coexistence.
- docs: architecture.md gains the RFC 9173 section and roadmap
  update; README status table + standards updated; workspace bumped
  to 0.15.0.
- Honest scope: security-parameter negotiation, key distribution and
  rotation remain future work.


## 0.14.0 (2026-11-12)

Phase 15 — management completion: real per-contact bundle counters,
kind-tagged contact logging across daemon / gateway / federation,
per-region security policies and the federation CLI.

- dtn-diagnostics: ContactRecord gains per-contact bundle counters
  (sent / received, filled by the new counted exchange variants) and
  a kind tag — Kind::Peer / Gateway / Federation with as_str/parse
  round-trip. ContactLog::open migrates older databases in place
  (ALTER TABLE + 'peer' backfill; existing rows survive, tested
  against a simulated pre-kind schema). New summary_of(kind)
  aggregates per contact kind; summary() still spans all kinds.
- dtn-daemon: exchange_counted / exchange_v4_counted return
  ContactCounts (bundles pushed, bundles newly stored — duplicates
  and rejected forgeries are not counted); exchange / exchange_v4
  remain the compatibility wrappers. The daemon's serve and sync
  loops now record sent/received counters into the contact log;
  exchange_v4_logged logs TCPCLv4 sessions as kind=peer.
- dtn-gateway: ContactReport gains `sent`; new contact_counted
  performs the full gateway contact and records the outcome (success
  with counters, or failure with the dial address) into the contact
  log tagged Kind::Gateway. contact() delegates unchanged.
- dtn-federation: per-region security policy — plan lines
  `policy <region> require-signed|allow-plain` (parse/to_text
  round-trip, duplicate-policy rejection, policy_of lookup defaulting
  to allow-plain). A require-signed region is never contacted
  without a SecurityCtx: the sweep reports it in the new
  FedSweepReport::blocked (with reason) and nothing crosses the
  wire; allow-plain regions contact normally. sweep_logged records
  every federation contact (success with counters, failure with the
  dial address) tagged Kind::Federation; sweep delegates unchanged.
- cli: new `dtn-link federation show|route|sweep` commands (plan +
  region-map parsing, routing decisions, real sweeps against the
  local node database with keyring security unless --insecure);
  usage text and version string updated (0.14.0).
- docs: federation guide (policies + CLI), diagnostics guide
  (counters, kinds, migration), architecture roadmap Phase 15 done.


## 0.13.0 (2026-11-11)

Phase 14 — federation + Bluetooth RFCOMM glue.

- dtn-federation (new crate): inter-region routing policy on top of
  real contacts. RegionMap maps EID URI prefixes to regions (longest
  prefix wins, text format with parse/to_text round-trip); Federation
  holds the local region plus one gateway peer per remote region
  (text plan: "local <region>" + "<region> <gateway-eid> <addr>"
  lines, parse/to_text round-trip); route_to() returns an explainable
  Local / ViaGateway / NoRoute decision for any destination
  (including known-region-no-gateway).
- Federation::sweep: scans the real store, finds remote regions with
  pending (not-yet-delivered) bundles and performs a full dtn-gateway
  contact — the same TCPCL-lite exchange with the optional security
  stack the daemon uses — against each responsible gateway.
  Per-gateway failure isolation (a dead gateway never blocks a live
  one); pending regions without a configured gateway are reported as
  skipped. Intra-region and unknown-region destinations trigger no
  contact at all.
- dtn-transport::bluetooth: RFCOMM glue — contact_stream runs the
  standard wire format over any OS-provided RFCOMM byte link
  (/dev/rfcomm0, Windows SPP COM ports, macOS serial-port devices);
  retry() is a hardware-independent retry helper for intermittent
  Bluetooth links (retries connection failures, reports protocol
  errors immediately); feature-gated open_rfcomm/contact/
  contact_with_retry open an OS-paired Bluetooth SPP serial device
  via the serialport crate.
- 13 new tests, all live: federation over real loopback TCP (a field
  node federates a bundle to an hq gateway node which holds it for
  the last hop; local + unknown-region destinations trigger no
  contact; dead-gateway failure isolation), region-map longest-prefix
  + round-trips + parse errors, plan round-trip + parse errors,
  route_to decisions, RFCOMM contact two-way over a byte link, retry
  semantics (success after transient failures, immediate protocol
  errors, exhausted retries, zero-attempts-still-dials-once).
- docs: new docs/federation.md; adapters.md gains the Bluetooth
  RFCOMM section and updated honest scope; architecture.md marks the
  federation layer implemented and updates the roadmap; workspace
  bumped to 0.13.0.
- Honest scope: federation is routing policy, not a topology database
  (the receiving gateway forwards with its own routing engine); no
  per-region security policy; no CLI command yet. RFCOMM pairing and
  socket creation belong to the OS — an OS-paired SPP serial device
  works today via the serial feature.


## 0.12.0 (2026-11-10)

Phase 13 — management/diagnostics layer.

- dtn-diagnostics (new crate): the management layer. HealthReport
  scans the real store — totals, delivered/pending-inbox counts,
  expired-now (same criterion as the daemon cleanup),
  expiring-within-horizon, corrupt rows (bytes that no longer
  decode), store size — with a HEALTHY/ATTENTION verdict and a text
  rendering for the CLI.
- ContactLog: SQLite-backed contact history (peer, direction in/out,
  outcome, timestamp) with per-peer aggregation (contact count,
  successes, last contact, staleness) and an unreachable flag for
  peers that only ever failed. Disk persistence tested.
- dtn-daemon: DaemonConfig::contact_log — every accepted TCPCL-lite
  connection and every sync attempt is recorded (best-effort; logging
  never breaks a contact); startup prints whether the contact log is
  ON.
- cli: new `dtn-link doctor [soon-seconds]` command — prints the
  health report plus the per-peer contact history; `daemon` wires the
  contact log automatically.
- 8 new tests: health classification (pending/delivered/expired/
  expiring-soon), healthy-node verdict, corrupt-row detection (row
  mutated through a second SQLite connection), contact-log aggregation
  + staleness + unreachable, direction round-trip, disk persistence,
  daemon outcome recording, log-disabled no-op.
- docs: new docs/diagnostics.md; architecture.md marks the management
  layer implemented and updates the roadmap; workspace bumped to
  0.12.0.
- Honest scope: per-contact bundle counters are not recorded yet
  (exchange() returns no counts), TCPCLv4 sessions and gateway
  contacts are not logged yet, and the log is local to one node
  (no network-wide management plane).

## 0.11.0 (2026-11-09)

Phase 12 — interop + performance testing suite.

- dtn-bench (new crate): live benchmarks over the real stack — no
  mocked transports, no synthetic numbers. Every report is produced
  by moving actual BPv7 bundles through the same code paths the
  daemon uses.
- report: BenchReport (ops/s, MiB/s, markdown rows) and LatencySamples
  with exact nearest-rank median/p95 helpers.
- codec: BPv7 CBOR encode+decode throughput with per-roundtrip
  verification and deterministic (xorshift) payloads.
- store: real on-disk SQLite put + full-table query passes through
  the node engine (database removed afterwards).
- contact: full contact benchmarks — duplex memory links with
  length-prefix and KISS framing, real loopback TCP with the
  TCPCL-lite wire format, real RFC 9174 TCPCLv4 sessions (handshake +
  acknowledged transfers + SESS_TERM), and per-contact TCP latency
  sampling with median/p95 reporting.
- Binary: cargo run -p dtn-bench --release prints a markdown
  benchmark table plus latency percentiles.
- 10 new tests: cross-layer interop (Ed25519-signed + AES-256-GCM
  encrypted bundle over a KISS-framed contact; plaintext never on the
  wire; decrypt-then-verify at the receiver), two-way TCPCLv4
  exchange, per-transport full-delivery benchmarks, codec/store
  roundtrips, percentile exactness on a known vector.
- fix: dtn-transport's daemon interop test still called the daemon
  exchange with the pre-Phase-8 two-argument signature; updated to
  pass the security context (None).
- docs: new docs/benchmarks.md; architecture.md marks Phase 12 done
  (next: management/diagnostics layer, federation, Bluetooth RFCOMM
  glue); workspace bumped to 0.11.0.
- Honest scope: measured numbers are machine-dependent (the suite
  reports them, it does not assert performance targets); no
  warmup/confidence statistics; hardware serial/LoRa links reuse the
  same contact functions once a port is opened (feature "serial").

## 0.10.0 (2026-11-08)

Phase 11 — internet + satellite gateways.

- dtn-gateway (new crate): the gateway layer decides WHEN to
  contact a peer, then performs a real TCPCL-lite contact
  (dtn-daemon exchange with the optional SecurityCtx) — same wire
  protocol as every other DTN-Link component, no faked transports.
- ContactPlan: text-format contact plans (addr, optional
  unix-seconds window, # comments) with parse/to_text round-trip
  and explicit, tested window math (inclusive start, exclusive
  end, opens_in).
- internet::InternetGateway: contact every always-on peer per
  sweep; per-peer failures isolated and reported (a dead relay
  never blocks the rest); SweepReport/ContactReport with peer EID
  + inbound count; blocking run loop.
- satellite::SatelliteGateway: pass-window scheduling —
  run_pass(now) contacts only peers whose windows are open and
  reports seconds to the next pass; blocking wall-clock run
  driver sleeps between passes.
- 11 new tests, all live over real loopback TCP: plan parsing
  round-trip + validation errors, window bounds math, sweep
  delivery with inbound counting, dead-peer failure isolation,
  closed-window no-contact with next-pass reporting, open-pass
  queue draining, expired-window semantics, earliest-next-pass
  selection.
- docs: new docs/gateways.md; architecture.md marks the gateway
  layer implemented and updates the roadmap; adapters.md points to
  the gateway crate; workspace bumped to 0.10.0.
- Honest scope: static plan files (no TLE-driven pass prediction
  yet); gateway-only routing policies are future work.

## 0.9.0 (2026-11-07)

Phase 9 (adapters) — Wi-Fi Direct platform glue.

- dtn-transport::wifi_direct: a Wi-Fi Direct group is a normal IP
  network once the platform negotiates it (wpa_supplicant p2p_* /
  Android WifiP2pManager), so the convergence layer is plain TCP —
  GroupOwner binds the group-owner listener and serves one full
  TCPCL-lite-compatible contact per member (serve_contact / serve),
  contact_owner connects a member to the group owner, and
  contact_owner_with_retry keeps dialing while the group is still
  forming. A retried contact cannot duplicate bundles (the node
  engine dedups on source EID + creation timestamp).
- New tests over real loopback TCP: two-way bundle delivery between
  group owner and member, member retry succeeding after the owner
  binds late, one owner serving members sequentially, and immediate
  reporting of protocol-level errors (no retry masking).
- docs: adapters.md gains a Wi-Fi Direct section; architecture.md
  marks convergence layer Wi-Fi Direct part done.
- Honest scope: group formation / WPS negotiation belongs to the OS;
  Bluetooth RFCOMM glue is the next adapter milestone — an
  OS-provided RFCOMM serial port already works today through the
  serial feature.

## 0.8.0 (2026-11-07)

Phase 8 — security integrated into the data path.

- dtn-core: `Node::open_persistent` persists the identity seed in a
  sidecar file (0600 on Unix) so the node keeps the same Ed25519 key
  pair across restarts; restart-identity test added.
- dtn-daemon: optional `SecurityCtx` (keyring + identity). When
  enabled: TCPCL-lite hello now carries the node's Ed25519 public key
  (second frame) and peers TOFU-learn it into their keyring; outbound
  bundles are signed (BIB); incoming signed bundles are verified
  against the trusted key for the source EID and Invalid/Multiple-BIB
  bundles are DROPPED; unsigned and unknown-source signed bundles are
  accepted with a log line.
- New tests: secured contact learns both keys over TCP and delivers a
  BIB-valid bundle; tampered signed bundle rejected by
  secured_receive; unsigned still accepted.
- cli: `init` now uses the persistent identity and prints the node's
  public key; `daemon` wires the keyring automatically
  (`--insecure` disables).
- Honest scope: hello-key mismatch currently warns without enforcing
  (MITM hardening), key rotation and TLS remain future work; TCPCLv4
  sessions sign/verify but do not carry hello keys.

## 0.7.0 (2026-11-06)

Phase 8/10 groundwork — modular transport adapters (KISS/LoRa, serial,
stream abstraction for Bluetooth / Wi-Fi Direct).

- dtn-transport (new crate): FrameCodec framing abstraction over any
  Read+Write byte link; LengthPrefixCodec (wire-compatible with the
  dtn-daemon TCPCL-lite contact protocol) and KissCodec (KISS framing
  as used by LoRa TNCs and serial radio modems).
- exchange_framed: full contact exchange (EID greeting, routing-driven
  outbound push, inbound receive loop) over any byte stream — TCP,
  serial, Bluetooth RFCOMM, Wi-Fi Direct group-owner sockets.
- KISS framing with FEND/FESC escaping, non-data command-frame
  skipping, line-noise resync; tests for roundtrips, escape bytes,
  multi-frame streams and malformed-escape rejection.
- Interop test proving exchange_framed + LengthPrefixCodec completes a
  real two-node contact against dtn-daemon::exchange over TCP.
- In-memory duplex stream pair (mpsc-backed) for adapter testing, with
  bidirectional transfer tests.
- Feature-gated serial glue (serialport crate): open real LoRa TNC /
  radio-modem ports and run a KISS contact exchange over them.
- Honest scope: Bluetooth RFCOMM / Wi-Fi Direct platform glue (OS
  socket creation, pairing UI) is the next milestone — the transport
  layer consumes any such stream once opened.


## 0.6.0 (2026-11-06)

Phase 6 (security part 3) — key distribution / trust store.

- dtn-keyring: SQLite-backed trust store mapping EID URIs to trusted
  Ed25519 public keys (trust-on-first-use, operator managed). put /
  get / remove / list / count, with disk-persistence test.
- verify_signed_bundle: verifies a signed bundle against the key
  trusted for its source EID — Valid / Invalid / UnknownSource /
  NoIntegrityBlock / MultipleIntegrityBlocks.
- cli: new keyring add|list|remove commands; verify now works
  without an explicit pubkey by consulting the keyring.
- 10 keyring tests including tamper and persistence coverage.
- Honest scope: automatic key exchange during contacts, signed key
  rotation and web-of-trust are future work.


## 0.5.0 (2026-11-05)

Phase 7 — full RFC 9174 TCPCLv4 session protocol.

- dtn-tcpcl::sdnv: RFC 5050 self-delimiting numeric values with
  canonical encoding, truncation/overflow errors and tests including
  u64::MAX roundtrips.
- dtn-tcpcl::v4: wire-level TCPCLv4 — "dtn!" contact header with
  version 4, SESS_INIT/SESS_ACK handshake (contact flags, keepalive
  negotiation as the minimum of both offers, session EID exchange),
  SESS_REFUSE on version mismatch, KEEPALIVE, MSG_REJECT for unknown
  message types, XFER_INIT/XFER_SEGMENT/XFER_ACK/XFER_REFUSE
  acknowledged transfers (single START/END segment per RFC 9174
  section 3.6 minimum-overhead policy) and SESS_TERM termination with
  reason codes.
- dtn-tcpcl::v4::Session: streaming session driver over any
  Read+Write transport, emitting typed events (Bundle, Acked,
  Refused, Keepalive, Terminated, Rejected). Tests: full loopback
  session (handshake, two-way acked transfers, SESS_TERM), keepalive
  roundtrip, unknown-message-type rejection, bad-version refusal.
- dtn-daemon: exchange_v4() — TCPCLv4 contact with handshake,
  acked outbound transfers, inbound bundles through the node engine
  and clean shutdown; tests for one-way and two-way delivery.
- Honest scope: TLS (RFC 9174 section 4.4), extension items and
  multi-segment transfers remain future work.

## 0.4.0 (2026-11-05)

Phase 6 (security part 2) — bundle confidentiality.

- dtn-bpsec::bcb: Block Confidentiality Block (RFC 9172 type 12)
  with AES-256-GCM payload encryption; 12-byte nonce + ciphertext +
  GCM tag stored in the BCB; the payload block is replaced by the
  ciphertext so plaintext never appears on the wire.
- decrypt_bundle returns typed errors: NoConfidentialityBlock /
  MultipleConfidentialityBlocks / Malformed / DecryptionFailed.
- 9 BCB tests: roundtrip (incl. wire), wrong key, tampered ciphertext,
  tampered nonce, unencrypted bundle, multi-BCB, malformed, and a
  wire test asserting the plaintext is absent from encoded bytes.
- cli: new encrypt <key-hex> and decrypt <key-hex> commands.
- Honest scope: key distribution/rotation and RFC 9173 context
  identifiers are future work.

## 0.3.0 (2026-11-05)

Phase 5 — bundle security (BPSec-aligned integrity).

- dtn-bpsec: Block Integrity Block (type 11) carrying an Ed25519
  signature over the payload; sign_bundle / verify_bundle with
  Valid / NoIntegrityBlock / Invalid / MultipleIntegrityBlocks
  outcomes; tests for tampered payload, tampered signature, wrong
  key, unsigned bundles and malformed multi-BIB bundles.
- cli: new verify <pubkey-hex> command that checks a bundle from
  stdin against a public key.
- Honest scope: RFC 9173 contexts (HMAC) and BCB confidentiality
  are the next milestone; this block uses an Ed25519 context.

## 0.2.0 (2026-11-04)

Phases 2-4 — multi-hop forwarding, hybrid routing, TCP transport.

- dtn-routing: epidemic, spray-and-wait (bounded copy budget) and
  opportunistic (encounter history) strategies, explainable decisions,
  unit tests for each strategy.
- dtn-core: select_outbound(peer) store-carry-forward selection;
  multi-hop A→B→C test, partition/resume test, restart persistence test.
- dtn-tcpcl: real TCP transport, length-prefixed frames, 16 MiB frame
  limit, loopback transfer tests, oversized-frame rejection test.
- dtn-daemon: TCP node daemon with peer sync loop and expiry cleanup;
  two-node TCP delivery test and A→B→C multi-hop-over-TCP test.
- cli: new forward (routing dry-run) and daemon commands.
- docs: architecture updated with multi-hop flow and contact protocol.

## 0.1.0 (2026-11-04)

Phase 1 — Rust core foundation (BPv7 CBOR, identity, SQLite store, node
engine, CLI, CI).

