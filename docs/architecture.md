successfully downloaded text file (SHA: ab4959b23159656d3f909c4eafea9f650ebdd8ce)
## Layered model (target)

1. Application layer — messaging, files, alerts, read receipts [messaging + attachments + remote read receipts implemented — dtn-app (Phases 18/23/24); the FFI receipt/attachment surface implemented — dtn-ffi (Phase 26); alerts future]
2. Identity layer — Ed25519 node identities [implemented]
3. Bundle layer — BPv7 (RFC 9171) creation/validation [implemented]
4. Security layer — BPSec (RFC 9172) [BIB + BCB implemented, RFC 9173 contexts BIB-HMAC-SHA2 / BCB-AES-GCM]
5. Routing layer — epidemic, spray-and-wait, opportunistic [implemented]
6. Storage layer — persistent SQLite queue with dedup + expiry [implemented]
7. Convergence layer — transports [TCPCL-lite + full TCPCLv4 + TLS (Phase 29) + Wi-Fi Direct owner/member + Bluetooth RFCOMM glue implemented]
8. Gateway layer — internet/satellite gateways [implemented — dtn-gateway (Phase 11)]
9. Management layer — monitoring, diagnostics, configuration [implemented — dtn-diagnostics (health reports + contact log)]
10. Federation layer — inter-region routing via gateway peers [implemented — dtn-federation (Phase 14)]
11. Platform shell boundary — C ABI over the application layer [implemented — dtn-ffi (Phase 19); desktop shell dtn-shell (Phase 20); Android JNI shell (Phase 21); iOS Swift shell (Phase 22)]

## Current implementation (Phases 1-31)

```
+--------------------------------------------------------+
| cli: init/status/send/receive/bundles/chat/forward/     |
|     daemon/doctor/verify/decode/tle                     |
| shells: desktop dtn-shell (C11, Phase 20) +             |
|     android link.dtn.shell (Kotlin/JNI, Phase 21) +     |
|     ios DtnShell (Swift/SwiftUI, Phase 22)              |
+--------------------------------------------------------+
| dtn-ffi: C ABI over the app engine for platform         |
|   UI shells (libdtn_ffi + dtn_app_ffi.h, Phase 19)      |
| dtn-app: contacts, conversations, unread tracking,      |
|   poll-based inbox (Phase 18 application layer)         |
| dtn-daemon: contacts with sign/verify + TOFU key learn  |
|   + MITM enforcement + signed key rotation (Phase 17)   |
|   + contact-outcome logging (dtn-diagnostics)           |
| dtn-transport: framing codecs (length-prefix, KISS) +   |
|   streams + Wi-Fi Direct group owner/member glue +       |
|   Bluetooth RFCOMM glue (contact + retry + SPP serial)  |
+--------------------------------------------------------+
| dtn-gateway: ContactPlan + internet/satellite gateways  |
|   + TLE-driven pass prediction (Phase 27)               |
| dtn-federation: RegionMap + gateway plan + sweeps      |
|   over real dtn-gateway contacts (inter-region routing)  |
| dtn-bpsec: BIB (type 11) Ed25519 sig + BCB (type 12)   |
| dtn-keyring: trusted keys per EID (TOFU trust store)   |
| dtn-diagnostics: HealthReport + ContactLog (doctor)     |
+--------------------------------------------------------+
| dtn-core: Node                                          |
|   send()        -> Bundle -> store                      |
|   receive(wire) -> decode -> dedup -> store             |
|   select_outbound(peer) -> routing decisions + bundles   |
+----------+---------------+---------------+-------------+
| dtn-routing | dtn-identity | dtn-storage (SQLite)      |
+----------+---------------+---------------+-------------+
| dtn-tcpcl: length-prefixed frames + TCPCLv4 (RFC 9174) |
|   + TLS session security (feature "tls", Phase 29)      |
+--------------------------------------------------------+
| dtn-bpv7: CBOR, PrimaryBlock, CanonicalBlock, Eid      |
+--------------------------------------------------------+
```

### Security model (Phases 5-6)

- **Integrity**: `dtn_bpsec::sign_bundle` appends a Block Integrity
  Block (BPSec type 11) containing an Ed25519 signature over the
  payload bytes. `verify_bundle` checks it against a VerifyingKey and
  returns Valid / NoIntegrityBlock / Invalid / MultipleIntegrityBlocks.
- Tampering with payload or signature → Invalid. Wrong key → Invalid.
- **Confidentiality**: `dtn_bpsec::bcb::encrypt_bundle` replaces the
  payload with AES-256-GCM ciphertext and appends a BCB (type 12)
  holding the nonce; `decrypt_bundle` restores the plaintext with the
  shared 32-byte key and returns typed errors on wrong key or tampering.
  Wrong key, tampered ciphertext or tampered nonce all fail closed.
- **Honest scope**: security-parameter negotiation
  are future work; RFC 9173 context identifiers and the primary-block
  AAD scope landed in Phase 16 (see below).
- A DTN endpoint identifier is NOT proof of identity; only signature
  verification against a known key is.
- **Key distribution**: `dtn_keyring` is the local trust store
  (EID → trusted Ed25519 public key, SQLite). The operator adds keys
  with `dtn-link keyring add` (trust-on-first-use);
  `dtn_keyring::verify_signed_bundle` checks a bundle's BIB against
  the trusted key for its source EID. Honest scope:  is
  future work; automatic in-contact key learning and signed rotation
  landed in Phases 8 and 17.

### RFC 9173 security contexts (Phase 16)

dtn-bpsec::rfc9173 implements the two RFC 9173 default context
identifiers. Because the codebase's CanonicalBlock has no separate
context-id field, the context id is the first byte of the block data:

- **BIB-HMAC-SHA2 (context id 1)** — HMAC-SHA256 over the payload
  bytes with a shared symmetric key; block data
  `[0x01][key_id u32 BE][32-byte tag]`, verified in constant time.
  Validated against the RFC 4231 test vector.
- **BCB-AES-GCM (context id 2)** — AES-256-GCM over the payload with
  the AAD scope covering the CBOR-encoded primary block (RFC 9173
  section 4.2.2.1): swapping source, destination, timestamp or
  lifetime after encryption breaks decryption. Block data
  `[0x02][12-byte nonce][ciphertext || 16-byte tag]`.

The Phase 5/6 legacy formats (raw Ed25519 BIB, nonce-first BCB)
remain wire-compatible; each verifier applies to exactly one context
family and reports UnknownContext / refuses mixed bundles. Honest
scope: security-parameter negotiation remains future work.

### MITM enforcement + signed key rotation (Phase 17)

The Phase 8 TOFU hello logged a warning when a peer presented a
different key than the trusted one and continued. Phase 17 hardens
this:

- **TOFU classification** — `Keyring::check(eid, key)` returns
  New / Match / Mismatch without mutating the store.
- **Enforcement** — `SecurityCtx::enforce_tofu` (default ON in the
  daemon and CLI; opt out with `--no-enforce-tofu`): a hello key that
  differs from the trusted key FAILS the contact
  (`FrameError::Protocol`), nothing is stored, and the trusted entry
  is untouched. Strict mode also DROPS signed bundles from sources
  with no trusted key (previously accepted with a log line).
- **Signed key rotation** — a node that rotated its identity key
  announces the change in the hello via
  `SecurityCtx::pending_rotation`: a `dtn_keyring::KeyChange` wire
  record (`DTNKC1` magic, EID, new key, timestamp) signed by the OLD
  (previously trusted) key. The peer verifies the signature against
  the key it currently trusts and only then applies
  `Keyring::rotate` — an attacker without the old private key cannot
  rotate a peer's entry, and a forged announcement fails the enforced
  contact.
- Live tests: enforced mismatch fails the contact with nothing
  stored; legacy warn-mode completes but still BIB-rejects the
  impostor's bundle; a validly signed rotation is accepted, applied
  to the keyring and the new-key-signed bundle is delivered; a forged
  rotation is rejected; strict mode drops unknown-source bundles.

Honest scope: a rotation announcement is only understood by peers on
>= 0.16 (announcing to an older peer degrades that one contact);
web-of-trust and operator-confirmed pinning remain future work.

### Web-of-trust key introductions (Phase 25)

The keyring is TOFU: it enforces whatever key was first met in a
contact. The web-of-trust layer (`dtn-keyring::wot`) extends trust to
keys never met directly: a trusted introducer (an operator root, or
any EID already reachable from one) signs a DTNWI1 announcement
vouching for another EID's Ed25519 key.

    wire = [DTNWI1][u16 introducer len][introducer_eid]
           [u16 target len][introduced_eid]
           [32-byte introduced key][u64 signed_at]
           [64-byte Ed25519 signature by the introducer]

`WebOfTrust` stores roots and verified introduction edges in SQLite
and recomputes trust by BFS from the roots on every query (bounded by
`max_depth`, default 3). Introducer trust is checked before any
signature work; the store is only mutated on success; the first
verified key for an EID wins, so conflicting introductions never
overwrite existing trust; removing a root or an edge cascade-
distrusts everything that was only reachable through it.

CLI: `dtn-link keyring wot add-root|list|introduce|record|untrust`.
Honest scope: this is reachability trust, not identity proof — no
expiry or decay yet.

### Multi-hop flow

1. A creates a bundle for C and gives it to B (any transport).
2. B `receive()`: decodes, checks expiry, dedups, stores. Bundle is NOT for
   B, so it simply waits (store-carry-forward).
3. Later, on a contact with C, `select_outbound(C)` consults the routing
   engine; if the decision is `forward`, the bundle is sent.
4. C receives, stores, and the bundle appears in C's inbox.
5. Dedup via (source EID, creation timestamp) prevents loops and repeats.

### Routing strategies

- **Epidemic** — replicate every stored bundle to every encountered peer.
- **Spray-and-Wait** — fixed copy budget per bundle (default 8); refuses
  further copies once exhausted.
- **Opportunistic** — forward only to peers with encounter history
  (≥ 2 recorded contacts).

Every decision carries an explainable reason string.

### Secured contacts (Phase 8)

When a keyring is configured, a TCPCL-lite contact becomes:

1. Hello: EID frame + 32-byte Ed25519 public key frame (both sides),
   plus an optional signed key-rotation announcement frame (Phase 17).
2. TOFU: each side stores the peer's key in its keyring on first
   contact; a changed key fails the contact under enforcement
   (Phase 17) unless a valid signed rotation is presented.
3. Outbound bundles are signed (BIB) with the node identity; the
   identity seed persists across restarts (`Node::open_persistent`).
4. Inbound: signed bundles are verified against the trusted key for
   the source EID — Invalid / malformed are dropped; unsigned bundles
   are accepted; unknown-source signed bundles follow the strict-mode
   policy (Phase 17).

TCPCLv4 contacts sign/verify too, but the RFC 9174 session EID carries
no key — hello key learning is TCPCL-lite only (honest limitation).

### Contact protocol

Two transports exist:

- **TCPCL-lite**: `[u32 BE length][bytes]` frames, zero = end-of-batch,
  hello-then-batches exchange (dtn-daemon `exchange()`).
- **TCPCLv4 (RFC 9174)**: full wire-level session protocol
  (dtn-tcpcl::v4) — `dtn!` contact header, SESS_INIT/SESS_ACK
  handshake with session EIDs and keepalive negotiation, KEEPALIVE,
  XFER_INIT/XFER_SEGMENT/XFER_ACK/XFER_REFUSE acknowledged transfers
  (single START/END segment or chunked multi-segment policy),
  SESS_REFUSE on version mismatch, MSG_REJECT for unknown types,
  SESS_TERM with reason codes. Streaming `Session` driver over any
  Read+Write transport with typed events. dtn-daemon
  `exchange_v4()` uses it for contacts.

### Multi-segment transfers (Phase 28)

XFER_SEGMENT messages now carry their data length (SDNV) between the
transfer id and the data octets, and
`Session::send_bundle_chunked` splits a transfer into segments of a
fixed size (RFC 9174 section 3.6 "Predictable Message Sizing"):
first segment START, last segment END, one XFER_ACK confirming the
full transfer. `Session::pump` reassembles segments in arrival order
and enforces the segment grammar — START on the first segment only,
exactly one END, no overshoot of the announced length, and END
landing exactly on it. `send_bundle` keeps the minimal-overhead
single-segment policy; the daemon and benchmark callers are
unchanged.

Honest limitation: TLS (RFC 9174 §4.4) and session/transfer
extension items remain future work; the receiver acknowledges only
the transfer-completing segment (per-segment XFER_ACKs and reactive
fragmentation are future work).

### TLS session security (Phase 29)

RFC 9174 section 4.4 is implemented in dtn-tcpcl::v4_tls behind the
cargo feature `tls` (rustls 0.23 + rustls-pemfile + sha2; rcgen is a
test-only dependency). Per the RFC, the TLS handshake completes
immediately after the TCP connection is established and BEFORE the
contact header; the whole TCPCLv4 session then runs inside the TLS
channel:

- `TlsServerSetup::from_pem(cert_chain_pem, key_pem)` — accept side;
  `upgrade(tcp_stream)` completes the handshake and yields a
  `TlsServerStream`.
- `TlsClientSetup::pinned(cert_pem, server_name)` — dial side with
  TOFU-style certificate pinning: a custom ServerCertVerifier accepts
  exactly the certificate whose DER matches the pinned SHA-256
  fingerprint (`cert_pin(cert_pem)`). TLS-level handshake signatures
  stay fully verified by rustls; only the web-PKI chain decision is
  replaced by the pin — an impostor without the pinned certificate's
  private key cannot complete the handshake and a re-issued
  certificate changes the pin (fails closed). This is the
  transport-level analogue of the keyring's TOFU pin of an Ed25519
  key.
- The TLS streams implement Read + Write, so `v4::Session::new` takes
  them unchanged: the full session protocol (handshake, keepalives,
  acked transfers incl. the Phase 28 chunked segmentation, SESS_TERM)
  runs inside TLS, exercised by live loopback tests with freshly
  generated self-signed certificates.

Honest scope: well-known-port TLS discovery is future work; the
layer is consumed programmatically — daemon/CLI wiring of TLS
contacts landed in Phase 30 and mutual TLS client certificates in
Phase 31. Bundle-layer authentication (BPSec over the keyring)
remains the application-level identity check.

### Mutual TLS client certificates (Phase 31)

The TLS channel now authenticates BOTH ends with pinned
certificates. On the accept side,
`TlsServerSetup::from_pem_with_client_auth(chain_pem, key_pem,
client_pins)` installs `PinnedClientVerifier` (rustls
ClientCertVerifier): client auth is mandatory and only client
certificates whose leaf DER matches one of the pinned SHA-256
fingerprints are accepted — a missing or unpinned client
certificate fails the handshake closed. On the dial side,
`TlsClientSetup::pinned_with_client_cert(...)` /
`from_pin_with_client_cert(...)` present a client certificate
chain + key while still pinning the server certificate (Phase 29
verifier unchanged). The daemon exposes both directions:
`TlsServerPem::client_pins` (pin specs decoded with
`tls_pin_from_spec`) and `TlsPeerPin::client_cert_pem +
client_key_pem`; the CLI flags are `--tls-client-pin` (repeatable),
`--tls-client-cert` and `--tls-client-key`. Honest scope: an
automated CA / certificate issuance flow remains future work —
operators pin certificate fingerprints out of band, as with the
keyring.

### Generic transport adapters (dtn-transport)

- `FrameCodec` framing abstraction over any Read+Write byte link:
  `LengthPrefixCodec` (wire-compatible with TCPCL-lite contacts) and
  `KissCodec` (KISS framing as used by LoRa TNCs / serial radio modems).
- `exchange_framed`: full contact exchange (EID greeting, routing-driven
  outbound push, inbound receive) over any byte stream — TCP, serial,
  Bluetooth RFCOMM, Wi-Fi Direct group-owner sockets.
- Feature-gated serial glue (`serialport`, cargo feature "serial") opens
  real LoRa TNC / radio-modem ports.
- **Wi-Fi Direct (Phase 9)**: a Wi-Fi Direct group is a normal IP
  network once the platform negotiates it, so the convergence layer is
  plain TCP. `wifi_direct::GroupOwner` binds the group-owner listener
  (`serve_contact` / `serve` run one full contact per member),
  `contact_owner` connects a member, and `contact_owner_with_retry`
  keeps dialing while the group is still forming. Group formation
  (WPS pairing, owner election) stays in the OS; tests exercise both
  sides over real loopback TCP.
- **Bluetooth RFCOMM (Phase 14)**: `bluetooth::contact_stream` runs
  the standard wire format over any OS-provided RFCOMM byte link;
  `bluetooth::retry` is a hardware-independent retry helper for
  intermittent Bluetooth links (io failures retried, protocol errors
  reported immediately); with cargo feature "serial",
  `open_rfcomm`/`contact`/`contact_with_retry` open an OS-paired
  Bluetooth SPP serial device (/dev/rfcomm0, Windows SPP COM ports).
  Pairing and RFCOMM socket creation belong to the OS; tests prove the
  contact path over a byte link plus the retry semantics.

### Gateways (Phase 11)

dtn-gateway decides WHEN to contact a peer and then performs a
real contact using the same wire protocol as the daemon and
adapters (TCPCL-lite exchange, optional BPSec SecurityCtx):

- **ContactPlan** — text-format contact plans ("addr" always open,
  "addr start end" unix-seconds window, # comments), parse/to_text
  round-trip, explicit tested window math (inclusive start,
  exclusive end, opens_in).
- **InternetGateway** — always-on peers; sweep() contacts every
  peer with per-peer failure isolation; blocking run loop.
- **SatelliteGateway** — pass windows: run_pass(now) contacts only
  peers whose window is open and reports seconds to the next pass;
  the blocking run driver sleeps between passes.

See docs/gateways.md. Phase 27 removed the "static plan files"
limitation — see below. Honest scope remaining: gateway-only routing
policies are future work.

### Diagnostics (management layer)

dtn-diagnostics answers two operational questions without moving any
bundles:

- **HealthReport::scan(&Node, now, soon)** — store-wide scan: totals,
  delivered vs pending-inbox, expired-now (the daemon cleanup
  criterion), expiring-within-horizon, corrupt rows, store size;
  HEALTHY/ATTENTION verdict; text rendering for the CLI.
- **ContactLog** — SQLite-backed contact history. The daemon records
  every accepted TCPCL-lite connection and every sync attempt (peer
  EID or dial address, direction, outcome, timestamp); summary()
  aggregates per peer (contact count, successes, last contact,
  staleness) and flags never-succeeded peers as unreachable.

Phase 15 update: contacts now carry per-contact bundle counters and a
kind tag (peer / gateway / federation); the daemon, gateways and the
federation sweep all record into the same log (counted exchange
variants, old databases migrate in place). CLI: `dtn-link doctor
[soon-seconds]` prints the health report plus the per-peer contact
history. See docs/diagnostics.md. Honest scope: the log is local to
one node — a network-wide management plane is future work.

### Federation (Phase 14 — inter-region routing)

dtn-federation is routing policy plus real contacts: RegionMap
assigns EIDs to regions (prefix match, longest wins), the
Federation plan names one gateway peer per remote region, and
route_to() answers Local / ViaGateway / NoRoute for any
destination. sweep() scans the store for pending bundles destined
to remote regions and contacts each responsible gateway with a full
dtn-gateway contact — per-gateway failure isolation; pending
regions without a gateway are reported as skipped. Intra-region and
unknown-region destinations trigger no contact at all. See
docs/federation.md. Phase 15: per-region security policies
(`policy <region> require-signed|allow-plain` in the plan — a
require-signed region is never contacted without the BPSec stack)
and the `dtn-link federation show/route/sweep` CLI commands. Honest
scope: the receiving gateway forwards with its own routing engine
(policy only, no topology database).

### Platform application layer (Phase 18)

dtn-app is the embeddable messaging-app engine that platform
frontends (Android, iOS, desktop) build on. It sits on the node
engine and persists app state in a sidecar SQLite database
(`<node-db>.app`):

- **Contacts** — alias → EID URI (add/update, resolve, list).
- **Conversations** — per-peer message threads with direction (in/out),
  body, timestamp, read state and the carrying bundle's identity key
  for status correlation.
- **Unread tracking** — per-conversation and total counters plus
  mark-read per peer (the notification-badge data).
- **Poll-based inbox** — `App::poll_inbox()` drains the node engine's
  pending inbox into conversation rows and marks the consumed bundles
  delivered in the store; idempotent (dedup + delivered flag).
- **Text rendering** — conversation list and history renderers used by
  the `dtn-link chat` CLI (contacts add/list, send <alias|eid>, poll,
  list [peer]).

The node engine keeps store-carry-forward, dedup, expiry and BPSec;
`send_text()` hands the message to the engine as a bundle that waits
in the store for the next contact. Phase 23 added file attachments:
`send_file()` sends a real file as one DTNA1 attachment payload, the
bytes persist in the app database on delivery, and
`extract_attachment()` writes them back with the filename re-validated
(no path traversal possible).

### Remote read receipts (Phase 24)

dtn-app::receipts closes the feedback loop of the conversation: after
reading, `App::send_read_receipts(&peer, lifetime)` sends ONE store-
carry-forward bundle whose DTNR1 payload names the exact bundles
(`source|creation-ts|seq` keys) that carried the peer's inbound
messages — the same correlation strings stored on the sender's
outbound rows. On the other side,
`poll_inbox_with_receipts()` decodes arriving DTNR1 receipts,
confirms exactly the matching outbound conversation rows (spoofed or
foreign keys confirm nothing) and returns them as
`ReceivedReceipt`s; receipts never become chat rows and
`render_history` shows `✓read` on confirmed outbound messages.
Strict decode (exact lengths, no trailing bytes, entry count ≤ 256,
keys bounded + UTF-8, no control characters); malformed receipts
degrade to lossy chat text. The confirmed-read column migrates older
app databases in place. See docs/apps.md. Honest scope: receipts
confirm READ state only (not per-hop delivery); the receipt surface crossed the C ABI in Phase 26 (`dtn_app_send_read_receipts`, `dtn_app_poll_inbox_with_receipts`, `dtn_app_message_confirmed`).

### FFI boundary (Phase 19)

dtn-ffi exposes the dtn-app engine through a plain C ABI
(`libdtn_ffi` + `include/dtn_app_ffi.h`), the stable boundary that
Android (JNI), iOS (Swift bridge) and desktop shells compile
against:

- **Lifecycle** — `dtn_app_open(node_number, db_path, strategy)` /
  `dtn_app_close` over an opaque handle (internally `Mutex<App>`,
  so any entry point is callable from any thread).
- **Messaging** — `dtn_app_send` (dtn://, ipn:, dtn:none or bare-name
  EIDs), `dtn_app_poll_inbox`, `dtn_app_conversations`,
  `dtn_app_history` (JSON arrays via an internal escaper — no new
  dependencies), `dtn_app_unread_total`, `dtn_app_mark_read`.
- **Contacts** — `dtn_app_add_contact`, `dtn_app_resolve_contact`.
- **Error protocol** — every fallible entry point returns -1/NULL and
  records a thread-local message retrievable via
  `dtn_app_last_error`; NULL arguments are reported as errors, never
  dereferenced; returned strings are freed with `dtn_string_free`.

Tests drive the C ABI functions directly, including a full two-node
chat with delivery through the real node engine. See docs/ffi.md.
Honest scope: the FFI covers the chat/app engine surface; GUI
toolkits and mobile packaging are future work.

### Desktop shell (Phase 20)

`shells/desktop/dtn-shell` is the first consumer of the FFI
boundary: a dependency-free POSIX C11 terminal chat that links
against the real `libdtn_ffi` and drives the full ABI surface —

- startup: `dtn_app_open` + `dtn_app_eid` + an offline catch-up
  `dtn_app_poll_inbox`;
- `/list`, `/chat` (history), `/msg` (send), `/add`, `/read`,
  `/unread`, `/poll`, `/me` — aliases resolved through
  `dtn_app_resolve_contact`, raw dtn:// / ipn: / bare-name EIDs
  accepted by `dtn_app_send`;
- `shells/desktop/json.c` — a small reader for exactly the flat JSON
  array shapes dtn-ffi emits (full-escape decoding incl. \uXXXX
  surrogate pairs); malformed input fails closed.

`make -C shells/desktop test` runs `dtn-ffi-selftest`, which walks
the ABI end to end against the real library: NULL-argument error
protocol (no crashes), lifecycle + EIDs, contacts (created / updated
/ unknown alias), send by EID and by alias, invalid-URI rejection,
conversation/unread state, poll idempotency, close/free no-ops, and
persistence across reopen. See docs/shell.md. Honest scope: outbound
flow + storage are exercised from C; inbound delivery stays covered
by the Rust-side dtn-ffi tests.

### Android shell (Phase 21)

`shells/android` is the first mobile consumer of the FFI boundary:
a minimal but fully functional Kotlin chat app that loads the real
`libdtn_ffi` (cargo feature `jni`, built per ABI with cargo-ndk) and
drives the chat engine through a JNI shim that wraps the exact
`dtn_app_*` C ABI functions —

- `crates/dtn-ffi/src/jni_shim.rs` exports
  `Java_link_dtn_shell_Native_*` for the whole ABI surface
  (lifecycle, EID, send, poll, conversations, history, unread,
  mark-read, contacts, last error) and owns the JNI string /
  handle conversions; NULL maps to Java null and the wrapper reads
  the tested `dtn_app_last_error` protocol.
- `link.dtn.shell.Native` (Kotlin) declares the mirrored `external`
  surface; `DtnFfi` is the safe handle wrapper with typed
  `DtnFfiException`s carrying the native error messages; `Messages`
  parses the flat JSON array shapes into typed models (malformed
  input fails closed).
- `MainActivity` registers contacts, sends by alias (resolved via
  the FFI contact table) or raw EID, polls delivered bundles and
  renders conversations with unread badges; the node opens on a
  background thread (SQLite + Ed25519 keygen on first launch).
- JVM unit tests (`./gradlew :app:testDebugUnitTest`) cover the
  message/conversation JSON models end to end, including null and
  present bundle keys, ordering preservation and malformed-JSON
  failure.

See docs/android.md. Honest scope: the JNI shim itself needs a live
JVM (device/emulator), so the wire/storage behavior underneath is
verified by the Rust-side dtn-ffi tests and the desktop self test;
background sync service, notifications, attachments and the iOS
(Swift bridge) shell remain future work on the same ABI.

### iOS shell (Phase 22)

`shells/ios` is the third consumer of the FFI boundary and the
second mobile shell: a minimal but fully functional SwiftUI chat
app that loads the real `libdtn_ffi` (iOS static archive built by
`shells/ios/build.sh`) through a Swift bridge over the exact
`dtn_app_*` C ABI —

- `CDtnFfi` — a SwiftPM C target exposing `dtn_app_ffi.h` through a
  custom module map (header copy kept in sync with
  `crates/dtn-ffi/include`).
- `DtnModels` — typed `Message` / `Conversation` / `MessageDirection`
  models over the exact flat JSON array shapes dtn-ffi emits; missing
  or wrongly-typed fields throw `DtnJsonError` (malformed input fails
  closed), ordering is preserved.
- `DtnFfi` — the safe handle wrapper: typed `DtnFfiError`s carrying
  the native `dtn_app_last_error` message, open/close lifecycle with
  an owning deinit (no leaked handles), send / poll / conversations /
  history / unread / mark-read / contacts, `dtn_string_free` applied
  to every library-allocated string, unknown-alias resolve reported
  as nil rather than an engine error.
- `ChatController` — @MainActor ObservableObject: startup catch-up
  poll, conversation list with unread badges, per-peer history,
  alias/raw recipient resolution (`dtn://`, `ipn:`, `dtn:none`,
  bare names) and status text for transport/engine errors.
- SwiftUI example (`shells/ios/Example/ios/Views`) — ShellApp entry
  point (node opens in Application Support/DTNLink, DTN_NODE_NUMBER
  env override) and ChatView: conversation list, unread badge
  capsules, compose bar with alias/EID field, poll button and an
  add-contact sheet.
- XCTest suite (`swift test`, target DtnModels, no native library
  needed): full message shape with null and present bundle keys,
  ordering preservation, empty arrays, missing-field /
  unknown-direction / null-body / garbage JSON all failing closed,
  conversation shape + recency ordering, and stable error
  descriptions.

See docs/ios.md. Honest scope: the DtnFfi bridge needs a live
native library and an Apple toolchain, so the wire/storage behavior
underneath is verified by the Rust-side dtn-ffi tests and the desktop
self test (as for the Android JNI shim); the model/JSON
layer is covered by the XCTest suite. Background sync services and
push notifications remain future work on the same ABI; the receipts
+ attachments FFI surface landed in Phase 26.

### FFI receipts + attachments surface (Phase 26)

The Phase 23 attachment and Phase 24 read-receipt engine state is now
reachable from every platform shell over the dtn-ffi C ABI without any
wire-format parsing in the UI layer:

- `dtn_app_send_read_receipts` / `dtn_app_message_confirmed` — the
  read-receipt lifecycle as plain C calls (acknowledge the inbound
  messages of a peer; query confirmed-read per outbound message).
- `dtn_app_poll_inbox_with_receipts` — the inbox drain returning
  `{"messages":[...],"receipts":[{"from":..,"acked_at":..,"confirmed":..}]}`;
  receipts are applied by the engine and never become chat rows, and
  spoofed or foreign keys confirm nothing.
- `dtn_app_send_file` / `dtn_app_extract_attachment` — real file
  attachments as DTNA1 bundles and byte-for-byte extraction with the
  stored filename re-validated.

The flat message JSON shapes the desktop shell's `json.c` reader
consumes are unchanged (new entry points are opt-in), and the Android
JNI shim mirrors all five calls (sendReadReceipts,
pollInboxWithReceipts, messageConfirmed, sendFile, extractAttachment).
The C-ABI tests drive the real node engine end to end: a full
two-node receipt cycle (deliver, read, acknowledge, idempotent second
ack, combined-poll "confirmed": 2, per-message state), a file send +
extract round trip with the unknown-id error path, and the NULL
handle/string error protocol of the new entry points.

### TLE pass prediction (Phase 27)

The satellite gateway's honest scope said pass windows were
hand-maintained files. dtn-gateway::tle closes that: windows are
computed from real NORAD two-line element sets. Tle::parse
(validated: NORAD-id match across lines, UTC epoch YYDDD.ddddddd via
integer-exact calendar math, mean motion [1.0, 22.0] rev/day,
eccentricity <= 0.05, inclination [0, 180]) feeds a deterministic
near-circular propagator (Kepler's third law semi-major axis,
argument-of-latitude phase, IAU-1982 GMST rotation, topocentric
elevation). Predictor::passes_between refines the horizon crossings by
bisection into non-overlapping unix-second windows, and
to_contact_plan(addr, from, hours) turns them into a ContactPlan the
SatelliteGateway runs unchanged. CLI: dtn-link tle passes|plan.
Honest scope: a mean-element model, not SGP4 (no B* drag, no J2
node regression; a sub-15-second pass can be missed); TLE files are
fetched by the operator.

### Full SGP4 propagation (Phase 34)

Pass prediction no longer rides on a mean-element approximation for
the orbits that matter. dtn-gateway::sgp4 is a faithful near-earth
port of the canonical SGP4 model (Vallado, Crawford, Hujsak, Kelso
2006 — the Spacetrack Report #3 revision, WGS-72 constants):
Brouwer mean-element recovery from the Kozai element set, the
secular J2/J4 rates of mean anomaly, argument of perigee and
ascending node, the complete atmospheric-drag chain (the B* term
through cc1..cc5, d2..d4 and the t2..t5 time-polynomial
coefficients, plus the omgcof/xmcof/delmo mean-anomaly drag terms)
and the full short-periodic correction block for position and
velocity, with Kepler's equation solved on the eccentricity vector
by the damped Newton iteration of the reference implementation.

Tle now parses the B* drag term from element line 1, and
Predictor::sat_ecef runs every near-earth orbit (period < 225 min)
through SGP4, rotating the TEME output to earth-fixed by GMST as
before. Deep-space element sets (GEO-class periods) and a decayed
propagation fall back to the Phase 27/32 mean-element model, so
every entry point (elevation_at, passes_between, to_contact_plan,
the satellite gateway) keeps working unchanged — the contact plan
just gets the better model where it is available.

Tests cover the B* field decode, the ISS initial state against
orbital invariants (altitude ~417 km, speed ~7.66 km/s, osculating
vs Brouwer semi-major axis), measurable B* decay of the mean
altitude over 20 days against a no-drag twin, agreement between
SGP4 and the mean-element model for a clean LEO orbit (tens of km,
the size of the periodic corrections), the perigee/apogee radii of
an eccentric orbit through SGP4, deep-space rejection, and the
simplified low-perigee (isimp) drag path.

### Pass planning (Phase 38)

The validated SGP4/SDP4 predictor now schedules the links, not just
the windows. dtn-gateway::pass_plan builds a merged multi-satellite
schedule (PassSchedule::build runs the full predictor per fleet
entry and orders every window by pass start), answers the
scheduling decision at any instant (action(now) = Contact / Wait /
Idle), emits the schedule as an ordinary ContactPlan text file
(contact_plan()) and drives real gateway contacts during open
passes (PassScheduler::step / run with an injectable clock). The
contacts are the same dtn_gateway::contact TCPCL-lite exchange with
the optional security stack; failures inside a pass are isolated
and the node engine dedups retried windows. CLI:
`dtn-link tle schedule <tle-file> <lat> <lon> <peer-addr:port>
[min-elevation-deg] [hours]` prints the pass table plus the ready
plan. Honest scope: a schedule is a snapshot — regenerate it from a
fresh TLE for horizons beyond a few days (tle_feed automates the
fetch); overlapping windows of different stations dial
independently.

### TCPCLv4 extension items (Phase 40)

The TCPCLv4 session now speaks the RFC 9174 extension machinery.
dtn_tcpcl::v4::ExtensionItem models one session extension block (SEB):
SDNV type, optional data, CRITICAL flag; the codec emits the full SEB
form with END-OF-EXTENSIONS on the last chain item and parses chains
back, rejecting reserved flag bits. Session extensions (section 4.8)
travel in the contact header between the version octet and SESS_INIT
(with_session_extensions / peer_session_extensions); the chain is
flushed with the SESS_INIT that follows it, so the receiving parse
never blocks. Transfer extensions (section 5.2.5) are appended to the
final END XFER_SEGMENT (send_bundle_with_extensions) and surfaced on
the receiver as last_transfer_extensions. A critical item the entity
cannot process fails the session (after SESS_REFUSE) or refuses the
transfer (XFER_REFUSE, reason XFER_REFUSE_UNKNOWN) with
SessionError::UnsupportedExtension; non-critical unknown items are
kept. The XFER_REFUSE reason-code constants (UNKNOWN/COMPLETED/
NO_RECEIVER/RESOURCE_EXHAUSTED) are named per the RFC registry. An
empty chain encodes nothing, so the Phase 39 wire format is
unchanged for peers that send no SEBs. Tests cover the codec, both
round trips over real loopback TCP, and both critical-item refusal
paths.

## Roadmap

- Phases 5-6, 8 security (done): BIB integrity, BCB confidentiality, keyring trust store, secured contacts with TOFU key learning.
- Done: Phase 16 RFC 9173 default security contexts — BIB-HMAC-SHA2 (context id 1, HMAC-SHA256, RFC 4231-vector-tested) and BCB-AES-GCM (context id 2, AES-256-GCM with the AAD scope over the CBOR-encoded primary block) in dtn-bpsec::rfc9173.
- Done: Phase 17 MITM enforcement + signed key rotation — TOFU classification (New/Match/Mismatch), enforced hello-key mismatch (contact fails, nothing stored), KeyChange announcements signed by the previously trusted key applied via Keyring::rotate, strict-mode dropping of unknown-source signed bundles, `--no-enforce-tofu` opt-out.
- Done: Wi-Fi Direct platform glue — GroupOwner listener + member contacts with retry (dtn-transport::wifi_direct).
- Done: Bluetooth RFCOMM glue — dtn-transport::bluetooth (contact_stream + retry; feature-gated OS SPP serial opening).
- Done: serial/LoRa adapters (feature-gated serial + KISS framing).
- Done: Phase 12 interop + performance testing — dtn-bench (live codec/store/contact benchmarks over real transports: duplex length-prefix + KISS, loopback TCP, TCPCLv4 sessions; cross-layer interop tests including signed + encrypted bundles over KISS; docs/benchmarks.md).
- Done: management/diagnostics layer — dtn-diagnostics (HealthReport + ContactLog, dtn-link doctor, daemon contact recording; docs/diagnostics.md).
- Done: federation layer — dtn-federation (RegionMap, gateway plan, route_to policy, sweep over real gateway contacts; docs/federation.md).
- Done: Phase 15 management completion — per-contact bundle counters (exchange_counted / exchange_v4_counted), kind-tagged contact log (peer/gateway/federation) with in-place migration of older databases, gateway + federation contact logging, per-region security policies (require-signed blocks plaintext sweeps) and the dtn-link federation show/route/sweep CLI.
- Done: Phase 18 platform application layer — dtn-app (contacts, conversations, unread tracking, poll-based inbox, text renderers) + the dtn-link chat CLI (docs/apps.md).
- Done: Phase 19 FFI boundary — dtn-ffi C ABI over the app engine (lifecycle, send/poll/conversations/history/unread/contacts, thread-local error protocol, JSON emission, dtn_app_ffi.h header; docs/ffi.md).
- Done: Phase 20 desktop shell — shells/desktop/dtn-shell (POSIX C11, dependency-free) drives the full dtn-ffi C ABI over the real libdtn_ffi (lifecycle, contacts, send, conversations/history, unread, poll), a flat-JSON reader for the FFI shapes, and make test running dtn-ffi-selftest end-to-end against the built library (docs/shell.md).
- Done: Phase 21 Android shell — shells/android (Kotlin) embeds the real libdtn_ffi on Android through the new dtn-ffi jni feature (Java_link_dtn_shell_Native_* shim over the exact dtn_app_* C ABI), with the safe DtnFfi wrapper, typed JSON models, a functional chat MainActivity and JVM unit tests over the FFI JSON shapes (docs/android.md).
- Done: Phase 22 iOS shell — shells/ios (Swift/SwiftPM) embeds the real libdtn_ffi on iOS through the CDtnFfi C target and the DtnFfi Swift bridge over the exact dtn_app_* C ABI, with typed JSON models, a @MainActor ChatController, a SwiftUI chat example and an XCTest model suite that runs without the native library (docs/ios.md).
- Done: Phase 23 attachments — dtn-app::attachments DTNA1 payload format (strict decode, safe-filename validation, 8 MiB cap), App::send_file / attachment_for / extract_attachment, attachment bytes persisted in the app database, chat CLI send-file/extract (docs/apps.md).
- Done: Phase 24 remote read receipts — dtn-app::receipts DTNR1 payload format (strict decode, bundle-key correlation, spoof-proof confirmation), App::send_read_receipts / poll_inbox_with_receipts / message_confirmed, ✓read rendering, in-place database migration (docs/apps.md).
- Done: Phase 26 FFI receipts + attachments surface — dtn-app_send_read_receipts / dtn_app_poll_inbox_with_receipts / dtn_app_message_confirmed / dtn_app_send_file / dtn_app_extract_attachment (dtn-ffi C ABI + header + JNI shim parity), C-ABI tests over the real node engine, docs, workspace 0.25.0.
- Done: Phase 27 TLE-driven satellite pass prediction — dtn-gateway::tle (validated TLE parsing, deterministic near-circular propagation, bisection-refined pass windows, ContactPlan bridge + dtn-link tle passes|plan CLI), docs, workspace 0.26.0.
- Done: Phase 28 multi-segment transfers over the RFC 9174 TCPCLv4 session — `Session::send_bundle_chunked` ("Predictable Message Sizing" segmentation), SDNV data-length XFER_SEGMENT framing and full receiver-side segment-grammar enforcement + reassembly; docs/tcpclv4.md; workspace 0.27.0.
- Done: Phase 29 TLS session security (RFC 9174 §4.4) — dtn-tcpcl::v4_tls (cargo feature "tls"; rustls accept/dial setups, TOFU certificate-pin verifier with full TLS signature verification, pre-contact-header TLS handshake, Session-over-TLS incl. chunked transfers; CI runs tcpcl tests + clippy with the feature), docs/tcpclv4.md, workspace 0.28.0.
- Done: Phase 30 daemon/CLI wiring of TLS contacts (RFC 9174 §4.4) — DaemonConfig::tls_server (accept side) and DaemonConfig::tls_client (pinned dial side via dtn_daemon::tls_pin_from_spec), stream-generic exchange_v4* functions, --tls-cert/--tls-key/--tls-pin/--tls-name CLI flags, fail-closed without the feature; docs/tcpclv4.md; workspace 0.29.0.
- Done: Phase 31 mutual TLS client certificates (RFC 9174 §4.4 client auth) — dtn-tcpcl::v4_tls from_pem_with_client_auth (mandatory pinned client-cert accept side) + pinned_with_client_cert / from_pin_with_client_cert (presenting dial side); dtn-daemon TlsServerPem::client_pins + TlsPeerPin client cert/key; CLI --tls-client-pin/--tls-client-cert/--tls-client-key; docs/tcpclv4.md; workspace 0.30.0.
- Done: Phase 32 eccentric Kepler propagation + automated TLE feed fetching — tle.rs now solves Kepler's equation exactly (Newton-Raphson; element sets validated up to e = 0.25) and applies the secular J2 regression of the node, argument of perigee and mean anomaly (sun-synchronous elements regress ~0.94 deg/day eastward, test-verified; prograde LEO regresses westward); dtn-gateway::tle_feed (cargo feature "fetch") fetches element sets from a configurable HTTPS feed (default CelesTrak GP API) with NORAD-id enforcement, a 1 MiB body cap, atomic on-disk cache and epoch-staleness reuse; `dtn-link tle fetch` CLI; docs; workspace 0.31.0.
- Done: Phase 33 network-wide management plane — dtn-management (DTNM1 snapshot wire format, NodeSnapshot::scan_node over the real HealthReport + ContactLog state, monotonic SQLite collector inventory), dtn-link manage publish|collect|show CLI, docs/management.md.
- Done: Phase 34 full SGP4 propagation — dtn-gateway::sgp4 (faithful near-earth port of the Vallado 2006 model, WGS-72: Brouwer mean-element recovery, secular J2/J4 rates, the complete B* drag chain, full short-periodic corrections); Tle parses B*; Predictor::sat_ecef runs near-earth orbits through SGP4 and deep-space (GEO-class) orbits through SDP4, with the mean-element model only as the fallback for failed propagations.
- Done: Phase 35 mobile background sync + push notifications — SyncPolicy shared 1:1 by both shells (30 s foreground / 5 min background cadence, exponential failure backoff capped at 30 min; at most one summary notification per sync: inbound-only, background-only, watermark-deduped, whitespace-collapsed preview, watermark advancing even on silent polls). Android: BackgroundSync (a real DtnFfi.open + poll of the node database per sync, state in SharedPreferences), SyncScheduler over AlarmManager.setAndAllowWhileIdle chaining, SyncReceiver + BootReceiver, Notifier with a channel and BigTextStyle summary, MainActivity foreground/background wiring. iOS: BackgroundSyncController (BGAppRefreshTask registration + submission, UNUserNotificationCenter summary notifications) over the same policy; SyncPolicy unit tests on both platforms (JVM + XCTest); docs, workspace 0.34.0.
- Done: Phase 36 SDP4 deep-space propagation — dtn-gateway::sdp4 ports the SDP4 half of the Vallado 2006 General Perturbations model from the reference python-sgp4: dscom (solar + lunar ds-computation and the secular gravity-coefficient chain), dpper (lunar-solar long-period periodics incl. the low-inclination Lyddane fix), dsinit + dspace (earth resonance: one-day synchronous del1..del3/fasx terms for GEO-class orbits and the half-day d2201..d5433 tesseral chain, stepped in 12-hour chunks) and the deep-space short-periodic finish. Predictor routes period >= 225 min element sets through SDP4; the geostationary elevation test now anchors its slot via GMST instead of assuming lon 0. Numerics validated line-for-line against a TypeScript prototype; tests cover GEO altitude/longitude hold over a day, resonance detection, 30-day finite sweeps (1.0/4.0 rev/day + zero-inclination), negative time, the 2-day radius envelope and near-earth rejection. Workspace 0.35.0.
- Done: Phase 37 SDP4 cross-validation — dtn-gateway::sdp4 verified against the published Vallado tcppver.out corpus (as distributed with python-sgp4/satellite-js): ITALSAT 2 (24208, one-day synchronous resonance) and XM-3 (28626, near-equatorial), 13 TEME vectors each over one day at 120-minute steps; all 26 vectors reproduced within 0.7 km / 5e-5 km/s (corpus rounding), asserted per component in the sdp4 test suite; implementation cross-checked term-by-term against python-sgp4 propagation.py with no defects found. Workspace 0.36.0.
- Done: Phase 38 pass planning — dtn-gateway::pass_plan (SatPass entry, merged start-ordered PassSchedule from the validated SGP4/SDP4 predictor, action/open_addrs/next_event scheduling decisions, ContactPlan emission, PassScheduler::step/run driving real gateway contacts during open passes with per-station failure isolation and an injectable clock), `dtn-link tle schedule` CLI, docs/gateways.md section, live loopback tests; workspace 0.37.0.
- Done: Phase 39 per-segment acks + reactive fragmentation — dtn-tcpcl::v4 receiver acknowledges every accepted XFER_SEGMENT when the sender negotiated the segment-ack contact flag (cumulative received count + the segment's own flags); sender-side send_bundle_progressive waits for each segment's XFER_ACK and fails with SessionError::PartialTransfer (acked prefix) on a mid-transfer link failure, with TransferProgress::unacked_tail + send_bundle_resumed retransmitting only the unacknowledged bytes as a fresh transfer over a new session (RFC 9174 section 5.2.2); peer refusals surface as SessionError::Refused; loopback tests incl. a simulated mid-transfer link drop and the resumed-tail transfer. Workspace 0.38.0.
- Done: Phase 40 TCPCLv4 extension items — dtn-tcpcl::v4 ExtensionItem SEB codec (flags octet + SDNV type + SDNV length + data, END-OF-EXTENSIONS on the last chain item, reserved-bit rejection), session extensions in the contact header before SESS_INIT (with_session_extensions / peer_session_extensions, flushed with the SESS_INIT so the parse never blocks), transfer extensions appended to the final END XFER_SEGMENT (send_bundle_with_extensions / last_transfer_extensions), critical-item refusal (SESS_REFUSE for sessions, XFER_REFUSE with XFER_REFUSE_UNKNOWN for transfers, SessionError::UnsupportedExtension) and the named XFER_REFUSE reason codes; empty chains keep the Phase 39 wire format byte-identical. Workspace 0.39.0.
- Done: Phase 41 well-known-port TLS discovery + automated certificate issuance — dtn-tcpcl::v4_tls (WELL_KNOWN_PORT 4556 per RFC 9174 section 8.1, is_tls_well_known_port, looks_like_tls ClientHello octet detection, TofuClientSetup TOFU dial side that completes the handshake with full TLS signature verification and reports the learned leaf pin, dial_discovered(Plain|Pinned|Tofu) yielding a Read+Write DiscoveredStream for Session::new, accept_detected dual-mode accept serving plaintext and TLS peers on one port by peeking the first octet) and dtn-tcpcl::v4_tls_ca (AutoCertStore: local self-signed CA + end-entity node certificate issued once and persisted with atomic writes, the RFC 9174 sections 4.4.2 + 4.4.5 strict single-CA flow); `dtn-link daemon --tls-auto <dir>` wires the accept side; peers pin the issued leaf like an operator-supplied certificate. Workspace 0.40.0.
- Done: Phase 42 persisted dial-side TOFU pin store — dtn-daemon::pin_store (TofuPinStore: host-keyed pins, atomic temporary-file + rename persist like the Phase 41 AutoCertStore, malformed-line-tolerant load, remove), DaemonConfig::tls_pin_store, split_host_port + well-known-port (4556) dial policy in sync_peers: stored pins are enforced via TlsClientSetup::from_pin (a different certificate fails the handshake closed, so a MITM fails), unknown peers are learned via TofuClientSetup and their pin persisted across restarts, non-TLS ports stay plaintext, --tls-pin still wins; `dtn-link daemon --tls-pin-store <file>` wires it; fail-closed without the tls feature; 10 new tests incl. a learn/enforce/MITM loopback. Workspace 0.41.0.
- Done: Phase 43 bundleEID otherName certificates + TLS pin management — dtn-tcpcl::v4_tls_eid (RFC 9174 section 4.4.1): a dependency-free DER codec — san_extension_value builds the GeneralNames value (optional dNSName + bundleEID otherName typed by id-on-bundleEID 1.3.6.1.5.5.7.8.10, IA5String EID URI) supplied as an rcgen CustomExtension, san_from_cert_der walks any issuer's certificate with a hand-rolled TLV walker to recover the dNSName SANs and the bundleEID; AutoCertStore::ensure_node_cert_eid issues the local-CA node certificate with the combined SAN; dtn_daemon::tls_auto_server_pem_with_eid + the CLI --tls-auto path bind the node EID into the certificate on first issue; dtn-link tls pins list|remove manage the Phase 42 TOFU pin store (default ~/.dtn-link/tls-pins.txt, --pin-store override, fail-closed without the tls feature). Tests: rcgen-issued certificates decode to the exact EID, DNS SANs survive, a SAN without the bundleEID type yields None, malformed DER is rejected cleanly. Workspace 0.42.0.
- Done: Phase 44 dial-side bundleEID SAN enforcement (RFC 9174 section 4.4.1) — dtn-tcpcl::v4_tls TlsClientSetup::with_expected_eid + TofuClientSetup::with_expected_eid verify the peer certificate's bundleEID otherName SAN inside the TLS upgrade (after the handshake, before any TCPCL traffic), failing closed with TlsError::EidMismatch { expected, presented } on a different or missing SAN; TofuUpgrade reports the certificate's bundleEID as peer_eid; dtn-daemon DaemonConfig::tls_expect_eid + TlsPeerPin::expected_eid enforce it on both the --tls-pin and the --tls-pin-store dial paths (TOFU learning included, failed contacts logged), `dtn-link daemon --tls-expect-eid <EID>` wires it; the Phase 43 v4_tls_eid codec is now a declared public module (it was previously unreachable from the crate root). Tests: matching/mismatching/missing SAN upgrade legs, TOFU peer_eid reporting, pin-store dial legs with a matching and an impostor expected EID. Workspace 0.43.0.
- Done: Phase 45 per-peer dial-side bundleEID expectations (RFC 9174 section 4.4.1) — DaemonConfig::tls_expect_peer_eid holds "peer=eid" specs parsed with dtn_daemon::parse_peer_eid_spec (peer = a host:port dial address or a bare host); the pin-store dial path resolves the expectation per contact with expected_eid_for (an exact host:port match wins over a bare host) and falls back to the daemon-wide --tls-expect-eid for unlisted peers, so one pin store can front gateways with different bundleEIDs; `dtn-link daemon --tls-expect-peer-eid <peer=eid>` (repeatable), fail-closed without the tls feature; tests: spec parsing, exact-addr-over-host resolution, and live two-port loopback dials (a matching expectation delivers, a mismatching per-peer expectation fails the contact closed and is logged). Workspace 0.44.0.
- Done: Phase 46 automatic reactive-fragmentation resume — daemon v4 contacts send with per-segment XFER_ACKs (send_bundle_progressive, 1300-byte segments); a transfer interrupted mid-flight stores its unacked tail back into the bundle store as a BPv7 reactive-fragment bundle (dtn-bpv7 Bundle::fragment_tail, payload block carrying [crc-type, [offset, total], tail, [orig-creation-ts]], RFC 9171 section 4.2.1 style) so a later contact retransmits only the lost bytes; the receiver retains the wire prefix of partial inbound transfers per peer (Session::take_incoming_partial + the daemon partial-prefix store) and reassembles the original when a continuing fragment arrives (reassemble_from_prefix), storing it through the normal security filter; inbound bundles interleaved with an in-flight transfer are buffered by the session layer instead of dropped (Session::take_deferred_inbound); tests for the fragment codec, prefix-keyed retention, fragment-completes-partial-transfer store path and a 50 KB progressive loopback transfer. Workspace 0.45.0.
- Done: Phase 47 fragment-aware epidemic suppression — when a transfer to a peer is interrupted and its unacked tail is stored as a reactive fragment (Phase 46), the daemon records the original bundle identity in a per-peer pending-resume registry; exchange_v4_counted withholds whole bundles with a pending resume fragment for that peer (suppress_withheld_originals) and offers only the tail fragment, which the fragment-aware receiver reassembles into the original. The entry is cleared when the fragment transfer completes (matched via FragmentInfo::orig_ts) or when the full original gets through anyway; entries are peer-keyed, so other peers still receive the full bundle. Tests: registry keying/dedup, a hand-built suppression round trip and a store-level select_outbound + suppression round trip. Workspace 0.46.0.
- Done: Phase 48 fragment-aware suppression on the gateway and federation sweep paths — exchange_counted (the TCPCL-lite exchange every gateway and federation contact runs) applies the Phase 47 suppression filter after the peer hello, so satellite/inter-region contacts also withhold originals that have a pending resume fragment for the contacted gateway peer and offer only the tail fragment; a completed send clears the pending entry (a sent fragment clears the original via FragmentInfo::orig_ts); the pending-resume registry gains a public surface (record_pending_resume_for / pending_resume_for). Tests: a two-contact TCPCL-lite loopback, a gateway contact_counted suppression round trip and a federation sweep pushing only the resume fragment. Workspace 0.47.0.
- Done: Phase 49 reactive-fragmentation resume on the gateway and federation contact paths — the TCPCL-lite exchange (exchange_counted) now sends every bundle with a progressive frame write (dtn-tcpcl write_frame_progressive reports the payload prefix already written in FrameError::Partial), so a transfer interrupted mid-flight stores its unacked tail as a BPv7 reactive fragment through the shared store_resume_fragment helper (also used by the v4 path) and records the pending resume; the lite receive loop uses read_frame_partial to retain the wire prefix of inbound frames that ended partway per peer and reassembles a continuing fragment into the original (fragment-aware receive including the preloaded hello frame). Honest scope: the lite path has no per-segment acks, so the written prefix is a best-effort estimate of the receiver-side prefix; receiver-side reassembly validates the continuation exactly, so a wrong guess only wastes one fragment and never corrupts data. Tests: progressive-write accounting against a faulting writer, partial-read prefix retention, a real-TCP truncated-frame stash + fragment resume round trip, and the shared fragment-store helper. Workspace 0.48.0.
- Done: Phase 50 transfer-resume state in the management plane — ContactRecord carries a `resumes` counter (SQLite migration backfills older contact logs) and PeerSummary aggregates it as `total_resumes`; the daemon ContactCounts gains `resumes`/`failed`, `store_resume_fragment` reports whether the unacked tail was stored, the v4 PartialTransfer arm counts the stored resume, and the TCPCL-lite exchange reports its counters (including the stored resume) even when the contact ends mid-transfer instead of dropping them on the error path (such contacts are logged as failed via `failed`, honoured by the serve and sync paths); gateway contacts log the counter too; NodeSnapshot::scan_node publishes `resumes_stored` from the contact log so `dtn-link manage publish` snapshots carry the resume totals into the network inventory, and `dtn-link doctor` shows the per-peer counter. Tests: counter aggregation + pre-resumes DB migration, the management scan surface (encode/decode round trip), the daemon log write with failed counts, and the `store_resume_fragment` return contract. Workspace 0.49.0.
- Done: Phase 51 app/FFI dashboard surface — dtn-app TransferStat + App::transfer_stats(log_path) / render_transfer_stats (per-peer contact + Phase 50 resume counters read from the daemon contact log; a missing log file is an empty dashboard, the log is never written through this surface) and dtn_app_transfer_stats over the dtn-ffi C ABI (JSON array, dtn_app_ffi.h declared) with JNI shim parity (Native.transferStats); docs/apps.md section.
- Done: Phase 52 transfer-resume dashboard in the platform shells — the Android shell parses and exposes the Phase 51 surface (Native.transferStats JNI declaration + DtnFfi.transferStats(logPath) + Messages TransferStat/parseTransferStats, JVM tests pin the wire shape and fail-closed contract), the iOS bridge consumes the same C ABI through a synced CDtnFfi header (DtnModels TransferStat strict decoding, DtnFfi.transferStats(logPath:), Swift model tests), and the desktop shell renders `/stats <contacts.db>` with the dtn-ffi self test covering the ABI surface (missing log = [], NULL path = recorded error); docs/apps.md Phase 52 section, workspace 0.51.0.
- Done: Phase 53 MTU-aware LoRa/serial transport — dtn-transport::mtu MtuCodec wraps any FrameCodec so no link frame exceeds the radio payload budget (unsegmented single frames below the MTU; first/more/last segmentation with a per-payload sequence number above it, reassembled on the receive side before the exchange sees them; fail-closed fragment rules — orphan continuation, mid-reassembly restart, sequence mismatch, unknown tag, short frame, reassembly past the MAX_FRAME ceiling, state reset after completion), dtn-transport::lora exchange_mtu/exchange run the standard KISS contact over any LoRa TNC / serial radio-modem byte stream with per-bundle segmentation (default 222-byte MTU), retry re-exported for intermittent radios, and the serial feature opens real serial ports (contact/contact_with_retry); 14 new tests, docs, workspace 0.52.0.
- Done: Phase 54 LoRa contacts in the daemon/CLI surface — dtn-daemon::lora runs the full TCPCL-lite contact protocol (EID greeting, Ed25519 hello-key TOFU + signed rotation, epidemic suppression, counted send/receive, fragment-aware receive) over KISS framing with MTU segmentation on any LoRa TNC / serial radio-modem stream; `lora://<device>[@<baud>][?mtu=n]` peer addresses dial radio links through the normal daemon sync scheduling with the standard contact-log write, `dtn-link lora <device>[@baud] [mtu]` does a one-shot secured (or --insecure) contact through the shared lora_contact_logged entry point; fail-closed without the lora cargo feature (serial port opening); 6 new tests over in-memory links; docs/adapters.md; workspace 0.53.0.
- Done: Phase 55 Bluetooth/Wi-Fi Direct contacts in the daemon/CLI surface — dtn-daemon::bt_wfd (exchange_bt_counted over length-prefixed frames on any Bluetooth SPP/RFCOMM byte stream with hello-key TOFU, signed rotation, epidemic suppression and fragment-aware receive; bt://<device>[@<baud>] and wfd://<host>[:<port>] peer addresses; daemon --peers dialing on the normal sync schedule with contact-log writes; dtn-link bt|wfd one-shot commands; fail-closed without the bt cargo feature). 7 new tests, docs/adapters.md, workspace 0.54.0.
- Done: Phase 56 radio-link diagnostics coverage — dtn-diagnostics ContactLog Kind gains the Bluetooth ("bt") and Wi-Fi Direct ("wfd") link families with ContactLog::kind_totals (per-kind contacts/successful totals, zero-filled so every family is always visible); dtn-daemon bt_wfd tags both the success and the failure contact-log writes of bluetooth_contact_logged / bluetooth_contact / wifi_direct_contact with the link family; NodeSnapshot::scan_node publishes contacts_bt / contacts_wfd (present and zero even without radio contacts) so management snapshots and inventory totals stay aligned; dtn-link doctor prints a "Contacts by link kind" section; 5 new tests; docs/diagnostics.md; workspace 0.55.0.
- Done: Phase 57 LoRa link-kind diagnostics coverage — dtn-diagnostics Kind::Lora ("lora") joins the per-link-family totals (ContactLog::kind_totals reports it zero-filled like every family); dtn-daemon::lora tags every contact-log write (successful contact, failed exchange, unavailable device, fail-closed without the lora feature) with the LoRa family instead of Kind::Peer; NodeSnapshot::scan_node publishes contacts_lora so management snapshots and inventory totals stay aligned; dtn-link doctor lists it in "Contacts by link kind"; updated kind-totals + contact-logged tests; docs/diagnostics.md; workspace 0.56.0.
- Next: per-link-kind totals in the app/FFI transfer dashboard (dtn-app TransferStat aggregates per peer without the link family).
