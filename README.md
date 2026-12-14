
**DTN-Link — Worldwide Decentralized Communication Network**
*Connect Beyond Connectivity.*

DTN-Link is an independent, decentralized communication platform that exchanges
messages, files and emergency alerts using Delay-Tolerant Networking (DTN) —
without requiring a SIM card, cellular subscription or Wi-Fi router for every
communication. It uses Bundle Protocol v7 (RFC 9171), store-carry-forward
routing, modular physical transport adapters and optional internet gateways.

## Status: Phases 1-46 (core, transports, security, adapters, gateways, diagnostics, federation, apps + attachments + read receipts, ffi, desktop + android + ios shells, TLE pass prediction, TCPCLv4 multi-segment transfers, TCPCLv4 TLS, TLS daemon/CLI wiring, mutual TLS client certificates, eccentric Kepler TLE propagation, automated TLE feed fetching, network-wide management plane, full SGP4 TLE propagation, SDP4 deep-space TLE propagation, mobile background sync + push notifications on the android + ios shells, pass planning + link scheduling, per-segment TCPCLv4 XFER_ACKs + reactive fragmentation, TCPCLv4 session/transfer extension items (RFC 9174 sections 4.8 + 5.2.5), well-known-port TLS discovery + TOFU dial-side pin learning, automated local-CA certificate issuance (--tls-auto), persisted dial-side TOFU pin store (--tls-pin-store: learn + enforce peer TLS pins across restarts, well-known-port dial policy, bundleEID otherName node certificates (RFC 9174 section 4.4.1), TLS pin management via dtn-link tls pins, dial-side bundleEID SAN enforcement (--tls-expect-eid, RFC 9174 section 4.4.1), per-peer dial-side bundleEID expectations for multi-gateway pin-store deployments --tls-expect-peer-eid, Phase 45), automatic reactive-fragmentation resume of interrupted v4 transfers (per-segment-acked daemon sends, unacked tails stored as BPv7 fragment bundles, receiver-side partial-transfer retention + reassembly, Phase 46))

| Component | Status |
|---|---|
| BPv7 bundle encode/decode (CBOR) | implemented (crates/dtn-bpv7) |
| Cryptographic node identity (Ed25519) | implemented (crates/dtn-identity) |
| Persistent SQLite bundle store | implemented (crates/dtn-storage) |
| Hybrid routing (epidemic / spray-and-wait / opportunistic) | implemented (crates/dtn-routing) |
| Multi-hop store-carry-forward (A→B→C) | implemented + tested (crates/dtn-core) |
| TCP transport + daemon (TCPCL-lite + full TCPCLv4) | implemented + tested (crates/dtn-tcpcl, dtn-daemon) |
| BPSec bundle integrity (RFC 9172-aligned BIB, Ed25519) | implemented + tested (crates/dtn-bpsec) |
| BPSec payload confidentiality (BCB, AES-256-GCM) | implemented + tested (crates/dtn-bpsec::bcb) |
| Keyring: trusted public keys per EID (TOFU key distribution) | implemented + tested (crates/dtn-keyring) |
| Secured contacts: hello key exchange, signed outbound, verified inbound (daemon) | implemented + tested (crates/dtn-daemon) |
| Persistent node identity across restarts | implemented + tested (crates/dtn-core) |
| Full RFC 9174 TCPCLv4 session protocol (handshake, keepalive, acked XFER incl. chunked multi-segment transfers) | implemented + tested (crates/dtn-tcpcl::v4) |
| TCPCLv4 per-segment XFER_ACKs + reactive fragmentation on partially-acked transfers (RFC 9174 §5.2.2) | implemented + tested (crates/dtn-tcpcl::v4) |
| Automatic reactive-fragmentation resume of interrupted v4 transfers (unacked tails stored as BPv7 fragment bundles, receiver-side partial retention + reassembly) | implemented + tested (crates/dtn-bpv7, dtn-tcpcl::v4, dtn-daemon) |
| TCPCLv4 session/transfer extension items (RFC 9174 §4.8 + §5.2.5: SEB codec, contact-header session extensions, XFER_SEGMENT transfer extensions, critical-item refusal, XFER_REFUSE reason codes) | implemented + tested (crates/dtn-tcpcl::v4) |
| TCPCLv4 TLS session security (RFC 9174 §4.4, TOFU certificate pinning, cargo feature "tls") | implemented + tested (crates/dtn-tcpcl::v4_tls) |
| TLS wiring: daemon accept side + pinned dial-side contacts (`dtn-link daemon --tls-cert/--tls-key/--tls-pin/--tls-name`, cargo feature "tls") | implemented + tested (crates/dtn-daemon) |
| Mutual TLS: pinned client certificates (mandatory client auth accept side + presenting dial side, `--tls-client-pin/--tls-client-cert/--tls-client-key`, cargo feature "tls") | implemented + tested (crates/dtn-tcpcl::v4_tls, dtn-daemon) |
| TCPCLv4 well-known-port TLS discovery (WELL_KNOWN_PORT, dial_discovered, TofuClientSetup pin learning, accept_detected dual-mode accept; RFC 9174 sections 4.4 + 8.1) | implemented + tested (crates/dtn-tcpcl::v4_tls) |
| Automated local-CA certificate issuance (AutoCertStore, `dtn-link daemon --tls-auto <dir>`, RFC 9174 sections 4.4.2 + 4.4.5) | implemented + tested (crates/dtn-tcpcl::v4_tls_ca, dtn-daemon, cli) |
| Persisted dial-side TOFU pin store (`dtn-link daemon --tls-pin-store <file>`: learn peer TLS pins on first contact, enforce them on every later contact across restarts; well-known-port 4556 dial policy) | implemented + tested (crates/dtn-daemon::pin_store) |
| Modular transport adapters: framing codecs + generic stream exchange | implemented + tested (crates/dtn-transport) |
| KISS framing for LoRa TNCs / serial radio modems | implemented + tested (crates/dtn-transport::kiss) |
| Serial-port hardware glue (cargo feature "serial") | implemented, feature-gated |
| Internet & satellite gateways (contact plans, pass windows) | implemented + tested (crates/dtn-gateway) |
| TLE-driven satellite pass prediction (full SGP4 for near-earth orbits: B* drag + short-periodic terms; full SDP4 for deep-space orbits: lunar-solar periodics + earth resonance incl. one-day synchronous terms; mean-element fallback; `dtn-link tle passes` / `tle plan`) | implemented + tested (crates/dtn-gateway::tle, ::sgp4, ::sdp4) |
| Pass planning + link scheduling (merged multi-satellite SGP4/SDP4 schedules, ContactPlan emission, `PassScheduler` contacts during open passes; `dtn-link tle schedule`) | implemented + tested (crates/dtn-gateway::pass_plan) |
| Automated TLE feed fetching (HTTPS feed, default CelesTrak GP API, on-disk cache + staleness; cargo feature "fetch") | implemented + tested (crates/dtn-gateway::tle_feed) |
| Interop + performance benchmark suite | implemented + tested (crates/dtn-bench) |
| Diagnostics: health reports + kind-tagged contact history with per-contact bundle counters (`dtn-link doctor`) | implemented + tested (crates/dtn-diagnostics) |
| Network-wide management plane (DTNM1 snapshots, collector inventory, `dtn-link manage publish/collect/show`) | implemented + tested (crates/dtn-management) |
| Platform app engine: contacts, conversations, unread tracking, poll inbox, file attachments (`dtn-link chat send-file` / `extract`) | implemented + tested (crates/dtn-app) |
| Remote read receipts (DTNR1 receipt bundles, bundle-key correlation, ✓read rendering) | implemented + tested (crates/dtn-app::receipts) |
| C ABI / FFI over the app engine for platform UI shells (`libdtn_ffi` + `dtn_app_ffi.h`) | implemented + tested (crates/dtn-ffi) |
| CLI | implemented — init/status/send/receive/bundles/chat (+ send-file/extract)/forward/daemon/doctor/verify/keyring/encrypt/decrypt/decode/tle/federation |
| RFC 9173 default contexts: BIB-HMAC-SHA2 (ctx 1), BCB-AES-GCM with primary-block AAD (ctx 2) | implemented + tested (crates/dtn-bpsec::rfc9173) |
| Signed key rotation (TOFU + signed KeyChange announcements) | implemented + tested (crates/dtn-keyring, dtn-daemon) |
| Web-of-trust key introductions | `dtn-keyring::wot` | DTNWI1 signed introduction announcements; BFS depth-limited trust from operator roots; cascade revocation; first verified key wins. | 25 |
| Desktop shell on the FFI (dtn-shell + FFI self test) | implemented + tested (shells/desktop; `make -C shells/desktop test`) |
| Android shell on the FFI (JNI shim + Kotlin chat app + JVM tests) | implemented + tested (shells/android; `./gradlew :app:testDebugUnitTest`, device UI) |
| iOS / Swift bridge shell on the dtn-ffi C ABI (SwiftPM bridge + SwiftUI chat app + model tests) | implemented + tested (shells/ios; `swift test`, device app) |
| Android shell background sync + notifications (alarm-chained FFI poll, unread summary notifications, boot re-arm) | implemented + tested (shells/android; SyncPolicy JVM tests) |
| iOS shell background sync + notifications (BGAppRefreshTask, policy scheduling, UNUserNotificationCenter) | implemented + tested (shells/ios; SyncPolicy XCTest) |
| Federation: region map, gateway plans, per-region security policy, sweeps over real gateway contacts, `dtn-link federation` CLI | implemented + tested (crates/dtn-federation) |

## Build

Requires Rust 1.70+.

    cargo build --release
    cargo test --workspace
    cargo install --path cli  # provides the dtn-link binary

For LoRa TNC / serial radio hardware support:

    cargo build -p dtn-transport --features serial

For TCPCLv4 TLS session security (RFC 9174 §4.4), incl. daemon/CLI wiring:

    cargo test -p dtn-tcpcl --features tls
    cargo test -p dtn-daemon --features tls
    cargo build -p dtn-link-cli --features tls   # enables dtn-link daemon --tls-*

For automated TLE feed fetching (feature "fetch"):

    cargo build -p dtn-link-cli --features fetch   # enables dtn-link tle fetch
    dtn-link tle fetch 25544 --out iss.tle         # the ISS, from CelesTrak

For the platform FFI library (Android/iOS/desktop UI shells):

    cargo build -p dtn-ffi --release   # libdtn_ffi + include/dtn_app_ffi.h

For the desktop shell (Phase 20):

    make -C shells/desktop            # dtn-shell + FFI self test
    make -C shells/desktop test       # run the FFI self test

For the Android shell (Phase 21) — native library + app:

    cargo install cargo-ndk
    cargo ndk -t arm64-v8a -t x86_64 \
        -o shells/android/app/src/main/jniLibs build --release \
        -p dtn-ffi --features jni     # libdtn_ffi.so with the JNI shim
    gradle -p shells/android wrapper  # once; then ./gradlew
    ./gradlew -p shells/android :app:testDebugUnitTest
    ./gradlew -p shells/android :app:installDebug

For the iOS shell (Phase 22) — Swift bridge + SwiftUI app:

    ./shells/ios/build.sh                                  # iOS static libs
    cd shells/ios && swift test                            # model suite

## Quick start: two real nodes over TCP

    # Terminal 1 — node B (listener)
    dtn-link daemon --listen 127.0.0.1:4556

    # Terminal 2 — node A, syncs with B
    dtn-link daemon --listen 127.0.0.1:4557 --peers 127.0.0.1:4556
    dtn-link send dtn://node-b "hello over DTN"
    dtn-link bundles
    dtn-link doctor      # health report + contact history

## Quick start: chat over DTN

    dtn-link chat contacts add bob dtn://bob
    dtn-link chat send bob "see you at the pass"
    dtn-link chat send-file bob report.pdf   # queue a file attachment
    dtn-link chat poll        # after the daemons have synced
    dtn-link chat list        # conversations with unread badges
    dtn-link chat list bob    # one conversation, marks it read

## Quick start: satellite passes from a TLE

    # Download a TLE for your satellite of choice (Space-Track / Celestrak)
    dtn-link tle passes iss.tle 52.52 13.40            # next 24 h over Berlin
    dtn-link tle plan iss.tle 52.52 13.40 gs.example.net:4556 10 48 > pass-plan.txt
    dtn-link tle schedule iss.tle 52.52 13.40 gs.example.net:4556 10 48  # pass table + ready plan
    # pass-plan.txt is a ContactPlan for SatelliteGateway::new(ContactPlan::parse(...))

## Quick start: two nodes over TLS (feature "tls")

    # Node B — accepts TLS contacts (RFC 9174 §4.4: TLS before the contact header)
    dtn-link daemon --listen 0.0.0.0:4556 --tls-cert node-b.pem --tls-key node-b-key.pem

    # Node A — dials B over TLS, pinning B's certificate fingerprint
    dtn-link daemon --listen 0.0.0.0:4557 --peers 127.0.0.1:4556 \
        --tls-pin $(openssl x509 -in node-b.pem -outform DER | sha256sum | cut -d' ' -f1) \
        --tls-name localhost

    # …or let the daemon create its own local CA + end-entity
    # certificate on first start (Phase 41 automated issuance; the
    # peer still pins the leaf, e.g. @tls-store/node-1-cert.pem):
    dtn-link daemon --listen 0.0.0.0:4556 --tls-auto ./tls-store

## Architecture

See [docs/architecture.md](docs/architecture.md),
[docs/adapters.md](docs/adapters.md),
[docs/apps.md](docs/apps.md),
[docs/ffi.md](docs/ffi.md),
[docs/shell.md](docs/shell.md),
[docs/android.md](docs/android.md),
[docs/ios.md](docs/ios.md),
[docs/gateways.md](docs/gateways.md),
[docs/federation.md](docs/federation.md),
[docs/benchmarks.md](docs/benchmarks.md),
[docs/tcpclv4.md](docs/tcpclv4.md) and
[docs/diagnostics.md](docs/diagnostics.md).

## Standards

- RFC 9171 — Bundle Protocol v7
- RFC 9172 — Bundle Protocol Security (BIB integrity block implemented; Ed25519 context)
- RFC 9173 — Default Security Contexts (BIB-HMAC-SHA2 context id 1 and BCB-AES-GCM context id 2 implemented in crates/dtn-bpsec::rfc9173)
- RFC 9174 — TCP Convergence Layer v4 (TCPCLv4 session protocol implemented: SESS handshake, KEEPALIVE, acked XFER incl. multi-segment transfers; TLS §4.4 implemented in crates/dtn-tcpcl::v4_tls with TOFU certificate pinning; daemon accept side + pinned dial-side contacts wired in crates/dtn-daemon, cargo feature "tls"; mutual TLS client certificates implemented in Phase 31; per-segment XFER_ACKs and reactive fragmentation on partially-acked transfers implemented in Phase 39)
- RFC 9174 sections 4.8 + 5.2.5 — TCPCLv4 session/transfer extension items (SEB codec, session + transfer extensions with critical-item refusal) implemented in crates/dtn-tcpcl::v4
- RFC 9174 sections 4.4 + 8.1 — well-known-port TLS discovery (WELL_KNOWN_PORT 4556, dial_discovered, TofuClientSetup TOFU pin learning, accept_detected dual-mode accept) and sections 4.4.2 + 4.4.5 — automated local-CA certificate issuance (AutoCertStore, --tls-auto) implemented in crates/dtn-tcpcl::v4_tls + ::v4_tls_ca (Phase 41)
- KISS — LoRa TNC / serial radio modem framing (implemented in crates/dtn-transport)
- NORAD TLE — two-line element sets for satellite pass prediction (implemented in crates/dtn-gateway::tle); automated CelesTrak GP feed fetching in crates/dtn-gateway::tle_feed (cargo feature "fetch")

## License

MIT

| bundleEID otherName SAN certificates (RFC 9174 section 4.4.1: auto-issued node certificates bind the node EID, dependency-free DER codec, cargo feature "tls") | implemented + tested (crates/dtn-tcpcl::v4_tls_eid, dtn-daemon) |
| TLS pin management (dtn-link tls pins list/remove, cargo feature "tls") | implemented (cli) |
