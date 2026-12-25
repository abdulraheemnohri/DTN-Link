successfully downloaded text file (SHA: bff51963f9589cf91c59bacd852a80b6e7982c06)//! dtn-link CLI (Phases 1-8 + management + federation + app layer).
use dtn_bpv7::{Bundle, Eid};
use dtn_core::Node;
use dtn_routing::Strategy;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

fn db_path() -> PathBuf {
    let mut p =
        PathBuf::from(std::env::var("DTN_LINK_HOME").unwrap_or_else(|_| ".dtn-link".into()));
    std::fs::create_dir_all(&p).ok();
    p.push("dtn.db");
    p
}

fn dtn_home() -> PathBuf {
    let p = PathBuf::from(std::env::var("DTN_LINK_HOME").unwrap_or_else(|_| ".dtn-link".into()));
    std::fs::create_dir_all(&p).ok();
    p
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn strategy_from(s: Option<&str>) -> Strategy {
    match s {
        Some("spray") => Strategy::SprayWait,
        Some("opportunistic") => Strategy::Opportunistic,
        _ => Strategy::Epidemic,
    }
}

/// Resolve a chat destination: a saved contact alias or a raw EID URI
/// (dtn://name or ipn:N.S).
fn chat_dest(app: &dtn_app::App, s: &str) -> Eid {
    if let Some(eid_uri) = app.db.resolve_alias(s).expect("contact lookup") {
        return parse_cli_eid(&eid_uri);
    }
    parse_cli_eid(s)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("init") => {
            let node_number: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
            let node = Node::open_persistent(node_number, &db_path(), Strategy::Epidemic).expect("failed to init node");
            println!("Initialized node {}", node.eid());
            println!("Public key: {}", to_hex(node.identity.public_key().as_bytes()));
            println!("Share this key with peers so they can verify your bundles (dtn-link keyring add).");
        }
        Some("status") => {
            let node = Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node");
            println!("Node:       {}", node.eid());
            println!("Bundles:    {}", node.store.count().unwrap_or(0));
            println!("Pending:    {}", node.inbox().map(|v| v.len()).unwrap_or(0));
            println!("BP version: {}", dtn_bpv7::BPV7_VERSION);
        }
        Some("doctor") => {
            let soon: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(3600);
            let node = Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node");
            let now = unix_now();
            let report = dtn_diagnostics::HealthReport::scan(&node, now, soon).expect("scan failed");
            print!("{}", report.render_text(now, soon));
            let log_path = dtn_home().join("contacts.db");
            if log_path.exists() {
                match dtn_diagnostics::ContactLog::open(&log_path) {
                    Ok(log) => {
                        println!("=== Contact history ===");
                        match log.summary() {
                            Ok(peers) if peers.is_empty() => println!("No contacts recorded yet."),
                            Ok(peers) => {
                                for p in peers {
                                    println!(
                                        "{}  contacts={} ok={} last-contact={}s-ago sent={} received={} resumes={}{}",
                                        p.peer, p.contacts, p.successful, p.stale_for(now),
                                        p.total_sent, p.total_received, p.total_resumes,
                                        if p.unreachable() { "  [NEVER SUCCEEDED]" } else { "" }
                                    );
                                }
                            }
                            Err(e) => eprintln!("contact log read failed: {e}"),
                        }
                        // Phase 56/57: per-link-family totals
                        // (peer / gateway / federation / bt / wfd / lora).
                        match log.kind_totals() {
                            Ok(kinds) => {
                                println!("=== Contacts by link kind ===");
                                for (kind, contacts, ok) in kinds {
                                    println!("{:12} contacts={} ok={}", kind.as_str(), contacts, ok);
                                }
                            }
                            Err(e) => eprintln!("contact kind totals read failed: {e}"),
                        }
                    }
                    Err(e) => eprintln!("contact log open failed: {e}"),
                }
            } else {
                println!("No contact log yet — run the daemon to record contacts.");
            }
        }
        Some("send") => {
            if args.len() < 3 {
                eprintln!("usage: dtn-link send <dtn://dest> <message> [lifetime]");
                std::process::exit(2);
            }
            let dest = Eid::dtn(args[1].trim_start_matches("dtn://"));
            let msg = args[2].clone();
            let lifetime: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3600);
            let mut node = Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node");
            let b = node.send(dest, msg.into_bytes(), lifetime).expect("send failed");
            println!(
                "Sent bundle seq={} -> {} ({} bytes, lifetime {}s)",
                b.primary.creation_ts.1, b.primary.destination, b.encode().len(), lifetime
            );
        }
        Some("receive") => {
            let mut wire = Vec::new();
            std::io::stdin().read_to_end(&mut wire).expect("stdin");
            let mut node = Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node");
            match node.receive(&wire) {
                Ok(Some(b)) => {
                    let text = String::from_utf8_lossy(b.payload().unwrap_or(&[])).to_string();
                    println!("Received from {}: {}", b.primary.source_node, text);
                    node.store.mark_delivered(&b.id()).ok();
                }
                Ok(None) => println!("Bundle ignored (duplicate or expired)"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("bundles") => {
            let node = Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node");
            for b in node.inbox().unwrap() {
                println!(
                    "{} -> {} seq={} len={}",
                    b.primary.source_node,
                    b.primary.destination,
                    b.primary.creation_ts.1,
                    b.payload().map(<[u8]>::len).unwrap_or(0)
                );
            }
        }
        Some("chat") => {
            // usage:
            //   dtn-link chat contacts add <alias> <eid-uri>
            //   dtn-link chat contacts list
            //   dtn-link chat send <alias|eid> <message> [lifetime]
            //   dtn-link chat poll
            //   dtn-link chat list [alias|eid]
            let sub = args.get(1).map(String::as_str);
            match sub {
                Some("contacts") => match args.get(2).map(String::as_str) {
                    Some("add") => {
                        let (alias, eid) = match (args.get(3), args.get(4)) {
                            (Some(a), Some(e)) => (a.clone(), e.clone()),
                            _ => {
                                eprintln!("usage: dtn-link chat contacts add <alias> <eid-uri>");
                                std::process::exit(2);
                            }
                        };
                        let mut app = dtn_app::App::open(1, &db_path(), Strategy::Epidemic)
                            .expect("failed to open app");
                        let fresh = app.db.add_contact(&alias, &eid).expect("add contact");
                        println!(
                            "{}",
                            if fresh {
                                format!("Contact '{alias}' -> {eid}")
                            } else {
                                format!("Contact '{alias}' re-pointed to {eid}")
                            }
                        );
                    }
                    Some("list") => {
                        let app = dtn_app::App::open(1, &db_path(), Strategy::Epidemic)
                            .expect("failed to open app");
                        let contacts = app.db.list_contacts().expect("list contacts");
                        if contacts.is_empty() {
                            println!("No contacts. Add one: dtn-link chat contacts add <alias> <eid-uri>");
                        }
                        for c in contacts {
                            println!("{:<16} {}", c.alias, c.eid);
                        }
                    }
                    _ => {
                        eprintln!("usage: dtn-link chat contacts add <alias> <eid-uri> | list");
                        std::process::exit(2);
                    }
                },
                Some("send") => {
                    if args.len() < 4 {
                        eprintln!("usage: dtn-link chat send <alias|eid> <message> [lifetime]");
                        std::process::exit(2);
                    }
                    let lifetime: u64 = if args.len() > 4 {
                        args.last().and_then(|s| s.parse::<u64>().ok()).unwrap_or(3600)
                    } else {
                        3600
                    };
                    // The message is everything between the destination
                    // and the optional trailing lifetime number.
                    let text_len = if args.len() > 4
                        && args.last().and_then(|s| s.parse::<u64>().ok()).is_some()
                    {
                        args.len() - 1
                    } else {
                        args.len()
                    };
                    let text = args[3..text_len].join(" ");
                    let mut app = dtn_app::App::open(1, &db_path(), Strategy::Epidemic)
                        .expect("failed to open app");
                    let dest = chat_dest(&app, &args[2]);
                    let m = app
                        .send_text(&dest, &text, lifetime)
                        .expect("chat send failed");
                    println!("Queued for {} (bundle seq key {})", m.peer, m.bundle_key.unwrap_or_default());
                    println!("The daemon/gateway/adapter carries it on the next contact (DTN store-carry-forward).");
                }
                Some("send-file") => {
                    // usage: dtn-link chat send-file <alias|eid> <path> [lifetime-seconds]
                    if args.len() < 5 || args.len() > 6 {
                        eprintln!("usage: dtn-link chat send-file <alias|eid> <path> [lifetime-seconds]");
                        std::process::exit(2);
                    }
                    let lifetime: u64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(3600);
                    let mut app = dtn_app::App::open(1, &db_path(), Strategy::Epidemic)
                        .expect("failed to open app");
                    let dest = chat_dest(&app, &args[3]);
                    let m = app
                        .send_file(&dest, std::path::Path::new(&args[4]), lifetime)
                        .unwrap_or_else(|e| {
                            eprintln!("send-file failed: {e}");
                            std::process::exit(1);
                        });
                    println!("Queued for {} as \"{}\"", m.peer, m.body);
                    println!("The daemon/gateway/adapter carries it on the next contact (DTN store-carry-forward).");
                }
                Some("extract") => {
                    // usage: dtn-link chat extract <message-id> <dest-dir>
                    if args.len() != 5 {
                        eprintln!("usage: dtn-link chat extract <message-id> <dest-dir>");
                        std::process::exit(2);
                    }
                    let Ok(id) = args[3].parse::<i64>() else {
                        eprintln!("error: message id must be a number (see: dtn-link chat list <peer>)");
                        std::process::exit(2);
                    };
                    let app = dtn_app::App::open(1, &db_path(), Strategy::Epidemic)
                        .expect("failed to open app");
                    match app.extract_attachment(id, std::path::Path::new(&args[4])) {
                        Ok(path) => println!("Extracted to {}", path.display()),
                        Err(e) => {
                            eprintln!("extract failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                Some("poll") => {
                    let mut app = dtn_app::App::open(1, &db_path(), Strategy::Epidemic)
                        .expect("failed to open app");
                    let new = app.poll_inbox().expect("poll failed");
                    if new.is_empty() {
                        println!("No new messages.");
                    }
                    for m in new {
                        println!("From {}: {}", m.peer, m.body);
                    }
                    let unread = app.unread_total().expect("unread");
                    if unread > 0 {
                        println!("({unread} unread — open with: dtn-link chat list <peer>)");
                    }
                }
                Some("list") => {
                    let mut app = dtn_app::App::open(1, &db_path(), Strategy::Epidemic)
                        .expect("failed to open app");
                    match args.get(2) {
                        Some(peer_ref) => {
                            let peer = chat_dest(&app, peer_ref).as_uri();
                            print!("{}", app.render_history(&peer).expect("history"));
                            app.mark_read(&peer).expect("mark read");
                        }
                        None => {
                            print!("{}", app.render_conversations().expect("conversations"));
                        }
                    }
                }
                _ => {
                    eprintln!(
                        "usage:\n  dtn-link chat contacts add <alias> <eid-uri>\n  dtn-link chat contacts list\n  dtn-link chat send <alias|eid> <message> [lifetime]\n  dtn-link chat send-file <alias|eid> <path> [lifetime]\n  dtn-link chat poll\n  dtn-link chat list [alias|eid]\n  dtn-link chat extract <message-id> <dest-dir>"
                    );
                    std::process::exit(2);
                }
            }
        }
        Some("forward") => {
            if args.len() < 2 {
                eprintln!("usage: dtn-link forward <dtn://peer> [strategy]");
                std::process::exit(2);
            }
            let peer = Eid::dtn(args[1].trim_start_matches("dtn://"));
            let mut node = Node::open(1, &db_path(), strategy_from(args.get(2).map(String::as_str))).expect("failed to open node");
            for ob in node.select_outbound(&peer).unwrap() {
                println!("{} -> {} [{}]", ob.bundle.primary.source_node,
                    ob.bundle.primary.destination, ob.decision.reason);
            }
        }
        Some("daemon") => {
            let listen = args.iter().position(|a| a == "--listen")
                .and_then(|i| args.get(i + 1)).cloned()
                .unwrap_or_else(|| "0.0.0.0:4556".into());
            let peers: Vec<String> = match args.iter().position(|a| a == "--peers") {
                Some(i) => args.get(i + 1).map(|s| s.split(',').map(String::from).collect()).unwrap_or_default(),
                None => Vec::new(),
            };
            let strategy = args.iter().position(|a| a == "--strategy")
                .and_then(|i| args.get(i + 1)).map(String::as_str);
            let interval: u64 = args.iter().position(|a| a == "--interval")
                .and_then(|i| args.get(i + 1)).and_then(|s| s.parse().ok()).unwrap_or(30);
            let insecure = args.iter().any(|a| a == "--insecure");
            // Phase 17: hello-key mismatch is a hard failure unless the
            // peer presents a valid signed key rotation. Opt out with
            // --no-enforce-tofu (legacy warn-only behavior).
            let enforce_tofu = !args.iter().any(|a| a == "--no-enforce-tofu");
            let keyring = if insecure {
                None
            } else {
                let mut home = dtn_home();
                home.push("keys.db");
                Some(home)
            };
            let contact_log = {
                let mut home = dtn_home();
                home.push("contacts.db");
                Some(home)
            };
            // Phase 30: TLS wiring (RFC 9174 section 4.4). The
            // accept side takes --tls-cert + --tls-key (PEM files);
            // outgoing contacts dial TLS with --tls-pin (64-char hex
            // SHA-256 of the peer certificate DER, or @cert.pem) and
            // --tls-name (TLS SNI, default "localhost"). Requires the
            // cargo feature "tls"; otherwise the daemon fails closed.
            let tls_cert = args.iter().position(|a| a == "--tls-cert").and_then(|i| args.get(i + 1));
            let tls_key = args.iter().position(|a| a == "--tls-key").and_then(|i| args.get(i + 1));
            let tls_pin = args.iter().position(|a| a == "--tls-pin").and_then(|i| args.get(i + 1));
            let tls_name = args.iter().position(|a| a == "--tls-name").and_then(|i| args.get(i + 1));
            // Phase 41: --tls-auto <dir> — automated certificate
            // issuance (RFC 9174 sections 4.4.2 + 4.4.5): a local CA
            // and this node's certificate are created on first start
            // and reused afterwards; peers pin the issued leaf as
            // usual. Mutually exclusive with --tls-cert/--tls-key.
            let tls_auto = args
                .iter()
                .position(|a| a == "--tls-auto")
                .and_then(|i| args.get(i + 1))
                .cloned();
            #[cfg(not(feature = "tls"))]
            if tls_auto.is_some() {
                eprintln!("error: --tls-auto requires the \"tls\" cargo feature");
                std::process::exit(2);
            }
            // Phase 42: --tls-pin-store <file> — persisted dial-side
            // TOFU pin store. Peers listed on the well-known TCPCL
            // port (4556) are dialed with TLS (RFC 9174 sections 4.4
            // + 8.1); the first contact learns the peer certificate
            // pin (TOFU) and every later contact is enforced against
            // the stored pin, across restarts. Mutually exclusive
            // with --tls-pin (an explicit pin always wins).
            let tls_pin_store = args
                .iter()
                .position(|a| a == "--tls-pin-store")
                .and_then(|i| args.get(i + 1))
                .cloned();
            #[cfg(not(feature = "tls"))]
            if tls_pin_store.is_some() {
                eprintln!("error: --tls-pin-store requires the \"tls\" cargo feature");
                std::process::exit(2);
            }
            if tls_pin.is_some() && tls_pin_store.is_some() {
                eprintln!("error: --tls-pin and --tls-pin-store are mutually exclusive");
                std::process::exit(2);
            }
            // Phase 44: --tls-expect-eid <EID> — dial-side bundleEID
            // enforcement (RFC 9174 section 4.4.1): every TLS-dialed
            // peer certificate must carry this EID as its bundleEID
            // otherName SAN, or the contact fails closed before any
            // bundle crosses the wire. Works with both --tls-pin and
            // --tls-pin-store dials.
            let tls_expect_eid = args
                .iter()
                .position(|a| a == "--tls-expect-eid")
                .and_then(|i| args.get(i + 1))
                .cloned();
            #[cfg(not(feature = "tls"))]
            if tls_expect_eid.is_some() {
                eprintln!("error: --tls-expect-eid requires the \"tls\" cargo feature");
                std::process::exit(2);
            }
            // Phase 45: --tls-expect-peer-eid <peer=eid> (repeatable) —
            // per-peer bundleEID expectations for the pin-store dial
            // path (RFC 9174 section 4.4.1). The peer is a dial
            // address (host:port) or a bare host; the exact address
            // wins over the bare host; peers without their own
            // expectation fall back to --tls-expect-eid. This is the
            // multi-gateway shape: one pin store, gateways with
            // different EIDs.
            let tls_expect_peer_eid_specs: Vec<String> = args
                .iter()
                .enumerate()
                .filter(|(_, a)| a.as_str() == "--tls-expect-peer-eid")
                .filter_map(|(i, _)| args.get(i + 1).cloned())
                .collect();
            #[cfg(feature = "tls")]
            let tls_expect_peer_eid: Vec<(String, String)> = {
                let mut out = Vec::new();
                for spec in &tls_expect_peer_eid_specs {
                    match dtn_daemon::parse_peer_eid_spec(spec) {
                        Ok(p) => out.push(p),
                        Err(e) => {
                            eprintln!("error: --tls-expect-peer-eid {spec}: {e}");
                            std::process::exit(2);
                        }
                    }
                }
                out
            };
            #[cfg(not(feature = "tls"))]
            let tls_expect_peer_eid: Vec<(String, String)> = {
                if !tls_expect_peer_eid_specs.is_empty() {
                    eprintln!(
                        "error: --tls-expect-peer-eid requires the \"tls\" cargo feature"
                    );
                    std::process::exit(2);
                }
                Vec::new()
            };
            // Phase 31: mutual TLS. --tls-client-pin (repeatable) pins
            // the CLIENT certificates this daemon accepts (accept
            // side); --tls-client-cert + --tls-client-key present OUR
            // client certificate to servers with mandatory client
            // auth (dial side).
            let tls_client_pins: Vec<String> = args
                .iter()
                .enumerate()
                .filter(|(_, a)| a.as_str() == "--tls-client-pin")
                .filter_map(|(i, _)| args.get(i + 1).cloned())
                .collect();
            let tls_client_cert = args.iter().position(|a| a == "--tls-client-cert")
                .and_then(|i| args.get(i + 1)).cloned();
            let tls_client_key = args.iter().position(|a| a == "--tls-client-key")
                .and_then(|i| args.get(i + 1)).cloned();
            if tls_client_cert.is_some() != tls_client_key.is_some() {
                eprintln!("error: --tls-client-cert and --tls-client-key must be given together");
                std::process::exit(2);
            }
            let tls_server = if let Some(dir) = tls_auto.as_deref() {
                #[cfg(feature = "tls")]
                {
                    if tls_cert.is_some() || tls_key.is_some() {
                        eprintln!(
                            "error: --tls-auto and --tls-cert/--tls-key are mutually exclusive"
                        );
                        std::process::exit(2);
                    }
                    // Phase 43: the auto-issued certificate carries the
                    // node EID as a bundleEID otherName SAN (RFC 9174
                    // section 4.4.1) when the node already exists.
                    let node_eid: Option<String> =
                        Node::open(1, &db_path(), strategy_from(strategy))
                            .ok()
                            .map(|n| n.eid().to_string());
                    match dtn_daemon::tls_auto_server_pem_with_eid(
                        std::path::Path::new(dir),
                        node_eid.as_deref(),
                    ) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            eprintln!("error: TLS auto-certificate: {e}");
                            std::process::exit(2);
                        }
                    }
                }
                #[cfg(not(feature = "tls"))]
                {
                    unreachable!("--tls-auto is rejected above without the tls feature")
                }
            } else {
                match (tls_cert, tls_key) {
                (Some(c), Some(k)) => {
                    let cert_chain_pem = std::fs::read_to_string(c).unwrap_or_else(|e| {
                        eprintln!("error: cannot read TLS cert {c}: {e}");
                        std::process::exit(2);
                    });
                    let key_pem = std::fs::read_to_string(k).unwrap_or_else(|e| {
                        eprintln!("error: cannot read TLS key {k}: {e}");
                        std::process::exit(2);
                    });
                    Some(dtn_daemon::TlsServerPem {
                        cert_chain_pem,
                        key_pem,
                        client_pins: tls_client_pins,
                    })
                }
                (Some(_), None) | (None, Some(_)) => {
                    eprintln!("error: --tls-cert and --tls-key must be given together");
                    std::process::exit(2);
                }
                _ => None,
            };
            let tls_client = match tls_pin {
                Some(p) => Some(dtn_daemon::TlsPeerPin {
                    pin_spec: p.clone(),
                    server_name: tls_name.map(String::from).unwrap_or_else(|| "localhost".into()),
                    client_cert_pem: tls_client_cert,
                    client_key_pem: tls_client_key,
                    expected_eid: tls_expect_eid.clone(),
                }),
                None if tls_name.is_some() => {
                    eprintln!("error: --tls-name requires --tls-pin");
                    std::process::exit(2);
                }
                _ => None,
            };
            let cfg = dtn_daemon::DaemonConfig {
                listen,
                peers,
                strategy: strategy_from(strategy),
                sync_interval: Duration::from_secs(interval),
                db: db_path(),
                keyring,
                contact_log,
                enforce_tofu,
                tls_server,
                tls_client,
                tls_pin_store: tls_pin_store.map(std::path::PathBuf::from),
                tls_expect_eid,
                tls_expect_peer_eid,
            };
            dtn_daemon::run(cfg).expect("daemon failed");
        }
        Some("lora") => {
            // Phase 54: usage: dtn-link lora <device>[@baud] [mtu] [--insecure]
            // One contact over a LoRa TNC / serial radio-modem link,
            // reusing the daemon's contact protocol (KISS framing +
            // MTU segmentation, hello-key TOFU, signed bundles) and
            // its contact log — exactly the surface a TCP peer gets.
            let spec = match args.get(1) {
                Some(s) => s.clone(),
                None => {
                    eprintln!(
                        "usage:\n  dtn-link lora <device>[@baud] [mtu] [--insecure]\n\nDials one contact over a LoRa TNC / serial radio modem, e.g.\n  dtn-link lora /dev/ttyUSB0@9600 222"
                    );
                    std::process::exit(2);
                }
            };
            let mtu_arg: Option<usize> = args.get(2).and_then(|s| s.parse().ok());
            let insecure = args.iter().any(|a| a == "--insecure");
            let mut link = match dtn_daemon::lora::parse_lora_peer(&format!("lora://{spec}")) {
                Some(l) => l,
                None => {
                    eprintln!(
                        "error: '{spec}' is not a valid LoRa link spec (expected <device>[@baud])"
                    );
                    std::process::exit(2);
                }
            };
            if let Some(m) = mtu_arg {
                link.mtu = m;
            }
            let sec = if insecure {
                None
            } else {
                let mut home = dtn_home();
                home.push("keys.db");
                let kr = dtn_keyring::Keyring::open(&home).expect("open keyring");
                Some(dtn_daemon::SecurityCtx {
                    keyring: std::sync::Arc::new(std::sync::Mutex::new(kr)),
                    sign_outbound: true,
                    enforce_tofu: true,
                    pending_rotation: None,
                })
            };
            let log = {
                let mut home = dtn_home();
                home.push("contacts.db");
                match dtn_diagnostics::ContactLog::open(&home) {
                    Ok(l) => Some(std::sync::Arc::new(std::sync::Mutex::new(l))),
                    Err(e) => {
                        eprintln!("contact log disabled ({e})");
                        None
                    }
                }
            };
            let node = std::sync::Arc::new(std::sync::Mutex::new(
                Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node"),
            ));
            #[cfg(feature = "lora")]
            {
                match dtn_transport::serial::open(&link.device, link.baud) {
                    Ok(mut port) => {
                        match dtn_daemon::lora::lora_contact_logged(
                            &node,
                            sec.as_ref(),
                            &mut port,
                            link.mtu,
                            &log,
                        ) {
                            Ok((peer, counts)) => println!(
                                "LoRa contact with {} ({} baud, mtu {}): peer {}, sent {}, received {}",
                                link.device,
                                link.baud,
                                link.mtu,
                                peer.as_uri(),
                                counts.sent,
                                counts.received
                            ),
                            Err(e) => {
                                eprintln!("error: LoRa contact with {} failed: {e}", link.device);
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("error: LoRa device {} unavailable: {e}", link.device);
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(feature = "lora"))]
            {
                let _ = (&node, &sec, &log, &link);
                eprintln!(
                    "error: this binary was built without the \"lora\" cargo feature; rebuild with --features lora"
                );
                std::process::exit(2);
            }
        }
        Some("bt") => {
            // Phase 55: usage: dtn-link bt <device>[@baud] [--insecure]
            // One contact over an OS-paired Bluetooth SPP / RFCOMM
            // device, reusing the daemon contact protocol (length-
            // prefixed frames, hello-key TOFU, signed bundles) and
            // its contact log — exactly the surface a TCP peer gets.
            let spec = match args.get(1) {
                Some(s) => s.clone(),
                None => {
                    eprintln!(
                        "usage:\n  dtn-link bt <device>[@baud] [--insecure]\n\nDials one contact over an OS-paired Bluetooth SPP / RFCOMM device, e.g.\n  dtn-link bt /dev/rfcomm0"
                    );
                    std::process::exit(2);
                }
            };
            let insecure = args.iter().any(|a| a == "--insecure");
            let link = match dtn_daemon::bt_wfd::parse_radio_peer(&format!("bt://{spec}")) {
                Some(dtn_daemon::bt_wfd::RadioPeer::Bluetooth(l)) => l,
                _ => {
                    eprintln!(
                        "error: '{spec}' is not a valid Bluetooth link spec (expected <device>[@baud])"
                    );
                    std::process::exit(2);
                }
            };
            let sec = if insecure {
                None
            } else {
                let mut home = dtn_home();
                home.push("keys.db");
                let kr = dtn_keyring::Keyring::open(&home).expect("open keyring");
                Some(dtn_daemon::SecurityCtx {
                    keyring: std::sync::Arc::new(std::sync::Mutex::new(kr)),
                    sign_outbound: true,
                    enforce_tofu: true,
                    pending_rotation: None,
                })
            };
            let log = {
                let mut home = dtn_home();
                home.push("contacts.db");
                match dtn_diagnostics::ContactLog::open(&home) {
                    Ok(l) => Some(std::sync::Arc::new(std::sync::Mutex::new(l))),
                    Err(e) => {
                        eprintln!("contact log disabled ({e})");
                        None
                    }
                }
            };
            let node = std::sync::Arc::new(std::sync::Mutex::new(
                Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node"),
            ));

            match dtn_daemon::bt_wfd::bluetooth_contact(&node, sec.as_ref(), &link, &log) {
                Ok((peer, counts)) => println!(
                    "Bluetooth contact with {} ({} baud): peer {}, sent {}, received {}",
                    link.device,
                    link.baud,
                    peer.as_uri(),
                    counts.sent,
                    counts.received
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("wfd") => {
            // Phase 55: usage: dtn-link wfd <host>[:port] [--insecure]
            // One contact with a Wi-Fi Direct group owner over the
            // ordinary IP network the group negotiated; the daemon
            // contact protocol, security and contact log as usual.
            let spec = match args.get(1) {
                Some(s) => s.clone(),
                None => {
                    eprintln!(
                        "usage:\n  dtn-link wfd <host>[:port] [--insecure]\n\nDials one contact with a Wi-Fi Direct group owner, e.g.\n  dtn-link wfd 192.168.49.1"
                    );
                    std::process::exit(2);
                }
            };
            let insecure = args.iter().any(|a| a == "--insecure");
            let peer = match dtn_daemon::bt_wfd::parse_radio_peer(&format!("wfd://{spec}")) {
                Some(dtn_daemon::bt_wfd::RadioPeer::WifiDirect(p)) => p,
                _ => {
                    eprintln!(
                        "error: '{spec}' is not a valid Wi-Fi Direct peer spec (expected <host>[:port])"
                    );
                    std::process::exit(2);
                }
            };
            let sec = if insecure {
                None
            } else {
                let mut home = dtn_home();
                home.push("keys.db");
                let kr = dtn_keyring::Keyring::open(&home).expect("open keyring");
                Some(dtn_daemon::SecurityCtx {
                    keyring: std::sync::Arc::new(std::sync::Mutex::new(kr)),
                    sign_outbound: true,
                    enforce_tofu: true,
                    pending_rotation: None,
                })
            };
            let log = {
                let mut home = dtn_home();
                home.push("contacts.db");
                match dtn_diagnostics::ContactLog::open(&home) {
                    Ok(l) => Some(std::sync::Arc::new(std::sync::Mutex::new(l))),
                    Err(e) => {
                        eprintln!("contact log disabled ({e})");
                        None
                    }
                }
            };
            let node = std::sync::Arc::new(std::sync::Mutex::new(
                Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node"),
            ));

            match dtn_daemon::bt_wfd::wifi_direct_contact(&node, sec.as_ref(), &peer, &log) {
                Ok((eid, counts)) => println!(
                    "Wi-Fi Direct contact with {}:{}: peer {}, sent {}, received {}",
                    peer.host,
                    peer.port,
                    eid.as_uri(),
                    counts.sent,
                    counts.received
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("verify") => {
            // usage: dtn-link verify [pubkey-32-byte-hex]   (bundle bytes on stdin)
            // Without a pubkey argument, the trusted key for the bundle's
            // source EID is looked up in the local keyring.
            let mut wire = Vec::new();
            std::io::stdin().read_to_end(&mut wire).expect("stdin");
            let bundle = Bundle::decode(&wire).unwrap_or_else(|e| {
                eprintln!("invalid bundle: {e}");
                std::process::exit(1);
            });
            if let Some(key_hex) = args.get(1) {
                let key_bytes = hex_to_32(key_hex).unwrap_or_else(|| {
                    eprintln!("error: pubkey must be 64 hex characters (32 bytes)");
                    std::process::exit(2);
                });
                let key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).expect("invalid key");
                match dtn_bpsec::verify_bundle(&bundle, &key) {
                dtn_bpsec::VerifyOutcome::Valid => {
                    println!("VALID — signature verified");
                }
                dtn_bpsec::VerifyOutcome::Invalid => {
                    println!("INVALID — signature does not match (tampered or wrong key)");
                    std::process::exit(1);
                }
                dtn_bpsec::VerifyOutcome::NoIntegrityBlock => {
                    println!("UNSIGNED — bundle carries no integrity block");
                }
                    dtn_bpsec::VerifyOutcome::MultipleIntegrityBlocks => {
                        println!("MALFORMED — multiple integrity blocks");
                        std::process::exit(1);
                    }
                }
            } else {
                // Keyring lookup by source EID.
                let mut home = dtn_home();
                home.push("keys.db");
                let kr = dtn_keyring::Keyring::open(&home).expect("open keyring");
                match dtn_keyring::verify_signed_bundle(&bundle, &kr).expect("keyring") {
                    dtn_keyring::KeyringVerifyOutcome::Valid => println!("VALID — signature verified against trusted key"),
                    dtn_keyring::KeyringVerifyOutcome::Invalid => {
                        println!("INVALID — signature does not match the trusted key for this source");
                        std::process::exit(1);
                    }
                    dtn_keyring::KeyringVerifyOutcome::UnknownSource => {
                        println!("UNKNOWN SOURCE — no trusted key for {} (add one: dtn-link keyring add)", bundle.primary.source_node.as_uri());
                    }
                    dtn_keyring::KeyringVerifyOutcome::NoIntegrityBlock => println!("UNSIGNED — bundle carries no integrity block"),
                    dtn_keyring::KeyringVerifyOutcome::MultipleIntegrityBlocks => {
                        println!("MALFORMED — multiple integrity blocks");
                        std::process::exit(1);
                    }
                }
            }
        }
        Some("encrypt") => {
            // usage: dtn-link encrypt <key-32-byte-hex>   (bundle bytes on stdin, encrypted bundle on stdout)
            let key = match args.get(1).and_then(|k| hex_to_32(k)) {
                Some(k) => k,
                None => {
                    eprintln!("usage: dtn-link encrypt <key-64-hex-chars> < bundle.bin > encrypted.bin");
                    std::process::exit(2);
                }
            };
            let mut wire = Vec::new();
            std::io::stdin().read_to_end(&mut wire).expect("stdin");
            let bundle = Bundle::decode(&wire).unwrap_or_else(|e| {
                eprintln!("invalid bundle: {e}");
                std::process::exit(1);
            });
            // Deterministic-per-run random nonce from OS entropy.
            let mut nonce = [0u8; 12];
            std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut nonce))
                .or_else(|_| {
                    use std::time::{SystemTime, UNIX_EPOCH};
                    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
                    nonce.copy_from_slice(&t.to_le_bytes());
                    Ok(())
                })
                .ok();
            let enc = dtn_bpsec::bcb::encrypt_bundle(&bundle, &key, &nonce);
            std::io::Write::write_all(&mut std::io::stdout(), &enc.encode()).expect("stdout");
        }
        Some("decrypt") => {
            // usage: dtn-link decrypt <key-32-byte-hex>   (encrypted bundle on stdin, plaintext bundle on stdout)
            let key = match args.get(1).and_then(|k| hex_to_32(k)) {
                Some(k) => k,
                None => {
                    eprintln!("usage: dtn-link decrypt <key-64-hex-chars> < encrypted.bin > bundle.bin");
                    std::process::exit(2);
                }
            };
            let mut wire = Vec::new();
            std::io::stdin().read_to_end(&mut wire).expect("stdin");
            let bundle = Bundle::decode(&wire).unwrap_or_else(|e| {
                eprintln!("invalid bundle: {e}");
                std::process::exit(1);
            });
            match dtn_bpsec::bcb::decrypt_bundle(&bundle, &key) {
                Ok(plain) => {
                    std::io::Write::write_all(&mut std::io::stdout(), &plain.encode()).expect("stdout");
                }
                Err(e) => {
                    eprintln!("decrypt failed: {e:?}");
                    std::process::exit(1);
                }
            }
        }
        Some("tle") => {
            // Phase 27: TLE-driven satellite pass prediction.
            //
            // usage:
            //   dtn-link tle passes <tle-file> <lat> <lon> [min-elevation-deg] [hours]
            //   dtn-link tle plan <tle-file> <lat> <lon> <peer-addr:port> [min-elevation-deg] [hours]
            //   dtn-link tle schedule <tle-file> <lat> <lon> <peer-addr:port> [min-elevation-deg] [hours]
            let sub = args.get(1).map(String::as_str);
            match sub {
                #[cfg(feature = "fetch")]
                Some("fetch") => {
                    // Phase 32: automated TLE feed fetching.
                    //
                    // usage:
                    //   dtn-link tle fetch <norad-id> [--url <template>]
                    //     [--out <file>] [--max-age <seconds>]
                    let norad: u32 = match args.get(2).and_then(|s| s.parse().ok()) {
                        Some(n) => n,
                        None => {
                            eprintln!(
                                "usage:\n  dtn-link tle fetch <norad-id> [--url <template>] [--out <file>] [--max-age <seconds>]"
                            );
                            std::process::exit(2);
                        }
                    };
                    let mut feed = dtn_gateway::tle_feed::TleFeed::celestrak(norad);
                    let mut out: Option<String> = None;
                    let mut max_age: u64 = 3 * 86_400;
                    let mut i = 3;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--url" => {
                                match args.get(i + 1) {
                                    Some(u) => {
                                        feed.url_template = u.clone();
                                        i += 2;
                                    }
                                    None => {
                                        eprintln!("error: --url needs a value");
                                        std::process::exit(2);
                                    }
                                }
                            }
                            "--out" => {
                                match args.get(i + 1) {
                                    Some(o) => {
                                        out = Some(o.clone());
                                        i += 2;
                                    }
                                    None => {
                                        eprintln!("error: --out needs a value");
                                        std::process::exit(2);
                                    }
                                }
                            }
                            "--max-age" => {
                                match args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                                    Some(v) => {
                                        max_age = v;
                                        i += 2;
                                    }
                                    None => {
                                        eprintln!("error: --max-age must be a number of seconds");
                                        std::process::exit(2);
                                    }
                                }
                            }
                            other => {
                                eprintln!("error: unknown tle fetch option {other}");
                                std::process::exit(2);
                            }
                        }
                    }
                    feed.validate().unwrap_or_else(|e| {
                        eprintln!("invalid TLE feed configuration: {e}");
                        std::process::exit(2);
                    });
                    let tle = match &out {
                        Some(path) => feed
                            .fetch_if_stale(std::path::Path::new(path), max_age)
                            .unwrap_or_else(|e| {
                                eprintln!("TLE fetch failed: {e}");
                                std::process::exit(1);
                            }),
                        None => feed.fetch().unwrap_or_else(|e| {
                            eprintln!("TLE fetch failed: {e}");
                            std::process::exit(1);
                        }),
                    };
                    println!("{tle}");
                    println!(
                        "Orbit: altitude ~{:.0} km, period ~{:.1} min, element age ~{:.1} h",
                        tle.altitude_km(),
                        tle.period_s() / 60.0,
                        tle.epoch_age_s() / 3_600.0
                    );
                    if let Some(path) = &out {
                        println!(
                            "Element set saved to {path} (usable by: dtn-link tle passes {path} <lat> <lon>)"
                        );
                    }
                }
                #[cfg(not(feature = "fetch"))]
                Some("fetch") => {
                    eprintln!(
                        "dtn-link was built without the 'fetch' feature; rebuild with: cargo build -p dtn-link-cli --features fetch",
                    );
                    std::process::exit(2);
                }
                Some("passes") | Some("plan") | Some("schedule") => {
                    let plan_mode = sub == Some("plan");
                    let schedule_mode = sub == Some("schedule");
                    // offsets: file lat lon [addr] [min-elev] [hours]
                    let (elev_i, hours_i) = if plan_mode || schedule_mode { (6, 7) } else { (5, 6) };
                    if ((plan_mode || schedule_mode) && args.len() < 6) || (!plan_mode && !schedule_mode && args.len() < 5) {
                        eprintln!(
                            "usage:\n  dtn-link tle passes <tle-file> <lat> <lon> [min-elevation-deg] [hours]\n  dtn-link tle plan <tle-file> <lat> <lon> <peer-addr:port> [min-elevation-deg] [hours]
  dtn-link tle schedule <tle-file> <lat> <lon> <peer-addr:port> [min-elevation-deg] [hours]\n  dtn-link tle fetch <norad-id> [--url <template>] [--out <file>] [--max-age <seconds>]"
                        );
                        std::process::exit(2);
                    }
                    let tle_text = std::fs::read_to_string(&args[2]).unwrap_or_else(|e| {
                        eprintln!("cannot read TLE file {}: {e}", args[2]);
                        std::process::exit(1);
                    });
                    let lat: f64 = args[3].parse().unwrap_or_else(|_| {
                        eprintln!("error: latitude must be a number in degrees (north positive)");
                        std::process::exit(2);
                    });
                    let lon: f64 = args[4].parse().unwrap_or_else(|_| {
                        eprintln!("error: longitude must be a number in degrees (east positive)");
                        std::process::exit(2);
                    });
                    let min_elev: f64 = args
                        .get(elev_i)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(10.0);
                    let hours: f64 = args
                        .get(hours_i)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(24.0);
                    let tle = dtn_gateway::tle::Tle::parse(&tle_text).unwrap_or_else(|e| {
                        eprintln!("invalid TLE: {e}");
                        std::process::exit(1);
                    });
                    let gs = dtn_gateway::tle::GroundStation {
                        lat_deg: lat,
                        lon_deg: lon,
                        alt_km: 0.0,
                        min_elevation_deg: min_elev,
                    };
                    let p = dtn_gateway::tle::Predictor::new(&tle, &gs).unwrap_or_else(|e| {
                        eprintln!("invalid ground station: {e}");
                        std::process::exit(2);
                    });
                    println!("{tle}");
                    println!(
                        "Orbit: altitude ~{:.0} km, period ~{:.1} min; station {:.3},{:.3} min-elevation {min_elev} deg",
                        tle.altitude_km(),
                        tle.period_s() / 60.0,
                        lat,
                        lon
                    );
                    let from = unix_now() as i64;
                    if plan_mode {
                        let addr = &args[5];
                        let plan = p.to_contact_plan(addr, from, hours);
                        if plan.contacts.is_empty() {
                            println!("No passes of at least {min_elev} deg in the next {hours} h.");
                        }
                        print!("{}", plan.to_text());
                        println!("\n(Save this to a file and hand it to SatelliteGateway::new(ContactPlan::parse(...)) — the windows are start-inclusive, end-exclusive unix seconds.)");
                    } else if schedule_mode {
                        let addr = &args[5];
                        let entry = dtn_gateway::pass_plan::SatPass {
                            tle: tle.clone(),
                            station: gs.clone(),
                            addr: addr.clone(),
                        };
                        match dtn_gateway::pass_plan::PassSchedule::build(&[entry], from, hours) {
                            Ok(schedule) => {
                                print!("{}", schedule.render_text());
                                if schedule.passes.is_empty() {
                                    println!("No passes of at least {min_elev} deg in the next {hours} h.");
                                }
                                let plan = schedule.contact_plan();
                                print!("{}", plan.to_text());
                                println!("\n(Windows are unix seconds: inclusive start, exclusive end. Feed the plan to SatelliteGateway::new(ContactPlan::parse(...)) or run PassScheduler::new(schedule, node, None).)");
                            }
                            Err(e) => {
                                eprintln!("pass schedule error: {e}");
                                std::process::exit(1);
                            }
                        }
                    } else {
                        let passes = p.passes_between(from, hours);
                        if passes.is_empty() {
                            println!("No passes of at least {min_elev} deg in the next {hours} h.");
                        }
                        for pass in &passes {
                            let dur = pass.duration_s();
                            let human = format!("{}m{}s", dur / 60, dur % 60);
                            println!(
                                "{}  {}  window {}s ({})  max-elev {:.1} deg",
                                pass.start,
                                pass.end,
                                dur,
                                human,
                                pass.max_elevation_deg
                            );
                        }
                        if let Some(next) = p.next_pass(from) {
                            println!(
                                "Next pass in {} s ({}..{})",
                                next.start.saturating_sub(from as u64),
                                next.start,
                                next.end
                            );
                        }
                        println!("\n(Windows are unix seconds: inclusive start, exclusive end — the ContactPlan format. Generate a ready plan with: dtn-link tle plan <tle-file> <lat> <lon> <peer-addr>)");
                    }
                }
                _ => {
                    eprintln!(
                        "usage:\n  dtn-link tle passes <tle-file> <lat> <lon> [min-elevation-deg] [hours]\n  dtn-link tle plan <tle-file> <lat> <lon> <peer-addr:port> [min-elevation-deg] [hours]
  dtn-link tle schedule <tle-file> <lat> <lon> <peer-addr:port> [min-elevation-deg] [hours]\n  dtn-link tle fetch <norad-id> [--url <template>] [--out <file>] [--max-age <seconds>]"
                    );
                    std::process::exit(2);
                }
            }
        }
        Some("keyring") => {
            let mut home = dtn_home();
            home.push("keys.db");
            let sub = args.get(1).map(String::as_str);
            match sub {
                Some("add") => {
                    let (eid, key_hex) = match (args.get(2), args.get(3)) {
                        (Some(e), Some(k)) => (e.clone(), k.clone()),
                        _ => {
                            eprintln!("usage: dtn-link keyring add <eid-uri> <pubkey-64-hex-chars>");
                            std::process::exit(2);
                        }
                    };
                    let key_bytes = hex_to_32(&key_hex).unwrap_or_else(|| {
                        eprintln!("error: pubkey must be 64 hex characters (32 bytes)");
                        std::process::exit(2);
                    });
                    let key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).expect("invalid key");
                    let mut kr = dtn_keyring::Keyring::open(&home).expect("open keyring");
                    let inserted = kr.put(&eid, &key).expect("put key");
                    println!("{}", if inserted { format!("Added trusted key for {eid}") } else { format!("Replaced trusted key for {eid}") });
                }
                Some("list") => {
                    let kr = dtn_keyring::Keyring::open(&home).expect("open keyring");
                    if kr.count().unwrap_or(0) == 0 {
                        println!("Keyring is empty.");
                    }
                    for t in kr.list().expect("list") {
                        println!("{}  {}", t.eid, t.pubkey_hex);
                    }
                }
                Some("remove") => {
                    let eid = match args.get(2) {
                        Some(e) => e.clone(),
                        None => {
                            eprintln!("usage: dtn-link keyring remove <eid-uri>");
                            std::process::exit(2);
                        }
                    };
                    let mut kr = dtn_keyring::Keyring::open(&home).expect("open keyring");
                    if kr.remove(&eid).expect("remove") {
                        println!("Removed trusted key for {eid}");
                    } else {
                        eprintln!("No trusted key for {eid}");
                        std::process::exit(1);
                    }
                }
                Some("wot") => {
                    // Phase 25 web-of-trust introductions.
                    let wot_path = { let mut h = dtn_home(); h.push("wot.db"); h };
                    let sub = args.get(2).map(String::as_str);
                    match sub {
                        Some("add-root") => {
                            let (eid, key_hex) = match (args.get(3), args.get(4)) {
                                (Some(e), Some(k)) => (e.clone(), k.clone()),
                                _ => {
                                    eprintln!("usage: dtn-link keyring wot add-root <eid-uri> <pubkey-64-hex-chars>");
                                    std::process::exit(2);
                                }
                            };
                            let key_bytes = hex_to_32(&key_hex).unwrap_or_else(|| {
                                eprintln!("error: pubkey must be 64 hex characters (32 bytes)");
                                std::process::exit(2);
                            });
                            let key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).expect("invalid key");
                            let mut w = dtn_keyring::wot::WebOfTrust::open(&wot_path).expect("open web-of-trust store");
                            let inserted = w.add_root(&eid, &key).expect("add root");
                            println!("{}", if inserted { format!("Root trust added for {eid}") } else { format!("Root trust for {eid} re-pointed") });
                        }
                        Some("list") => {
                            let max_depth: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
                            let w = dtn_keyring::wot::WebOfTrust::open(&wot_path).expect("open web-of-trust store");
                            let set = w.trusted_set(max_depth).expect("trusted set");
                            if set.is_empty() {
                                println!("No trusted identities. Add a root: dtn-link keyring wot add-root <eid> <pubkey>");
                            }
                            for e in set {
                                println!("depth {}  {}  {}", e.depth, e.eid, e.pubkey_hex);
                            }
                        }
                        Some("introduce") => {
                            let (target, key_hex) = match (args.get(3), args.get(4)) {
                                (Some(e), Some(k)) => (e.clone(), k.clone()),
                                _ => {
                                    eprintln!("usage: dtn-link keyring wot introduce <target-eid-uri> <target-pubkey-64-hex>");
                                    std::process::exit(2);
                                }
                            };
                            let key_bytes = hex_to_32(&key_hex).unwrap_or_else(|| {
                                eprintln!("error: pubkey must be 64 hex characters (32 bytes)");
                                std::process::exit(2);
                            });
                            let key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).expect("invalid key");
                            let node = Node::open_persistent(1, &db_path(), Strategy::Epidemic).expect("failed to open node");
                            let intro = dtn_keyring::wot::Introduction::sign(
                                &node.identity.signing_key(),
                                &node.identity.eid.as_uri(),
                                &target,
                                &key,
                                unix_now(),
                            );
                            println!("{}", to_hex(&intro.encode()));
                            println!("Hand the hex to the vouched peer (or any intermediary); it is applied there with:");
                            println!("  dtn-link keyring wot record <hex>");
                        }
                        Some("record") => {
                            let Some(intro_hex) = args.get(3) else {
                                eprintln!("usage: dtn-link keyring wot record <DTNWI1-announcement-hex>");
                                std::process::exit(2);
                            };
                            let wire = hex_decode(intro_hex).unwrap_or_else(|| {
                                eprintln!("error: announcement must be hex-encoded bytes");
                                std::process::exit(2);
                            });
                            let intro = dtn_keyring::wot::Introduction::decode(&wire).unwrap_or_else(|e| {
                                eprintln!("invalid announcement: {e:?}");
                                std::process::exit(1);
                            });
                            let max_depth = dtn_keyring::wot::DEFAULT_MAX_DEPTH;
                            let mut w = dtn_keyring::wot::WebOfTrust::open(&wot_path).expect("open web-of-trust store");
                            match w.record(&intro, max_depth).expect("record failed") {
                                dtn_keyring::wot::RecordOutcome::Applied { depth } => {
                                    println!("Trust applied: {} at depth {depth} (vouched by {})", intro.introduced_eid, intro.introducer_eid);
                                }
                                dtn_keyring::wot::RecordOutcome::Duplicate => println!("Already known and trusted — unchanged."),
                                dtn_keyring::wot::RecordOutcome::Conflict => {
                                    println!("CONFLICT: a different key for {} is already trusted; nothing changed.", intro.introduced_eid);
                                    std::process::exit(1);
                                }
                                dtn_keyring::wot::RecordOutcome::UnknownIntroducer => {
                                    println!("UNKNOWN INTRODUCER: {} is not trusted within depth {max_depth}.", intro.introducer_eid);
                                    std::process::exit(1);
                                }
                                dtn_keyring::wot::RecordOutcome::InvalidSignature => {
                                    println!("INVALID signature — the announcement is rejected.");
                                    std::process::exit(1);
                                }
                                dtn_keyring::wot::RecordOutcome::DepthExceeded => {
                                    println!("REJECTED: the introduction would exceed trust depth {max_depth}.");
                                    std::process::exit(1);
                                }
                            }
                        }
                        Some("untrust") => {
                            let Some(eid) = args.get(3) else {
                                eprintln!("usage: dtn-link keyring wot untrust <eid-uri>");
                                std::process::exit(2);
                            };
                            let mut w = dtn_keyring::wot::WebOfTrust::open(&wot_path).expect("open web-of-trust store");
                            let n = w.untrust(eid).expect("untrust failed");
                            if n == 0 {
                                eprintln!("No root trust for {eid}");
                                std::process::exit(1);
                            }
                            println!("Untrusted {eid}; everything reachable only through it is no longer trusted.");
                        }
                        _ => {
                            eprintln!("usage:\n  dtn-link keyring wot add-root <eid-uri> <pubkey-64-hex>\n  dtn-link keyring wot list [max-depth]\n  dtn-link keyring wot introduce <target-eid> <target-pubkey-64-hex>\n  dtn-link keyring wot record <DTNWI1-announcement-hex>\n  dtn-link keyring wot untrust <eid-uri>");
                            std::process::exit(2);
                        }
                    }
                }
                _ => {
                    eprintln!("usage: dtn-link keyring add|list|remove|wot ...");
                    std::process::exit(2);
                }
            }
        }
        Some("federation") => {
            // usage:
            //   dtn-link federation show  <plan-file> [regions-file]
            //   dtn-link federation route <plan-file> <regions-file> <eid>
            //   dtn-link federation sweep <plan-file> <regions-file> [--insecure]
            let sub = args.get(1).map(String::as_str);
            let plan_file = match sub {
                Some("show") => args.get(2),
                Some("route") | Some("sweep") => args.get(2),
                _ => None,
            };
            let Some(plan_file) = plan_file else {
                eprintln!(
                    "usage:\n  dtn-link federation show  <plan-file> [regions-file]\n  dtn-link federation route <plan-file> <regions-file> <eid>\        Some("tls") => match args.get(1).map(String::as_str) {\n            Some("pins") => match args.get(2).map(String::as_str) {\n                Some("list") | Some("remove") => tls_pins_command(&args),\n                _ => tls_pins_usage(),\n            },\n            _ => tls_pins_usage(),\n        }\nn  dtn-link federation sweep <plan-file> <regions-file> [--insecure]"
                );
                std::process::exit(2);
            };
            let plan_text = std::fs::read_to_string(plan_file).unwrap_or_else(|e| {
                eprintln!("cannot read plan file {plan_file}: {e}");
                std::process::exit(1);
            });
            let fed = dtn_federation::Federation::parse(&plan_text).unwrap_or_else(|e| {
                eprintln!("invalid federation plan: {e}");
                std::process::exit(1);
            });
            let regions_file = args.get(3);
            let fed = match regions_file {
                Some(rf) => {
                    let text = std::fs::read_to_string(rf).unwrap_or_else(|e| {
                        eprintln!("cannot read regions file {rf}: {e}");
                        std::process::exit(1);
                    });
                    let map = dtn_federation::RegionMap::parse(&text).unwrap_or_else(|e| {
                        eprintln!("invalid region map: {e}");
                        std::process::exit(1);
                    });
                    fed.with_regions(map)
                }
                None => fed,
            };

            match sub {
                Some("show") => {
                    println!("Local region:  {}", fed.local_region);
                    println!("Gateways:");
                    if fed.gateways.is_empty() {
                        println!("  (none configured)");
                    }
                    for g in &fed.gateways {
                        println!(
                            "  {:<10} {:<16} {}  [policy: {}]",
                            g.region,
                            g.eid.as_uri(),
                            g.addr,
                            fed.policy_of(&g.region).as_str()
                        );
                    }
                    if regions_file.is_none() {
                        println!("(no regions file given — route/sweep need EID membership)");
                    }
                }
                Some("route") => {
                    let Some(eid_s) = args.get(4) else {
                        eprintln!("usage: dtn-link federation route <plan-file> <regions-file> <eid>");
                        std::process::exit(2);
                    };
                    let eid = parse_cli_eid(eid_s);
                    match fed.route_to(&eid) {
                        dtn_federation::Decision::Local => {
                            println!("LOCAL — {} is in region '{}'; intra-region store-carry-forward handles it", eid.as_uri(), fed.local_region);
                        }
                        dtn_federation::Decision::ViaGateway(g) => {
                            println!(
                                "VIA GATEWAY — {} is in region '{}'; next hop {} ({}), policy {}",
                                eid.as_uri(), g.region, g.eid.as_uri(), g.addr,
                                fed.policy_of(&g.region).as_str()
                            );
                        }
                        dtn_federation::Decision::NoRoute => {
                            println!("NO ROUTE — no region membership for {} or no gateway configured", eid.as_uri());
                            std::process::exit(1);
                        }
                    }
                }
                Some("sweep") => {
                    let insecure = args.iter().any(|a| a == "--insecure");
                    let keyring = if insecure {
                        None
                    } else {
                        let mut home = dtn_home();
                        home.push("keys.db");
                        Some(home)
                    };
                    let sec = keyring.map(|p| {
                        let kr = dtn_keyring::Keyring::open(&p).expect("open keyring");
                        dtn_daemon::SecurityCtx {
                            keyring: std::sync::Arc::new(std::sync::Mutex::new(kr)),
                            sign_outbound: true,
                            enforce_tofu: true,
                            pending_rotation: None,
                        }
                    });
                    let contact_log = {
                        let mut home = dtn_home();
                        home.push("contacts.db");
                        Some(home)
                    };
                    let log = contact_log.and_then(|p| match dtn_diagnostics::ContactLog::open(&p) {
                        Ok(l) => Some(std::sync::Arc::new(std::sync::Mutex::new(l))),
                        Err(e) => {
                            eprintln!("contact log disabled ({e})");
                            None
                        }
                    });
                    let node = std::sync::Arc::new(std::sync::Mutex::new(
                        Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node"),
                    ));
                    println!(
                        "Federation sweep: local region '{}', {} gateway(s), security {}",
                        fed.local_region,
                        fed.gateways.len(),
                        if sec.is_some() { "ON" } else { "OFF" }
                    );
                    let report = match log.as_ref() {
                        Some(l) => fed.sweep_logged(&node, sec.as_ref(), Some(l)),
                        None => fed.sweep(&node, sec.as_ref()),
                    };
                    for (region, r) in &report.successes {
                        println!(
                            "  OK       {region}: gateway {} received {} bundle(s), we got {} back",
                            r.peer.as_uri(), r.sent, r.inbound
                        );
                    }
                    for (region, e) in &report.failures {
                        println!("  FAILED   {region}: {e}");
                    }
                    for region in &report.skipped {
                        println!("  SKIPPED  {region}: pending bundles but no gateway configured");
                    }
                    for (region, why) in &report.blocked {
                        println!("  BLOCKED  {region}: {why}");
                    }
                    if report.successes.is_empty()
                        && report.failures.is_empty()
                        && report.skipped.is_empty()
                        && report.blocked.is_empty()
                    {
                        println!("Nothing to federate — no pending bundles for remote regions.");
                    }
                }
                _ => unreachable!(),
            }
        }
        Some("decode") => {
            let mut wire = Vec::new();
            std::io::stdin().read_to_end(&mut wire).expect("stdin");
            match Bundle::decode(&wire) {
                Ok(b) => println!("{b:#?}"),
                Err(e) => {
                    eprintln!("invalid bundle: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("manage") => match args.get(1).map(String::as_str) {
            Some("publish") => {
                if args.len() < 3 {
                    eprintln!("usage: dtn-link manage publish <collector-eid> [lifetime]");
                    std::process::exit(2);
                }
                let dest = parse_cli_eid(&args[2]);
                let lifetime: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(86400);
                let node = Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node");
                let log_path = dtn_home().join("contacts.db");
                let log = dtn_diagnostics::ContactLog::open(&log_path).ok();
                let now = unix_now();
                let snap = dtn_management::NodeSnapshot::scan_node(&node, log.as_ref(), now, 3600)
                    .expect("management scan failed");
                let b = node.send(dest, snap.encode(), lifetime).expect("send failed");
                println!(
                    "Published snapshot ({} metrics, {} bytes) -> {} seq={}",
                    snap.metrics.len(),
                    b.encode().len(),
                    b.primary.destination,
                    b.primary.creation_ts.1
                );
            }
            Some("collect") => {
                let node = Node::open(1, &db_path(), Strategy::Epidemic).expect("failed to open node");
                let inv_path = dtn_home().join("mgmt.db");
                let inv = dtn_management::Inventory::open(&inv_path).expect("failed to open management inventory");
                let now = unix_now();
                let rows = node.store.pending_for(&node.eid().as_uri()).expect("store read failed");
                let mut accepted = 0usize;
                let mut stale = 0usize;
                let mut skipped = 0usize;
                for r in rows {
                    let Ok(b) = Bundle::decode(&r.data) else { continue };
                    let Some(payload) = b.payload() else { continue };
                    if !payload.starts_with(dtn_management::MAGIC) {
                        skipped += 1;
                        continue;
                    }
                    match dtn_management::NodeSnapshot::decode(payload) {
                        Ok(snap) => {
                            if inv.ingest(&snap, now).unwrap_or(false) {
                                accepted += 1;
                            } else {
                                stale += 1;
                            }
                            node.store.mark_delivered(&r.id()).ok();
                        }
                        Err(e) => {
                            eprintln!("skipping malformed management snapshot from {}: {e}", b.primary.source_node);
                            skipped += 1;
                        }
                    }
                }
                println!("Collected: accepted={accepted} stale-ignored={stale} skipped={skipped}");
            }
            Some("show") => {
                let max_age: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(86400);
                let inv_path = dtn_home().join("mgmt.db");
                if !inv_path.exists() {
                    println!("No management inventory yet — run 'dtn-link manage collect' on the collector node.");
                } else {
                    let inv = dtn_management::Inventory::open(&inv_path).expect("failed to open management inventory");
                    print!("{}", inv.render_text(unix_now(), max_age));
                }
            }
            _ => {
                eprintln!(
                    "usage:
  dtn-link manage publish <collector-eid> [lifetime-seconds]
  dtn-link manage collect
  dtn-link manage show [max-age-seconds]"
                );
                std::process::exit(2);
            }
        }
                Some("version") => println!("dtn-link 0.42.0 (BPv7, TCPCLv4, BPSec, TLS + TOFU pin store + bundleEID certificates, web-of-trust, gateways, TLE pass prediction, federation, diagnostics, app layer, attachments, receipts, FFI, network management plane)"),
        _ => {
            eprintln!(
                "dtn-link — decentralized DTN communication
usage:
  dtn-link init [node-number]
  dtn-link status
  dtn-link doctor [expiring-soon-seconds]
  dtn-link send <dtn://dest> <message> [lifetime-seconds]
  dtn-link receive        (bundle bytes on stdin)
  dtn-link bundles
  dtn-link chat contacts add <alias> <eid-uri>
  dtn-link chat contacts list
  dtn-link chat send <alias|eid> <message> [lifetime-seconds]
  dtn-link chat send-file <alias|eid> <path> [lifetime-seconds]
  dtn-link chat extract <message-id> <dest-dir>
  dtn-link chat poll
  dtn-link chat list [alias|eid]
  dtn-link forward <dtn://peer> [strategy]
  dtn-link daemon --listen 0.0.0.0:4556 [--peers host:port,...] [--strategy epidemic|spray|opportunistic] [--interval 30] [--no-enforce-tofu] [--insecure] [--tls-cert pem --tls-key pem [--tls-client-pin hex]... | --tls-pin hex|@pem --tls-name host [--tls-client-cert pem --tls-client-key pem] | --tls-auto dir | --tls-pin-store file] [--tls-expect-eid eid] [--tls-expect-peer-eid peer=eid]...
  dtn-link tls pins list [--pin-store file]\n  dtn-link tls pins remove <host> [--pin-store file]\n  dtn-link verify <pubkey-hex>   (bundle bytes on stdin)
  dtn-link keyring wot add-root|list|introduce|record|untrust
  dtn-link tle passes <tle-file> <lat> <lon> [min-elevation-deg] [hours]
  dtn-link tle plan <tle-file> <lat> <lon> <peer-addr:port> [min-elevation-deg] [hours]
  dtn-link tle schedule <tle-file> <lat> <lon> <peer-addr:port> [min-elevation-deg] [hours]
  dtn-link decode         (bundle bytes on stdin, prints structure)
  dtn-link federation show <plan-file> [regions-file]
  dtn-link federation route <plan-file> <regions-file> <eid>
  dtn-link federation sweep <plan-file> <regions-file> [--insecure]
  dtn-link bt <device>[@baud] [--insecure]
  dtn-link wfd <host>[:port] [--insecure]
  dtn-link version"
            );
            std::process::exit(2);
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
        let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || s.len() % 2 != 0 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks(2) {
        let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
        let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn parse_cli_eid(s: &str) -> Eid {
    if let Some(rest) = s.strip_prefix("ipn:") {
        let (n, svc) = rest.split_once('.').unwrap_or_else(|| (rest, "0"));
        Eid::ipn(n.parse().unwrap_or(0), svc.parse().unwrap_or(0))
    } else {
        Eid::dtn(s.trim().trim_start_matches("dtn://").trim_end_matches('/'))
    }
}\n
/// Phase 43: usage text for the tls pins management command.
fn tls_pins_usage() -> ! {
    eprintln!(
        "usage:\n  dtn-link tls pins list [--pin-store file]\n  dtn-link tls pins remove <host> [--pin-store file]"
    );
    std::process::exit(2);
}

/// Default location of the Phase 42/43 TOFU pin store (matches the
/// documented daemon --tls-pin-store example).
fn default_pin_store() -> PathBuf {
    dtn_home().join("tls-pins.txt")
}

/// Phase 43: manage the persisted dial-side TOFU pin store that the
/// daemon fills with --tls-pin-store. Requires the "tls" feature.
#[cfg(feature = "tls")]
fn tls_pins_command(args: &[String]) {
    let action = args[2].as_str();
    let store_path = args
        .iter()
        .position(|a| a == "--pin-store")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .unwrap_or_else(default_pin_store);
    let mut store = match dtn_daemon::TofuPinStore::open(&store_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot open pin store {}: {e}", store_path.display());
            std::process::exit(1);
        }
    };
    match action {
        "list" => {
            let entries = store.entries();
            if entries.is_empty() {
                println!("No learned TLS pins in {}.", store_path.display());
            } else {
                println!("TLS TOFU pins ({}):", entries.len());
                for e in entries {
                    println!("  {}  {}", e.host, dtn_daemon::pin_store::pin_hex(&e.pin));
                }
            }
        }
        "remove" => {
            let Some(host) = args.get(3) else {
                eprintln!("usage: dtn-link tls pins remove <host> [--pin-store file]");
                std::process::exit(2);
            };
            match store.remove(host) {
                Ok(true) => println!("Removed pin for {host}."),
                Ok(false) => println!("No pin stored for {host}."),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => tls_pins_usage(),
    }
}

#[cfg(not(feature = "tls"))]
fn tls_pins_command(_args: &[String]) {
    eprintln!("error: tls pins requires the \"tls\" cargo feature");
    std::process::exit(2);
}
