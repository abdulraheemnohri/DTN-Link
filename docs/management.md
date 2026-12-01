# Network-wide management plane (Phase 33)

DTN-Link nodes live behind intermittent links, so the management plane
uses the same store-carry-forward model as everything else: each node
publishes a compact snapshot of itself as an ordinary bundle, and a
designated collector node ingests those snapshots into a local
inventory.

## DTNM1 snapshot format

    [5-byte magic "DTNM1"]
    [u16 BE eid length][eid UTF-8 bytes]
    [u64 BE reported-at (unix seconds)]
    [u16 BE metric count]                (max 64)
    per metric:
      [u16 BE key length][key UTF-8 bytes]  (key max 64 bytes)
      [u64 BE value]

Decode is strict: exact lengths, no trailing bytes, bounded EID and
keys, duplicate metric keys rejected.

## What a snapshot contains

"NodeSnapshot::scan_node" builds the snapshot from the real node
state (crates/dtn-management), never from hand-written numbers:

- store health (dtn-diagnostics HealthReport): bundles_total,
  bundles_delivered, pending_inbox, expired_now, expiring_soon,
  corrupt_rows, store_bytes
- contact aggregates (dtn-diagnostics ContactLog, when a log exists):
  contacts_total, contacts_successful, bundles_sent, bundles_received

## CLI

    dtn-link manage publish <collector-eid> [lifetime-seconds]
        Scan the local node and send the DTNM1 snapshot as a bundle
        to the collector. The snapshot then travels with whatever
        routing/transport the network provides (TCPCL peers, gateways,
        federation sweeps, satellite passes).

    dtn-link manage collect
        On the collector: drain the node's pending inbox, decode every
        DTNM1 payload and ingest it into mgmt.db under
        $DTN_LINK_HOME. Malformed payloads are reported and skipped,
        never guessed. Ingest is monotonic: an older snapshot never
        replaces a newer one for the same node.

    dtn-link manage show [max-age-seconds]
        Render the inventory: per-node freshness (a node older than
        max-age is flagged [STALE]), its metrics, and network-wide
        totals (every metric summed across all nodes).

## Honest scope

- Collection happens when "manage collect" runs (cron/systemd timer or
  by hand); there is no long-running management service yet.
- Snapshots are unauthenticated payloads at the collector: any node
  can publish a snapshot claiming any EID. Sign the snapshot payload
  with BPSec BIB (dtn-bpsec) when deployment requires attribution.
- No remote commands travel in the other direction yet; the plane is
  observability-only by design.
