# Packet analysis · Pinning, redaction and snapshot compatibility

## Change

Update the [snapshot schema](../snapshot-v1.json), [viewer/snapshot.js](../../viewer/snapshot.js) and `load_snapshot` in [native/snapshot.hpp](../../native/snapshot.hpp) together. Check [native/graph.hpp](../../native/graph.hpp) and [native/failures.hpp](../../native/failures.hpp) for citation lookup and retention. Follow the [disclosure guide](../snapshots.md) for imports from earlier FTLC builds.

## Preserve

Preserve the original capture ID, frame IDs, missing contributors and reported decoder revision. Never include raw bytes or private HTTP target ordinals. Sensitive decoded fields require explicit opt-in. A saved snapshot does not authenticate its source.

## Verify

Run `make test` with [tests/test_snapshot.py](../../tests/test_snapshot.py), then `make viewer` and `python3 viewer/test.py`. Reopen the same redacted case in TUI and MCP. Exercise older compiler metadata, invalid links and oversized input. The [operator trial](../operator-test.md) is a proposed human check.

## Graph

[[philosophy:design]] [[component:Viewer]] [[component:Packet graph]] [[rule:evidence]] [[data:Investigation snapshot]] [[adr:0006-investigation-snapshots]] [[ddr:0007-snapshot-disclosure]] [[adr:0038-ftlc-059]] [[adr:0016-ftlc-053]] [[document:docs/snapshot-v1.json]] [[document:docs/areas/incidents.md]]
