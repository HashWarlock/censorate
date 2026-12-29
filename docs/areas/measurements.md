# Packet analysis · Throughput, latency and virtual NIC measurements

## Change

Separate warm file decoding in [lab/benchmark.py](../../lab/benchmark.py) and the fixture pipeline in [tests/profile.py](../../tests/profile.py) from actual virtual Ethernet. The lab uses [tests/net_peer.cpp](../../tests/net_peer.cpp) and [tests/ui_poll.cpp](../../tests/ui_poll.cpp) for traffic and viewer delivery. Examine [tests/soak.py](../../tests/soak.py) for sustained load, [tests/latency.py](../../tests/latency.py) for TUI and MCP timing, [tests/retention.py](../../tests/retention.py) for delayed review and [tests/incidents.py](../../tests/incidents.py) for live receipt retries.

## Preserve

Compare successful sends, independent receives, capture counters, delivered records and decoded events. Report unknown driver loss, duration, traffic mix and topology. Separate queue losses from rotation. No private interface is needed for the virtual lab.

## Verify

Follow [Linux beta validation](../build.md#linux-beta-validation). Run `make native-benchmark` for the fixture. Use the isolated Docker lab for `make native-soak`, `make native-latency`, `make native-retention` or `make native-incidents` as appropriate. Compare with [recorded results](../verification.md).

## Graph

[[philosophy:design]] [[component:Capture helper]] [[component:Viewer]] [[component:Packet graph]] [[data:Capture profile]] [[rule:evidence]] [[ddr:0005-live-device-validation]] [[adr:0009-linux-beta]] [[document:docs/areas/capture.md]] [[document:docs/verification.md]]
