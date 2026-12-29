# Packet analysis · Failure history, HTTP retry matching and incidents

## Change

Start with `Decoder::http_target` in [censorate.hpp](../../censorate.hpp) for VLAN, Host, method and the exact request target including query. Pair `IncidentIndex` in [native/incidents.hpp](../../native/incidents.hpp) with [viewer/incidents.js](../../viewer/incidents.js). Retention lives in [native/failures.hpp](../../native/failures.hpp) and [viewer/failures.js](../../viewer/failures.js). See the [matching rules](../failures.md). Review [native/mcp.cpp](../../native/mcp.cpp) before changing private fields.

## Preserve

A 200 on `/health` cannot close a failed receipt request. Require a later complete matching exchange within the fixed 60-second window. Call it a possible retry. Keep tags private and preserve opt-in retention of at most 32 failures or 1 MiB. A retry cannot evict a failure.

## Verify

Run `make test` with [tests/test_incidents.py](../../tests/test_incidents.py) and [tests/test_failures.py](../../tests/test_failures.py). Check changed hosts, queries, concurrent requests and eviction. Run `make viewer` and `python3 viewer/test.py` for parity.

## Graph

[[philosophy:design]] [[component:Packet graph]] [[component:Viewer]] [[component:Decoder]] [[rule:evidence]] [[rule:mcp-contract]] [[data:Failure history]] [[data:Incident report]] [[adr:0010-automatic-failures]] [[adr:0011-incident-correlation]] [[ddr:0013-http-targets]] [[document:docs/areas/decoder.md]]
