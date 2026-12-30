# Endpoint detection · Passive device discovery, registration and policy simulation

## Change

Use `Inventory` in [native/nac.hpp](../../native/nac.hpp) to group Ethernet senders by input and VLAN. Review source observations in [censorate.hpp](../../censorate.hpp). Keep `decide` shared across the agent and [native/nac_worker.cpp](../../native/nac_worker.cpp). [viewer/nac.js](../../viewer/nac.js) handles operator choices and `write_registry` in [native/registry.hpp](../../native/registry.hpp) persists Linux edits. See the [NAC walkthrough](../nac.md).

## Preserve

A MAC can be spoofed and an IP reused. Keep observed candidates, durable asset registrations and hypothetical roles separate. Store no packet history in the registry. Require a fixed operator path and version check on writes. Simulation cannot grant access.

## Verify

Run `make test` with [tests/test_nac.py](../../tests/test_nac.py). Rebuild `make wasm viewer` for shared logic, then run `make nac-test` including [tests/nac_browser.py](../../tests/nac_browser.py). Check the guest reusing a printer address, VLAN separation and stale edits.

## Graph

[[philosophy:design]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[rule:trusted-identity]] [[component:Access simulator]] [[component:Decoder]] [[rule:evidence]] [[rule:mcp-contract]] [[data:Device registry]] [[data:Simulation decision]] [[adr:0014-passive-nac]] [[document:docs/areas/identity.md]] [[document:docs/areas/packet-graph.md]]
