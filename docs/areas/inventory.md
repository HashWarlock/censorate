# Endpoint detection · Passive device discovery, registration, inventory reconciliation, device posture and policy simulation

## Change

Use `Inventory` in [native/nac.hpp](../../native/nac.hpp) to group Ethernet senders by input and VLAN. Review source observations in [censorate.hpp](../../censorate.hpp). Keep `decide` shared across the agent and [native/nac_worker.cpp](../../native/nac_worker.cpp). [viewer/nac.js](../../viewer/nac.js) handles operator choices and `write_registry` in [native/registry.hpp](../../native/registry.hpp) persists Linux edits. See the [NAC walkthrough](../nac.md).

Use the [inventory and posture guide](../inventory-adapter.md) and [schema](../inventory-v1.json) for new source mappings. Check the [reference publisher](../../adapters/inventory/main.cpp), [atomic publication](../../native/publication.hpp) and `inventory::Review` in [native/inventory.hpp](../../native/inventory.hpp). [The local route](../../native/ui.cpp) and [the packet MCP](packet-graph.md) share the comparison. Check [startup options](../../native/host.hpp) and [command selection](../../native/main.cpp).

## Preserve

A MAC can be spoofed and an IP reused. Keep observed candidates, durable asset registrations and hypothetical roles separate. Store no packet history in the registry. Require a fixed operator path and version check on writes. Simulation cannot grant access. Never merge an owner, session proof, compliance decision or role into the registration from a vendor report. Withhold posture on conflicting IDs, MACs, lifecycle states or missing evidence.

## Verify

Run `make test` with [tests/test_nac.py](../../tests/test_nac.py). Rebuild `make wasm viewer` for shared logic, then run `make nac-test` including [tests/nac_browser.py](../../tests/nac_browser.py). Check the guest reusing a printer address, VLAN separation and stale edits.

Run `make inventory-test` with [tests/inventory.mjs](../../tests/inventory.mjs) to compare signed sources, scope, expiry, replay, TUI and MCP. Use `make inventory-demo` or `make inventory-lab RUN=DIRECTORY` with [the isolated replay](../../lab/inventory.mjs).

## Graph

[[philosophy:design]] [[adr:0036-inventory-posture]] [[document:docs/inventory-adapter.md]] [[data:Inventory and posture]] [[document:docs/inventory-v1.json]] [[rule:adapter-conformance]] [[rule:vendor-isolation]] [[rule:versioned-contracts]] [[adr:0015-signed-sessions]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[rule:trusted-identity]] [[component:Access simulator]] [[component:Decoder]] [[rule:evidence]] [[rule:mcp-contract]] [[data:Device registry]] [[data:Simulation decision]] [[adr:0014-passive-nac]] [[document:docs/areas/identity.md]] [[document:docs/areas/packet-graph.md]]
