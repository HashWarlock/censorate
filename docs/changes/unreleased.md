# Censorate Unreleased · 0.15.3 inventory and device posture

The [inventory and management adapters](../inventory-adapter.md) compare two signed source reports with manual site registration. **Devices → Posture** and `inventory_review` show issuer labels, issue times, expiry and conflicts. Only an agreed active binding can expose management and compliance. The comparison leaves login verification, endpoint detections and access decisions unchanged.

Run `make inventory-demo` to change the printer's status. Run `make inventory-test` for publisher, live fixture, MCP and viewer checks. The [cloud replay](../verification.md#0153-inventory-and-device-posture) used 12 guest captures from four switch scenarios. Management and inventory were synthetic. The packaged host remains 0.14.3.

**Where to change it** · [inventory](../areas/inventory.md) · [integrations](../areas/integrations.md) · [packet MCP](../areas/packet-graph.md) · [lab](../areas/lab.md)

**Why** · [ADR 0036](../decisions/ADR-0036-inventory-posture.md) · [ADR 0033](../decisions/ADR-0033-vendor-neutrality.md)

[[document:docs/areas/inventory.md]] [[document:docs/areas/integrations.md]] [[document:docs/areas/packet-graph.md]] [[document:docs/areas/lab.md]] [[document:docs/inventory-adapter.md]] [[document:docs/inventory-v1.json]] [[adr:0036-inventory-posture]] [[adr:0033-vendor-neutrality]] [[adr:0014-passive-nac]] [[adr:0015-signed-sessions]] [[component:Adapter catalog]] [[component:Access simulator]] [[data:Device registry]] [[data:Inventory and posture]] [[trait:vendor-neutrality]] [[rule:trusted-identity]] [[rule:adapter-conformance]] [[rule:mcp-contract]]
