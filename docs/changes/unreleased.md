# Censorate Unreleased · 0.15.0 vendor integrations and endpoint correlation

The [adapter catalog](../integrations.md) checks versioned contracts and capabilities for endpoint evidence, identity, switch readback and controller planning. The managed lab selects providers through a shared driver registry. The [vendor-neutrality decision](../decisions/ADR-0033-vendor-neutrality.md) adds seven Hashstack rules and conformance tests. Use `make adapter-test` for offline validation.

The [Wazuh adapter](../wazuh.md) verifies an enrolled agent's socket observation and an independent manager export. It issues an existing signed report only for two explicit image rules. [ADR 0032](../decisions/ADR-0032-wazuh.md) keeps the join outside the packet engine and control path. Run `make managed-wazuh-compare` to check quarantine, failed repair, rollback and replay against both local scanners.

Use the [evidence provider adapter blueprint](../evidence-provider.md) to add a scanner or map independent endpoint events to one signed v1 report. `make provider-contract-test` runs a synthetic adapter through packet MCP without scanner dependencies. The [design rule](../decisions/ADR-0031-evidence-provider.md) keeps vendor code outside the reviewer and stops incomplete evidence from reaching the signing step.

Compare ClamAV and YARA on the same running application and service policy. [Six cloud lab sessions](../verification.md#managed-linux-endpoint) verified 16 signed reports and 60 service checks. `make managed-compare` checks the three cases for both providers, rejects exchanged source pins and compares the resulting service access. The [scanner design](../decisions/ADR-0030-scanner-parity.md) keeps the v1 report, packet matcher and access policy unchanged.

Authenticate [signed endpoint reports](../managed-endpoint.md) with an independently scoped key. The first provider scans a running Linux executable using ClamAV. In the [managed lab](../areas/lab.md), a verified repair allows a separate rollback approval. An unchanged image remains quarantined and replaying a genuine report against a different request produces no change. See [ADR 0029](../decisions/ADR-0029-managed-endpoint.md).

Compare [endpoint security telemetry](../endpoint.md) with outbound TCP SYN evidence in the TUI and MCP. The [shared matcher](../decisions/ADR-0028-endpoint-correlation.md) reports conflicts and links unique results to packets. The private lab adds a competing socket claim and checks that the operator withholds quarantine.

Review proposals and Git changes against active Hashstack rules. Flag potential conflicts and missing evidence, trace affected code and recommend tests. Add a searchable milestone history, code maps and a local question and diff helper. The shorter README starts with the offline packet demo. The coding agent follows design decisions and checks through Hashstack without access to live traffic.

**Where to change it** · [integrations](../areas/integrations.md) · [evidence providers](../areas/providers.md) · [identity](../areas/identity.md) · [packet graph](../areas/packet-graph.md) · [recovery](../areas/recovery.md) · [catalog](../areas/catalog.md)

See the [controller pilot](../pilot.md) for the read-only session comparison introduced in 0.14.1 and [reference exporters](../exporters.md) for continuous session monitoring in 0.14.2. The [supervised lab](../approvals.md) adds separate approvals for quarantine, rollback and retry in 0.14.3.

**Why** · [ADR 0023](../decisions/ADR-0023-code-memory.md)

[Design review guide](../design-review.md) · [ADR 0024](../decisions/ADR-0024-design-review.md)

[[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[document:docs/integrations.md]] [[component:Adapter catalog]] [[rule:adapter-conformance]] [[adr:0032-wazuh]] [[document:docs/wazuh.md]] [[trait:evidence-provider]] [[rule:evidence-provider]] [[adr:0031-evidence-provider]] [[document:docs/evidence-provider.md]] [[document:docs/areas/providers.md]] [[adr:0030-scanner-parity]] [[adr:0029-managed-endpoint]] [[document:docs/managed-endpoint.md]] [[document:docs/areas/lab.md]] [[adr:0028-endpoint-correlation]] [[document:docs/endpoint.md]] [[document:docs/areas/identity.md]] [[document:docs/areas/packet-graph.md]] [[document:docs/areas/recovery.md]] [[adr:0027-supervised-approval]] [[document:docs/approvals.md]] [[adr:0026-session-watch]] [[document:docs/exporters.md]] [[trait:design-review]] [[rule:design-review]] [[adr:0024-design-review]] [[document:docs/areas/catalog.md]] [[adr:0023-code-memory]] [[rule:traceability]]
