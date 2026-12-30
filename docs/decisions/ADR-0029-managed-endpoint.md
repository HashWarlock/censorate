# Verify a scoped source before considering an endpoint report for control

[ADR 0028](ADR-0028-endpoint-correlation.md) identifies a packet associated with a reported process. A fabricated verdict or an old report can also match a genuine capture. A signed source alone cannot establish a login or authorize a network change.

Accept a detached enrollment and one [signed observation](../managed-endpoint.md) per operation. Pin a separate Ed25519 key to a source, site, asset and observed network scope. Verify the original bytes, require one process instance, check the registry and validate times. Use the same C++ checks in both reviewers after signature verification. Preserve historical replay and distinguish it from a fresh live sample. An unsigned batch remains available as an investigative lead.

Keep the first producer outside the reviewer. The Linux exporter uses ClamAV on a running executable and checks the selected socket twice. Other providers can implement the same evidence contract. Sampling a socket limits coverage, especially for short-lived connections. Absence of a detection cannot establish health.

For the isolated lab only, bind each report to a fresh proposal. A malicious match permits review. A successful service receipt still requires an independent rescan against the expected policy and the approved replacement digest before restoration. Retain the signed operator decision, session and switch checks, service trials and journal from [ADR 0027](ADR-0027-supervised-approval.md). Neither the provider nor either reviewer can issue a change.

Revisit before site control. The lab provisions all keys and automates decisions. A compromised signer could still lie. Production needs protected enrollment, revocation, durable freshness state, measured coverage, independent session verification and an accountable operator.

[[adr:0028-endpoint-correlation]] [[adr:0027-supervised-approval]] [[rule:evidence]] [[rule:trusted-identity]] [[rule:reversible-control]] [[rule:mcp-contract]] [[document:docs/managed-endpoint.md]] [[document:docs/areas/identity.md]] [[document:docs/areas/lab.md]] [[data:Endpoint telemetry]]
