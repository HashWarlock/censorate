# Reconcile signed switch state independently of accounting

A RADIUS decision describes what a site requested or acknowledged. Lost replies and failed restoration can leave the effective role different. [ADR 0015](ADR-0015-signed-sessions.md) establishes the identity evidence. [ADR 0019](ADR-0019-controller-compatibility.md) checks the role mapping and recovery prerequisites. Neither alone tells an operator which role the switch now reports.

Use a second Ed25519 issuer and a complete, bounded local [readback export](../pilot.md). The host checks scope, freshness, independent sequences, reviewed profile and target digest. The shared comparison joins a verified identity to one switch row by session, attachment, MAC, segment and start time. It checks the effective role against accounting before comparing the approved policy. Withhold a proposal when its evidence is missing or ambiguous. Count unmatched switch sessions without exporting their identifiers to MCP. The TUI and agent distinguish a policy difference from a disagreement between sources.

The site must operate trustworthy readers, protect files and pins, and validate the switch build and independent service outcomes. Signatures alone cannot establish independent provenance. Two files mean refreshes can race. An older switch export must yield to a newer accounting update. A restart clears both sequence histories. Use the separate lab worker for control. No switch credentials, remote queries, write tools or automatic remediation belong in the reviewer.

[[component:Session review]] [[component:Controller planner]] [[data:Controller readback]] [[rule:trusted-identity]] [[rule:reversible-control]] [[rule:mcp-contract]] [[adr:0015-signed-sessions]] [[adr:0019-controller-compatibility]] [[document:docs/pilot.md]]
