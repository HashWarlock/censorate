# Link a socket and a security verdict to a specific SYN

The packet decoder can establish an attempted connection. The [[component:Session review]] can independently verify an attachment. Neither observes which process created a socket. Joining on address alone can associate an alert with a later occupant or one of several active processes.

Use one versioned, provider-neutral [input contract](../endpoint.md) with separate socket events and process detections. Accept identifiers and short labels instead of full command lines. Keep the comparison in a pure C++ function shared by the native [[component:Packet graph]] and WASI worker. The operator chooses a capture, registry and source. Replay is immutable. Live queries reread a single local batch. All claims compete before paging. Expose the measured difference and exact frame for a unique match. Never infer a security verdict from a port number.

Require a registered candidate, one segment and sender, both endpoints, bounded time and one consistent process instance. Suspend review for conflicting claims or observed loss. Conservative windows sacrifice recall with clock skew, NAT, retransmission and delayed exports. A filtered or rotated capture limits the scope of any positive result. Missing counters must remain visible. Only a unique externally reported malicious match can suggest quarantine review.

Treat [[data:Endpoint telemetry]] as untrusted evidence. A matching row cannot promote an identity, supply a controller command or change policy. Keep [signed session comparison](ADR-0026-session-watch.md) separate from the [supervised lab](ADR-0027-supervised-approval.md). The lab checks a real virtual socket, decoded packet and independent switch counter. The exercise supplies the process labels and verdict. The lab supervisor can withhold a proposal. Every actual release still requires a valid signed decision on the current attachment and independent verification. Restoration requires a fresh receipt and another decision.

Revisit after a second producer has demonstrated process lifetime uniqueness, export authentication, a clock error budget and completeness through an address change. An event mapping alone cannot provide those guarantees.

[[rule:evidence]] [[rule:trusted-identity]] [[rule:reversible-control]] [[rule:mcp-contract]] [[adr:0026-session-watch]] [[adr:0027-supervised-approval]] [[document:docs/areas/identity.md]] [[document:docs/areas/packet-graph.md]] [[document:docs/endpoint.md]]
