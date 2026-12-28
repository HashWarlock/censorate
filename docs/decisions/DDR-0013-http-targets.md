# Require a visible HTTP target for incident matching

This refines [ADR 0011](ADR-0011-incident-correlation.md). A path alone cannot distinguish orders in the query or two tenants on the same destination. A successful HTTP exchange remains evidence only of that response.

For incident inputs, [[component:Decoder]] assigns an opaque ordinal to each distinct VLAN stack, case-folded Host, method and byte-exact request target, including the query. The supported subset needs one nonempty Host and complete headers within 8 KiB of the start line in the same contiguous range. Reject ambiguous headers. A later segment completing just the headers cannot change an earlier observation. Keep the existing FIFO request and response link even when cross-flow grouping is unavailable.

The target dictionary contains sensitive plaintext inside a single decoder. Clear it when a new key would exceed 2,048 entries. Never reuse an ordinal within a session. A reset can miss a match. Ordinary analyzer output omits the ordinal. The viewer worker and optional native history use private decoder input. [[component:Packet graph]] strips the field before serving packet queries. Both snapshot modes omit the tag and the extra fields.

Require the existing direction, timing, evidence and client / server checks. Describe a matching 2xx as `possible_retry`. Legacy redacted reports cannot be rechecked and their stronger label is downgraded on display. Never infer a transaction result or an access decision from an HTTP association.
