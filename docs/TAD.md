# Censorate technical architecture

## Build boundary

At the revision in `plugin/ftlc.rev`, [[technology:FTLC]] registers [[component:Decoder]] with `FTLC_PLUGIN`. The provider validates `wire.censorate` and emits unsigned big-endian readers. Each reader checks the input length before its first field access. The CSV loader type-checks operation labels and confidence in `intents.csv`. Only these reviewed build inputs go to the compiler.

[FTLC 0.5.9](decisions/ADR-0038-ftlc-059.md) runs the layout checker after expansion. The [build decision](decisions/ADR-0012-ftlc-050.md) limits the inline state of each flow and TCP cursor and requires padding-free generated integer records. The compiled decoder remains independent of device access. Linux executables for the decoder use static PIE.

## Decoder contract

Include `censorate.hpp`. Create one `censorate::Decoder` per ordered capture. Call `frame(bytes, timestamp_us, wire_length, link_type)` once per frame. Bytes are a string view valid for the call. The default link is Ethernet (1). Use a single thread per instance. The returned packet owns its fields. Call `to_json()` for the same record the CLI writes to stdout.

A packet has a one-based id, timestamp in microseconds, captured size, endpoints, flow id, optional related frame (zero when absent), ordered layers, operation, evidence, context, title, meaning and confidence. Sum layer lengths to find offsets. Every captured byte belongs to one layer, including padding and unparsed data. The CLI rejects invalid containers. A truncated packet yields an INCOMPLETE event. Unsupported protocols yield OTHER. The decoder bounds its flow and address caches at 2,048 entries each.

## TCP reassembly

Each direction starts at the sequence after SYN or at the first observed data when the handshake is missing. The decoder holds one unfinished range per direction. A presence map distinguishes missing bytes from zeroes. It waits for a contiguous range before parsing a line, DNS message or TLS record. Sequence arithmetic wraps at 32 bits. The decoder never rewrites earlier events. The frame completing an operation gets its label and links to earlier contributors. The primary `related` reference can be a matching request. Optional `additionalFrames` carries the other contributors. Layer sizes always describe the selected packet.

| Observation | Response |
| --- | --- |
| Incomplete supported header or message | `TCP_PART` or `TLS_PART`. Keep the unfinished bytes. |
| Missing sequence bytes | `TCP_GAP`. Wait for reordered data. |
| No new sequence bytes | `TCP_REPEAT`. Leave the pending range as is. |
| Overlap differs from pending bytes | `TCP_CONFLICT`. Discard the ambiguous range. |
| Range or storage budget exceeded | `TCP_LIMIT`. Skip the unfinished range. |

Budgets are 24 KiB and 32 contributing segments per pending range, with 128 pending directions per decoder. Unfinished data expires after 30 seconds of capture time without new bytes, checked as packets arrive. FIN discards pending bytes for that direction. Reset, flow replacement or cache eviction clears both directions. Once bytes have been consumed the decoder no longer compares their contents. It never infers the reason a range is missing or repeated.

The same window can join a plaintext TLS ClientHello or ServerHello spread over up to 32 handshake records. Each record must be contiguous, have the expected type and stay within the byte budget. Only a completed hello exposes the optional server name. HTTP/1 response matching uses an ordered queue of up to eight separately observed request lines per connection. Interim 1xx responses preserve the pending request. A protocol switch, conflicting overlap or overflow disables further HTTP links for that flow.

## Visible QUIC metadata

The FTLC reader handles the fixed long-header prefix. The decoder checks the header and fixed bits, the version-specific packet type mapping, both connection ID lengths and the appropriate token and packet lengths. Variable-length fields must fit the captured datagram. Only the first long-header packet is labeled. Remaining bytes have a separate layer. Neither raw identifiers nor tokens appear in event metadata. Unsupported versions, short headers and invalid structures stay unclassified. See [RFC 9000 section 17](https://www.rfc-editor.org/rfc/rfc9000#section-17) and [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369).

## Runtime boundary

GCC on Linux or Zig for cross-builds compiles the C++23 host and [[component:Capture helper]]. The pinned FTLC compiler takes source inputs and cannot link the system libpcap binary. Keeping the capture executable separate lets the host and FTLC decoder run without capture capabilities. The host resolves sibling executables from its own path and spawns them with explicit arguments.

Live input comes from one locally enumerated interface. Unix uses `getifaddrs` and Windows uses IP Helper adapter GUIDs plus the Npcap loopback name. The helper checks the name again, requests non-promiscuous mode, activates libpcap or Npcap, clears Linux capabilities, configures a fixed filter and writes classic PCAP to a pipe. It loads system capture libraries from trusted locations. Unix launches siblings with `posix_spawn`. Windows uses `CreateProcessW`, an explicit handle list and a job object to stop children on shutdown.

Linux requests an 8 MiB libpcap buffer and a 25 ms read timeout. The helper drains full 128-record batches without waiting for a fresh readiness event. macOS and Windows retain immediate delivery. The Linux profile uses read-only sysfs snapshots to measure changes in packet, drop and error counts over the whole interface. A changed interface index or driver invalidates the comparison. Virtual adapters and loopback are labeled when identifiable. Every other adapter remains unverified.

A separate diagnostic pipe carries helper delivery counts and sampled driver counters, including during idle periods. The host drains it independently of packet data. The CLI `profile` command pipes PCAP into the native analyzer and counts JSON events and captured bytes without keeping a graph. The MCP live summary and UI carry session counters independently of retention.

The Linux beta ships the same allowlisted runtime in the ZIP and the Debian package. `doctor` checks a selection of runtime files and the helper privilege boundary without starting capture. The [installation decision](decisions/ADR-0009-linux-beta.md) describes the opt-in grant. The host version and decoder version can advance independently. The 0.10 beta emits decoder 0.10.0 snapshots and reads previous v1 files.

The host excludes its own loopback port from UI sessions. Its queue retains whole records up to 4 MiB or 8,192 entries. A poll returns at most 1,024 records and ends a batch once it reaches 512 KiB. Host, origin, launch key and session ID protect the local stream. No capture starts on page load.

The viewer uses a worker and one WASM instance per stream. The native CLI reads classic PCAP and flushes one JSON line per record. The [[component:Packet graph]] builds a consistent view of a bounded event window on each query. The [MCP tools](mcp-tools.json) accept bounded queries and hypothetical session inputs. Source selection and process lifetime belong to the local operator. MCP requests are limited to 64 KiB and 64 nesting levels. Each query snapshots the retained events under a lock and constructs the graph after releasing it.

## Passive discovery and simulation

[[component:Decoder]] emits an optional `observation` with Ethernet source MAC, VLAN stack, ARP or IP source address and a flag for disagreement between the ARP and link senders. The viewer assigns a distinct input ordinal per PCAPNG interface, including across sections. The initial ordinal defaults to one. The viewer removes observations for normalized non-Ethernet records. Snapshots have no observation field.

The [NAC decision](decisions/ADR-0014-passive-nac.md) separates discovery from the operator's site-scoped inventory. [[component:Access simulator]] consumes the current event window in the C++ host after releasing the graph lock. The viewer projects only frame number, timestamp, sender observation, operation, related frame and timing availability into a short-lived WASI worker. This module has a 128 MiB linear-memory ceiling. It shares `native/nac.hpp` with native MCP. See [limits and decision semantics](nac.md#limits-and-interpretation).

The Linux UI can read and replace one explicit private file. The authenticated registry POST accepts a maximum 256 KiB, with an empty body for reads. Other routes still require empty requests. The offline viewer performs no requests and uses explicit import and export. Only one simulation appears in a given result. An agent has no write route and can read a reported decision in isolation without any decoder or capture process.

## Endpoint reports

The [endpoint matcher](decisions/ADR-0028-endpoint-correlation.md) joins one process instance and socket to a retained outbound SYN. For [signed reports](decisions/ADR-0029-managed-endpoint.md), the Linux host verifies the exact bytes with OpenSSL and the TUI uses WebCrypto. Both run `native/endpoint_source.hpp` to check scope and time. A verified source cannot confer a login. The [Linux collector](../providers/collector.hpp) hashes the same executable bytes passed to either ClamAV or YARA. The [provider design](decisions/ADR-0030-scanner-parity.md) links one scanner into each exporter and private guest agent. No scanner library enters the reviewer.

The [inventory and posture comparison](inventory-adapter.md) joins two independently signed site snapshots to the manual registry by asset ID and MAC. The native Linux TUI route and packet MCP share the same verifier. Current claims never confer identity or change a policy. See [[adr:0036-inventory-posture]] and [[data:Inventory and posture]].

For third-party integrations, [[component:Adapter catalog]] validates a declaration against a fixed driver, contract, family and capability set. The [integration guide](integrations.md) describes the offline checker and the managed lab registry. The checker uses the native profile planner. The product never loads catalog code or grants authority from a declaration. The lab resolves only pre-registered implementations, and the application retains its independent evidence and approval checks. [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]]

The [adapter blueprint](evidence-provider.md) and [ADR 0031](decisions/ADR-0031-evidence-provider.md) define the producer boundary. The Linux collector and an independent adapter can both supply `provider::Observation` to [[component:Evidence publisher]]. It validates scope, timing, sequence and detection provenance, then signs the existing report. The adapter must establish upstream authenticity and process ownership. See [[rule:evidence-provider]].

The [Wazuh integration](wazuh.md) verifies a separately signed socket observation and a manager export in the producer. Only a matching enrolled agent, policy, image, launch and request can yield a verdict. The [decision](decisions/ADR-0032-wazuh.md) limits this to the isolated lab profile. [[adr:0032-wazuh]] [[document:docs/wazuh.md]]

In the [managed lab](managed-endpoint.md) the supervisor binds this fourth source to the current proposal before issuing the operator signature. The agent and its test application run inside a disposable Linux VM with separate network and management channels. The lab records the report digest with each proposal result. A second observation and known replacement digest are required for a repair, in addition to the adapter's independent checks.

## Session review

The [signed session decision](decisions/ADR-0015-signed-sessions.md) keeps the issuer pin and private files in the Linux host. The protected `/sessions` endpoint requires an active capture. The host verifies the [snapshot contract](identity.md) using OpenSSL before returning session facts. [[component:Session review]] uses `native/review.hpp` for both the local WASI view and native MCP. It compares current packets, enrolled device fingerprints and one scoped session. Conflicting claims suspend comparison. Labs use a separate, labelled synthetic source. File replays, simulation proofs and imported decisions cannot establish a live identity.

The [readback decision](decisions/ADR-0025-controller-readback.md) adds a separately pinned, operator-selected [switch export](pilot.md). Each `SignedFeed` tracks its own high-water mark. `Readback` rechecks both file digests and normalises switch role values. `reconcile` in the shared comparison matches signed rows to the verified identities before MCP pagination. Unmatched switch identities stay out of MCP. The viewer expires a comparison when either signed publication ages out.

The [watch decision](decisions/ADR-0026-session-watch.md) keeps the signing process in `native/export.cpp` separate from the reviewer. It correlates matching AAA collections or checks independent switch inventory. The host can sample both signed files while capture runs. `SessionWatch` preserves bounded source transitions and blocks revoked or moved bindings. The existing WASI and MCP comparison evaluates fresh packets on each review. The viewer refreshes only the Sessions pane.

The access simulator groups recent DNS name errors by the initiating sender, using the decoder’s response links and times. Packet citations let the operator check the evidence. The quarantine preview describes a fixed plan. There is no controller connection or enforcement path.

## Admission exercise

The [admission decision](decisions/ADR-0017-admission-lab.md) isolates [[component:Admission lab]] from registry edits, live data and the signed issuer. `native/admission.hpp` consumes seven validated training observations from [[component:Decoder]]. The initial comparison uses the printer and guest observations before the simulated change. The operator exercises a fixed controller in the WASI worker. That worker replays a bounded action sequence from an empty controller on each step. Packet links after readback point to the separate ARP fixture. The synthetic clock advances on operator actions.

The command `mcp --admission FILE` loads only the packaged training PCAP and the selected report. It offers one read-only tool after rebuilding the report and matching every field. The [lab guide](admission.md) describes the unsigned audit. Live signed role deltas are computed in the Linux verifier using successive eligible exports, gated by current packet and identity checks and shown separately. No deployment authority crosses either path.

## Controller compatibility and the development lab

[[component:Controller planner]] shares `controller/profile.hpp` between the native operator CLI and a disposable WASI worker. Both accept a declarative profile and a [separate target inventory](controller-v1.json). The [compatibility decision](decisions/ADR-0019-controller-compatibility.md) requires an exact reviewed digest and identity, declared capabilities, installed role values and a distinct restoration path. A C++ host can serve that fixed result to an agent. No tool selects files or initiates exchanges. The [profile decision](decisions/ADR-0018-controller-profiles.md) limits the initial adapter to a single RADIUS string role and a fixed session selector set.

The [controller lab](controllers.md) runs its own FreeRADIUS, emulated NAS and Open vSwitch processes. Its test harness takes an approved lab scenario from the native exercise, writes an intent record, checks readback and links each rule counter to an actual test frame. A separate fixture defines the installed roles. The lab has no site connection. No agent input, captured packet, saved report or viewer action can start it.

## Application segmentation

The [service lab](segmentation.md) runs four isolated lwIP stacks in a C++23 fixture process. [[component:Service fixtures]] implement a fixed HTTP/1.1 queue, a read-only invoice and a session-specific repair receipt. The supervisor relays virtual Ethernet frames to private switch ports and drives the RADIUS simulation. During a role change the fixture owns those ports exclusively and measures egress for a continuous series of five-path rounds. A request on a previously established stream checks the revoked path. The [service verification decision](decisions/ADR-0021-application-evidence.md) covers restore eligibility.

The offline CLI and agent share `native/segmentation.hpp`. One bounded PCAP snapshot supplies the digest, exact packet bytes and FTLC input. The reviewer reconciles every probe with the journal, linked frames and ingress counts. MCP loads the verified metadata into its existing graph and drops the raw hex. See the [evidence decision](decisions/ADR-0022-segmentation-review.md) for the interruption and trust boundaries.

All three private controller replays use `censorate viewer`. The harness embeds the trusted run in a separate lab panel. Operator imports still remain in the browser. The developer tool pins in `mise.toml` and isolated test packages have no role in the installed product.

## Durable quarantine recovery

The Linux [[component:Recovery worker]] owns one private directory per synthetic approval. It commits a bounded [[data:Recovery journal]] before authorizing an exchange through its parent pipe. Only a newly persisted intent can return a dispatch instruction. A resumed worker can only report the saved state and request independent verification of an outstanding operation. Each new intent carries a unique ID, a named lab actor, fresh binding, role readback and five path checks.

The worker and offline reviewers share `controller/recovery.hpp`. The CLI, stdio reviewer and WASI importer validate the event sequence and recompute the state. The separate Python test supervisor supplies loopback RADIUS, switch readback and service probes, kills and replaces the C++ process and links the recovered evidence to FTLC frames. See the [storage decision](decisions/ADR-0020-recovery-journal.md) and [operator guide](recovery.md). No journal import starts the supervisor or connects to an enforcement interface.

## Supervised lab changes

The Linux [[component:Lab adapter]] uses the fixed [lab profile](../lab/recovery-switch.v1.json), a separately pinned inventory, an enrolled test asset and three distinct Ed25519 public keys. In [the operator exercise](approvals.md), the supervisor holds ephemeral private keys and sends local requests over pipes. The adapter compares the RADIUS v2 identity and controller readback v1 with the original attachment, roles, policy and enrolment. A proposal is specific to one transaction and action. A fresh signature and five application tests precede each durable intent. A second read precedes release. The private NAS checks the selectors, previous role, deadline and duplicate identifier before handing the change to the loopback driver.

The adapter reuses the recovery worker’s locking and atomic storage and the service lab’s FTLC and HTTP checks. Its separate [[data:Supervised journal]] includes signed observations, approvals and capture prefixes. Replay reconstructs the evidence and starts without dispatch rights. A missing readback leaves a pending operation unresolved. A replacement login, changed policy or contradictory evidence stops the exercise. The [approval decision](decisions/ADR-0027-supervised-approval.md) describes where the lab’s trust ends. No installed command, TUI or MCP tool can reach the adapter.

The [managed exercise](remediation-adapter.md) pins two additional keys and uses a v2 journal. The [native verifier](../native/remediation.hpp) compares [[data:Remediation evidence]] under a fresh challenge. A rollback signature binds both input digests. The adapter verifies the replacement and packet again before release and replays the accepted bytes on restart. A service receipt alone cannot satisfy this check. See [ADR 0037](decisions/ADR-0037-independent-remediation.md).

## Flow interpretation

[[component:Decoder]] supplies operation codes and explicit earlier references. A status line with a 404 keeps its specific operation. Other 4xx and 5xx replies have separate classes that survive redaction. The underlying decoder supplies the same labels to native and WebAssembly consumers.

The [flow rules](flow-rules.json) describe matched pairs, outcome precedence and reviewed language. Both the viewer and C++ host test direction, related frame, operation, flow and positive layer lengths before attributing a result. They follow contributors iteratively and stop at SYN, keeping any possible DNS association separate. Each diagnosis returns the anchor, evidence citations, missing IDs and an uncertainty statement. Snapshot IDs retain their capture prefix. No packet strings appear in the rule table.

A query takes a consistent copy of retained event references under the window lock. It releases the lock, indexes available frame IDs and scans the selected flow in capture order. It formats only the requested timeline page. The viewer caches flow summaries by the current list of events. A weak key allows eviction when a source rotates or changes. A frame without a flow is a singleton. [Timeline semantics](timelines.md) cover relative time, redaction, pagination and controls.

## Automatic failure retention

The [retention decision](decisions/ADR-0010-automatic-failures.md) limits [[data:Failure history]] to one in-memory list per tab or MCP process. The viewer checks each response against the current rolling input, independently of the displayed rows. Its optional file scan uses the whole decoded capture. The native host observes each event under the existing window lock after evicting expired records. Both implementations share the timeline's linkage checks and the [rule table](flow-rules.json). Each retains a compact redacted v1 JSON string plus a small index. The byte budget includes the terminating newline and excludes object and index overhead.

A focused case carries a random 128-bit capture ID and its original response number. A new capture has a new ID. The native process copies only the requested serialized case while holding the lock. The snapshot loader validates it in an independent window before constructing the timeline. No imported file feeds the retention path. Ordinary queries still expire with their window.

## Correlation across flows

The [incident decision](decisions/ADR-0011-incident-correlation.md) groups complete exchanges for one decoder session. Both the viewer and native index derive temporary equality tags from the observed request before projection. They preserve relative intervals and one possible retry in the same serialized budget. The first failed response sets a fixed deadline. A clock discontinuity ends matching for prior groups. The memory index is bounded by the number of retained failures. The window clock is local and never exported.

For [HTTP correlation](decisions/DDR-0013-http-targets.md) only the private decoder stream carries an ordinal for the complete request target. Regular analyzer output and the graph exclude it.

Each incident links to its retained cases by citation. The [read-only tools](mcp.md#follow-an-incident-across-flows) accept an exact session ID and return structured evidence. The viewer validates an imported report against the same exchange rules, including the opening SYN for a completed handshake. It cannot rederive an endpoint match from peer aliases. Imported reports remain separate from live observations.

## Snapshot boundary

The [v1 schema](snapshot-v1.json) is distributed with the viewer and native host. The browser projects an explicit set of observations from the current frame and its earlier evidence. It retains a bounded pin independently of the live queue. Snapshot views index by original ID because IDs can be sparse. No input control or tool request can start a capture from a snapshot.

The MCP launcher opens one regular file in snapshot mode and never starts the analyzer or helper for that source. Both readers validate the schema version, reviewed compiler revisions, operation and layer names, numeric limits, body shapes, byte totals and graph closure. They walk IDs in ascending order to propagate missing evidence and descending order to reject unrelated frames. The stored record is reported metadata with limited confidence. See [the contract and disclosure rules](snapshots.md).

See [[rule:ftlc]], [[rule:evidence]] and [[rule:mcp-contract]].
