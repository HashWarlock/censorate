# Censorate technical architecture

## Build boundary

At the revision in `plugin/ftlc.rev`, [[technology:FTLC]] registers [[component:Decoder]] with `FTLC_PLUGIN`. The provider validates `wire.censorate` and emits unsigned big-endian readers. Each reader checks the input length before its first field access. The CSV loader type-checks operation labels and confidence in `intents.csv`. Only these reviewed build inputs go to the compiler.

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

## Runtime boundary

GCC on Linux or Zig for cross-builds compiles the C++23 host and [[component:Capture helper]]. The pinned FTLC compiler takes source inputs and cannot link the system libpcap binary. Keeping the capture executable separate lets the host and FTLC decoder run without capture capabilities. The host resolves sibling executables from its own path and spawns them with explicit arguments.

Live input comes from one locally enumerated interface. Unix uses `getifaddrs` and Windows uses IP Helper adapter GUIDs plus the Npcap loopback name. The helper checks the name again, requests non-promiscuous mode, activates libpcap or Npcap, clears Linux capabilities, configures a fixed filter and writes classic PCAP to a pipe. It loads system capture libraries from trusted locations. Unix launches siblings with `posix_spawn`. Windows uses `CreateProcessW`, an explicit handle list and a job object to stop children on shutdown.

A separate diagnostic pipe carries helper delivery counts and sampled driver counters, including during idle periods. The host drains it independently of packet data. The CLI `profile` command pipes PCAP into the native analyzer and counts JSON events and captured bytes without keeping a graph. The MCP live summary and UI carry session counters independently of retention.

The host excludes its own loopback port from UI sessions. Its queue retains whole records up to 4 MiB or 8,192 entries. A poll returns at most 1,024 records and ends a batch once it reaches 512 KiB. Host, origin, launch key and session ID protect the local stream. No capture starts on page load.

The viewer uses a worker and one WASM instance per stream. The native CLI reads classic PCAP and flushes one JSON line per record. The [[component:Packet graph]] builds a consistent view of a bounded event window on each query. The [MCP tools](mcp-tools.json) accept node references and search terms only. Source selection and process lifetime belong to the local operator. MCP requests are limited to 64 KiB and 64 nesting levels. Each query snapshots the retained events under a lock and constructs the graph after releasing it.

See [[rule:ftlc]], [[rule:evidence]] and [[rule:mcp-contract]].
