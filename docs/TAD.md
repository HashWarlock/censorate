# Censorate technical architecture

## Build boundary

At the revision in `plugin/ftlc.rev`, [[technology:FTLC]] registers [[component:Decoder]] with `FTLC_PLUGIN`. The provider validates `wire.censorate` and emits unsigned big-endian readers. Each reader checks the input length before its first field access. The CSV loader type-checks operation labels and confidence in `intents.csv`. Only these reviewed build inputs go to the compiler.

## Decoder contract

Include `censorate.hpp`. Create one `censorate::Decoder` per ordered capture. Call `frame(bytes, timestamp_us, wire_length, link_type)` once per frame. Bytes are a string view valid for the call. The default link is Ethernet (1). Use a single thread per instance. The returned packet owns its fields. Call `to_json()` for the same record the CLI writes to stdout.

A packet has a one-based id, timestamp in microseconds, captured size, endpoints, flow id, optional related frame (zero when absent), ordered layers, operation, evidence, context, title, meaning and confidence. Sum layer lengths to find offsets. Every captured byte belongs to one layer, including padding and unparsed data. The CLI rejects invalid containers. A truncated packet yields an INCOMPLETE event. Unsupported protocols yield OTHER. The decoder bounds its flow and address caches at 2,048 entries each.

## Runtime boundary

GCC builds the C++23 host and [[component:Capture helper]]. The pinned FTLC compiler takes source inputs and cannot link the system libpcap binary. Keeping the capture executable separate lets the host and FTLC decoder run without capture capabilities. The host resolves sibling executables from its own path and spawns them with explicit arguments.

Live input comes from one local Linux network interface. The helper validates the name, requests non-promiscuous mode, activates libpcap, clears capabilities, configures a fixed filter and writes classic PCAP to a pipe. The host excludes its own loopback port from UI sessions. Its queue retains whole records up to 4 MiB or 8,192 entries. A poll returns at most 1,024 records and ends a batch once it reaches 512 KiB. Host, origin, launch key and session ID protect the local stream. No capture starts on page load.

The viewer uses a worker and one WASM instance per stream. The native CLI reads classic PCAP and flushes one JSON line per record. The [[component:Packet graph]] builds a consistent view of a bounded event window on each query. The [MCP tools](mcp-tools.json) accept node references and search terms only. Source selection and process lifetime belong to the local operator. MCP requests are limited to 64 KiB and 64 nesting levels. Each query snapshots the retained events under a lock and constructs the graph after releasing it.

See [[rule:ftlc]], [[rule:evidence]] and [[rule:mcp-contract]].
