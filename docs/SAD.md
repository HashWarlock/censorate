# Censorate solution architecture

An operator wants to distinguish a failed DNS lookup, a refused connection and an application error. The viewer shows the bytes. An authorized agent can follow references between events to explain the same exchange.

- The operator selects one input before analysis. Only [[component:Capture helper]] needs adapter access. It uses system libpcap on Linux or macOS and an existing Npcap installation on Windows. The host and decoder run as ordinary processes. A saved file can be analyzed without device privileges.
- The C++23 host serves [[component:Viewer]] over a key-protected loopback session. The browser runs the decoder as WebAssembly and displays the original [[data:Packet]]. The separate stdio server runs the native decoder and answers questions about [[data:Event]] through [[mcp:exposes:Censorate]].
- A [flow timeline](timelines.md) shows packet direction, capture order and the frames supporting a diagnosis. [[component:Viewer]] and [[component:Packet graph]] apply the same operation rules and distinguish a possible DNS match from a verified response link.
- The capture helper reports session counters separately from the packet stream. The viewer tracks its own queue drops. The local operator can run `profile` to measure native throughput and inspect counters without retaining a trace.
- With opt-in [failure retention](failures.md), a linked protocol failure can outlive the packet window. The [[data:Failure history]] keeps redacted observations, relative intervals and a temporary matching index. [Incidents](failures.md#follow-an-incident) connect failures to one later matching retry. Capacity, evidence availability and capture loss limit what can be recovered.
- The viewer and graph own separate sessions. For the same linked observations, pin an event and supply the saved [[data:Investigation snapshot]] to the server. Citations preserve the session and original frame IDs. Reopening a classic PCAP decodes original bytes with frame numbers starting at one.
- The [cloud device suite](build.md#validate-a-live-virtual-interface) runs the release binaries on a private virtual Ethernet bridge. Physical hardware verification requires a separately authorized port and independent device inventory.
- The development catalog contains technical decisions and contracts. It never ingests captures. Its local index can be rebuilt from Git.

The [data path](network.mmd) and [technical contract](TAD.md) describe where privileges and retained data live.
