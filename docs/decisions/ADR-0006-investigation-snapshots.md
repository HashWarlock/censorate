# Share a bounded evidence snapshot between the viewer and MCP

The [[component:Viewer]] and [[component:Packet graph]] have independent readers. The same frame number can refer to different packets in two sessions. Saving a clipped PCAP starts a new decode and can change frame numbering or lose the earlier parts of a message.

Keep one pin in the browser tab. Give each loaded source a fresh random identifier, distinct from the launch key. Use its identifier and the original one-based frame number as a citation. Persist the operator-selected evidence as a local versioned JSON file. Let the operator supply that file to the existing read-only [[mcp:exposes:Censorate]] server at launch. No shared daemon, device privilege, network endpoint or write-capable tool is needed.

The capture ID identifies a viewing session. It does not authenticate a file. A fresh import of the same PCAP can have a different ID. An import of the saved snapshot preserves the ID. Existing PCAP and live packet queries retain their original shape.

Exchange metadata is explicitly reported evidence. Operators who need original bytes must keep a separate PCAP. A pin does not include later packets and cannot extend the live rolling window. See [the snapshot contract](../snapshots.md).
