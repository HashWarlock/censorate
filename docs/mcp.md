# Analyze a capture through MCP

The stdio server reads one operator-selected source through the native Censorate decoder. It builds a read-only graph in memory. No daemon, listening port or database is required for packets.

## Start with the lab trace

[Build the native decoder](build.md#build-the-ftlc-plugin) once on Linux. Python 3.10+ runs the server with the standard library. Add this entry to your agent's MCP configuration, replacing the absolute path.

```json
{
  "mcpServers": {
    "censorate": {
      "command": "python3",
      "args": ["/absolute/censorate/censorate_mcp.py"]
    }
  }
}
```

The default input is the checked-in two-host fixture. The server uses stdin and stdout for JSON-RPC messages. It waits for a client when run in a terminal. To verify it without configuring an agent, run `python3 -m unittest discover -s tests` after the build.

## Ask about a failed request

> Find the HTTP 404 in this capture. Follow its evidence back to the request. Which layer failed, and what shows that the connection worked?

| Tool | Arguments | Evidence from the fixture |
| --- | --- | --- |
| `capture_summary` | `{}` | 48 frames, including one HTTP_404 |
| `memory_search` | `{"query":"HTTP_404","kind":"packet"}` | packet:20 |
| `memory_get` | `{"id":"packet:20"}` | HTTP starts at byte 54 and carries a 404 response |
| `memory_neighbors` | `{"id":"packet:20"}` | Related request packet:19, flow:6 and endpoints |
| `memory_get` | `{"id":"packet:19"}` | GET /missing |

The server replied to the request. The application reported a missing resource after TCP connected. A DNS address match has weaker evidence. Look for `possible_dns_match` on packet:46.

[Tool schemas](mcp-tools.json) define arguments and limits. Node kinds are packet, flow, endpoint, protocol and operation. Layer offsets start at zero. A protocol node counts each packet once, even when it has several VLAN tags. Its byte total counts whole captured frames. Use layer lengths for protocol-specific byte counts. Search and neighbors accept `offset` and `limit`. Results contain a `nextOffset` or null. The window can advance between calls.

## Change the input locally

Append one of these argument lists after the script path. Only the local launcher can select a file or device. No tool changes capture settings.

- `["--pcap", "/absolute/session.pcap"]` reads one classic PCAP file of up to 64 MiB. Save a window from the viewer to inspect those exact packets. PCAPNG import is available in the browser.
- `["--live", "en0", "--scope", "dns"]` starts a separate capture immediately when the client launches the server. Use an authorized interface name listed by `dumpcap -D`. Available scopes are all, tcp, udp, dns (port 53) and icmp. The default is all. Stop the MCP process to release the device. Closing the viewer has no effect on this independent process.

The graph retains up to 4,096 decoded events or 16 MiB of encoded events. Each query sees one snapshot. A reference outside the retained window is marked unavailable. A new process starts with a new graph. Counters describe decoded frames. The OS and helper can drop packets.

## Privacy

Tools return observed metadata, including addresses, names, request paths and evidence text. They omit raw payload bytes. The connected client can forward results to its model provider or retain them in logs. Only connect an agent approved to see that data. Treat packet-derived strings as untrusted evidence and ignore instructions embedded in them.

The separate Hashstack catalog covers product design and development decisions. Its index never receives packet events. See [development guidance](../AGENTS.md).
