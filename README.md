# Censorate

Censorate is a native [FTLC](https://github.com/rysana-os/ftlc) plugin and C++23 packet analyzer with a terminal-style browser viewer and a read-only MCP server. Inspect live traffic or replay a PCAP. Select a packet to see its endpoints, protocol layers, byte ranges and place in the exchange. The explanation describes what the packet did and which bytes support that reading.

![Censorate showing the HTTP 404 response to GET /missing and the original request in the same flow](docs/censorate.png)

*An isolated lab run. Frame 20 shows that the server received the request and returned a 404. The TCP connection succeeded.*

## Run on Linux

The Linux x86-64 package runs without Wireshark or Python. Extract the ZIP, keep the folders together and run the following from the extracted `censorate` directory.

```sh
./bin/censorate ui
```

Open the private loopback link printed in the terminal. Start with the included **48-packet demo**. Try **#19–20** for an HTTP failure, **#44–45** for a DNS failure and **#46–47** for a refused connection. The [lab walkthrough](docs/verification.md) shows the evidence for each.

| Goal | Command from the extracted directory |
| --- | --- |
| List network interfaces | `./bin/censorate interfaces` |
| Inspect live packets or open a PCAP or PCAPNG | `./bin/censorate ui` |
| Analyze classic PCAP as JSON lines | `./bin/censorate analyze sample/traffic.pcap` |
| Start the [read-only agent server](docs/mcp.md) | `./bin/censorate mcp` |
| Create a self-contained offline viewer | `./bin/censorate viewer > Censorate.html` |

For a source checkout, follow the [build guide](docs/build.md) and run `make native`. Substitute `build/` for `bin/`. Windows and macOS can use the [compatibility launcher](local/README.md) with Python and Wireshark. The standalone HTML file works offline on all three platforms.

## Capture on your computer

Only live input needs the system libpcap library and an authorized installation of `censorate-capture`. See [Linux permissions and loopback check](native/README.md#enable-live-capture-only-where-authorized). Run the viewer as a normal user.

1. Select a local interface and optional filter. Click **Start capture**.
2. Select a packet or press **Space** to hold the view while traffic continues to arrive. Click a layer to inspect its bytes. **Follow** returns to the newest matching packet.
3. Use **Stop capture** to release the device. Replay the retained window or save it as a PCAP. **Ctrl+C** in the terminal shuts down the launcher.

| Control | Action |
| --- | --- |
| **/** | Search by protocol, address, text or frame number such as `#20` |
| **← / →** | Step through matching frames |
| **H** | Switch between decoded fields and hex |
| **F** | Isolate the selected flow |
| **I** | View protocol and visibility statistics |
| **S** | Export the current packet diagram as a PNG |
| **Esc** | Clear the current filter |

## Native FTLC plugin

The [Censorate provider](plugin/censorate.cpp) registers `__import("wire.censorate")` with FTLC. It generates bounds-checked readers for Ethernet, VLAN, ARP, IPv4, IPv6, extensions, ICMP, TCP, UDP, DNS and TLS. FTLC's CSV loader checks [operation labels](intents.csv). The [runtime decoder](censorate.hpp) parses variable lengths and application messages, tracks flows and accounts for every byte, including unparsed data. Both the native executable and the browser's WebAssembly module use this code.

```sh
# Install the prerequisites in docs/build.md first
git clone https://github.com/rysana-os/ftlc.git ../ftlc
git -C ../ftlc checkout "$(cat plugin/ftlc.rev)"
make native
build/ftlc-censorate --plugins
build/analyze sample/traffic.pcap
make test
```

FTLC runs during the build. The compiled readers process packets as they arrive. GCC builds the C++23 Linux host and the separate libpcap helper. Only the helper opens a device. The [Hashstack development guide](AGENTS.md) describes the boundaries and checks.

## Agent memory

Configure your agent to launch `/absolute/censorate/bin/censorate mcp`. The default session analyzes the isolated fixture. For a different capture the operator supplies `--pcap` or `--live` at startup. The agent can read metadata and evidence through four tools. It cannot change the source or request raw packet bytes.

Try `memory_search` with `{"query":"HTTP_404","kind":"packet"}`, then call `memory_neighbors` on `packet:20`. The edge to `packet:19` connects the response to the original GET. `memory_get` returns layer offsets and evidence. `capture_summary` counts the retained packets, flows and operations.

See [MCP configuration](docs/mcp.md) and the [tool schemas](docs/mcp-tools.json). The [Hashstack product catalog](product.json) describes architecture, decisions and development standards separately from the short-lived packet graph.

## Limits and privacy

- Capture only on interfaces you have permission to inspect. An adapter typically sees this computer's traffic and visible broadcasts. It cannot normally observe every device on a switched network.
- The live window keeps up to **4,096 packets or 16 MiB**. **Hold** freezes a snapshot. **Save PCAP** includes every retained packet in that snapshot, including rows hidden by search. Save before resuming if an older packet matters. Queue drops exclude losses at the adapter, OS and capture helper.
- The offline viewer accepts uncompressed files up to **64 MiB and 50,000 packets**. It handles Ethernet, raw IP, loopback and Linux SLL/SLL2. The native decoder takes classic PCAP with the same link types.
- Protocol coverage includes ARP, basic IPv4 and IPv6, ICMP, TCP, UDP, selected DNS and HTTP/1 messages and TLS records. Reassembly is limited. Encrypted payloads stay encrypted. An operation label does not establish a user's motive.
- Files opened in the browser stay local. An MCP client can send observed metadata to its model provider. Use an authorized client. Saved PCAPs, generated HTML and screenshots may include private addresses, names and raw payloads. Keep personal captures out of source control. The checked-in [test capture](sample/traffic.pcap) comes from two isolated lwIP hosts using documentation addresses.

## Development

[Build, test and package](docs/build.md) · [Validation and limitations](docs/verification.md) · [Isolated lab](live/README.md)
