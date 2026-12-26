# Censorate

Censorate is a native [FTLC](https://github.com/rysana-os/ftlc) plugin and C++23 packet analyzer with a terminal-style browser viewer and a read-only MCP server. Inspect live traffic or replay a PCAP. Select a packet to see its endpoints, protocol layers, byte ranges and place in the exchange. The explanation describes what the packet did and which bytes support that reading.

![Censorate showing the HTTP 404 response to GET /missing and the original request in the same flow](docs/censorate.png)

*An isolated lab run. Frame 20 shows that the server received the request and returned a 404. The TCP connection succeeded.*

## Choose an entry point

| Goal | Start here |
| --- | --- |
| Inspect the included 48-frame lab trace | `python3 viewer/build.py` then open **Censorate.html** |
| Monitor an authorized local interface | Install Wireshark and run `python3 censorate.py` |
| Build the native plugin and decoder | [Pinned FTLC build](docs/build.md#build-the-ftlc-plugin) |
| Let an agent follow packet evidence | [Configure the stdio MCP server](docs/mcp.md) |
| Develop the project | [Hashstack catalog and checks](AGENTS.md) |

## Try it without capturing anything

From the project root, run the following with Python 3.10 or newer. On Windows use `py -3` in place of `python3`.

```sh
python3 viewer/build.py
```

Open the generated **Censorate.html** in a recent desktop browser. It includes a 48-packet lab trace, the viewer and the compiled decoder. Use **Open PCAP** or drop a PCAP or PCAPNG into the window. The standalone file works offline.

Try frames **#19–20** for an HTTP failure, **#44–45** for a DNS failure and **#46–47** for a connection refusal. These look similar to someone trying to reach a service, but each failed at a different layer. See the [lab walkthrough and test results](docs/verification.md).

## Capture on your computer

Install [Wireshark](https://www.wireshark.org/download.html) with `dumpcap` and enable capture for your account. Run the launcher as your normal user. No Python packages or compiler are needed for the viewer.

```sh
python3 censorate.py
```

On Windows, double-click **Start.cmd** or run `py -3 censorate.py`. Keep the terminal open. The browser connects to a private address on `127.0.0.1`.

1. Choose a local network interface and optional capture filter. Click **Start capture**.
2. Select a packet or press **Space** to hold the view while traffic continues to arrive. Click a layer to inspect its bytes. **Follow** returns to the newest matching packet.
3. Use **Stop capture** to release the device. Replay the retained window or save it as a PCAP. **Ctrl+C** in the terminal shuts down the launcher.

See [adapter setup, permissions and a loopback test](local/README.md) for Windows, macOS and Linux. To generate fresh traffic between two isolated hosts on Linux, use the [live lab](live/README.md).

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
# Linux x86-64, GCC 14+, static C++ libraries, Git, Make and Python 3.10+
git clone https://github.com/rysana-os/ftlc.git ../ftlc
git -C ../ftlc checkout "$(cat plugin/ftlc.rev)"
make
build/ftlc-censorate --plugins
build/analyze sample/traffic.pcap
make test
```

Only `dumpcap` needs device access. FTLC runs during the build. The compiled readers process packets as they arrive.

## Agent memory

After the native build, configure your agent to launch `python3 /absolute/censorate/censorate_mcp.py`. The default session analyzes the isolated fixture. For a different capture the operator supplies `--pcap` or `--live` at startup. The agent can read metadata and evidence through four tools. It cannot change the source or request raw packet bytes.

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
