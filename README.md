# Packet Lens

Inspect live traffic or replay a PCAP in a terminal-style browser interface. Select a packet to see its endpoints, protocol layers, byte ranges and place in the exchange. The explanation describes what the packet did and which bytes support that reading.

![Packet Lens showing the HTTP 404 response to GET /missing and the original request in the same flow](docs/packet-lens.png)

*An isolated lab run. Frame 20 shows that the server received the request and returned a 404. The TCP connection succeeded.*

## Try it without capturing anything

From the project root, run the following with Python 3.10 or newer. On Windows use `py -3` in place of `python3`.

```sh
python3 viewer/build.py
```

Open the generated **Packet-Lens.html** in a recent desktop browser. It includes a 48-packet lab trace, the viewer and the compiled decoder. Use **Open PCAP** or drop a PCAP or PCAPNG into the window. The standalone file works offline.

Try frames **#19–20** for an HTTP failure, **#44–45** for a DNS failure and **#46–47** for a connection refusal. These look similar to someone trying to reach a service, but each failed at a different layer. See the [lab walkthrough and test results](docs/verification.md).

## Capture on your computer

Install [Wireshark](https://www.wireshark.org/download.html) with `dumpcap` and enable capture for your account. Run the launcher as your normal user. No Python packages or compiler are needed for the viewer.

```sh
python3 packet_lens.py
```

On Windows, double-click **Start.cmd** or run `py -3 packet_lens.py`. Keep the terminal open. The browser connects to a private address on `127.0.0.1`.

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

## Where FTLC fits

```text
Selected device → dumpcap → local Python bridge → browser worker → packet inspector
                                                    ↑
PCAP or PCAPNG file ────────────────────────────────┘
```

- **Capture.** Wireshark's `dumpcap` reads the selected adapter through libpcap or Npcap. It requests non-promiscuous mode and excludes the viewer's own connection. Only this helper needs device access.
- **Transport.** [The launcher](packet_lens.py) starts the helper and sends complete PCAP records over loopback. [The worker](local/stream.js) normalizes supported links, keeps the original bytes and streams the records through one decoder instance per session.
- **Analysis.** [FTLC](https://github.com/rysana-os/ftlc) compiles [the C++ decoder](analyzer.cpp) to [WebAssembly](viewer/analyze.wasm) for the browser and to native code for the Linux lab. Its CSV plugin embeds [operation descriptions](intents.csv) at build time. The decoder tracks flows and emits one event per frame as packets arrive. The browser presents those events and adds packet-specific wording.

This split keeps device privileges out of the parser and UI. A native FTLC build can also analyze a live stream of classic Ethernet PCAP on standard input. See [build instructions and native streaming](docs/build.md).

## Limits and privacy

- Capture only on interfaces you have permission to inspect. An adapter typically sees this computer's traffic and visible broadcasts. It cannot normally observe every device on a switched network.
- The live window keeps up to **4,096 packets or 16 MiB**. **Hold** freezes a snapshot. **Save PCAP** includes every retained packet in that snapshot, including rows hidden by search. Save before resuming if an older packet matters. Queue drops exclude losses at the adapter, OS and capture helper.
- The offline viewer accepts uncompressed files up to **64 MiB and 50,000 packets**. It handles Ethernet, raw IP, loopback and Linux SLL/SLL2. The native command-line decoder takes classic Ethernet PCAP.
- Protocol coverage includes ARP, basic IPv4 and IPv6, ICMP, TCP, UDP, selected DNS and HTTP/1 messages and TLS records. Reassembly is limited. Encrypted payloads stay encrypted. An operation label does not establish a user's motive.
- Files opened in the browser stay local. Saved PCAPs, generated HTML and screenshots may include private addresses, names and raw payloads. Keep personal captures out of source control. The checked-in [test capture](sample/traffic.pcap) comes from two isolated lwIP hosts using documentation addresses.

## Development

[Build, test and package](docs/build.md) · [Validation and limitations](docs/verification.md) · [Isolated lab](live/README.md)
