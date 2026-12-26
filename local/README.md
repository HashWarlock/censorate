# Censorate · compatibility launcher

This guide covers the Python launcher. The [native Linux runtime and Windows and macOS previews](https://github.com/HashWarlock/censorate/blob/main/native/README.md) use libpcap or Npcap directly and run without Python or Wireshark. Use a native bundle for capture statistics and profiling.

Run the terminal-style packet inspector on the computer whose traffic you want to see. The launcher opens a private browser tab on 127.0.0.1. Choose one interface and explicitly start capture. The examples at startup are labeled **DEMO**.

## Install once

Use Python 3.10 or newer, a recent desktop version of Chrome, Edge or Chromium, and [Wireshark](https://www.wireshark.org/download.html) with its **dumpcap** helper. The FTLC WebAssembly decoder is bundled. No pip packages or compiler are needed.

| Platform | Capture setup | Command in the extracted folder |
| --- | --- | --- |
| Windows | Install Wireshark with **Npcap** and allow capture for your account. Install [Python 3](https://www.python.org/downloads/) if needed. | Double-click **Start.cmd** or run `py -3 censorate.py` |
| macOS | Install Wireshark in Applications and install its **ChmodBPF** component to grant capture access. Sign out and back in if required. | `python3 censorate.py` |
| Linux | Install your distribution's Wireshark capture tools. On Debian or Ubuntu, the package is **wireshark-common**. Enable packet capture for non-root users and have your account added to the **wireshark** group if required. Sign out and back in after group changes. | `python3 censorate.py` |

Use your normal user account for the launcher and browser. Only the Wireshark helper needs capture privileges. The picker shows local devices reported by dumpcap. Remote sources, aggregate devices such as Linux “any” and some non-network devices are excluded. The app checks the default Wireshark install locations and the system PATH.

## First run

1. Extract the entire ZIP. Open a terminal in the folder containing **censorate.py** and run the command for your platform. Keep that terminal open. If a browser doesn't open, copy the private link printed in the terminal into a browser on the same machine. Pass **--no-browser** to print the link only. Keep this link private.
2. Choose the active **Wi-Fi** or **Ethernet** adapter. Where available, the picker shows its address. Pick **All traffic** or a narrower capture filter, then **Start capture**. The sample disappears while Censorate waits for the first matching packet.
3. Use the network normally, for example by opening a website. **TCP** can show a handshake or reset. **DNS** captures port 53, so it may stay quiet with a cached response or encrypted DNS. TLS payloads stay encrypted. Each packet's description concerns its observable protocol operation.
4. Select a packet or press **Space** to hold the display while collection continues. Click a layer to see the corresponding raw bytes. **H** toggles hex, **F** isolates the flow, **I** opens statistics, and **S** exports the diagram as a PNG. Arrow keys step through the view. **Follow** or **Space** returns to the latest matching packet.
5. **Stop capture** releases the interface. Replay with **Play** or scrub the timeline. **Save PCAP** saves the retained window with the original packet bytes and timestamps. **Open PCAP** also accepts PCAPNG. To switch adapters, stop, save anything you want to keep and start a new capture. Close the tab and press **Ctrl+C** in the terminal to shut down the launcher.

### A quick test on your own machine

Select **Loopback** (often **lo**, **lo0** or **Adapter for loopback traffic capture**) and choose **ICMP / v6**. Start capture, then run one command in a second terminal.

| System | Loopback check |
| --- | --- |
| Windows | `ping -n 3 127.0.0.1` |
| macOS or Linux | `ping -c 3 127.0.0.1` |

Look for ICMP echo requests and replies. This test stays on the machine. For regular network traffic, stop capture and select your active physical adapter. A VPN can change which traffic you see.

### Reading the display

- The **capture filter** limits the packets collected before decoding. The **search box** filters the retained packets after decoding. Try an IP, a name, a protocol, a frame number like **#20**, or **proto:tls**. **Esc** clears search. **Key** reduces repeated control traffic.
- The rate counts packets decoded over the last sampling interval. Stats, byte totals and the exchange diagram describe the current retained view. Follow updates the diagram up to four times per second. You can step through individual retained frames even during bursts.
- **Hold** freezes a snapshot. **Save PCAP** saves that entire snapshot, including packets hidden by search. **Follow** or **Stop capture** advances to the most recent window, so save a held snapshot before advancing if you need it.
- The rolling window retains up to **4,096 packets or 16 MiB** of PCAP records, whichever fills first. Older records rotate out. Frame numbers continue increasing. An exported PCAP starts a fresh analysis when opened, so earlier context and packet numbers can change. The separate handoff queue holds up to 8,192 packets or 4 MiB. **Queue drops** report losses there only. The network adapter, OS and capture helper can also drop packets. Use this proof of concept for inspection. It cannot guarantee lossless recording.
- Offline files have a 64 MiB and 50,000-packet limit. Supported links include Ethernet, loopback, raw IP and Linux SLL or SLL2. The analyzer covers ARP, basic IPv4 and IPv6, ICMP, TCP, UDP, selected DNS and HTTP/1 messages and TLS records. It has limited reassembly. It cannot recover encrypted application content or establish a person's motives.

## Troubleshooting and privacy

If the list is empty, check that your account can capture the same adapter in Wireshark. Use **↻** after installing capture tools or connecting an adapter. If capture fails, check Npcap, ChmodBPF or your Linux capture permissions. If a link type is unsupported, try a regular Ethernet or Wi-Fi interface. If the browser reports that a capture has expired, restart capture in the original tab. Use a single tab per launcher.

Only monitor interfaces you are authorized to inspect. The helper requests non-promiscuous capture, excludes traffic to the local viewer port and does not request wireless monitor mode. On a typical switched or wireless network, expect your host's traffic and broadcasts visible to it. A single adapter generally cannot see every device's traffic.

The launcher binds only to 127.0.0.1 on a random port. It uses a private launch key and a separate capture session ID. It keeps packet data in memory and makes no automatic PCAP or packet log. The page requests capture shutdown on close. The launcher also stops the helper after about 20 seconds without polling. **Ctrl+C** ends the launcher and its capture process. Packet files and PNGs you choose to save may contain addresses, names, secrets and application data. Review them before sharing.
