# Lab walkthrough and test results

The [test capture](../sample/traffic.pcap), [client log](../sample/clients.log) and [decoder output](../sample/events.jsonl) describe the same isolated run. Open the trace in the [offline viewer](../README.md#try-it-without-capturing-anything) to inspect the evidence.

## What the run demonstrates

On an isolated Ethernet link the client at 192.0.2.10 and server at 192.0.2.20 exchanged 48 frames totaling 6,614 captured bytes in 885.252 ms. Two independent lwIP stacks produced the Ethernet frames, TCP sequencing, ARP and UDP traffic. Python supplied the DNS and HTTP messages and used OpenSSL through SSL MemoryBIO for a real TLS 1.3 handshake. The virtual wire added a deliberate 4 ms delay per frame. No external interfaces, users or production traffic were monitored. The generator runs without raw socket privileges.

| Controlled case | Frames to inspect | What the decoder could establish |
| --- | --- | --- |
| Successful DNS | 4, 6 | The A query and response match by transaction ID, name and endpoints. The answer is 192.0.2.20. |
| HTTP success | 7–11 | The SYN, SYN-ACK and ACK match. GET /health received 200. |
| HTTP failure | 19–20 | GET /missing received 404 on an established connection. |
| TLS | 28, 30, 31, 36 | The first 1,460 bytes of a 1,476-byte record need another 16 bytes. The completed ClientHello contains api.example.test. Protected records do not expose the inner operation. Only the client log confirms GET /private received 200. |
| Failed DNS | 44–45 | The server reported NXDOMAIN for absent.example.test. |
| Refused TCP | 46–47 | A matching reset answered the SYN for port 9000. The trace cannot explain the server's policy. |
| Unidentified UDP | 48 | A 21-byte payload went to port 443. The analyzer left its application unknown. |

**Practical verdict.** The strongest use case is explaining where an exchange failed and why a protocol label is justified. The IP address in packet 6 also matches the deliberately unrelated port 9000 test. That match is shown as a possible link only. Confidence describes the packet operation, never a person's motive. These are seven designed cases, not a statistical accuracy estimate.

## Original baseline before the native provider

- All 48 JSON events arrived before the input pipe closed. Median observed delay from the Python tee sending a complete record to reading its JSON line was 0.130 ms. The 95th percentile was 0.341 ms. This includes pipe and scheduler overhead and excludes capture delay.
- FTLC 0.4.24 with its CSV plugin and GCC 14.2 at -O3 produced byte-identical JSONL for the same capture. Scapy 2.6.1 independently checked the frame lengths, transport headers and endpoints, DNS questions and NXDOMAIN result, and TCP SYN and RST flags. TLS visibility and HTTP results were checked against controlled client behavior.
- In the original native PoC before adding ICMP and AAAA support, five timed warm-file runs replayed the trace 1,000 times per process, including JSON formatting and writing to /dev/null. Median throughput was 249,299 frames/s for FTLC and 140,244 frames/s for GCC. See [sample/benchmark.json](../sample/benchmark.json) for each timing. This tiny repeated mix has unusually regular flows. It cannot predict a busy interface's throughput or packet loss. The comparison includes differences in runtime libraries.
- The replay tests also cover both byte orders, nanosecond and microsecond captures, 6,614 shortened frames, missing context and malformed container headers. The viewer export test exercises the PNG download, phone layout, stepping, playback, linked packets and hex paging.

## Testing the live bridge

The [Linux integration test](../local/test_live.py) enumerates real adapters with dumpcap. It then substitutes a named pipe for the device and sends fresh Ethernet frames from the two isolated hosts into dumpcap. This exercises the actual capture helper, Python bridge, FTLC WebAssembly stream and UI without opening a host adapter for capture.

In the test run, the UI displayed the first 11 frames while capture was still open. The decoded events for all 48 packets matched the native FTLC executable, and the PCAP saved from the viewer matched the input byte for byte. A 4,512-packet replay verified the rolling window and frame numbering. Tests also cover missing capture tools, denied permissions, an idle interface, restarting capture and closing the tab.

These tests do not establish physical-adapter throughput, packet loss or driver compatibility. The [loopback check](../local/README.md#a-quick-test-on-your-own-machine) exercises the installed capture driver on your computer.

## Native plugin and agent checks

The Censorate provider compiled the same layouts for the native executable and WASI viewer. The lab results matched the reference events. The compiler tests check malformed layout diagnostics, network byte order and short headers. The link tests cover stacked VLANs, IPv6 extensions, fragmentation, raw IP, loopback and Linux cooked capture. The MCP tests exercise negotiation, read-only argument validation, a streaming source, pagination, retention and the link between frames 19 and 20. The throughput numbers above belong to the original prototype.

## Scope

Censorate is a proof of concept for inspecting small traces. It supports Ethernet, up to four VLAN tags, IPv4 and IPv6 with up to eight supported extension headers, Ethernet/IPv4 ARP, ICMPv4 and ICMPv6 echo and selected errors, UDP DNS with one uncompressed question and a limited first A or AAAA answer, TCP flags, single-segment HTTP/1 GET and status lines, and selected TLS record types. The analyzer stores one pending in-order TLS record per direction. It does not fully reassemble TCP streams or IP fragments, validate checksums, handle all retransmissions, decrypt TLS, or classify QUIC. Flow and DNS caches each have a 2,048-entry cap with coarse eviction. HTTP matching assumes one outstanding request. Production use requires more diverse labeled captures, stronger parser testing, isolation and loss measurement at the capture interface.
