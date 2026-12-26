# Lab walkthrough and test results

The [test capture](../sample/traffic.pcap), [client log](../sample/clients.log) and [decoder output](../sample/events.jsonl) describe the same isolated run. Open the trace in the [offline viewer](../README.md#run-censorate-03) to inspect the evidence.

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

## Linux native runtime

The [native integration test](../tests/native.py) enumerates real adapter names. A separately compiled fixture helper opens a fixed lab PCAP or FIFO with libpcap instead of opening the adapter. The production helper has no fixture option. All five libpcap filters ran against the sample. They kept 48 frames for all traffic, 39 for TCP, 5 for UDP, 4 for DNS and 0 for ICMP. The application processes ran with an empty executable search path.

Two isolated lwIP hosts generated fresh Ethernet traffic. The UI showed the first 11 frames while the pipe remained open. All 48 events matched the native FTLC decoder, and the exported PCAP matched the input byte for byte. A 4,512-packet replay retained frames 417 through 4,512. The integration test also covers key and origin checks, a missing input, idle stop, restart and client shutdown during an open MCP stream. The [compatibility suite](../local/test_live.py) separately exercises the older Python and dumpcap launcher.

The C++ graph matched the original Python reference on 111 queries against the fixture. In a 4,115-frame replay, the oldest retained packet referred to an evicted request. The graph marked the request unavailable and omitted its edge. A stdio MCP client followed the 404 in the original capture back to GET /missing.

The extracted package served the viewer without libpcap installed. With libpcap available and no raw socket privileges, the production helper reported permission denial on loopback. The viewer remained available for replay in both cases. Physical-adapter capture, throughput, driver behavior and loss still need validation on an authorized machine. The [Linux loopback test](../native/README.md#enable-live-capture-only-where-authorized) checks the installed permissions and driver.

## Native plugin and agent checks

The Censorate provider compiled the same layouts for the native executable and WASI viewer. The lab results matched the reference events. The compiler tests check malformed layout diagnostics, network byte order and short headers. The link tests cover stacked VLANs, IPv6 extensions, fragmentation, raw IP, loopback and Linux cooked capture. The MCP tests exercise negotiation, read-only argument validation, a streaming source, pagination, retention and the link between frames 19 and 20. The earlier warm-file numbers belong to the original prototype.

## Try the split-message trace

Open [streams.pcap](../sample/streams.pcap) in the viewer. It contains synthetic headers and messages with placeholder MAC addresses, checksums and timings. Regenerate it with `python3 tests/test_stream.py --write-sample`. No capture privileges are needed.

| Frames | What to inspect |
| --- | --- |
| 1–3 | A split HTTP POST and its 200 response. The query parameter remains in the raw bytes and is omitted from the decoded path. |
| 4–6 | An SSH identification line and a DNS question with a split TCP length prefix. |
| 7–9 | The NTP response echoes the original timestamp. The DHCP discover includes the message type option. |
| 10–12 | Select frame 11 to see the gap. Frame 12 contributes the five bytes `order`. The completed GET links back to the prefix in frame 10 and the suffix in frame 11. |

## Censorate 0.3 checks

| Check | Result |
| --- | --- |
| [TCP tests](../tests/test_stream.py) | Split HTTP, SSH, DNS and TLS inputs, sequence wrap, reordering, repeats, conflicts, stale data and budget limits. The browser and native decoders agree on the mixed protocol fixture. |
| [Graph](../tests/test_graph.py) | A three-frame, out-of-order GET links to frame 10 via `related_to` and frame 11 via `reassembled_from`. The original 48 lab events still match the reference JSONL byte for byte. |
| [Viewer overload](../tests/native.py) | Holding back the consumer filled the 8,192-record queue. Of 9,600 injected records, the host reported exactly 1,408 discarded. The test helper separately simulated 7 capture drops and 2 interface drops. No adapter was involved. |
| [Native profile](../tests/profile.py) | Five Linux runs each delivered and decoded 48,000 lab packets totaling 6,614,000 bytes. The median was about 56,400 packets/s. The [five reports](../sample/native-profile.json) include elapsed time, delivered and decoded counts. |
| Windows x64 | Under Wine on Linux, the packaged host and FTLC child reproduced all 48 JSON events. The host served the viewer to Chromium, replayed the PCAP and linked the 404 response to its request over MCP. Windows driver and hardware checks are pending. |
| macOS arm64 | The three executables cross-compiled to arm64 Mach-O. Execution, BPF access and performance on Apple Silicon are pending. |

Run `make native-benchmark` to repeat the offline measurement. Each process reads a fixed trace repeated 1,000 times through a test-only libpcap reader, FTLC and a JSON counter. This includes process startup, pipe transfers, event parsing and shutdown. The warm-file baseline used a different pipeline. Neither test measures interface throughput. For an authorized device, [check loopback](../native/README.md#check-loopback) and then [profile a session](../native/README.md#measure-a-session). Record OS, driver, scope, traffic mix and elapsed time with the report. A missing driver counter cannot establish zero loss.

## Scope

Censorate handles Ethernet, up to four VLAN tags, IPv4, IPv6 with up to eight supported extension headers, Ethernet/IPv4 ARP, ICMPv4 and ICMPv6 echo and selected errors, TCP and UDP. Application coverage includes these cases.

- DNS with one uncompressed question and a limited first A or AAAA answer over UDP or a single length-prefixed message on TCP port 53.
- HTTP/1.0 and 1.1 request lines for GET, HEAD, POST, PUT, DELETE, OPTIONS and PATCH, and status lines with codes 100–599. Matching assumes one outstanding request. Query strings and fragments are omitted from request evidence. The original bytes remain in a saved PCAP.
- Selected TLS records, including a split ClientHello and visible SNI, and SSH 2.0 or 1.99 identification lines.
- DHCPv4 discover, offer, request, ACK and NAK messages with a valid cookie and option structure. NTP v3 and v4 client requests and server replies with timestamp matching when possible.

The [bounded TCP decoder](TAD.md#tcp-reassembly) emits one operation per frame. It does not reconstruct arbitrary TCP streams, HTTP bodies or pipelines, reassemble IP fragments, validate checksums, decrypt traffic or classify QUIC. Flow and DNS caches each have a 2,048-entry cap with coarse eviction. Production readiness still depends on broader labeled traces, parser stress tests and physical-device validation.
