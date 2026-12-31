# Lab walkthrough and test results

The [test capture](../sample/traffic.pcap), [client log](../sample/clients.log) and [decoder output](../sample/events.jsonl) describe the same isolated run. Open the trace in the [offline viewer](../README.md#run-the-demo) to inspect the evidence.

## FTLC 0.5.9 on Censorate 0.15.4

On Linux x86-64 we rebuilt the native plugin and both WebAssembly modules at the [reviewed FTLC revision](decisions/ADR-0038-ftlc-059.md). The comparison used five sample captures, 44 captures from the YARA and ClamAV remediation lab and 11 from the Wazuh lab. Across **60 captures and 3,423 packets**, the optimized and debug builds produced byte-for-byte identical JSON lines to both the earlier FTLC 0.5.3 decoder and the portable C++ decoder.

The 82 unit tests, 6,614 short frames and independent Scapy comparisons passed. The offline viewer loaded 48,000 packets without outbound HTTP requests. The viewer and MCP preserved the recorded compiler revisions for FTLC 0.4.24, 0.5.0 and 0.5.3. All 15 controller profile comparisons agreed between WebAssembly and the native host. The fresh lwIP fixture covered capture through libpcap, holding and resuming the display, PCAP export and reading a pinned failure through MCP after the live window advanced.

Two clean builds of [b02bc78](https://github.com/HashWarlock/censorate/commit/b02bc782dd1c8915357626a507c2f0d6e78f938b) reproduced the Linux ZIP and Debian package byte for byte with the same toolchain. Both formats contained identical payloads. We unpacked and removed the package under a temporary root. It granted no capture permission and left the operator file in place. The Linux ARM64 decoder matched the sample and stream traces under QEMU on emulated Cortex-A53 and Cortex-A72 CPUs, respectively.

The unsigned Windows x64 and macOS arm64 previews were cross-compiled with Zig 0.15.2. We checked the executable formats, ZIP contents, version strings, snapshot schema and both WebAssembly modules. We did not run those previews on Windows or macOS or test a physical NIC.

The complete adapter suite passed, including 63 approval refusals. We replayed 34 signed YARA and ClamAV reports and eight Wazuh reports in the offline viewer. We also repeated the five [remediation cases](#0154-independent-remediation-verification) with each of YARA and ClamAV on fresh guests. The Linux ZIP’s MCP server verified all 34 fresh reports and matched the packet references, processes and verdicts recorded by the lab. Both scanners produced the same decisions. Each restored print-only access once and left four endpoints quarantined.

**Test conditions.** Two guest starts missed the 25-second agent deadline during parallel compilation. One live browser fixture expired before its sequence check. A separate run lacked a FreeRADIUS accounting response and stopped. We separated the lab from the build load and repeated the affected tests with the original deadlines and evidence requirements. The counts below describe one complete pair of runs. They exclude incomplete attempts and repeat runs.

## 0.15.4 independent remediation verification

The [remediation lab](remediation-adapter.md) ran five scenarios each with YARA 4.5.2 and ClamAV 1.4.6. Ten disposable Linux 6.12.117 guests authenticated over EAP-TLS with FreeRADIUS 3.2.7. Open vSwitch 3.5.0 provided independent forwarding observations. Each guest first used a rejected certificate, then its enrolled certificate. Each detected a harmless executable marker in the process that tried to contact Finance. All ten quarantines took effect.

| Case per scanner | Independent evidence and decision | Final access |
| --- | --- | --- |
| Approved replacement | New running image, pinned policy and benign result. A separate rollback approval led to a successful new print job. | Print only |
| Service reported success but repair failed | The original image still matched. The supervisor withheld the rollback approval and sent no restore command. | Quarantine |
| Earlier report presented again | An authentic observation belonged to an earlier challenge. The verifier rejected it despite a current receipt. | Quarantine |
| Report withdrawn after approval | The operator approved the clean image. The adapter found the report missing at release and withheld dispatch. | Quarantine |
| Rollback acknowledged but unapplied | The repair was valid. The switch kept the restricted role and printing stayed blocked. A retry needs fresh approval. | Quarantine |

In the YARA failed repair capture the service returned a completion receipt at frame **47**. The endpoint publisher associated the still-marked executable with the Finance SYN at **53**. A fresh receipt lookup succeeded at **69**. Frame numbers can vary with the guest and capture. The job and the lookup were both genuine. The new observation of the running image determined the outcome.

Together the runs recorded **34 signed endpoint reports**, **60 independent switch observations**, **70 signed authentication and accounting pairs** and **170 service checks**. Of 14 acknowledged commands, all ten quarantine commands and two of four rollback commands took effect. All ten sessions kept Finance blocked for the printer and printing blocked for the guest. The separate control endpoint retained Finance. The archived cases use the same role, service, evidence and approval checks with different keys and policies. Journal replay rejected altered evidence, a changed capture and substituted or missing trust pins.

A separate Wazuh 4.14.12 manager and agent regression used the managed lab's simulated identity and switch publications. The new journal retained the order of publication, intent and release within one second. Replay recovered a successful rollback, a persistent detection with no rollback and an old challenge with no quarantine. The manager also rejected the wrong agent key. Its eight endpoint reports and 35 service checks are outside the totals above.

The service and approval authority were lab fixtures. The exercise validates the contract with two endpoint scanners and one simulated repair source. It does not establish physical switch support, compatibility with an enterprise repair API or whole-device recovery.

## 0.15.3 inventory and device posture

A fresh [readback run](#0152-independent-controller-readback) produced 12 captures across four disposable Linux guests. FreeRADIUS, YARA and Open vSwitch supplied the session, security and switch evidence. Each guest started with the lab marker. The [inventory replay](inventory-adapter.md#check-conformance) paired each capture with two synthetic, separately signed reports and the original signed endpoint verdict. The reports were assigned independently for testing and had no influence on the switch.

| Guest workflow | Captures | Current report and comparison | Actual switch outcome |
| --- | ---: | --- | --- |
| Normal quarantine and rollback | 4 | Active and compliant. The initial marker still warranted investigation. | Printing returned after verified repair and approved rollback. |
| Quarantine acknowledged only | 2 | Active and noncompliant. The sender still matched. | Printing remained available. |
| Rollback acknowledged only | 4 | External retirement conflicted with active manual registration. Compliance withheld. | The guest stayed quarantined. |
| Accounting advanced alone | 2 | Manager MAC differed. Compliance withheld. | The switch retained Print only. The supervisor held the case before accepting the last service round. |

The replay preserved all 12 endpoint verdicts and their frame numbers. Six matched records linked to sender packets. The six conflicting records had no sender link. All 12 still required separate session proof. `make inventory-test` also checked failed signatures, wrong scope, sequence reuse, missing and expired files, manual edits, live fixture updates, and the local viewer's expiry and packet navigation. These checks cover the two reference publishers. Vendor collectors and physical hardware remain unverified.

## 0.15.2 independent controller readback

The [readback lab](readback-adapter.md) used four disposable Linux 6.12.117 guests, FreeRADIUS 3.2.7, Open vSwitch 3.5.0 and YARA 4.5.2. Each guest received Access-Reject for an unregistered certificate and Access-Accept for the enrolled one. All six supervised commands received a CoA-ACK. Three changed the forwarding rules. Censorate detected the other three without repeating a write.

| Scenario | What the independent reader and service checks found | Decision |
| --- | --- | --- |
| Apply both requests | Print stopped during quarantine. Remediation succeeded. After a clean recheck and separate rollback approval, printing returned and remediation closed. | `restoration_verified` |
| Acknowledge quarantine without applying it | With readback missing, the journal stayed unresolved across restart. The next switch sample showed Print only and a second print job succeeded. | `quarantine_absent` after one dispatch |
| Acknowledge rollback without applying it | Printing remained blocked. The remediation service still returned the original repair receipt. | `still_quarantined` and a new approval required for retry |
| Advance accounting alone | Accounting reported Quarantine. The switch still permitted printing. The supervisor stopped before accepting the last service round. | Held for `role_disagreement` |

The replay checked 22 independently signed switch observations, 26 signed authentication and accounting pairs, 12 signed endpoint reports and 55 accepted service checks. Each accepted round covered printing, Finance, a guest, an unaffected control client and repair. The terminal viewer followed every report to its cited TCP SYN. The private packet MCP fixture withheld recommendations for earlier, missing, moved and contradictory observations.

The observer queried private OVSDB and OpenFlow sockets. Session metadata, the NAS, operator approvals, the test marker and failure injection were lab fixtures under one administration. These results test software forwarding and recovery. They leave physical hardware, vendor APIs and production credentials unqualified.

## 0.15.1 authentication and accounting

The [identity lab](identity-adapter.md) used seven disposable Linux 6.12.117 guests with YARA 4.5.2, FreeRADIUS 3.2.7 and Open vSwitch 3.5.0. Each guest first tried an unenrolled certificate from the same CA. All seven attempts returned Access-Reject. The enrolled certificate succeeded in all seven runs and once more for the new session after Stop. The publisher checked 37 signed pairs of authentication and accounting records. The lab verified 14 signed endpoint reports, 60 service checks and four supervised changes across these seven cases.

| Scenario | Observed control result | Effective role at the end |
| --- | --- | --- |
| Verified repair | Quarantine and separately approved rollback both verified. Printing returned and remediation closed. | Print only |
| Revoked before rollback | A clean scan and a saved approval could not override revocation. One dispatch. | Quarantine |
| Port moved | Accounting changed to port 9. The approval for port 8 was blocked. | Print only |
| Missing collection | An interim update skipped a sequence. No dispatch. | Print only |
| Stop and new login | LAB-01 stopped. The switch returned to Onboarding. The guest authenticated as LAB-02. No old approval carried over. | Print only |
| Failed repair | The remediation service replied but the marked image remained. One dispatch. | Quarantine |
| Replayed evidence | A real signed report for another challenge was refused. No dispatch. | Print only |

In the restored run the marked process attempted Finance at SYN **15**. SYN **32** confirmed the attempt remained blocked in quarantine. The repair receipt appeared at **47**. The clean recheck cited **53** and the post-rollback check cited **82**. The guest's Finance connection stayed blocked while a separate control client retained access. The replay checked all three signatures for every collection and matched the journal records to the published bytes. The offline TUI opened the cited packet for every signed endpoint report. The independent packet MCP fixture changed from a verified role match to a withheld recommendation on revocation.

Only the private lab changed access. Approvals, issuer administration, revocation, port movement and collection loss were controlled fixtures. The test used EAP-TLS through a virtual serial relay, emulated NAS accounting and a software datapath. Physical 802.1X, production certificate management and switch hardware remain unverified.

## 0.15.0 integration checks

The [catalog](integrations.md) checked six bindings across four families and three pinned controller plans. A fourth synthetic profile changed the model, revision and role mapping. The existing host and the new checker produced identical plans. A changed digest, incompatible software, missing readback or missing restoration blocked planning. The tests also rejected executable selectors, undeclared capabilities and cross-family contracts.

A fresh `make managed-wazuh-compare` run using the checked registry repeated the three cases below for all three engines. Six quarantines and three verified restorations accounted for all nine changes. Three replays produced none. All 90 service checks agreed. MCP rejected 18 swapped pins. The offline TUI verified 24 signed reports, opened the matching packets and rejected nine mismatched pins. The separate Wazuh enrollment test produced zero signed alerts. The existing reviewer binary matched the previous Linux build byte for byte.

The maximum packet-to-socket offsets in this run were 41.933 ms for ClamAV, 70.401 ms for YARA and 158.206 ms for Wazuh. These results cover disposable guests, real software services and a virtual switch. They do not qualify physical hardware or site enforcement.

## Wazuh manager and agent

The [Wazuh adapter](wazuh.md) used the 4.14.12-1 amd64 packages in two separate Linux 6.12.117 guests per case. The Wazuh stable repository metadata dated 22 December 2026 verified with key fingerprint `0DCFCA5547B19D2A6099506096B3EE5F29111145` obtained from Wazuh over HTTPS. The compressed index and both archives matched the signed metadata. The packages report version 4.14.12, stage `rc2`, commit `885499b`. This check relies on the vendor's published key.

The separate wrong-key boot produced Wazuh remoted error **1404** for agent 001 and zero signed alerts. The valid runs used authenticated agent traffic. The adapter rejected modified witness and manager envelopes, a previous alert paired with a new process, the wrong sequence and the wrong proposal. `make wazuh-test` also verified two explicit verdicts and 46 refusals, including re-signed conflicting facts, stale data, changed enrollment, lost evidence and unsupported versions.

| Case | Evidence from PR-01 | Actual result |
| --- | --- | --- |
| Verified repair | Rule 110201 matched the marked image at SYN 15. In quarantine, remediation returned a receipt at frame 47. Rule 110202 matched the approved replacement at SYN 53. The separate receipt lookup succeeded at 68. | Two approved changes. Printing resumed at frame 77. Finance remained blocked at 82. The control client reached Finance at 88. |
| Failed repair | The service returned a receipt, but the recheck still matched 110201. | One change. Printing stayed blocked and the endpoint stayed quarantined. |
| Replayed report | A genuine signed report cited one packet. Its challenge differed from the next proposal. | Zero changes. The original Print only role remained in force. |

`make managed-wazuh-compare` repeated these three cases with ClamAV 1.4.6, YARA 4.5.2 and Wazuh 4.14.12. The nine sessions agreed on all access decisions, final roles and service outcomes. Wazuh contributed eight verified reports, two quarantines, one restoration and 30 journaled service checks. All three providers together produced 24 reports, nine changes and 90 service checks. MCP refused all 18 exchanged provider pins. The unmodified Linux MCP binary from `b0c961a` verified all 24 reports and cited the same frames. The offline TUI also verified all 24 reports, opened the matching frames and rejected a mismatched pin in each of the nine sessions.

The largest packet-to-socket difference was 38.433 ms for Wazuh, 56.904 ms for ClamAV and 50.706 ms for YARA. In two Wazuh samples the manager clock placed detection up to 394 ms before the guest's socket timestamp. The adapter preserved the timestamps and checked the signed event digest under its two-second skew allowance. Issue times followed socket observation by 3.34 to 4.21 seconds in the Wazuh run, including service trials. These figures describe a controlled QEMU TCG lab. They cannot predict production latency.

The lab exercised FreeRADIUS 3.2.7, a test NAS and Open vSwitch 3.5.0 with simulated session facts and approvals. It used a harmless marked executable, an explicit replacement rule and a separate telemetry network. A privileged guest compromise, production malware coverage and physical enforcement remain untested.

## Evidence provider adapter

After extracting the [common publisher](evidence-provider.md), `make provider-contract-test` ran a synthetic producer with no scanner or Linux socket collector. The native MCP reader verified the signature and cited frame 25 for each verdict. Only malicious prompted quarantine review. The producer withheld output for missing digests, conflicting events, stale or future times, an unknown verdict, invalid requests, a different key and sequence rollback.

A new `make managed-compare` run repeated all six cases below with the shared publisher. Both engines produced the same access decisions. The prior Linux reader from `b0c961a` and the offline TUI verified all 16 reports. Both reviewers rejected the six exchanged pins. All 60 journaled service checks passed. The maximum observed packet-to-socket difference was 55.571 ms for ClamAV and 69.515 ms for YARA under controlled guest clocks. That two-scanner run used no remote feed. The separate Wazuh run above exercises the manager path.

## Managed Linux endpoint

The [managed endpoint lab](managed-endpoint.md) ran `make managed-compare` on six isolated x86-64 Linux 6.12.117 guests under QEMU TCG. Each engine scanned a real running executable using a different harmless test rule. Both saw the same marked and replacement image digests. The test used FreeRADIUS 3.2.7, the test NAS and private Open vSwitch 3.5.0.

| Scanner | Guests | Verified reports | Quarantines | Restores | Journaled service checks | Largest packet-to-socket difference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ClamAV 1.4.6 | 3 | 8 | 2 | 1 | 30 | 62.148 ms |
| YARA 4.5.2 | 3 | 8 | 2 | 1 | 30 | 73.300 ms |

Each initial report failed verification under the other guest's public key in MCP and the TUI. Each correct pin verified, and the viewers agreed on all 16 packet links. The previous Linux MCP package from `b0c961a` also replayed all 16 reports, including the eight from YARA. The supervisor rejected wrong policy digests. Each suite also checked altered bytes, wrong keys, incorrect asset and site, unsigned substitution and ten changes to journals or captures. The largest time differences were within the 250 ms matching window. These are individual observations under controlled guest clocks, with no claim about relative scanner speed.

For both engines in the restored case, PR-01's first marked connection matched frame 15. Finance was already denied. Quarantine blocked print too and allowed repair. The replacement had the expected digest and no rule match at frame 53. The adapter verified the receipt separately, restored Print only and confirmed a new print job. Finance stayed denied to PR-01 while the independent control still reached it. In a second guest a successful repair response left the marked image in place, so the supervisor withheld restoration. A third guest supplied a valid signature for an earlier proposal. The supervisor sent no change.

Frame numbers belong to this run. Clock synchronization, keys, rules, approval and session facts are lab controlled. These results establish functional behavior on a virtual endpoint. Physical port binding, endpoint fleet management and detection rates on real threats remain untested.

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

Two isolated lwIP hosts generated fresh Ethernet traffic. The UI showed the first 11 frames while the pipe remained open. All 48 events matched the native FTLC decoder, and the exported PCAP matched the input byte for byte. A 4,512-packet replay retained frames 417 through 4,512. The integration test also covers key and origin checks, a missing input, idle stop, restart and client shutdown during an open MCP stream.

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

## Cloud device validation

Censorate 0.4 ran on a managed x86-64 Linux VM using two disposable unprivileged containers. The packaged helper opened `eth0` on a private virtual Ethernet bridge. The sender used ordinary TCP and UDP sockets. The test used the production capture path and Linux libpcap counters. No physical port was assigned. The [measured counts](../sample/cloud-validation.json) include the original 0.3 burst trials and the final 0.4 run.

| Outbound UDP workload | Sent | Peer socket | FTLC decoded | libpcap capture drops |
| --- | ---: | ---: | ---: | ---: |
| 0.3, three burst trials | 24,000 | 24,000 | 22,871 | 1,129 |
| 0.4, three burst trials | 24,000 | 24,000 | 24,000 | 0 |
| 0.4, steady for 30 seconds | 120,000 | 120,000 | 120,000 | 0 |

Each datagram carried 512 bytes. Each burst trial sent 200 packets every 50 ms for 40 bursts. The 0.3 trials reported 911, 192 and 26 capture drops respectively. Linux 0.4 requests an 8 MiB libpcap buffer, uses a 25 ms packet buffer timeout and drains full batches before waiting again. The receiver socket used the same requested 4 MiB buffer for both versions. A preliminary 0.3 run with the smaller default receiver buffer lost packets at both the receiver and capture stages. A subsequent short steady run passed with either build. This is why the test distinguishes peer delivery from capture loss.

The steady sender delivered approximately 4,000 packets/s during the load. The 35-second `profile` also counted idle time before and after the 30-second load, so its reported average was about 3,425 packets/s. All four 0.4 trials returned zero sysfs RX/TX errors and drops. The libpcap interface-drop field was unavailable. Traffic outside the UDP filter appears in the sysfs totals. These results describe this virtual link and load only. The viewer and MCP tests below ran separately at low rates.

- The browser received 18 live frames, including two real QUIC Initial datagrams from curl on UDP port 18443. The peer intentionally accepted UDP without replying. The attempt timed out before an HTTP/3 connection could form. The saved PCAP, native decoder and offline WebAssembly replay produced identical events.
- In a separate 14-frame live TCP session the MCP graph linked the 404 response at frame 10 to GET /missing at frame 8. Frames 4 and 6 contributed the earlier request bytes. The browser and MCP use independent frame numbers.
- Under Wine, the Windows x64 package matched Linux on the actual cloud PCAP and synthetic stream and QUIC cases. The Apple Silicon executables were checked for Mach-O arm64 format only. Native Windows, macOS, physical port behavior and maximum sustainable rates remain open.

Run [the device suite](build.md#validate-a-live-virtual-interface) to repeat the measurements. On a separate authorized Linux host use [the physical port checklist](../native/README.md#measure-a-session). Record the backing hardware independently. Cloud VMs can expose virtual devices on a PCI bus.

## Censorate 0.5 checks

The [operator trial](operator-test.md) covers four lab cases. The browser checks produce the files and verify matching MCP citations. Human performance remains unmeasured.

- The live fixture test filtered to response 20, pinned it with request 19, then fed another 4,464 packets. The live list began at frame 417 after rotation. The saved snapshot still opened on frame 20. Both the viewer and MCP reached frame 19 by the original reference.
- The offline browser exported a 404 and three contributing frames with nonconsecutive IDs. The default file omitted the path and addresses. Opting into details preserved the request line. An absent contributor remained unavailable in the viewer and graph. The readers rejected unsupported versions, unrelated events and invalid fields.
- The packaged Linux viewer pinned a live 404 on an isolated Docker bridge. The same four-frame file opened in the offline metadata view and the read-only graph. It included the GET and two earlier TCP contributors. A separate 30-second trial delivered 120,000 UDP packets, followed by 24,000 across three burst trials. All were decoded. The capture library reported zero capture drops and did not supply a usable interface-drop count. These trials do not establish physical throughput.
- The Windows x64 and macOS arm64 0.5 previews were cross-compiled on Linux. Native OS capture remains unverified.

## Censorate 0.6 checks

- The native debug and optimized decoders matched the checked-in events for the 48-frame fixture. The viewer suite compared all 48 selections with MCP after a WebAssembly decode. It also checked 403 and 502 responses, page controls, timeline PNG export and four redacted operator cases.
- The [timeline tests](../tests/test_timeline.py) distinguish independent pipelined replies, unmatched statuses, protected QUIC, incomplete input, missing metadata and an evicted request. A clock reversal starts a separate flow. An unavailable timestamp produces no duration.
- The live Linux virtual bridge test compared a split HTTP request and 404 using the captured PCAP and again using a four-frame snapshot. The earlier segments remained linked. Only the PCAP had timing. A separate helper and decoder profile delivered and decoded 120,000 steady datagrams and 24,000 across three burst runs, with zero capture drops reported and no usable interface-drop counter. These counts do not measure timeline rendering or agent query throughput.
- Windows x64 and Apple Silicon executables were cross-compiled. Native OS testing and physical hardware qualification are pending. The [operator trial](operator-test.md) still requires human participants.

## Scope

Censorate handles Ethernet, up to four VLAN tags, IPv4, IPv6 with up to eight supported extension headers, Ethernet/IPv4 ARP, ICMPv4 and ICMPv6 echo and selected errors, TCP and UDP. Application coverage includes these cases.

- DNS with one uncompressed question and a limited first A or AAAA answer over UDP or a single length-prefixed message on TCP port 53.
- HTTP/1.0 and 1.1 request lines for GET, HEAD, POST, PUT, DELETE, OPTIONS and PATCH, and status lines with codes 100–599. Responses are linked in order to up to eight separately observed request lines. Interim responses preserve the request. Query strings and fragments are omitted from request evidence. The original bytes remain in a saved PCAP.
- Selected TLS records, including a ClientHello split across records and segments and visible SNI, and SSH 2.0 or 1.99 identification lines.
- The first supported QUIC v1 or v2 long header of a datagram, including Initial, 0-RTT, Handshake and Retry. Short headers, version negotiation and later coalesced packets are outside scope.
- DHCPv4 discover, offer, request, ACK and NAK messages with a valid cookie and option structure. NTP v3 and v4 client requests and server replies with timestamp matching when possible.

The [bounded TCP decoder](TAD.md#tcp-reassembly) emits one operation per frame. It does not reconstruct arbitrary TCP streams, HTTP bodies or multiple operations coalesced in one TCP segment, reassemble IP fragments, validate checksums or decrypt traffic. Flow and DNS caches each have a 2,048-entry cap with coarse eviction. Production readiness still depends on broader labeled traces, parser stress tests and physical-device validation.

## Censorate 0.7 Linux beta

On Debian 13 x86-64, the ZIP and unpacked Debian files matched. A clean, unprivileged `dpkg --root` test exercised the launcher symlink, the expected offline-only permission state and negative checks for a missing asset and denied helper execution. A second check copied that installed tree into a fresh isolated lab, enabled only the restricted helper and verified member and nonmember preflight results. It captured, stopped, exported, reopened and compared the evidence in the TUI and MCP. Purging the temporary package root left the separate operator file alone. This does not exercise system-wide APT dependency resolution. See [the Linux guide](linux.md).

The 29 automated tests, native fixture suite, fresh network-stack test, viewer checks and Linux device suite passed. The device suite included 120,000 steady UDP datagrams and three separate bursts of 8,000 each. Windows x64 and macOS arm64 were cross-compiled on Linux. Native execution on those systems remains outstanding.

### Viewer and agent behavior

Two separate 30-second outbound tests each sent 120,000 UDP datagrams on a private Linux virtual bridge. The client used 512-byte payloads, one flow and 4,000 datagrams/s. Both ran on the same cloud machine as the inbound endurance tests. For the TUI measurement, the browser's local worker used a persistent test connection to the container for `/next`. Each receiver and decoder counted all 120,000. The viewer reported zero queue drops. Each window evicted 115,904 older entries and retained the latest 4,096, about **1.02 seconds**. MCP rejected a request for expired packet 1.

| Measurement | Samples | Median | 95th percentile | Maximum |
| --- | ---: | ---: | ---: | ---: |
| Newest packet age at browser animation callback | 122 | 112.4 ms | 202.7 ms | 556.6 ms |
| Interval between displayed updates | 121 | 249.7 ms | 261.7 ms | 390.5 ms |
| `capture_summary` | 116 | 17.1 ms | 38.2 ms | 134.1 ms |
| `diagnose_flow` | 116 | 10.6 ms | 16.3 ms | 81.4 ms |
| `flow_timeline` | 116 | 7.0 ms | 11.9 ms | 19.9 ms |
| `memory_search` | 116 | 112.6 ms | 160.8 ms | 207.1 ms |

The TUI measurement covers the newest displayed packet before paint. It does not measure the age of every packet in a batch. MCP measured sequential stdio round trips with a full window, including JSON processing. Search requested one packet result. Timeline and diagnosis referenced the active flow. These numbers include the lab transport. They say little about different protocols, hardware, simultaneous clients or higher rates.

**Slow consumer control.** The initial 30-second browser run launched Docker exec and curl for every poll. The helper delivered all 120,000. The viewer decoded 105,978 and reported 14,022 queue drops. The 95th percentile newest-packet age was 2,121.3 ms. The separate MCP run decoded all 120,000. Changing only the polling approach in the follow-up removed the observed queue loss in that trial. No production queue limit was raised. A stalled consumer can lose records before the rolling window. Watch queue drops and pin an exchange promptly. See [how to reproduce both conditions](build.md#linux-beta-validation).

### Preserving evidence across rotation

The operator pinned a split GET and an HTTP 404 at frames 7, 9, 11 and 13 on a private virtual link. The peer then received 32,000 UDP datagrams over eight seconds with no sequence discontinuity. Including setup and other link traffic, the live browser decoded 32,020 frames with zero reported capture and viewer queue drops. The interface-drop count was unavailable. Stopping left frames 27,925–32,020 in the rolling window. The operator could still save the pin, reopen it and reproduce the same four citations with the native MCP server. The pin belonged to the browser tab until explicitly saved.

### The missing receipt

A separate, 50-frame live test used a fictional box office. An engineer wanted to know why the service looked healthy when a customer could not retrieve the receipt for order 1042. The recording used cleartext HTTP/1.1 between two lab peers.

| Question | Evidence | Decision |
| --- | --- | --- |
| Was the server reachable? | Health request 7 received HTTP 200 in 9. | Repeat the customer’s actual request. |
| What did the client send? | Segments 20, 22 and 24 completed `GET /v1/receipts/1042`. Frame 26 returned 404. | Compare the path with the application's routing table. |
| What can a teammate verify? | The four-frame redacted snapshot retained the same links and HTTP status over MCP. | Share the failure classification without the path, order number, packet bytes or timing. |
| What caused the mismatch? | Outside Censorate, the client setting supplied `/v1/receipts/` and the test server listed `/v2/receipts/{order}`. | Change the client base path and retry the same order. |
| Did the fix work? | Frames 36, 38 and 40 completed the new GET. Frame 42 returned 200. The test client read order `1042` and receipt `R-1042` from the response body. | Send the corrected link in the story. |

The native decoder agreed with the browser on all 50 events. The viewer and read-only graph agreed on the diagnoses. The application check and client result are separate evidence. A 404 cannot explain routing policy and a 200 alone cannot verify receipt contents. This exercise used a disposable fixture with no production traffic. Its frame numbers belong only to that recording.

### Reproducible packages

Two clean builds from `9f4cc2aa7f7c9bfbedaf21599fb2ccd1b83c5890` using the same toolchain produced byte-identical Linux ZIP and Debian packages. The tested SHA-256 digests follow. They identify these files without authenticating the publisher.

```text
59a44b988517def578144df4623d790138aead786eafdaa8ece3c4ca525c1741  Censorate-Linux-x86_64.zip
9d0f9f114ef670bf34a99fc416c459817ef3727bbdbe514a2335615b6e1b1b0f  censorate_0.7.0~beta1_amd64.deb
```

### Inbound endurance

Two independent private Linux virtual Ethernet bridges ran concurrently for one hour each. Each sender targeted 4,000 UDP datagrams/s on one flow with 512-byte payloads, about 16.384 Mbit/s of payload per link. The host shared a four-CPU quota and 16 GiB memory limit with other development work. Each profile kept one helper and one native decoder running throughout. The 3,610-second profiles include readiness and drain time in addition to 3,600 seconds of traffic. See [aggregate counters](../sample/linux-beta.json) and the [repeatable procedure](build.md#linux-beta-validation).

| Schedule | Sent | Received by socket | libpcap received | Helper delivered | FTLC decoded | Capture drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 every 1 ms | 14,400,000 | 14,400,000 | 14,400,000 | 14,400,000 | 14,400,000 | 0 |
| 200 every 50 ms | 14,400,000 | 14,400,000 | 14,400,000 | 14,400,000 | 14,400,000 | 0 |

| Schedule | Host CPU seconds | Child CPU seconds | Host peak RSS in KiB | Largest child peak RSS in KiB |
| --- | ---: | ---: | ---: | ---: |
| Steady | 199.29 | 111.06 | 9,660 | 12,876 |
| Bursts | 211.33 | 109.27 | 9,864 | 12,768 |

CPU seconds include user and system time. The host is the `profile` process. Child CPU time combines the helper and decoder. Their peak memory figures cannot be added to obtain a simultaneous memory peak. Neither receiver reported a sequence discontinuity. The socket and capture observations are independent. Whole-interface sysfs counters included other traffic and reported zero RX or TX drops and errors. The libpcap interface-drop field was unavailable.

These runs establish a baseline for this virtual setup. They do not measure the TUI, MCP, mixed protocol workloads, maximum throughput or physical NIC behavior. The slow viewer trial above demonstrates why matching helper and decoder counts alone cannot establish what an operator will see.

## Censorate 0.8 delayed review

The operator enabled [failure history](failures.md) before starting capture. The packaged viewer and a separate MCP server observed one private Linux virtual Ethernet link. An HTTP GET spanned three TCP segments. The server replied 404. Nobody selected the exchange or pinned a packet. The sender then transmitted 720,000 numbered 512-byte UDP datagrams in 180 seconds. The receiver saw all 720,000 with no sequence discontinuities. Other frames included the HTTP exchange and control traffic.

The harness began review 185.299 seconds after observing the response. The elapsed interval includes setup for the load, draining and stop. The snapshots themselves have no timestamps.

| Measurement | Viewer | Independent MCP process |
| --- | ---: | ---: |
| Decoded frames | 720,045 | 720,053 |
| Frames rotated out | 715,949 | 715,957 |
| First remaining frame | 715,950 | 715,958 |
| Frames in the packet window | 4,096 | 4,096 |
| Request segments | 7, 9, 11 | 15, 17, 19 |
| HTTP 404 | 13 | 21 |
| Cases retained | 1 | 1 |
| Reported capture drops | 0 | 0 |
| Browser queue drops | 0 | N/A |
| Interface drops | Unavailable | Unavailable |

Both readers recovered the same four operations in order. The separate captures opened at different times and assigned independent frame numbers and capture IDs. The live MCP process rejected the expired packet and the other session's citation. The downloaded viewer snapshot reproduced its entire timeline and diagnosis in a new MCP process. This supports the conclusion that the linked request received a 404. The cause remains unknown.

See the [aggregate measurements](../sample/delayed-review.json). Repeat with `make native-retention SECONDS_PER_TRIAL=180`. The 34 automated tests and browser checks also covered unpaired responses, expired requests, pipeline ordering, redaction, a held display, separate manual pins, count and byte limits and scope enforcement. The demo's three cases matched across both readers after accounting for independent capture IDs. This run tested one failure followed by unrelated traffic at 4,000 datagrams per second. A burst of qualifying failures can fill the history much sooner. No physical NIC was tested.

The Linux ZIP matched the Debian payload. In a disposable install, capture started disabled. The group permission, denial for another user, live capture, export, replay and removal checks passed. A separate virtual device run decoded all 120,000 steady datagrams and all 8,000 datagrams in each of three burst trials. Windows x64 and macOS arm64 previews were cross-compiled on Linux and checked for the target format. Execution on those systems is unverified.

## Censorate 0.9 beta 1 and FTLC 0.5.0

The [compiler review](decisions/ADR-0012-ftlc-050.md) covers the upgrade from 0.4.24. The custom compiler listed `censorate`, `csv` and `layout`. On Linux x86-64 and WASI the generated layout report showed 184 bytes of inline state per flow, 16 per TCP cursor and 24 for six decoded TCP integers. The Linux executable was static PIE. The negative size test failed compilation as expected. Both snapshot readers accepted the previous pin and rejected an unknown revision.

### Three tries, one receipt

The 0.5.0 recording used the packaged browser viewer and an independent stdio agent on an isolated virtual Ethernet link. The 81-frame PCAP came from the viewer. The agent saw its own frame numbers. Repeat with [the test harness](build.md#reproduce-a-receipt-incident). Numbers and timing change on each run.

| Viewer frames | Observation | Conclusion |
| --- | --- | --- |
| 17, 19, 21 → 23 | The split receipt GET received 503 | First failure on flow 4 |
| 38 and 52 | Two more 503 responses on new connections | Three failed flows over 5.65 seconds |
| 63 | A GET for `/health` received 200 | The receipt incident stayed open |
| 71, 73, 75 → 77 | The receipt GET received 200 after 31.31 seconds | One matching retry succeeded |

The independent MCP session linked responses 31, 46 and 60 to the later success at 85. It rejected a citation from the viewer. The lab client checked order 1042 in the response body. The packet analyzer did not infer the order from the status code. Replaying the viewer PCAP reproduced the evidence, relative intervals and grouping in MCP after normalizing the session ID. Reopening the redacted report preserved the retry timeline. No external browser requests were observed.

### Checks and performance

- All 39 Python unit tests passed. Separate provider checks, 6,614 short-frame checks, native streaming, Chromium replay, mobile layouts and all three incident layers passed. Both native FTLC builds, GCC, debug FTLC, WebAssembly and the Linux ARM64 decoder agreed on the recorded events. The old and new native decoders produced identical JSON lines for 48,000 repeated sample frames.
- The isolated Linux device test decoded all 120,000 steady datagrams at a target of 4,000 per second and all 8,000 in each of three burst trials. libpcap reported zero capture drops. Interface drops were unavailable. These are separate profile runs. The viewer and MCP recovered a four-frame failure after a separate 20,000-datagram load displaced its packets. ZIP and Debian file contents, permission checks, installed capture, export, replay and purge passed.
- QEMU 10.0.13 ran the ARM64 decoder on Cortex-A53 and Cortex-A72 CPU models. Under Wine the Windows x64 host matched the sample and recorded JSONL, exported equivalent viewer text after newline normalization and returned the same incident counts and retry. The macOS build passed arm64 format checks only. Physical NIC performance and native Windows, Apple and ARM hardware remain unverified.

For a decoder-only comparison, repeat the 48-frame sample 4,000 times after a single PCAP file header. Pin the process to one logical CPU. Run each optimized executable once to warm it, then alternate all six orders of the three builds three times. Include JSON serialization and redirect output to `/dev/null`. No capture, TUI or MCP processing participates.

| Linux x86-64 decoder | Size in bytes | Median frames/s across 18 runs | Wall time range for 192,000 frames |
| --- | ---: | ---: | ---: |
| FTLC 0.4.24 | 170,432 | 174,955 | 0.922–2.015 s |
| FTLC 0.5.0 without PIE | 171,968 | 175,332 | 0.925–1.332 s |
| FTLC 0.5.0 static PIE | 173,752 | 186,785 | 0.900–1.520 s |

Timing ranges overlapped. An initial 48,000-frame comparison without CPU affinity had the opposite ordering. These measurements do not establish an improvement in speed or a sustainable live capture rate.

## Censorate 0.9.1

Replayed four isolated receipt cases through the native incident tools and the WebAssembly viewer. A 503 followed by a matching 200 reports `possible_retry`. A different query, virtual host or health path each leave the failure at `no_success_observed`. Missing, duplicate and incomplete Host headers also stand alone. Ordinary JSONL, MCP packets and incident snapshots exclude the comparison ordinal. See [the specific checks](../tests/test_incidents.py).

On x86-64 Linux, `make test` passed 40 unit tests, both decoders, Scapy and plugin checks. The browser suite, `make native-test native-live` with the isolated helper and fresh lwIP frames, and `make native-install-test` with a temporary Debian root passed. These checks use no physical interface.

## Censorate 0.10 beta 1

On Linux x86-64, `make test` passed 46 unit tests, 6,614 short-frame checks, the FTLC provider checks and the independent packet comparisons. The Chromium suite replayed 48,000 frames and exercised the incident and snapshot views. The Linux ZIP and Debian package had identical runtime files. Installation and purge were tested in a temporary root.

- `make native-test native-live` passed with fresh traffic from the isolated lwIP lab. Newly arrived senders appeared on refresh while the packet display was held.
- `make nac-test` checked the printer move, reuse of its previous IP by an unknown sender, ambiguous and expired matches, proposed roles, citations, redacted MCP review and registry import and export. Linux persistence checks covered registration before connection, edits, retirement, restart, file permissions and stale writers.
- The packaged 0.9.1 and 0.10 beta 1 viewers and Linux MCP servers agreed on all four original HTTP replays. Only the same-target response produced `possible_retry`. The health path, different order and different virtual host produced `no_success_observed`.

The Windows x64 and macOS ARM64 previews were cross-compiled and packaged. Neither was run on its target OS in this cycle. No physical NIC, authenticator or controller participated in these tests. All role recommendations used simulated inputs.

## Censorate 0.11 beta 1

On Linux x86-64 with FTLC 0.5.0, `make test` passed 49 unit tests, 6,614 short-frame checks, the provider checks and independent decoder comparisons. `make native-test native-live nac-test` passed with isolated fixture streams, including fresh lwIP traffic. `python3 viewer/test.py` exercised the 48,000-frame replay, case imports and offline viewer.

- The DNS lab used 12 synthetic packets. Only the requester was flagged. All six packet pairs had citations. Fewer than five, cross-VLAN and stale observations produced no alert. Chromium exercised the session, quarantine and release views, including the narrow layout.
- An ephemeral Ed25519 issuer signed laboratory exports. The native MCP and browser checks exercised agreement, a different reported role, changing observations and rejection of invalid evidence. Tests included scope, signature, sequence, freshness, packet loss, duplicate certificate claims and file permissions. No production issuer or personal data was used.
- `make native-install-test` verified identical Linux ZIP and Debian payloads in a temporary installation root. Missing assets and missing privileges produced diagnostics. Purging the runtime preserved the operator file. Both Windows x64 and macOS ARM64 previews were cross-compiled and packaged. Neither ran on its target OS.

The videos use the synthetic printer and quarantine replays. No physical NIC, production RADIUS exporter, switch or access controller was tested. The quarantine exercise did not apply a policy or measure network isolation.

## FTLC 0.5.3 on Censorate 0.11 beta 1

The native Linux x86-64, WASI, Windows x64, Linux ARM64 and macOS ARM64 compilers reported `ftlc 0.5.3`. The source checkout matched `48c7655ab593d9dcc4db158b709341d89e688f54`. All five compilers registered the Censorate provider, CSV loader and layout checker. See [the upgrade decision](decisions/ADR-0016-ftlc-053.md).

- Rebuilt `make native wasm viewer check-arm64` and both preview targets. Compared the native static PIE and the two WASM files with copies built from the same application sources under 0.5.0. All three were byte-for-byte identical. The viewer and packages contain the updated compiler metadata. There is no measured throughput improvement to report.
- The 0.5.0 optimized decoder, 0.5.3 debug and optimized decoders and GCC reference emitted byte-identical JSONL for all four sample PCAPs and 48,000 frames formed by repeating the records of `sample/traffic.pcap` 1,000 times under one global header.
- `make test native-test native-live nac-test`, `python3 viewer/test.py` and `make native-install-test` passed. These include the 49 unit tests, 6,614 short frames, the isolated live pipeline, signed session checks, both labs, registry persistence and the Linux package and purge checks. The viewer exported the new revision and retained the recorded revision on import and re-export of 0.4.24 and 0.5.0 evidence. Native snapshot review also preserved both revisions.
- The packaged Windows x64 host under Wine matched the four Linux replays, the viewer after newline normalization and all six DNS alert pairs in MCP. QEMU ran the ARM64 decoder on Cortex-A53 and A72 models. The macOS preview was cross-compiled and checked for file format and package contents only. Native Windows, Apple hardware, physical NICs, production RADIUS and enforcement remain untested.

The two videos predate this compiler update. The quarantine exercise and the printer and visitor policies were rechecked with 0.5.3.

## Censorate 0.12 beta 1 · FTLC 0.5.3

The Linux run covered 53 unit tests, 6,614 short-frame checks, the native replay and isolated live suites, browser parity with the native engine, a 48,000-frame replay, and the packaged Debian installation and removal checks. The Debian and Linux ZIP runtime payloads matched. Installation granted no capture rights automatically.

- The offline exercise passed the ordinary assignment, readback, restoration, fresh join and withdrawal sequence plus 14 alternate paths. These include lost responses, failed restoration, changed attachments and expired approvals. The native MCP server reconstructed browser exports and rejected inconsistent evidence.
- The Linux signed accounting test used a synthetic signer. It checked reported role transitions and reversals on a continuing binding and suppression when that binding or source could no longer be trusted. No site controller participated.
- `make admission-wire LWIP_DIR=/path/to/lwip` generated 43 Ethernet frames and recorded 20 service checks using isolated lwIP endpoints. Seven requests received replies. The virtual switch explicitly dropped 13 requests, with no delivery at the destination. The printer reached the print fixture only during its two Print only phases. It never reached finance. The guest never reached print. The independent finance control succeeded in all five phases. These were UDP fixtures, with the lab supplying role decisions. Actual application access and physical switch enforcement remain unverified.
- Under Wine the Windows preview matched five Linux replays, the offline viewer and the DNS alert, and reviewed a lab audit. Linux ARM64 checks ran under QEMU, including an admission replay on the emulated Cortex-A53. The macOS ARM64 preview was cross-compiled only. Physical NIC throughput and native Windows and macOS operation remain untested.

See the [admission exercise](admission.md) and [pilot criteria](roadmap.md) before assessing readiness for a site trial.

## Censorate 0.12.1 · Controller compatibility

- On Linux x86-64, `make test` passed 69 unit tests, including 16 controller tests, plus the FTLC provider, Scapy comparison and 6,614 short-frame cases. The native, fresh-stream, NAC and offline viewer suites also passed. FTLC stays at 0.5.3. Snapshot decoder metadata stays at 0.12.0 because this change affects controller review only.
- The [native suite](../tests/test_controller.py) checks the independent virtual switch fixture, missing capabilities, software and role drift, invalid inputs, custom roles, exact pins and the restricted MCP tool. [Chromium](../tests/profile_browser.py) compared 15 reports with the native CLI, including blocked cases. File import, export, invalidation and five screen widths passed. All six bundled input files also passed the [JSON Schema](controller-v1.json).
- The [private lab](controllers.md) tested Filter-Id, the candidate Aruba VSA and the example VSA through FreeRADIUS 3.2.7 and Open vSwitch 3.5.0. Across three runs, 120 probes produced 48 replies and 72 counted drops. Each run checked 10 phases, including a lost acknowledgment, rejected restore, verified retry, stale session and reconnect. The TUI linked all 30 recorded states to packet evidence and each profile to its checked input pair.
- The Linux ZIP matched the Debian payload. Installation, missing target detection and removal passed in a private dpkg root. The Windows preview under Wine matched the three native reports, five decoder replays and offline viewer. ARM64 Linux decoder replay passed under QEMU. The macOS ARM64 build was cross-compiled only.
- This exercise used private virtual interfaces, an emulated NAS and UDP service fixtures. It establishes no physical switch capability, site authorization, crash recovery guarantee or throughput rating.

## Censorate 0.12.2 · Worker restart and quarantine

- On Linux x86-64, `make test` passed 82 unit tests, including 13 [transaction checks](../tests/test_recovery.py), plus FTLC provider, Scapy and 6,614 short-frame checks. Native host, fresh traffic, admission, identity, NAC and offline browser tests passed. The existing controller lab repeated all three profiles, 120 service probes and 30 recorded states.
- The [recovery experiment](recovery.md) killed and restarted a native worker in 15 independent cases. The two runs produced matching totals of 225 UDP probes, 90 replies and 135 counted drops each. The final run recorded 468 frames and 21 Change-of-Authorization dispatches. Five cases verified the previous role, one remained quarantined after a duplicate ID, and nine required operator follow-up. No case replayed a previous dispatch on restart.
- In `rejected` the replacement verified print denial at frame 32 and remediation access at 37–38. In `retry`, after explicit lab operator approval, print replied at 46–47 and the remediation rule dropped 52. The continued finance control and guest denial were checked at each full checkpoint. When the supervisor withheld remediation evidence, the reviewer flagged the case.
- The [offline browser suite](../tests/recovery_browser.py) exercised recovery links, five viewport widths, invalid imports and parity between native, WASI and read-only MCP reports. Each exported journal was reviewed against its own recording. The original compressed and Debian Linux packages had identical installed payloads. The Windows preview under Wine matched both recovery reports, the five packet replays, viewer, admission audit and controller reports. Linux ARM64 decoder checks passed under QEMU. The macOS preview was cross-built only.
- The native worker used owner-only local files, directory locking and atomic replacement. Only the worker was killed. The synthetic operator, emulated NAS, private Open vSwitch and service fixtures survived. These checks provide no evidence about a site controller reboot, host power loss, physical device performance or real application access. FTLC remains at 0.5.3 and the packet snapshot decoder remains 0.12.0.

## Censorate 0.13 development · HTTP service segmentation

- On Debian 13 x86-64 the [service lab](segmentation.md) completed four checkpoints on a private Open vSwitch with FreeRADIUS, a simulated NAS and four lwIP stacks. Across 20 fresh connections, eight linked HTTP request and response pairs completed and twelve SYNs hit exact drop rules. The guest stayed blocked at each checkpoint and the independent finance control received its invoice. Frame counts varied with TCP acknowledgments.
- The native service tests exercised 69 checks including missing replies, unexpected access, changed sessions, receipt mismatches and missing restore approval. The disconnected browser followed all 28 evidence links and checked five viewport widths. The read-only MCP journal response matched the native review. In a separate PCAP session MCP linked the remediation response to its request.
- The Python-free comparison matched all 48 public fixture events in FTLC and GCC. The 82 unit tests, 6,614 short frames, Scapy comparison, NAC, live fixture, controller and recovery replay checks passed. One concurrent run stopped on an unconfirmed guest rejection. After allowing three seconds for login replies and keeping the one-shot change timeout, the sequential rerun passed all 15 recovery cases and all 120 existing controller probes. The first failure's cause was not established.
- The native Linux ZIP and Debian payloads matched in an isolated installation and purge test. Windows x64 was cross-compiled and its native launcher was verified in the ZIP. No Windows execution, physical NIC, hardware controller, real site policy or production approval was tested.

## Censorate 0.13.0 · Application and packet evidence

The [six-case lab](segmentation.md) ran on cloud Linux x86-64 with FTLC 0.5.3, four lwIP 2.2.1 instances per case, FreeRADIUS 3.2.7, a simulated NAS and private Open vSwitch 3.5.0 dummy ports. The final recording contained 1,304 frames. All 75 application trials were accounted for. There were 45 counted SYN drops, 29 linked HTTP replies and one forwarded request without a reply. The 15 guest probes were denied. The independent control returned its invoice at all 15 completed checkpoints.

| Recording | Frames | Transition probes | Observation |
| --- | ---: | ---: | --- |
| Restored | 350 | 245 | The old print and remediation streams were blocked at frames 140 and 327. A fresh print job succeeded after approval. |
| Outage | 193 | 135 | Request 188 received HTTP 503 at 189. No restore was sent. |
| Missing | 213 | 155 | Request 208 had no reply. The first FIN followed 2.079 seconds later. |
| Late | 188 | 130 | Request 182 received HTTP 201 at 184 after 2.119 seconds. The 1.5 second threshold prevented restoration. |
| Rejected | 214 | 115 | The NAS returned CoA-NAK. Readback and all five probes confirmed quarantine. |
| Interrupted | 146 | 110 | The worker received SIGKILL after readback. The persisted result remained inconclusive and the journal remained unresolved. |

The monitor issued 890 SYN probes in 178 five-path rounds across seven role changes. Each included a period with both printer paths closed. No round exposed both services. Each attempted request on a previously open connection hit a counted drop. The fixture then aborted the local socket. This result covers the sampled ingress paths on the software switch. It cannot exclude access between samples or establish server-side session termination, physical NIC capacity or site enforcement. Timing, frame IDs and probe counts vary with scheduling.

The initial tests exposed a timing assumption during command dispatch, delayed switch egress and a four-socket lwIP limit. The monitor now distinguishes command start from confirmed readback, attributes batched egress to the originating round and allows room for idle peers after revocation. The reviewer reconciles the capture, individual counters and journal before exposing packet links. An earlier build returned numeric citations on application rows. The final integration test uses the returned packet IDs directly in MCP.

The 81 native service checks, 82 unit tests, 6,614 short frames, Scapy comparison, viewer, NAC and live fixture checks passed. The earlier profile and recovery suites passed 120 profile tests and 225 probes across 15 worker restarts. The isolated Linux installation matched the ZIP and Debian payloads. The disconnected browser followed all 118 links in the six-case replay and checked five viewport widths. Both source and packaged Linux reviewers passed the six-case CLI and MCP tests, including mixed captures, modified evidence, failed initialization and invalid arguments. Windows x64 and macOS arm64 previews were cross-built only.

## Censorate 0.14.1 · Read-only controller pilot

On cloud Linux x86-64 with FTLC 0.5.3, FreeRADIUS 3.2.7 and private Open vSwitch 3.5.0 dummy ports, `make pilot-lab` ran 40 service checks for each of three mappings. Each recorded 72 Ethernet frames, 16 replies and 24 counted drops. The [pilot test](../tests/pilot.mjs) then compared ten states per mapping. It replayed the selected printer frames with adjusted timestamps through the isolated capture fixture. Independent test keys signed a simulated accounting view based on the latest Access-Accept or CoA-ACK and a switch view based on sampled OpenFlow rules.

| Result over 30 comparisons | Count | Evidence |
| --- | ---: | --- |
| Aligned | 9 | Active role, fresh join and rejection of the obsolete session |
| Policy differs | 9 | Initial onboarding, restoration and recovery had the same role on both feeds, with a different local rule |
| Conflicting role | 6 | After a lost reply and a rejected restore the switch still forwarded print traffic. The last acknowledged role remained Onboarding. Censorate withheld the proposal. |
| Policy unavailable | 6 | Withdrawal and the subsequent reconnect had no eligible rule. No role was proposed. |

The Linux host and WASI viewer agreed on signed refresh, conflict, policy difference and expiry. Chromium checked desktop and mobile layouts, an unregistered neighbour and automatic expiry of switch evidence before accounting. MCP checks covered different pins, tampered and replayed exports, stale sessions, packet loss, unknown roles, profile changes, pagination, citations and privacy. The ZIP and Debian payloads matched in a disposable installation. The extracted binary passed the signed fixture checks. Windows x64 and macOS arm64 builds were cross-compiled only.

The [pilot workflow](pilot.md) reads operator-supplied exports. No physical switch, real certificate enrolment, real site exporter, sustained NIC load or production access change was tested. An acknowledgement-based fixture models a possible reporting gap. It cannot establish the behaviour of a site's accounting service.

## Censorate 0.14.2 · Reference exporters and session watch

On cloud Linux x86-64, the [reference publishers](exporters.md) signed separate switch and AAA projections. The 20 recorded identity comparisons in `build/watch-review.json` included five aligned observations and 15 withheld proposals. The test used the private capture fixture, synthetic admission records and rebased printer frames. It sampled a revocation while the MCP client was idle for 2.3 seconds. A later positive interim update for the same session could not recover trust. A new start with current proof, a matching switch binding and packet evidence could. Moving the binding to another port without a new start, a late update after Stop and replaying the old start all withheld proposals.

- `make watch-test` advanced a deterministic clock across feed and session expiry, a revocation, gaps, VLAN movement, event expiry, 32 retained changes and the 512-binding limit.
- `make pilot-test` checked atomic output, protected files, malformed or conflicting source projections, the earlier expiry, independent pins, missing proof, loss, signed refresh, automatic TUI changes, replacement of a selected session, filter retention, mobile layout and teardown. An intentionally stalled viewer response cleared the prior proposal. Releasing the delayed response after leaving Sessions could not restore it. The original v1 RADIUS tests passed too.
- `make pilot-lab` generated 120 service checks on three private Open vSwitch mappings with FreeRADIUS. For 30 replayed states the two publishers reproduced nine aligned states, nine policy differences, six role conflicts and six withdrawn-policy reviews. Each state used a separate reviewer. The continuous test used one reviewer across its 20 recorded checks. Both used the FTLC 0.5.3 packet decoder.
- The native and viewer regression suites passed. The 82 unit cases, 81 native service checks and 6,614 shortened frames include earlier functionality. The ZIP and Debian installation payloads matched. The extracted Linux binaries passed the pilot, watch and recorded switch checks with the private test capture helper. Windows x64 and macOS arm64 previews were cross-compiled only. The reference publishers and signed session watch are Linux features.

The lab did not perform enterprise certificate validation, collect site exports, test a physical switch or measure sustained NIC throughput. Watch is sampled and process-local. It cannot guarantee observation of every transient change or provide durable revocation enforcement.

## Censorate 0.14.3 · Signed approvals, quarantine and supervised rollback

We ran [the approval lab](approvals.md) in a private Linux x86-64 cloud environment. FreeRADIUS 3.2.7 authenticated a fixture login using PAP. The emulated network access server received RADIUS Change of Authorization requests over loopback and applied roles to a private Open vSwitch 3.5.0 software switch. The lab compared switch rules and counters with lwIP application traffic decoded by FTLC 0.5.3.

- `make approval-check` passed 59 adapter refusal checks and 20 end-to-end scenarios. Seven restored Print only, five retained Quarantine and eight kept the initial Print only role. The adapter recorded 27 approved intents and dispatched 22 changes. Drift, expiry and interruption can stop an approved intent before dispatch.
- The lab recorded 1,285 frames and verified 240 service checks. All 48 verified rounds blocked the guest and preserved Finance access for the control client. In the approved rollback capture, frame 11 shows the initial print response. During quarantine, the print and Finance attempts at frames 32 and 33 hit drop rules. Frame 49 confirms repair and frame 70 confirms a fresh lookup of the receipt. Frame 79 shows the restored print response. The switch dropped the remediation attempt at frame 95.
- Six forced adapter restarts produced no duplicate changes. A lost request left the original role in place. A lost reply required fresh evidence of the applied role. Unavailable readback suspended writes. A rejected rollback left the device quarantined until a separate, freshly approved retry succeeded in the retry scenario. The fixture refused the original command even after restoration returned the printer to its original role.
- Native replay rejected ten modified records or captures with recomputed checksums. Offline Chromium exercised 337 packet links and layouts at five widths. A separate scripted run of both `make approval-demo` prompts recorded two signed decisions, two changes, 20 service checks and 95 frames.
- The Linux regression, native live, pilot, installation and catalog checks passed. The existing recovery and segmentation labs passed after the journal and service verification refactors. The ZIP and Debian installations contained the same runtime and omitted the lab adapter. Production-facing TUI and MCP controller access remains read-only.

The supervisor simulated enrolment and kept the source and operator keys in the same process. This exercise did not establish independent enterprise trust, test a physical port or switch restart, simulate host power loss or change any site access. See [ADR 0027](decisions/ADR-0027-supervised-approval.md) and the [0.14.4 hardware checklist](roadmap.md#hardware-checklist-for-0144).

## Unreleased · Matching an endpoint verdict to an attempted connection

On Linux x86-64 the private software switch lab used Open vSwitch 3.5.0, FreeRADIUS 3.2.7, a simulated NAS, virtual lwIP clients and the FTLC 0.5.3 decoder. No live site network or physical device participated.

- `make endpoint-test` checked the native MCP and WASI paths with a controlled lab trace. The example linked frame 25 and flow 7 to Lab Client. Competing owners, duplicate SYNs, a changed registration, invalid fields, stale or conflicting alerts, incorrect ports, clock reversal and reported capture loss withheld review or rejected input. Both the live fixture and local browser exercised reported loss and unavailable counters.
- `make approval-check` passed 59 adapter refusal checks and 21 scenarios. The supervisor evaluated socket evidence in the successful, competing-owner, declined and replaced-session cases. The other cases exercised control failures independently. In the recorded run the Finance SYN on frame 16 and the QueueHelper socket observation differed by 10 µs. The exact drop rule advanced once. The same switch allowed the control client to fetch its invoice. A second process claim prevented attribution and no command was dispatched. A declined request and a changed login also resulted in zero dispatches.
- Across 48 verified service rounds, all 48 guest print attempts were blocked and all 48 control requests succeeded. Seven cases restored access, five ended quarantined and nine kept the original role. The run included six restarts, 240 verified service checks, ten rejected evidence mutations and 340 offline packet links checked at five viewport widths. Timing and frame counts can vary.
- `make segmentation-test` passed the six independent service scenarios, including outage, missing reply, late reply, rejected restoration and interruption. The run covered 75 trials and 670 transition probes. `make test`, `make native-test`, `make native-live` and `make nac-test` also passed. The live checks used the private fixture.

The [security verdict](endpoint.md) and process labels were simulated. An observed socket and packet used the same host clock. The 10 µs difference is one observation, with no claim about clock accuracy between machines. Repair was represented by a lab service receipt. Hardware, endpoint agent provenance and actual malware remediation remain unverified.
