# Censorate

Censorate is a native [FTLC](https://github.com/rysana-os/ftlc) plugin and C++23 packet analyzer with a terminal-style browser viewer and a read-only MCP server. Inspect live traffic or replay a PCAP. Select a packet to see its endpoints, protocol layers, byte ranges and place in the exchange. The explanation describes what the packet did and which bytes support that reading.

**New in 0.13.0** — Follow a printer through six [service segmentation scenarios](docs/segmentation.md). Compare a blocked SYN with an HTTP 503, a missing reply or a receipt that arrived too late. Open the recorded packets in the TUI or use `censorate mcp --segmentation DIR` to review the application, controller and packet evidence together. Run `mise run dev` and `mise run segmentation` after [setup](docs/build.md#optional-development-setup-with-mise) to make a fresh recording on Linux. Enforcement stays inside the private lab.

**Quarantine recovery** — Choose **Devices → Recovery journal**. Open `sample/recovery-rejected.json` and compare it with `sample/recovery-restored.json`. Follow a printer through quarantine, a controller crash and a separately approved restore. The [recovery guide](docs/recovery.md) explains the evidence, operator queue and private lab.

**Controller profiles** — Open **Devices → Controller profiles**. Select the Aruba CX 6200 example. Compare **Matching target** with **Rollback role missing**. The second case blocks planning before any session can change. Bring your own versioned profile and independent inventory to the [offline checker](docs/controllers.md#check-a-profile) or use `censorate controllers check PROFILE TARGET`. A read-only agent can review the same result. A match describes the files and carries no hardware approval.

**Admission lab** — Choose **Devices → Admission lab**. Approve one printer session, check the role on the lab controller, restore it, then try a fresh join and withdraw the policy. The [walkthrough](docs/admission.md) includes failure and recovery cases and a read-only MCP audit. The [roadmap](docs/roadmap.md) lists the remaining controller tests.

**Controller development** — The [cloud lab](docs/controllers.md) runs the same policy through versioned RADIUS profiles, FreeRADIUS and a private Open vSwitch instance. Compare the recorded sessions and open their packet evidence with `make controller-lab`. The [CX 6200 profile](profiles/aruba-cx-6200.v1.json) is a candidate for hardware testing.

On Linux, [signed session review](docs/identity.md) now shows a reported role change on the same binding. [Printer, guest and quarantine exercises](docs/nac.md) use isolated training data. Censorate makes no changes to your network.

![Censorate showing the HTTP 404 response to GET /missing and the original request in the same flow](docs/censorate.png)

*An isolated lab run. Frame 20 shows that the server received the request and returned a 404. The TCP connection succeeded.*

## Run Censorate 0.13.0

On Debian 13 x86-64, `make dist-deb` builds an installable package. See the [Linux guide](docs/linux.md) for installation, capture permissions, data handling and removal. The default installation supports saved files. `censorate doctor` checks files and permissions without opening a network adapter. Exit 2 is expected before the administrator enables capture.

The native bundles include the FTLC decoder, capture helper, viewer and agent server. They run without Python or Wireshark. Extract the whole ZIP. From the `censorate` directory use this command on Linux x86-64 or Apple Silicon.

```sh
./bin/censorate ui
```

On Windows x64, run `.\bin\censorate.exe ui` in PowerShell. The Windows and macOS builds are unsigned development previews. Check [platform requirements and test status](native/README.md) before installing.

Open the private loopback link printed in the terminal. Start with the included **48-packet demo**. Try **#19–20** for an HTTP failure, **#44–45** for a DNS failure and **#46–47** for a refused connection. The [lab walkthrough](docs/verification.md) shows the evidence for each.

For an out-of-order example, use **Open** to load [sample/streams.pcap](sample/streams.pcap). Select **#12**. The five bytes `order` fill the gap in `GET /order HTTP/1.1`. Click **#010** or **#011** under **Exchange** to inspect the other two segments. This 12-frame trace contains synthetic test messages.

| Goal | Command from the extracted directory |
| --- | --- |
| Check the extracted Linux runtime and capture permissions | `./bin/censorate doctor` |
| Keep manual registrations and rules on Linux | `./bin/censorate ui --registry "$HOME/censorate.nac.json"` |
| Preview the printer policy in MCP | `./bin/censorate mcp --pcap sample/printer.pcap --registry sample/printer.nac.json` |
| List network interfaces | `./bin/censorate interfaces` |
| Inspect live packets or open a PCAP or PCAPNG | `./bin/censorate ui` |
| Analyze classic PCAP as JSON lines | `./bin/censorate analyze sample/traffic.pcap` |
| Measure 10 seconds on an authorized Linux loopback interface | `./bin/censorate profile --live lo --seconds 10` |
| Start the [read-only agent server](docs/mcp.md) | `./bin/censorate mcp` |
| Create a self-contained offline viewer | `./bin/censorate viewer > Censorate.html` |

For a source checkout, follow the [build guide](docs/build.md) and run `make native`. Substitute `build/` for `bin/`. The standalone HTML file works offline on all three platforms. For older Python entry points, see [migration to native commands](docs/build.md#switch-to-the-native-commands).

## Diagnose a failure

Click **Errors** in the demo. The timeline shows the GET at frame 19 and the HTTP 404 at frame 20, separated by 4.322 ms. Step through the other errors to see a failed DNS lookup and a refused TCP connection. Press **T** on frame 36 to see what an encrypted exchange leaves unknown.

Click an evidence number to select the frame. **Inspect** opens the packet breakdown. **Pin diagnosis** keeps the finding's anchor and earlier evidence. The [timeline guide](docs/timelines.md) explains timing, precedence and missing links.

## Find a failure after the live window moves on

Select **Keep failures** before starting live capture. When a report comes in, open **Failures**, select the response and choose **Save redacted**. Stop capture to open the timeline. In a file or the demo, use **Failures → Scan capture** to try this without device access. In the demo, compare the HTTP, DNS and TCP cases.

The [failure history](docs/failures.md) holds up to 32 verified exchanges or 1 MiB of redacted observations, whichever comes first. Oldest cases leave first. It starts off, runs in memory and leaves your manual pin alone. Only responses with the required evidence still available qualify. Check the drop counters and skipped cases before drawing conclusions.

For an independent agent session, launch `./bin/censorate mcp --keep-failures`, optionally with `--live DEVICE` or `--pcap FILE`. Call `failure_list`, then `failure_get` with the returned ID. Use a saved snapshot to share the exact same case across sessions.

## Follow a retry across connections

Choose **Failures → Scan capture → Incidents** on a PCAP, or **Failures → Incidents** with live history enabled. Three HTTP 503s on separate connections can be one incident. A 200 on `/health` leaves a failed receipt request unresolved. A later 2xx matching the method, host and full request target adds **Open retry** as a possible retry. Check the actual receipt separately.

Select any failure for its evidence. **Save report** keeps the grouped redacted cases and retry for reopening in the viewer. Matching is limited to a [60-second window and the fields Censorate can see](docs/failures.md#follow-an-incident). With `--keep-failures`, agents can query `incident_list`, `incident_get` and the individual `failure_get` citations.

Censorate uses [FTLC 0.5.3](docs/build.md#ftlc-053). The Linux decoder uses static PIE. Build-time checks now verify fixed state sizes and emit an inspectable layout diagram. An experimental Linux ARM64 decoder supports offline evaluation.

## Pin evidence for an agent

Filter the demo to `#20` and press **Enter**, then **P**. The preview includes the earlier GET at frame 19 even though the search hid it. Choose **Save redacted**. A pin survives live window rotation in this tab. Save it before reloading.

Open the `.censorate.json` file in the viewer or launch the MCP server on that same file.

```sh
./bin/censorate mcp --snapshot /absolute/path/to/saved.censorate.json
```

Read `capture_summary.snapshot.focusCitation` and pass it to `memory_get` or `memory_neighbors`. The same ID appears above the packet inspector. An unavailable contributor is marked as missing. Neither snapshot mode contains raw packet bytes. **Include sensitive decoded fields** adds addresses and decoded strings such as paths. Keep those files private.

See the [snapshot guide](docs/snapshots.md) for limits and the [JSON Schema](docs/snapshot-v1.json) for interoperability.

## Capture on your computer

Live input needs access to system libpcap on Linux or macOS, or a separate Npcap installation on Windows. Follow [the platform setup and loopback check](native/README.md#enable-live-capture-only-where-authorized). Run the viewer as a normal user.

1. Select a local interface and optional filter. Click **Start capture**.
2. Select a packet or press **Space** to hold the view while traffic continues to arrive. Click a layer to inspect its bytes. **Follow** returns to the newest matching packet.
3. Use **Stop capture** to release the device. Replay the retained window or save it as a PCAP. **Ctrl+C** in the terminal shuts down the launcher.

The live strip separates helper delivery, capture drops, interface drops and viewer queue drops. A dash means the source did not report a value. Driver counters vary by platform and can overlap. [Measure throughput](native/README.md#measure-a-session) with the native decoder without saving a trace.

| Control | Action |
| --- | --- |
| **/** | Search by protocol, address, text or frame number such as `#20` |
| **← / →** | Step through matching frames |
| **T** | Toggle the flow timeline and diagnosis |
| **P** | Pin the selected frame and earlier evidence |
| **H** | Switch between decoded fields and hex when raw bytes are available |
| **F** | Isolate the selected flow |
| **I** | View protocol and visibility statistics |
| **S** | Export the packet diagram or timeline page as a PNG |
| **Esc** | Clear the current filter |

## Validate on a cloud network

`make native-retention SECONDS_PER_TRIAL=180` checks whether both readers can recover a split request after three minutes of traffic. `make native-deb-device` exercises the Debian payload on an isolated virtual link. `make native-soak SECONDS_PER_TRIAL=3600` measures continuous inbound capture and decode for one hour with steady and burst sources on separate links. `make native-latency` measures the viewer and MCP separately. See [how to repeat the checks](docs/build.md#linux-beta-validation) and [the measured limits](docs/verification.md#censorate-07-linux-beta).

`make native-device` uses the release binaries in two disposable, non-root Linux containers. It sends real TCP and UDP traffic over an isolated virtual Ethernet bridge. The [device suite](docs/build.md#validate-a-live-virtual-interface) verifies capture, FTLC, the browser, the MCP graph and an offline replay. It compares a steady workload with packet bursts. No external endpoint or private capture is needed.

See the [cloud results](docs/verification.md#cloud-device-validation) and the [physical port checklist](native/README.md#measure-a-session). The cloud test exercises virtual Ethernet. Physical driver behavior and link capacity remain unverified.

## Native FTLC plugin

The [Censorate provider](plugin/censorate.cpp) registers `__import("wire.censorate")` with FTLC. It generates bounds-checked readers for Ethernet, VLAN, ARP, IPv4, IPv6, extensions, ICMP, TCP, UDP, DNS, DHCPv4, NTP, TLS and QUIC long headers. FTLC's CSV loader checks [operation labels](intents.csv). The [runtime decoder](censorate.hpp) parses variable lengths and application messages, tracks flows and accounts for every byte, including unparsed data. Both the native executable and the browser's WebAssembly module use this code.

```sh
# Install the prerequisites in docs/build.md first
git clone https://github.com/rysana-os/ftlc.git ../ftlc
git -C ../ftlc checkout "$(cat plugin/ftlc.rev)"
make native
build/ftlc-censorate --plugins
build/analyze sample/traffic.pcap
make test
```

FTLC runs during the build. The compiled readers process packets as they arrive. GCC builds the C++23 host and capture helper on Linux. Zig cross-compiles these two components for Windows and macOS. Only the helper opens a device. The [Hashstack development guide](AGENTS.md) describes the boundaries and checks.

## Agent memory

Configure your agent to launch `/absolute/censorate/bin/censorate mcp`. The default session analyzes the isolated fixture. For a different capture the operator supplies `--snapshot`, `--pcap` or `--live` at startup. The agent can read metadata and evidence through read-only tools. It cannot change the source or request raw packet bytes.

Try `flow_timeline` with `{"id":"flow:6"}` or `diagnose_flow` with `{"id":"packet:20"}`. Both identify the HTTP result and cite its request. For a manual check, use `memory_search` with `{"query":"HTTP_404","kind":"packet"}`, then call `memory_neighbors` on `packet:20`. The edge to `packet:19` connects the response to the original GET. `memory_get` returns layer offsets and evidence. `capture_summary` counts the retained packets, flows and operations.

See [MCP configuration](docs/mcp.md) and the [tool schemas](docs/mcp-tools.json). The [Hashstack product catalog](product.json) describes architecture, decisions and development standards separately from the short-lived packet graph.

## Limits and privacy

- Capture only on interfaces you have permission to inspect. An adapter typically sees this computer's traffic and visible broadcasts. It cannot normally observe every device on a switched network.
- The live window keeps up to **4,096 packets or 16 MiB**. **Hold** freezes a snapshot. **Save PCAP** previews the count and size, then exports all retained packets in that view, including rows hidden by search. Save before resuming if an older packet matters. Queue drops exclude losses at the adapter, OS and capture helper.
- The offline viewer accepts uncompressed files up to **64 MiB and 50,000 packets**. It handles Ethernet, raw IP, loopback and Linux SLL/SLL2. The native decoder takes classic PCAP with the same link types.
- The decoder covers ARP, IPv4, IPv6, ICMP, TCP, UDP, selected DNS over UDP or TCP, DHCPv4, NTP, SSH identification, HTTP/1 start lines, TLS records and the first QUIC v1 or v2 long header in a datagram. [Bounded TCP reassembly](docs/TAD.md#tcp-reassembly) handles split and reordered messages and reports gaps, overlaps and limits. Encrypted payloads stay encrypted. An operation label does not establish a user's motive.
- Files opened in the browser stay local. An MCP client can send observed metadata to its model provider. Use an authorized client. Saved PCAPs, generated HTML and screenshots may include private addresses, names and raw payloads. Keep personal captures out of source control. The checked-in [test capture](sample/traffic.pcap) comes from two isolated lwIP hosts using documentation addresses.

## Development

[Build, test and package](docs/build.md) · [Validation and limitations](docs/verification.md) · [Isolated lab](live/README.md)
