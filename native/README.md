# Censorate 0.14.3 · native runtime

Extract the entire ZIP into a new folder. Keep the sibling folders together. From the extracted `censorate` directory, run as a normal user. On Windows open `Start.cmd` or use `.\bin\censorate.exe ui` in PowerShell. For the remaining examples substitute `.\bin\censorate.exe` for `./bin/censorate`. On Linux and macOS use the following command.

```sh
./bin/censorate ui
```

Open the private link printed by the launcher on this computer. The **DEMO** has 48 packets. Press **/** and enter **#20** to follow the HTTP 404 back to the request. **Open** reads local PCAP and PCAPNG files in the browser. Press **H** for hex, **F** for the selected flow, **I** for statistics and **S** to export a diagram. **Ctrl+C** in the terminal ends the session.

**Endpoint correlation preview** — In the demo, open **Devices → Import registry** and select `sample/example-workstation.json`. Choose **Endpoint telemetry** with `sample/traffic.endpoint.json`. Follow the simulated alert to frame 25. The [endpoint guide](docs/endpoint.md) covers live and offline MCP review.

**Linux controller pilot** — [Compare signed controller readback](docs/pilot.md) with accounting and packet evidence in **Devices → Sessions** or MCP. Use the [Linux reference exporters](docs/exporters.md) at the sources. Add `--watch` to either Linux reviewer to track source changes between checks. Only the isolated lab can change access.

**Service segmentation** — Start with a recorded case directory from the [service lab](docs/segmentation.md). Use `./bin/censorate controllers segmentation DIR` to check the capture and application outcomes against the journal. Use `./bin/censorate mcp --segmentation DIR` for packet and controller queries in one read-only session. The installed runtime has no service lab dispatcher.

**Quarantine recovery** — In **Devices → Recovery journal** open `sample/recovery-rejected.json`, then `sample/recovery-restored.json`. These files come from separate isolated lab runs. The first review needs operator attention. The second shows verified restoration. [Recovery guide](docs/recovery.md) covers status codes, crash evidence and limitations.

```sh
./bin/censorate controllers recovery sample/recovery-rejected.json
./bin/censorate controllers recovery sample/recovery-restored.json
./bin/censorate mcp --recovery sample/recovery-rejected.json
```

**Controller profiles** — Open **Devices → Controller profiles**. Select an example and a scenario or load your own profile and target JSON files. A match shows the RADIUS value for a change and the value needed to restore the prior role. [Controller guide](docs/controllers.md) covers the CLI, file limits and read-only agent. All examples use synthetic inventory.

```sh
./bin/censorate controllers list
./bin/censorate controllers check profiles/aruba-cx-6200.v1.json profiles/targets/aruba-cx-6200.json
```

**Admission lab** — Choose **Devices → Admission lab**. Change one simulated session, check the result, restore it and repeat on a fresh join. The [guide](docs/admission.md) covers the training audit and read-only agent review. The [roadmap](docs/roadmap.md) describes the remaining site pilot checks.

**Network access preview** — Choose **Devices → Try printer lab** to simulate a device certificate and compare the printer with the guest on its former IP. Choose **Registry** to register an offline asset, or **Register sender** for a passive candidate. On Linux use `./bin/censorate ui --registry "$HOME/censorate.nac.json"` for persistence. Ordinary sessions support explicit import and export. See [the pilot guide](docs/nac.md). Open **Devices → Quarantine lab** to investigate a DNS alert and preview a restricted role. Linux also supports [read-only session review](docs/identity.md) with a site-supplied signed RADIUS export and OpenSSL 3 libcrypto. No access changes occur.

To see TCP reassembly, use **Open** to load `sample/streams.pcap`. This synthetic trace contains a split POST, an SSH banner, DNS over TCP, NTP, DHCP and an out-of-order GET. Select **#12**. Its five data bytes fill the gap in `GET /order HTTP/1.1`. Click **#010** and **#011** under **Exchange** to inspect the two earlier segments.

File analysis, the offline viewer and the MCP server on saved files work without capture permissions, Python, Wireshark or capture libraries. Use a recent desktop browser. Use `build/` in place of `bin/` for a Linux source build.

| Target | Verification and requirements |
| --- | --- |
| Linux x86-64 | Built on Debian 13 for glibc 2.38 or later. 0.14.3 tested with an isolated lwIP fixture stream and offline captures. |
| Windows x64 preview | Targets Windows 10/11. The 0.13.0 executable has been cross-compiled. Native Windows and Npcap testing is pending. |
| Apple Silicon preview | Targets macOS 13 or later. Cross-compiled and checked for arm64 format. Execution and capture on a Mac are pending. |

The [supervised approval lab](docs/approvals.md) runs from a Linux source checkout. The installed viewer and MCP can inspect captures but cannot dispatch access changes.

The previews are unsigned by a publisher. Follow your organization's software trust policy. No physical adapter performance has been verified.

The viewer also labels QUIC v1 and v2 long headers. Search for `QUIC_INITIAL` to find connection attempts. Version, packet type and identifier lengths are visible. A QUIC Initial alone cannot establish a successful connection, HTTP/3 request or application intent. Encrypted data remains opaque.

## Keep failures for later review

Choose **Failures → Scan capture** in the demo or a file. On an authorized interface, check **Keep failures** before starting capture. Open **Failures** to save the selected case or stop capture to review its timeline. The [history](docs/failures.md) is opt-in and limited to 32 redacted exchanges and 1 MiB per tab or agent session. Use `./bin/censorate mcp --keep-failures` for the sample and query `failure_list` followed by `failure_get`.

Choose **Incidents** to group repeated failures across connections in a 60-second window. Select a failure for its linked frames. **Open retry** shows a later matching success after capture stops. **Save report** exports grouped redacted evidence for reopening with **Open**. A successful retry is evidence for one exchange. Check the application result separately. See [matching and limits](docs/failures.md#follow-an-incident) or use `incident_list` and `incident_get` in the same MCP session.

## Pin a failure

Choose **Errors** to see the [flow timeline and diagnosis](docs/timelines.md). Press **T** to switch between an exchange and its packet details. MCP clients can call `flow_timeline` or `diagnose_flow` with `{"id":"packet:20"}`. The earlier DNS match is a possible association. The HTTP result cites only the request and response.

Select the 404 at frame 20 and press **P**. Check the linked frames, then choose **Save redacted**. Open the resulting file in the viewer or launch `./bin/censorate mcp --snapshot /absolute/path/to/saved.censorate.json`. Both retain the original frame numbers. The [snapshot guide](docs/snapshots.md) covers privacy, missing evidence and agent citations.

## Work with files or an agent

```sh
./bin/censorate viewer > Censorate.html
./bin/censorate analyze sample/traffic.pcap
./bin/censorate interfaces
```

The first command creates a standalone HTML file with the lab example. The second prints one JSON record per frame. For the read-only packet graph, configure an MCP client with the full executable path and the argument `mcp`. See [agent setup](https://github.com/HashWarlock/censorate/blob/main/docs/mcp.md). The tool schema is in `docs/mcp-tools.json`.

## Enable live capture only where authorized

Only the capture helper opens an interface. Choose an adapter that you have permission to inspect. Keep the launcher, decoder, browser and agent unprivileged. Use `interfaces` to list candidates. The OS may restrict which of these support capture.

### Windows x64

Install [Npcap](https://npcap.com/) separately under its license. The helper loads the x64 DLL from the system Npcap directory. Use an account authorized by your administrator and driver policy. Select **Npcap loopback** for a local test or quote the whole `\Device\NPF_…` identifier from the first column when using the CLI. For binary PCAP output use **Save PCAP** in the viewer or a shell with binary-safe redirection.

### macOS on Apple Silicon

The helper uses the system libpcap. Ask your administrator to configure access to the required BPF devices for an authorized group. Never make the devices world-writable. Select `lo0` for loopback.

### Linux x86-64

The Linux bundle includes a [Debian installation, permissions and removal guide](docs/linux.md). Use `./bin/censorate doctor` to check the current installation without opening an adapter. Exit 2 is normal before an administrator grants capture rights. The ZIP instructions below are an alternative for a manual installation.

Live input requires the system libpcap runtime (`libpcap0.8t64` on Debian 13) and permissions for the **censorate-capture** helper. The helper accepts a real local interface and a fixed filter, requests non-promiscuous capture and drops capabilities after opening the device. It reads no user-supplied file paths.

Have an administrator review the build and install the helper in a root-owned directory on a filesystem supporting file capabilities. Grant execute access only to a dedicated capture group. Membership allows observing sensitive traffic. For example, if `censorate` is an existing restricted group for authorized users, run the following from a trusted extracted directory. The destination must be a fresh, root-controlled path.

```sh
sudo install -d -o root -g root -m 0755 /opt/censorate/bin
sudo install -o root -g root -m 0755 bin/censorate bin/analyze /opt/censorate/bin/
sudo install -o root -g censorate -m 0750 bin/censorate-capture /opt/censorate/bin/
for dir in docs local sample viewer
do
    sudo install -d -o root -g root -m 0755 "/opt/censorate/$dir"
    sudo install -o root -g root -m 0644 "$dir"/* "/opt/censorate/$dir/"
done
sudo setcap cap_net_raw=ep /opt/censorate/bin/censorate-capture
getcap /opt/censorate/bin/censorate-capture
```

Never grant capabilities to a test build, a user-writable copy or the entire application. Do not use setuid. A container, a managed machine or a `nosuid` mount can prevent file capabilities from taking effect. Check with the administrator if access fails. Recheck permissions after updates. An administrator can revoke device access with `sudo setcap -r /opt/censorate/bin/censorate-capture`.

As a group member, run `/opt/censorate/bin/censorate ui`. Use this installed executable for live commands.

### Check loopback

Select the loopback adapter (**lo** on Linux) and **ICMP / v6**, start capture and run `ping -c 3 127.0.0.1` in another terminal (`ping -n 3 127.0.0.1` on Windows). Look for echo requests and replies. Stop capture before selecting another interface. **Space** holds or follows the view. **Save PCAP** exports the retained window with raw bytes, including rows hidden by search.

The viewer excludes its own loopback port. A separate agent session has its own source and does not share that exclusion. To inspect the exact same packets, save the window and point the agent at the saved PCAP. The live window retains at most 4,096 packets or 16 MiB. A held snapshot can temporarily retain another window. Queue drops exclude OS and adapter loss.

## Measure a session

`profile` runs the helper and FTLC decoder for 1–3,660 seconds. It prints an aggregate JSON report without saving packets or endpoint metadata. Use the interface name from the list. On Linux, for example, run these commands after installation.

```sh
/opt/censorate/bin/censorate interfaces
/opt/censorate/bin/censorate profile --live lo --scope icmp --seconds 10
```

Repeat the loopback ping during those ten seconds. For a physical interface choose its name and an appropriate scope (`all`, `tcp`, `udp`, `dns` or `icmp`). The rates use decoded packet counts and captured bytes over elapsed time including startup and draining. A quiet link can yield zero packets.

| Live counter | Meaning |
| --- | --- |
| Received | Packets reported by the capture library. May include packets filtered out later. |
| Delivered | Complete records written by the helper. |
| Capture drops | Capture buffer drops reported by the OS or driver. |
| Interface drops | Interface losses reported by the driver. Zero can mean unsupported, so the display shows a dash until a nonzero report. |
| Queue drops | Whole records discarded by the viewer host when its queue fills. Only the UI uses this queue. |

Counters span the session. A dash in the TUI or `null` in JSON means unavailable. Some counters can overlap. Avoid adding them or deriving a loss percentage by subtracting delivered from received. A missing TCP range may also reflect reordering or starting a capture late.

Use `--progress` to receive aggregate JSON lines on standard error, beginning with `ready` on the first available capture-library counter, then `progress` every 30 seconds. If counters are unavailable, readiness is unknown and these lines are absent. The final report stays on standard output. Intermediate capture and decode counts are sampled independently. Use the final report after the decoder drains to compare stages.

On Linux, `host` reports CPU time and peak RSS in KiB for the profile process. `children` reports combined CPU time for the helper and decoder and the largest individual child peak RSS. The two peak values cannot establish total simultaneous memory use.

On Linux, `profile` also reads available interface counters before and after the session. `netdev` includes changes in RX and TX packets, errors and drops for **all** traffic on the interface, including traffic outside the selected filter. The section is omitted without a reported capture count. Missing or reset counters appear as `null`. `kind` is `loopback`, `virtual` or `unverified`. A driver name or PCI attachment alone cannot establish physical access.

For a dedicated, authorized bare-metal Linux test, confirm the physical port assignment with the operator or cloud inventory first. Use ordinary traffic from an approved peer. This example observes only, generates no traffic and saves aggregate counts. Replace `enp1s0` with the listed port.

```sh
/opt/censorate/bin/censorate profile --live enp1s0 --seconds 60 > device-profile.json
```

Compare helper delivery with completed decodes. Check the independent sender and receiver totals over the same interval. Record link speed, offload settings, driver and workload separately. Repeat at steady rates and with bursts. Keep packet capture files local.

Only share saved captures, private links and agent results with authorized recipients. The [source, build instructions and limitations](https://github.com/HashWarlock/censorate) describe supported protocols and what the decoder can infer.
