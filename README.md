# Censorate

Censorate is a local packet analyzer and network access control prototype. A native [FTLC](https://github.com/rysana-os/ftlc) plugin generates checked C++23 readers for the terminal-style browser viewer and the read-only packet MCP server.

| What you can investigate | Where to start |
| --- | --- |
| **Packet analysis** · Which bytes explain a failure? | Trace a [request and response](docs/timelines.md), [follow retries](docs/failures.md) or [save a redacted case](docs/snapshots.md). |
| **Endpoint detection** · Who sent the traffic? | Compare [passive senders and registered assets](docs/nac.md) with [signed RADIUS sessions](docs/identity.md). |
| **Endpoint control** · Would quarantine work? | Preview a policy, check a [controller profile](docs/controllers.md) and exercise [admission](docs/admission.md) and [rollback](docs/recovery.md) in the private lab. |

**0.14.3** adds [supervised quarantine and rollback](docs/approvals.md) in a private software switch lab. Run `make approval-demo` to approve each step or `make approval-check` to exercise 21 scenarios. The TUI and MCP remain read-only for network control. Compare [signed switch readback](docs/pilot.md) with [continuous session monitoring](docs/exporters.md). Physical controllers and NIC throughput still need validation. [Changelog](docs/CHANGELOG.md) · [Roadmap](docs/roadmap.md) · [Validation results](docs/verification.md)

**In development** · [Match endpoint telemetry to a packet](docs/endpoint.md). In a fresh demo tab, open **Devices → Import registry** with [example-workstation.json](sample/example-workstation.json), then **Endpoint telemetry** with [traffic.endpoint.json](sample/traffic.endpoint.json). Follow the simulated alert to frame **#25** or call `endpoint_review` over MCP.

**0.15.4 in development** · [Verify a reported repair](docs/remediation-adapter.md) before rollback. Run `make remediation-test` on Linux. The [cloud lab](docs/verification.md#0154-independent-remediation-verification) shows what happens when the repair service confirms success while the marked process keeps running.

**0.15.3** · Run `make inventory-demo` on Linux and open [printer.pcap](sample/printer.pcap). Compare [registration and device posture](docs/inventory-adapter.md) in **Devices → Posture**. Try `mismatch` in the terminal, then **Refresh** to see why compliance is withheld. Use `inventory_review` over MCP for the same comparison.

**0.15.2 source milestone** · [Verify what the switch applied](docs/readback-adapter.md) with `make readback-test`. Run `make readback-lab` to compare [four cloud scenarios](docs/verification.md#0152-independent-controller-readback), including an acknowledged quarantine that left printing available.

**0.15.1 source milestone** · [Verify authentication and accounting](docs/identity-adapter.md) with `make identity-test`. Run `make identity-lab` for [seven cloud scenarios](docs/verification.md#0151-authentication-and-accounting) covering guest EAP-TLS, quarantine, rollback and loss of trust. The installed version remains 0.14.3.

**Managed endpoint lab** · [Compare ClamAV and YARA](docs/managed-endpoint.md) with `make managed-compare`. Add a [Wazuh manager and agent](docs/wazuh.md) with `make managed-wazuh-compare`. All three exercise quarantine, verified rollback, failed repair and replay under the same access policy.

## Run the demo

On Linux, install the [build prerequisites](docs/build.md). Run these commands from the Censorate checkout.

```sh
git clone https://github.com/rysana-os/ftlc.git ../ftlc
git -C ../ftlc checkout "$(cat plugin/ftlc.rev)"
make native
./build/censorate ui
```

With an extracted [native bundle](native/README.md), run `./bin/censorate ui` on Linux or macOS, or `.\bin\censorate.exe ui` in PowerShell. Windows and macOS builds are unsigned previews. The [Debian package](docs/linux.md) starts with `censorate ui`. Replay needs no capture privileges, Python or Wireshark.

Open the private loopback link printed in the terminal. In the **48-packet demo**, select **Errors** and inspect **#20**. The TCP connection succeeded. Frame **#19** sent `GET /missing` and **#20** returned **HTTP 404**. Compare that with the failed DNS lookup at **#44–45** and the refused connection at **#46–47**.

![Packet 20 shows the HTTP 404 and links back to the GET request](docs/censorate.png)

| In the viewer | Keys |
| --- | --- |
| Find a frame such as `#20`, step through matches, clear the filter | **/**, **← →**, **Esc** |
| Isolate a flow, toggle the timeline, pin evidence | **F**, **T**, **P** |
| Toggle hex, show statistics, export a PNG | **H**, **I**, **S** |

Use **Open** to replay a local PCAP or PCAPNG up to 64 MiB and 50,000 packets. Try [streams.pcap](sample/streams.pcap) at **#12** to see how three out-of-order TCP segments form one request. For a device investigation, choose **Devices → Try printer lab**, then **Quarantine lab**.

## Capture on your computer

Follow the [capture helper setup](native/README.md#enable-live-capture-only-where-authorized) for libpcap or Npcap. Keep the viewer unprivileged. Select an authorized interface and filter, then **Start capture**. Press **Space** to hold the view, **Follow** to resume and **Stop capture** to release the device. Check the [drop counters](native/README.md#measure-a-session) before interpreting gaps.

The [decoder](docs/TAD.md) describes observed operations. Encrypted payloads stay encrypted. A sender address alone cannot establish identity. Keep captures, exports and private links out of Git. An MCP client may share metadata with its model provider.

## Ask an agent

| Question | Read-only server |
| --- | --- |
| Why did packet 20 fail? | [Packet MCP](docs/mcp.md) · Launch `./build/censorate mcp` and call `diagnose_flow` with `{"id":"packet:20"}`. Select a different source at startup. |
| Do the switch and RADIUS agree about this device? | [Read-only pilot](docs/pilot.md) · Call `identity_review` on an operator-configured Linux sensor. Check `pilot.status` and the row’s `controller.reason`. With `--watch`, inspect `watch.events` for recent changes. |
| How do I integrate a vendor? | [Choose a profile, driver or new contract](docs/integrations.md) · Run `make adapter-test` and ask Hashstack for `trait:vendor-neutrality`. |
| How do I add a new evidence provider? | [Adapter blueprint](docs/evidence-provider.md) · Ask Hashstack for `trait:evidence-provider` and follow the [code map](docs/areas/providers.md). |
| What changed in 0.13, and where would I change receipt checks? | [Hashstack code memory](docs/agent.md) · Follow the [0.13.0 entry](docs/changes/0.13.0.md) to the code, design constraints and tests. This catalog contains no captures. |

## Develop

Read the [contributor guide](AGENTS.md), [architecture](docs/SAD.md) and [design principles](standards.json). Use Node 24 to find the code, constraints and tests for a change.

```sh
node tools/ask.mjs "What changed in 0.15.4?"
node tools/ask.mjs "Where do we validate a remediation receipt?"
node tools/review.mjs "Add a vendor profile"
node tools/review.mjs --changed
```

[Review a proposal](docs/design-review.md) · [Build and test](docs/build.md) · [Migrate from Python](docs/build.md#switch-to-the-native-commands) · [Run the service lab with mise](docs/segmentation.md) · [Validate virtual Ethernet](docs/build.md#validate-a-live-virtual-interface)
