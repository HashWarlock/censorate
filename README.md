# Censorate

Censorate is a local packet analyzer and network access control prototype. Open a capture or monitor an authorized interface, follow a failed connection back to its packets, and compare the sender with registered devices and signed session records.

A native [FTLC](https://github.com/rysana-os/ftlc) plugin generates the packet readers used by the terminal-style browser viewer and the read-only [MCP server](docs/mcp.md). Both can review access decisions. Only the isolated lab can change network access.

[Download Censorate](https://github.com/HashWarlock/censorate/releases) · [Build from source](docs/build.md) · [Validation results](docs/verification.md)

## Run the demo

Extract a [native bundle](native/README.md) and open the `censorate` directory in a terminal. Run the viewer as a normal user. The demo works without capture permissions, Python or Wireshark.

| Installation | Start the viewer |
| --- | --- |
| Linux or macOS ZIP | `./bin/censorate ui` |
| Windows ZIP | Open `Start.cmd` or run `.\bin\censorate.exe ui` in PowerShell |
| [Debian package](docs/linux.md) | `censorate ui` |

Open the private link printed in the terminal. In **Demo**, choose **Errors** and select **#20**. The server returned **HTTP 404**. Follow the link to **#19** to see the request for `/missing`. The TCP connection succeeded, so the failure occurred at the HTTP layer.

![The packet inspector links the HTTP 404 in frame 20 to the GET request in frame 19](docs/censorate.png)

Compare the failed DNS lookup at **#44–45** with the refused TCP connection at **#46–47**. Press **T** for the [flow timeline](docs/timelines.md) or **P** to [pin the evidence](docs/snapshots.md). Press **Ctrl+C** in the terminal to stop the viewer.

## Investigate a capture

Choose **Open** to replay a PCAP or PCAPNG file up to 64 MiB and 50,000 packets. These examples use the included samples.

| Task | Try it |
| --- | --- |
| **Packet analysis** | Open [streams.pcap](sample/streams.pcap) and select **#12**. Follow **#10** and **#11** to see how three out-of-order segments form one HTTP request. |
| **Endpoint detection** | In the demo, open **Devices → Import registry** and select [example-workstation.json](sample/example-workstation.json). Import [traffic.endpoint.json](sample/traffic.endpoint.json) under **Endpoint telemetry** and follow the simulated alert to **#25**. |
| **Endpoint control** | Choose **Devices → Try printer lab**, then **Quarantine lab**. Compare the printer and guest, preview the restricted role and inspect [rollback evidence](docs/recovery.md). |

A sender address alone cannot establish [device identity](docs/identity.md). Compare [registered assets](docs/nac.md), [endpoint evidence](docs/endpoint.md) and signed sessions before interpreting a policy result. Encrypted payloads stay encrypted.

## Capture on your computer

[Configure the capture helper](native/README.md#enable-live-capture-only-where-authorized) for libpcap or Npcap. Keep the viewer unprivileged. Select an authorized interface and filter, then choose **Start capture**. Press **Space** to pause the display, **Follow** to resume and **Stop capture** to release the interface. Check [drop counters](native/README.md#measure-a-session) before interpreting gaps.

Keep captures, exports and private links out of Git. An MCP client may share metadata with its model provider.

## Ask an agent

Start the [packet MCP server](docs/mcp.md) with `./bin/censorate mcp` from the extracted bundle. It uses the demo by default. The operator selects a different source at startup.

- To investigate the 404, call `diagnose_flow` with `{"id":"packet:20"}`.
- To compare a device’s switch role with its RADIUS session, configure the [read-only pilot](docs/pilot.md) on Linux and call `identity_review`.

## Develop

On Linux, install the [build prerequisites](docs/build.md) and run these commands from the Censorate checkout.

```sh
git clone https://github.com/rysana-os/ftlc.git ../ftlc
git -C ../ftlc checkout "$(cat plugin/ftlc.rev)"
make native
./build/censorate ui
```

Read the [contributor guide](AGENTS.md), [architecture](docs/SAD.md) and [design principles](standards.json). The separate [Hashstack code graph](docs/agent.md) maps design questions to source files and tests.

- [Add a vendor integration](docs/integrations.md) or [implement an evidence provider](docs/evidence-provider.md).
- [Run the supervised quarantine lab](docs/approvals.md) and [verify a repair before rollback](docs/remediation-adapter.md).
- [Review a proposed change](docs/design-review.md) and [run the checks](docs/build.md).
