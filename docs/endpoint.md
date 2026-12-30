# Which program made this connection?

Censorate compares an endpoint's socket record with an observed outbound TCP SYN. It then checks whether the supplied security sensor reported a verdict on that **same process instance**. The result is a reason to investigate. A SYN cannot tell you which program sent it, prove a connection succeeded or establish that a device is compromised.

## Try it offline

1. Open the regular 48-packet demo or load `sample/traffic.pcap`. Leave the built-in training labs first.
2. In a fresh tab with **Tab only** storage, open **Devices → Import registry** and select [example-workstation.json](../sample/example-workstation.json). Import replaces the selected registry after confirmation. Keep a real registry separate.
3. Choose **Endpoint telemetry** and [traffic.endpoint.json](../sample/traffic.endpoint.json). The synthetic alert for Lab Client is linked to WS-10, frame 25 and flow 7. The two times differ by 20 µs. Open the frame to inspect the two addresses, ports and TCP flags.
4. **Check session** opens the independent identity review. Offline replay has no current login. **Preview quarantine** shows the scope and release criteria without sending a command. A fresh comparison requires another import.

The same C++ matcher runs in the offline WASI worker and native [MCP host](mcp.md). With the extracted native bundle, start the stdio server from its root.

```sh
./bin/censorate mcp --pcap sample/traffic.pcap --registry sample/example-workstation.json --telemetry sample/traffic.endpoint.json
```

Call `endpoint_review` with `{}`. Use the returned `citation` verbatim with `memory_get`. Match `device` to `device_list` and pass `flow` to `flow_timeline`. The tool returns up to 20 rows by default. Use `limit` from 1 to 100 and `offset` from 0 to 128. The counts and conflict checks cover the full batch before paging. A new session has new citations. Replay fixes the operator's inputs at startup. A snapshot lacks the sender evidence this comparison needs.

## Connect a security product

Have the source owner publish the [versioned event format](endpoint-v1.json) from a sensor or log exporter. The importer accepts a single UTF-8 JSON document of at most 256 KiB. No vendor libraries, scripts, tokens, paths or executable fields enter the matcher. An exporter is responsible for authenticating its upstream source and for mapping the following facts. Never manufacture a missing field from the packet under review.

| Source fact | Output field and boundary |
| --- | --- |
| Export scope | `schema` equals `censorate.endpoint.v1`. `site` matches the selected registry. `source` names one producer. Use a separate batch per producer. |
| Original event | `id` is unique across both arrays. `us` is a positive integer Unix time in microseconds, at most 2⁵³ − 1. Preserve observation time on republish. |
| Sender at the observation point | `mac` is a nonzero lowercase unicast Ethernet address. `segment` is `untagged` or a single VLAN number as a string from `1` to `4094`. Use the segment visible on the wire. |
| Process lifetime | `process` is the short program name. `instance` identifies one launch on the device, such as a process GUID or a boot-scoped process and start identifier. A recycled PID is insufficient. |
| `connections`, 1 to 128 | Add `transport` equal to `TCP`, `local` and `remote`. Use canonical IPv4 and decimal port from 1 to 65535, for example `192.0.2.10:58313`. Preserve direction. |
| `detections`, 0 to 128 | Repeat the sender, process and instance fields. Add `verdict` equal to `malicious`, `suspicious` or `benign`. A missing verdict stays unknown. |

Labels use 1–48 ASCII letters, digits, dots, hyphens, underscores or internal spaces. Duplicate keys, unknown fields and invalid rows reject the whole document. The native reader also checks exact ranges, integer spelling and distinct IDs. Exclude command lines, user names, credentials and payloads. The report exposes sensitive process and network metadata to the selected agent. Keep files private and apply site retention rules.

For live review, replace `--pcap sample/traffic.pcap` with `--live DEVICE` from `censorate interfaces` and choose the correct registry and telemetry path. Use a protected directory and atomically replace the telemetry file with a complete batch. Linux requires a private, single-link regular file owned by the operator, normally mode 0600. Each call rereads this fixed path, checks the registry and freezes the current packet window. A changed registry requires restart. Refresh after a rotation. The browser always imports a file explicitly.

## When to investigate

- Censorate needs an active registration candidate at that site, with a unique observed sender, matching segment and no conflicting address owner. A MAC address is a clue. Verify the [current attachment](identity.md) separately.
- It accepts exactly one matching SYN within 250 ms either side of the socket event. The same SYN cannot support two claims. Missing or decreasing packet times, reported losses, conflicting records and ambiguous retransmissions withhold a recommendation. Unavailable live counters set `lossCountersUnknown`. Check coverage independently.
- It looks for a single verdict within 30 seconds either side of the socket event. The process instance, name, MAC and segment must agree. The packet and alert may be at most 60 seconds old against live wall time or the last captured timestamp on replay. A live event dated in the future cannot trigger a review.
- Only a unique `malicious` match yields `review_quarantine`. A suspicious report warrants investigation. Benign, missing, stale and conflicting evidence grant no access. Check each row's `reason`. An absent packet link can also reflect retention, capture placement or clock drift.
- Unsigned telemetry leaves `sourceVerified` false. A [pinned provider report](managed-endpoint.md) can verify the source. `identityVerified` and `enforced` remain false for both formats. The output cannot sign, dispatch or release a network change. The TUI and MCP have no quarantine write operation.

Version 1 covers outbound IPv4 TCP observed on the first Ethernet input. Use one interface and a short capture interval. The native graph retains up to 4,096 records or 16 MiB of decoded events. The browser can inspect larger file windows. A match is scoped to retained records. Routed, translated, proxied, multi-interface or missing-link evidence can prevent attribution. The windows are conservative defaults for the lab and need site calibration.

## Verify in the private lab

Run `make endpoint-test` and [the approval lab](approvals.md) from source. The printer's lwIP socket reports its local port before packet relay. Process names, the security verdict and the operator are simulated. The printer sends an untagged frame on a fixed access port assigned to VLAN 30 in the lab inventory. Only the lab knows this mapping. The packet matcher never converts an untagged observation into a verified VLAN.

Open `Approvals.html` and inspect the Finance attempt, the separate quarantine approval, switch readback, repair receipt lookup and new print job. In **Competing socket owners**, Censorate withholds attribution and the supervisor declines before any dispatch. The telemetry record is unsigned context alongside the journal. The signed approval binds the operation and login. It does not attest to the endpoint product or the correctness of its verdict.
