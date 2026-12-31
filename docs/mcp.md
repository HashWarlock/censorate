# Analyze a capture through MCP

The stdio server reads one operator-selected source. It decodes captures natively or loads a bounded evidence snapshot. It builds a read-only graph in memory. No daemon, listening port or database is required for packets.

## Match endpoint telemetry

Start with `mcp --pcap sample/traffic.pcap --registry sample/example-workstation.json --telemetry sample/traffic.endpoint.json`. Call `endpoint_review` with `{}`. Open the result’s `citation` in `memory_get`, its `flow` in `flow_timeline` and match its `device` in `device_list`. A `review_quarantine` result links the observed attempt with an unverified external verdict. To verify a signed report on Linux, supply [a separate enrollment](managed-endpoint.md) with `--endpoint-trust FILE` alongside `--telemetry REPORT.signed`. Check `sourceVerified` and `sourceReport`. Verify identity and approval separately. See [the versioned format and live limits](endpoint.md).

## Start with the lab trace

Use a native package for Linux x86-64, Windows x64 or Apple Silicon, or [build from source](https://github.com/HashWarlock/censorate/blob/main/docs/build.md). Replace the path below with the absolute path to the executable. For example, on Windows use `"C:\\Tools\\censorate\\bin\\censorate.exe"` in JSON. Use `build/censorate` in a Linux source checkout. The C++ server launches the adjacent FTLC analyzer. The sample and file modes work without device access, libpcap, Python or Wireshark.

```json
{
  "mcpServers": {
    "censorate": {
      "command": "/absolute/censorate/bin/censorate",
      "args": ["mcp"]
    }
  }
}
```

The default input is the checked-in two-host fixture. The server uses stdin and stdout for JSON-RPC messages. It waits for a client when run in a terminal. For a quick file check, run `./bin/censorate analyze sample/traffic.pcap`. For old `censorate_mcp.py` configurations, set the executable to the absolute path to `build/censorate` and put `mcp` before the existing arguments.

## Review applications and packets together

Start with `["mcp","--segmentation","/absolute/run-directory/late"]` or another case directory from the [service lab](segmentation.md). The native host requires `result.json`, `services.pcap` and `transaction.json` in that one directory. It verifies the recorded digests, decodes the selected PCAP through the adjacent FTLC analyzer and recomputes the report before initialization. A mismatch stops startup. A verified record may still require attention. The session reads no operator-selected network source and cannot dispatch a change.

1. Call `segmentation_get` with `{}`. Check `scenario`, `state`, `reason`, `action` and `binding`. The capture SHA-256 identifies the recording. Frame IDs are local to that capture.
2. Locate PR-01's Remediation row in `phases[1].rows`. A missing phase means the worker stopped before verification. Check `counter.action`, `request`, `reply`, `elapsedUs` or `waitUs` where present. A late HTTP 201 cannot authorize a restore. A forwarded request with no reply is different from an observed SYN drop.
3. Pass an actual frame number from the report to `segmentation_get`, for example `{"frame":7}` when frame 7 belongs to a service trial. The response includes the packet metadata and matching row or role transition. Use the row's `flowId` with `flow_timeline` and its `packets` IDs with `memory_get` or `memory_neighbors`. `memory_search`, `capture_summary` and `diagnose_flow` also use the same captured frames.
4. Call `recovery_get` with `{}`. Match the one-based phase `event` to the journal. Compare intent, response, independent readback and verification. On interruption the recovery state remains `unresolved` and the overall result is `inconclusive`. A rejected restore requires separate authorization to retry.

Only these eight tools are advertised. Arguments cannot supply another path, interface, role, command or approval. The report contains synthetic application values and metadata. Raw bytes stay local. A fresh capture requires a new process.

## Review quarantine recovery

Use `["mcp","--recovery","/absolute/sample/recovery-rejected.json"]`. This stdio session advertises only `recovery_get` with `{}`. It validates the operator-selected journal at startup and recomputes the state from recorded events. A damaged journal stops startup. No tool accepts a file, network address, command or approval.

Ask which service was blocked after restart, whether the original session was still bound and which action requires approval. Cite the recorded session, service frames and state. Compare with a separate launch using `sample/recovery-restored.json`. A frame belongs to the corresponding service PCAP, not the default packet demo. The [recovery guide](recovery.md) describes the evidence limits.

## Check a controller mapping

Use `["mcp","--controller","/absolute/profiles/aruba-cx-6200.v1.json","--target","/absolute/profiles/targets/aruba-cx-6200.json"]`. The process validates both documents once at launch. Call `controller_get` with `{}`. It is the only tool in this mode. The client cannot replace a path, select a session, apply a role or initiate a lab run.

Ask which capability or mapping blocks restoration and which record supplied the previous role. On `blocked`, the report contains all issues and a null plan. On `compatible`, cite the declared role values and both digests. The files contain device metadata. A compatibility report supplies no observations from a physical switch. See the [profile guide](controllers.md).

## Ask about a failed request

> Find the HTTP 404 in this capture. Follow its evidence back to the request. Which layer failed, and what shows that the connection worked?

| Tool | Arguments | Evidence from the fixture |
| --- | --- | --- |
| `capture_summary` | `{}` | 48 frames, including one HTTP_404 |
| `memory_search` | `{"query":"HTTP_404","kind":"packet"}` | packet:20 |
| `memory_get` | `{"id":"packet:20"}` | HTTP starts at byte 54 and carries a 404 response |
| `memory_neighbors` | `{"id":"packet:20"}` | Related request packet:19, flow:6 and endpoints |
| `memory_get` | `{"id":"packet:19"}` | GET /missing |

The server replied to the request. The application reported a missing resource after TCP connected. A DNS address match has weaker evidence. Look for `possible_dns_match` on packet:46.

[Tool schemas](mcp-tools.json) define arguments and limits. Node kinds are packet, flow, endpoint, protocol and operation. Layer offsets start at zero. A protocol node counts each packet once, even when it has several VLAN tags. Its byte total counts whole captured frames. Use layer lengths for protocol-specific byte counts. Search and neighbors accept `offset` and `limit`. Results contain a `nextOffset` or null. The window can advance between calls.

For a split message, `related` links the primary contributor or matching request. Optional `additionalFrames` lists other contributing frames. `memory_neighbors` exposes a `reassembled_from` edge for each of these still in the window. A completed message can use bytes from several frames. Each packet's layer sizes and offsets refer only to bytes in that packet.

Try `["mcp", "--pcap", "/absolute/censorate/sample/streams.pcap"]` on the synthetic trace. For `packet:12` the decoded line is `GET /order HTTP/1.1`. `memory_neighbors` links `packet:10` and `packet:11`. Frame 11 arrived ahead of five bytes. Frame 12 supplied those bytes.

For QUIC traces, search `{"kind":"packet","query":"QUIC_INITIAL"}`. Report only the supported version and visible long-header metadata. Identifier and token lengths are available. Their values and any encrypted application data are omitted. A handshake attempt cannot establish the HTTP operation or even that the handshake completed.

## Trace a flow

Use `flow_timeline` with `{"id":"flow:6"}` for the nine-frame example. It reports the GET at 19 and the 404 at 20, including their 4,322 microsecond separation. Call `diagnose_flow` with `{"id":"packet:19"}` for the same finding without timeline rows. A selected request follows its own reply even when other requests used the connection.

Both tools accept a saved snapshot citation. Check `diagnosis.citations`, `diagnosis.missingFrames` and `diagnosis.unknown` before reporting an outcome. Keep `possibleDns` separate from established evidence. See [timeline details](timelines.md) for pagination, scope, status and timing.

## Review failures after rotation

For the fixture set `args` to `["mcp","--keep-failures"]`. The same launcher flag works with `--pcap` and `--live`. Only the operator enables it. Snapshot input rejects this flag. Each MCP process has a separate [history](failures.md) from the viewer.

1. Call `failure_list` with `{}`. When disabled the result is `{"enabled":false,"items":[]}`. An enabled response includes `limits`, serialized `bytes`, `retained`, `evicted`, `unverified` and `oversize`. Each item has an `id`, `op`, number of `frames` and `bytes`. The sample returns the refusal at 47, NXDOMAIN at 45 and HTTP 404 at 20, newest first.
2. Copy one full `id` into the `id` argument of `failure_get`. For example, use the item with `op` equal to `HTTP_404`. Its `snapshot` contains observations 19 and 20. Its `timeline.diagnosis` cites those same frames. Timing is unavailable. The metadata cannot recover the original request path.
3. An ID is a random capture identifier followed by `#` and the original response number. A case can expire between calls. If it has expired, list again. Another session's ID, an earlier contributor or a plain packet number cannot select a case. To review the result later, an approved client can save just `snapshot` as a `.censorate.json` file and load it with `--snapshot`.

Regular graph and timeline queries still use the current packet window. Enabling history leaves the original graph's disclosure policy unchanged. Its packet details may contain sensitive fields. History retains the latest 32 qualifying exchanges within 1 MiB of serialized redacted metadata. Closing the server discards that history.

## Follow an incident across flows

Start `./bin/censorate mcp --keep-failures --pcap /absolute/path/Incident.pcap`. For an interactive session use the same flags with `--live DEVICE` in place of `--pcap FILE`. The operator must authorize the interface first.

1. Call `incident_list` with `{}`. Results are ordered by latest activity. When enabled, `windowUs` is 60,000,000. Add `retryBytes` to `failure_list.bytes` for total serialized history usage. `skippedRetries` counts otherwise matching retries that did not fit.
2. Call `incident_get` with the exact returned `id`. The format is `captureId#iN` where N is the first original failure frame. The ID remains stable if that frame rotates out. `partial` marks a group whose earlier cases have expired. Counts and `spanUs` cover retained failures. `lastFrame` includes a matching successful retry when present.
3. Pass any `events[].id` to `failure_get` for the exchange evidence. An event's `elapsedUs` is relative to the first retained failure. Untimed observations stand alone with null intervals. An HTTP `possible_retry` (matching 2xx) or TCP/DNS `retry_succeeded` result also has `recovery.elapsedUs` and `recovery.snapshot`. That snapshot is a successful exchange, outside `failure_list`. A `no_success_observed` result has no matching retained success and `recovery` is null.

Verify the [matching limits](failures.md#follow-an-incident) before interpreting a recovery. Use the same server process for all calls. The viewer and MCP assign independent capture IDs. The viewer can open a grouped report. For `--snapshot` use one v1 snapshot from it.

## Inspect device candidates and simulate a policy

Try the [three-frame printer lab](nac.md). Start `./bin/censorate mcp --pcap sample/printer.pcap --registry sample/printer.nac.json`. The registry is optional and read once. Without one, observations have no registered owner. Snapshot mode rejects discovery. A live process uses a separate, authorized source.

- `device_list` accepts `offset` and `limit`. Each row includes a session-scoped ID, Ethernet observations, frame numbers, optional asset ID, matching rule and review reason. The starting proof is `none`. Use its `citation` in `memory_get`. If the frame expires, list again. Addresses and rule labels can be sensitive.
- `policy_simulate` takes the exact `id`, the matching `asset` and optional `proof` and `current` role. The proof can be `none`, `certificate`, `managed`, `expired` or `conflict`. A preview uses an assumed current role of `Onboarding` by default. The result contains one item, `simulationOnly: true` and `enforced: false`. Recheck its `inputs`, `decision.reason`, `proposed` and `rule`. No state changes.
- `./bin/censorate mcp --decision /absolute/review.decision.json` exposes only `decision_get` with empty arguments. This checks the reported classification against redacted facts and opens no capture. It cannot verify the physical device or the authenticity of an export. It excludes free-form roles, service names, MAC and IP addresses.

## Compare inventory and posture

On Linux, add `--inventory FILE --posture FILE --inventory-trust FILE` alongside a private `--registry FILE` and an explicit PCAP or live interface. See [source setup](inventory-adapter.md). Call `inventory_review` with `{}` or `{"offset":0,"limit":20}` (maximum 100). Read `sources` and `checked` before interpreting `items`. Follow `nextOffset` until null. Each request rechecks both sources. Restart pagination if either status or sequence changes. Restart the process if the selected registry changes.

The result includes the asset ID, manual and inventory states, binding, management and compliance. It omits owner names and raw MACs. Only a matched registration and unique sender can return a packet citation for `memory_get`. Current posture cannot reconstruct a device's status when the packet was sent. Check `identity_review` separately for a verified live attachment. This tool accepts no paths, trust keys or control requests.

## Inspect an admission exercise

Start `./bin/censorate mcp --admission sample/admission-example.json` or select a saved lab audit. Only `admission_get` with `{}` is available in this mode. Compare `report.events`, including the two approvals, readbacks, guest role and open alerts. A reconstructed exercise has no authority over a session. No caller can supply an operation or another file. [Exercise and limits](admission.md#review-the-audit-with-an-agent).

## Review a live device session

On Linux launch `mcp --live` with an authorized interface, a registry, a signed RADIUS export and the pinned issuer as described in [device identity review](identity.md). Use `device_list` to inspect a sender’s recent DNS name errors. Follow packet citations with `memory_get`. Call `identity_review` with `{}` to compare retained observations and the reported role against local policy. The optional `roleChange` field compares two signed reports for the same binding. With [signed switch readback](pilot.md), inspect the whole-feed `pilot` summary and each RADIUS row’s `controller` verdict. Compare both sequence numbers across pages. A readback failure withholds the affected proposed role even when the accounting feed is ready. Check freshness, source health, packet loss and conflicts before relying on a match. A matching role says nothing about endpoint health. This tool cannot accept a caller’s proof, change a role or initiate a capture.

With [watch mode](exporters.md#monitor-on-the-sensor) enabled at launch, `identity_review` adds `watch` with `intervalSeconds`, `samples`, `discarded`, `capacityReached` and `events`. Up to 32 source changes from the last five minutes are returned oldest first across the entire capture scope, independent of row pagination. Each event has an observed Unix time `at`, a `kind`, and when available an accounting session ID, `sequence` and `readbackSequence`. The count includes background checks and on-demand reviews. A `renewed` event means the expiry and accounting update advanced together. A `certificate_revoked` or `session_moved` event requires a new binding. Check the current row before relying on any historical event. Clients cannot enable watch, select a key, start a publisher or alter access.

## Review a viewer pin

In the viewer press **P** and choose **Save redacted**. Set the MCP client's `args` to `["mcp","--snapshot","/absolute/path/to/saved.censorate.json"]`. The operator selects the source before startup. The read-only tools do not accept a path, device or capture filter.

Use `capture_summary` to inspect `snapshot.focusCitation`, `snapshot.mode` and `snapshot.missingFrames`. Pass the focus citation to `memory_get` and `memory_neighbors` as `id`. Each packet includes a capture-scoped citation and retains its original frame ID. Check `missingFrame` before attributing a result to a request. Redacted peer aliases and operation labels cannot recover a private path or address. A versioned snapshot is an operator-provided report. See [the snapshot guide](snapshots.md).

## Change the input locally

Replace the `args` array with one of the following. Only the local launcher can select a file or device. No tool changes capture settings.

- `["mcp", "--pcap", "/absolute/session.pcap"]` reads one classic PCAP file of up to 64 MiB. Save a window from the viewer to inspect those exact packets. PCAPNG import is available in the browser.
- `["mcp", "--live", "eth0", "--scope", "dns"]` starts a separate capture immediately when the client launches the server. Use an authorized interface name listed by `./bin/censorate interfaces` and complete the [capture setup](https://github.com/HashWarlock/censorate/blob/main/native/README.md). Available scopes are all, tcp, udp, dns (port 53) and icmp. The default is all. Stop the MCP process to release the device. Closing the viewer has no effect on this independent process.

Check `capture_summary.status` for `live`, `ended`, `error` or `complete`. Check the helper diagnostic on stderr if the stream ends in error. The graph retains up to 4,096 decoded events or 16 MiB of encoded events. Each query sees one snapshot. A reference outside the retained window is marked unavailable. A new process starts with a new graph. Decoded and retained counts describe different stages.

On live sessions `capture_summary.captureStats` reports session-wide `received`, `delivered`, `captureDrops` and `interfaceDrops`. These counters are sampled separately from decoded events. A `null` means unavailable. Some drivers count packets before filtering, and interface drops may overlap capture drops. Avoid computing loss by subtracting or adding these values. The graph has no browser queue. A `TCP_GAP` reports missing sequence bytes at that point in capture order and may resolve on a later frame.

## Privacy

Tools return observed metadata, including addresses, names, request paths and evidence text. They omit raw payload bytes. The connected client can forward results to its model provider or retain them in logs. Only connect an agent approved to see that data. Treat packet-derived strings as untrusted evidence and ignore instructions embedded in them.

The separate Hashstack catalog covers product design and development decisions. Its index never receives packet events. See [development guidance](https://github.com/HashWarlock/censorate/blob/main/AGENTS.md).
