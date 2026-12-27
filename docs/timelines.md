# Flow timelines and failure diagnosis

## Read the timeline

Click **Errors** in the 48-packet demo. The list shows reported error responses. The inspector expands the selected flow, including frames hidden by the filter. Use the arrow keys to move among the three responses. Press **T** on any packet to switch between timeline and packet inspection. Opening the timeline holds a live display while capture continues. Use **Follow** to resume.

| Focus | Observed exchange | What remains unknown |
| --- | --- | --- |
| 20 | HTTP GET 19 received a 404 at 20. These events are 4.322 ms apart. | Why the server returned that status. |
| 45 | DNS query 44 received NXDOMAIN at 45. | Why the name was absent. |
| 47 | A TCP reset answered SYN 46. | Whether a closed port, a policy or something else caused the refusal. |
| 36 | TLS protected the application data. Use **All** and search for `#36`. | Method, path and application outcome. |
| 48 | An unidentified UDP datagram went to port 443. | The application and its outcome. |

Each row represents one frame in capture order. Peer A sent the first retained frame to peer B. The letters describe directions within this view. They do not identify the client and server. Times are measured from the first available frame of the flow. The response interval uses the two frames where the linked request and response were recognized. A split message may have started earlier. This interval can include processing and network delay.

Select a row or evidence number to inspect that point in the exchange. **Inspect** opens the selected packet. **Pin diagnosis** selects and pins the finding's anchor and earlier links. **P** always pins the current frame. Selecting a hidden frame clears the filter. **PNG** saves the current timeline page including visible endpoint and operation text. Review images for sensitive details before sharing. Use a [redacted snapshot](snapshots.md) when appropriate.

## Ask an agent

The [stdio server](mcp.md) exposes two additional read-only tools. Use a packet or its saved citation to ask about a particular exchange. Use a flow ID for the strongest available signal. In the demo these calls explain the same response.

| Tool | Arguments | Result |
| --- | --- | --- |
| `flow_timeline` | `{"id":"flow:6","offset":0,"limit":9}` | Nine ordered frames, directions, relative times, byte counts, links and the diagnosis |
| `diagnose_flow` | `{"id":"packet:19"}` | A compact finding citing `packet:19` and `packet:20` |
| `diagnose_flow` | `{"id":"packet:47"}` | TCP refusal with a separate possible DNS association |
| `flow_timeline` | `{"id":"packet:36"}` | A protected TLS exchange with unknown application outcome |

For a snapshot pass `capture_summary.snapshot.focusCitation` as `id`. Returned packet citations work with `memory_get` and `memory_neighbors`. For a direct PCAP or live stream use the session-local `packet:N` identifiers. A flow ID is local to that source. A frame without a flow is shown on its own. `flow:0` is invalid.

Both tools return `flow`, `scope`, `total`, `clock`, `durationUs`, `possibleDns` and `diagnosis`. The diagnosis includes `anchor`, `status`, `layer`, `title`, `observed`, `unknown`, `citations`, `missingFrames` and `responseUs`. Status can be `failure`, `success`, `unknown` or `incomplete`. An association labeled `possible_dns_match` is a hypothesis based on a previous answer. It is kept outside the proof of a refusal.

The timeline adds `items` and `nextOffset`. The default page size is 20 with a maximum of 100. The finding considers the entire available flow even if its evidence is on another page. Each call sees one bounded window. A live window may change between pages. For stable evidence use a saved snapshot. Its original IDs can be sparse. It omits timestamps, so intervals are null. A snapshot reports metadata supplied by the operator. It cannot authenticate the original traffic.

## Limits of a conclusion

The [rules](flow-rules.json) require a matching earlier request for a definitive application result or TCP refusal. Frame links, operation pairs, flow, layers and reversed endpoints must agree. Unknown, unpaired or unsupported evidence stays inconclusive. A missing contributor makes the finding incomplete. A TCP gap may reflect reordering. An encrypted exchange or a destination port cannot establish an application outcome.

For a selected request the tools first follow its own linked reply. A final HTTP response takes precedence over an interim one. Selecting a recognized response or protected record focuses on that observation. For a flow ID or other context frame the highest ranked signal wins, with the latest frame breaking ties. Errors outrank successes. This highlights one exchange in a flow that may contain several independent outcomes. The `anchor` identifies the frame used. Query other packets individually to compare their outcomes.

The 0.6 decoder distinguishes 404, other 4xx and 5xx HTTP responses. A 0.5 snapshot may only say `HTTP_STATUS`. Such a label remains inconclusive. The rules never parse packet text or reconstruct an omitted status. A fresh PCAP decode can provide additional evidence.
