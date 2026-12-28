# Review a failure after the packets rotate out

A customer reports a missing receipt three minutes after the request failed. At 4,000 packets per second the live viewer can replace its 4,096 rows in about a second. If **Keep failures** was on when the response arrived, you can still inspect what the server returned. You do not need to know the frame number in advance.

## Try it without a device

1. Open **Failures** in the 48-packet demo. Choose **Scan capture**. This reads every decoded row, including rows hidden by a display filter. It also works with PCAP and PCAPNG files in the viewer.
2. Select **#020**. The related GET is **#019**. HTTP 404 establishes that the server returned a missing-resource response. The trace cannot tell you whether a deployment, route or record caused it.
3. Select **#045** and **#047**. The first shows an NXDOMAIN reply to a DNS query. The second shows a reset answering a TCP SYN. These are separate exchanges. A possible DNS association cannot establish the cause of a refusal.
4. Choose **Save redacted** to download the selected case. **Open timeline** replaces the working view with the saved observations and keeps the history available. Reopen the original file or select **Demo** to return to its full packet view.

## Capture on an authorized interface

Choose **Keep failures** before **Start capture**. It starts off and resets on stop. Holding a packet or filtering the display leaves the check running. The capture filter still restricts which packets arrive. Open **Failures** to inspect or save a case during capture. Stop before opening its timeline. If you need a raw PCAP of the final window, save it before switching views.

Starting a capture or scanning another file replaces this tab's history. Censorate asks before replacing retained cases. Loading a file alone leaves existing cases labeled with their source. A stopped window cannot recover an earlier unobserved failure. An imported snapshot is reported evidence and cannot be scanned again.

**Clear history** removes the cases and resets their counters. During capture the next qualifying response starts filling the list again. A separate manual pin, an open snapshot and downloads have their own lifetimes. Reloading or closing the tab discards its in-memory history.

## Read the counts

| Counter | Meaning |
| --- | --- |
| Retained | Current cases, newest response first. Each includes the linked request and required message fragments. |
| Rotated out | Oldest cases removed to stay within 32 cases and 1 MiB of serialized redacted snapshots per history. |
| Unverified | Recognized failure responses without a valid linked exchange. The request or a contributor may have left the window. |
| Over limit | Exchanges that would exceed 128 frames or the per-case byte limit. No partial case is kept. |

Only linked HTTP 4xx and 5xx responses, DNS NXDOMAIN and TCP refusals qualify. Encrypted traffic, timeouts, sequence gaps and missing packets alone cannot establish these outcomes. Check delivery and drop counters separately. A low count cannot rule out failures. A busy period with many errors can replace the history in seconds. There is no guaranteed retention time.

## Work with an agent

Start `./bin/censorate mcp --keep-failures` for the demo. Add `--pcap /absolute/path/session.pcap` for classic PCAP or `--live eth0` for a separately authorized Linux capture. Call `failure_list` and pass an exact returned `id` to `failure_get` in the same process. This returns a redacted [snapshot](snapshots.md) and [timeline](timelines.md). Read the [MCP guide](mcp.md) for session boundaries. For the exact TUI case, start `./bin/censorate mcp --snapshot /absolute/path/case.censorate.json` on its downloaded file.

The history stores frame and flow numbers, packet and layer lengths, operation labels, links and per-case peer aliases. A random capture identifier scopes citations. The history excludes packet bytes, timestamps, endpoint addresses, ports, paths and free text. Metadata can still reveal sensitive activity. The live graph, regular viewer and manual pin have different disclosure rules. Protect saved files and review how your agent handles tool responses. No background archive is created.
