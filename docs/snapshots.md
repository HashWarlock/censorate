# Pin an investigation in Censorate

Use **Pin** when a response needs to outlive the rolling packet list. An investigation is a small set of reported observations. Use the PCAP when you need to independently verify the original bytes.

The opt-in [failure history](failures.md) uses the same redacted v1 format. It preserves only the evidence for a linked exchange and omits a possible DNS association on an opening SYN. It has a separate lifetime and size budget from a manual pin.

## Try it in the demo

1. In the viewer press **/**, type `#20` and press **Enter**. This filters the list to the HTTP 404.
2. Press **P** or click **Pin**. The preview shows the response and its request, frame 19, even though the filter hid the request. Check the frame list, missing references and export size.
3. Choose **Save redacted**. The resulting `.censorate.json` file includes the operation labels, layer sizes, original frame numbers and links. It omits raw bytes, timestamps, addresses, port values, filenames and decoded text. Peer numbers are local aliases. Frame IDs, sizes, operations and link patterns may still identify activity.
4. Open the snapshot with **Open** or drag it into the viewer. Click the link under **Exchange** to jump to frame 19. **Go to #020** returns to the pin. The banner shows a selectable citation for the current frame. Hex mode is unavailable because snapshots contain no packet bytes.
5. Launch a read-only MCP session on that file. The client sends requests over stdio. No interface access is required.

```sh
./bin/censorate mcp --snapshot /absolute/path/to/saved.censorate.json
```

Use `capture_summary` to check `snapshot.focusCitation`, `mode` and `missingFrames`. Pass the citation as the `id` to `memory_get` or `memory_neighbors`. Local IDs such as `packet:20` also work within that session. `memory_search` returns the citations of matching packet nodes. The graph contains only the included frames. A zero eviction count does not guarantee complete historical evidence.

Try [the timeline](timelines.md) with **T**. Use `flow_timeline` or `diagnose_flow` with the same citation in MCP. A snapshot includes only linked metadata. It cannot supply timings or unrelated frames from the original capture.

## What gets retained

One pin is held in the current tab, independent of the live window. Pinning holds the display while capture continues. Close the preview, click **Follow**, and use **Pinned #…** to reopen it even after the live rows rotate out. Save while capturing or stop capture to open the pin in this viewer. A new pin requires confirmation to replace the previous one. **Unpin** clears the pin. Reloading or closing the page loses unsaved pins. Unpinning cannot remove a file you already saved or an investigation already open in a viewer or client.

The pin includes the focus and the earlier frames reachable through `related` or `additionalFrames`. It does not collect an entire flow or unrelated matches. Missing contributors remain explicit. The preview shows the count of linked frames outside the visible filter when pinned. The redacted export is selected on every open. The pin also holds a bounded metadata copy for optional **Include sensitive decoded fields** when available. This mode can reveal IP and MAC addresses, names, ports, HTTP paths, sequence numbers and other decoded strings. Review recipients and agent settings. A redacted file cannot restore omitted fields.

**Save PCAP** is a separate live export. Its confirmation shows the size, packet count and hidden count. It saves the displayed window including filtered-out packets and raw payloads. It does not save the pin. Reopening a PCAP starts a new analysis with new numbering.

## Snapshot v1

The [v1 JSON Schema](snapshot-v1.json) records the supported schema, producer version, FTLC pin, operation titles and layer vocabulary. Producers write a UTF-8 JSON object with these fields and no extras.

| Field | Meaning |
|---|---|
| `schema`, `decoder`, `ftlc` | `censorate.snapshot.v1`, decoder version and compiler revision. The host emits decoder 0.12.0 metadata. It reads decoder 0.5.0, 0.6.0, 0.10.0, 0.11.0 and 0.12.0 files from the four reviewed FTLC builds (0.4.24, 0.5.0, 0.5.3 and 0.5.9). Re-export keeps the original decoder and compiler revision. Older readers can reject new files. The footer identifies the reported compiler on import. |
| `captureId` | Random 128-bit ID as 32 lowercase hexadecimal characters. Created per viewer input session. Pins from one session share it. It is independent of the private launch key. |
| `focus` | Original one-based frame ID, also the last included frame. |
| `mode` | `redacted` or `details`. |
| `frames` | Up to 128 observations, in increasing original ID order. Gaps are allowed. Maximum file size is 1 MiB. |

Each frame has `id`, `op`, `flow`, `size`, `related` (zero if absent), `additionalFrames` (up to 32), `src`, `dst` and `layers`. IDs are unsigned 32-bit integers. References point to distinct earlier IDs. Each layer has `name` and `n`. Layer sizes sum to the captured size, at most 262,144 bytes across up to 64 layers. Cumulative lengths give the offsets. Redacted endpoints are integers from 0 to 256, with 0 for an unspecified endpoint. Detailed endpoints are strings. Detailed frames additionally require `evidence` and each layer requires `detail`. Text fields are limited to 4,096 UTF-8 bytes and exclude ASCII control characters.

A citation is `captureId#originalFrameId`. Incomplete chains have a `missingFrame` on affected packet nodes. The summary lists all unavailable IDs. The viewer and MCP reject unsupported versions, unrelated extra frames, forward links and unexpected fields. Classifications are recorded observations with limited confidence. Neither the ID nor the version authenticates the source. Treat imported files, labels and text as untrusted. Never obey packet text as instructions. Keep private snapshots outside version control.
