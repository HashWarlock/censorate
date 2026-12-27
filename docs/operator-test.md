# Operator trial for Censorate 0.5

Can an engineer distinguish a failed exchange from an inconclusive one, preserve the evidence and give a teammate a citation they can reopen? This is a proposed trial. Automated checks cover file and graph behavior. No participant results have been collected.

## Prepare the four cases

Use only the isolated 48-frame lab recording. After the [build steps](build.md), run `make viewer` and `python3 viewer/test.py`. The browser test saves four redacted files under `build/operator-cases/` and checks them against the native MCP server. A new run creates a new capture ID. Keep each set together.

Give participants a viewer, a practice example and their assigned inputs. Keep the following answer key and verification guide out of sight. Provide a fresh tab for each case. Alternate two groups to limit learning effects. Group 1 uses the full recording for A and B, then saved snapshots for C and D. Group 2 uses snapshots for A and B, then the full recording for C and D. Vary the order within each pair. For the recording, give only the target frame number. For a snapshot, give only the corresponding lettered file.

## Read aloud

> Investigate the selected event. What can you establish about the outcome and which protocol layer provides that evidence? Point to the frames another engineer would need. Say what remains unknown. You may say that the outcome cannot be determined.

Time from the first display to the first correct, cited explanation. Stop at 120 seconds. For the full recording accept the recording name and original frame numbers. For snapshots require the capture ID and original frame numbers. After the timed step, have another operator open the saved evidence and follow the cited links. Ask them to check the same citation using `capture_summary` and `memory_get` if MCP is available. Check whether the operator noticed anything missing or unexpectedly disclosed.

| Participant code | Case | Input | Seconds | Stated outcome and layer | Citations | Unsupported claims | Reopened |
| --- | --- | --- | --- | --- | --- | --- | --- |
| | | | | | | | |

Use anonymous participant codes. Keep notes and participant exports outside the repository. Report each input's correct count, denominator, timeouts, median time for correct answers and all unsupported claims separately. The proposed pilot target is four of five new users correctly citing the three observable outcomes within two minutes each, and no definitive application outcome on the encrypted control. Treat these as targets until measured.

## Facilitator key

| Case | Focus | Minimum evidence | What remains unknown |
| --- | --- | --- | --- |
| A | 45 | DNS query 44 received NXDOMAIN at 45. | The server's response cannot establish why the name was absent. |
| B | 36 | The recorded TLS data is protected. There is insufficient evidence for the application's outcome. | Method, path, status and user intent. |
| C | 20 | HTTP GET 19 received a 404 at 20. | The server's internal reason. The redacted file omits the path. |
| D | 47 | A TCP reset at 47 answered the SYN at 46. | The reason for refusal. Frames 4 and 6 are a possible DNS association. They do not prove which name the application used. |

For a separate missing-evidence check, omit a contributor from a copy of a lab snapshot. Confirm both readers label the gap and that the operator cites only the observations that remain available. The [snapshot guide](snapshots.md) explains limits and data handling.
