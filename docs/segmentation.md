# Service segmentation lab · 0.13.0

Does a quarantined device still have a way to complete a repair? Can it get back only its previous access? Follow one printer, one guest and an independently permitted finance client on an isolated software switch.

## Run on a disposable Linux x86-64 machine

Use a [source checkout](https://github.com/HashWarlock/censorate/tree/develop/0.13). Install the [native build prerequisites](https://github.com/HashWarlock/censorate/blob/develop/0.13/docs/build.md) and the [Debian 13 lab prerequisites](controllers.md#reproduce-in-a-cloud-checkout), including the shared libraries for Open vSwitch and FreeRADIUS. Install system Chromium for the browser checks. The CLI and MCP integration tests use Node 24, included in the mise setup. No capture privileges, host interface, hardware controller, cloud credentials or external RADIUS server are needed. The initial setup downloads public dependencies. The exercise uses only private Unix sockets, virtual Ethernet and loopback.

From the project root, review `mise.toml`, then run the following.

```sh
mise trust
mise install
mise run dev
mise run segmentation
```

If the toolchain is already present, use `make segmentation-lab LWIP_DIR=/path/to/lwip`. Add `FTLC_DIR=/path/to/ftlc` for a non-default compiler checkout. Use `make segmentation-test` to include CLI, MCP and browser checks. The [build guide](https://github.com/HashWarlock/censorate/blob/develop/0.13/docs/build.md#optional-development-setup-with-mise) explains the dependencies and how to run native tests without Python.

## Follow the run

Open the **Segmentation.html** path printed at the end of a successful run. The file works offline and contains the corresponding capture. Choose a scenario from the menu in the top bar. The first scenario starts at the baseline. The other scenarios open on the result. Select **Back** or **Next stage** to follow the evidence. Select a numbered packet to see the original bytes and flow. **Access lab** returns to the same stage. The controls replay an earlier run and cannot send a command.

| Stage | Controller evidence | What to inspect |
| --- | --- | --- |
| 01 Baseline | FreeRADIUS accepts PR-01 on port 8 and rejects the guest. The switch reads Print only. | Open the `POST /jobs` and its `201 Created` reply. Job 1 is queued. Both finance and remediation are closed to the printer. |
| 02 Quarantine | A session-specific change of authorization receives CoA-ACK. The switch reads Quarantine. | The switch drops print and finance SYNs. The remediation service records completion and returns a receipt for PR-01 on LAB-01. |
| 03 Approval | A simulated operator approves one restore. The switch still reads Quarantine. | A separate `GET /remediation/PR-01` returns the stored receipt. A mismatch, missing approval or changed session stops the exercise before the restore. |
| 04 Restored | A second CoA-ACK and independent readback show Print only. | Job 2 is queued. Finance stays blocked, and the switch again drops the remediation SYN. |

The guest on port 9 tries to print at every completed checkpoint. The independent finance client on port 10 retrieves the same invoice. The progress header counts application exchanges and dropped SYNs separately from the transition probes.

## Compare the six recordings

| Directory | What happened | Review and action |
| --- | --- | --- |
| `restored` | Both changes were acknowledged, read back and verified. A second print job succeeded. | `restored`. Print only was verified. |
| `outage` | The remediation service received the POST and returned HTTP 503. | `held`. Investigate service health. |
| `missing` | The service accepted the request but sent no reply before closing the connection. | `held`. Check the response path. No switch denial was inferred. |
| `late` | The service created a receipt and delivered HTTP 201 beyond the lab deadline. | `held`. Verify remediation again. The late receipt gives no restore authority. |
| `rejected` | The simulated NAS refused a separately approved restore with CoA-NAK. A new GET retrieved the receipt while print remained blocked. | `retry_required`. Investigate and authorize any retry separately. |
| `interrupted` | The worker was killed after quarantine readback, before fresh service verification. | `inconclusive`. Recheck the binding and all paths before another write. |

The exercise uses a 1.5 second response deadline for the repair POST. It measures from request to reply on the virtual wire. The silent case keeps the socket open through the deadline and checks the time to the first FIN. The threshold applies only to this fixture. The simulated approval clock is separate.

### During a rule change

The old permission closes first. The supervisor reads both rules before opening the new path. A native monitor sends five distinct TCP SYNs per round through the private switch, targeting a 20 ms cadence before, during and after both updates. It matches server egress to the originating round and checks each rule's total against the ingress capture. These probes stop at the server port. Only the application clients use the services. Read `transitions[].masks` in order. The five bits from low to high represent printer→print, printer→finance, guest→print, control→finance and printer→remediation. The only accepted sequences are 9 → 8 → 24 for quarantine and the reverse for restoration, with repeated observations at each step. An access overlap, unexpected guest or finance access, missing control or failed counter check stops verification.

A separate client completes a TCP handshake under the old role. After the update it sends an HTTP request on that same socket. The lab checks for an exact drop, no egress and no delivered application bytes. Select the existing connection's SYN or blocked request to inspect that stream. The client aborts locally to prevent a later retry. The monitor samples client-to-service access. Shorter changes between samples, server-initiated traffic and hardware session eviction remain outside this test.

## Review a recording

Each private `build/segmentation-lab/run-*/` contains `Segmentation.html` and six case directories. Keep these three inputs from one case together.

| File | Purpose |
| --- | --- |
| `services.pcap` | Captured virtual Ethernet traffic. RADIUS runs separately over loopback. |
| `transaction.json` | [Controller intent, responses, readback and probes](recovery.md) tied to the original session. |
| `result.json` | Version 2 service results, counters, packet references, transitions, approval and capture and journal digests. |

`events.jsonl` and `rules.json` are diagnostic exports. The reviewer decodes the PCAP again and ignores these exports. The `checkpoint/` directory, when present, preserves the earlier inconclusive state separately from the final result. The interrupted case uses its top-level directory for that checkpoint. A crash before the checkpoint or a missing required file leaves no verified service result. The journal can still be reviewed independently.

```sh
run=build/segmentation-lab/run-REPLACE  # Use the directory printed by your run.
build/censorate controllers segmentation "$run/restored"
build/censorate controllers segmentation "$run/rejected"
build/censorate mcp --segmentation "$run/late"
```

In a native ZIP use `./bin/censorate` instead. CLI exit 0 means verified restoration. Exit 2 means the recording passed validation and requires attention. Exit 1 means review failed. The [read-only MCP guide](mcp.md#review-applications-and-packets-together) shows how to follow a service result through its switch decision, flow timeline and exact frames. No agent tool can select another source, run the lab or change access.

The reviewer accepts up to 256 KiB per input, 1,024 frames and the fixed Ethernet PCAP format produced here. A counted denial requires a one-packet increase on the right rule and a lone SYN. A successful application check requires a complete handshake, exact message bytes, linked request and reply and matching client observation during the exercise. The worker receives only verified probes. Cross-file hashes detect mismatches but cannot authenticate a lab operator who controls all three files. Treat any recording as untrusted data.

## Scope

The queue, sample invoice, HTTP/1.1 receipt, approval and controller are synthetic. An application success here cannot establish that a physical printer printed, an endpoint was repaired or real equipment enforces this policy. Only the isolated lab changes access. See the [roadmap](roadmap.md) for the supervised pilot.
