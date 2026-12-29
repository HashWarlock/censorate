# Service segmentation lab · 0.13 development

Does a quarantined device still have a way to complete a repair? Can it get back only its previous access? Follow one printer, one guest and an independently permitted finance client on an isolated software switch.

## Run on a disposable Linux x86-64 machine

Use a [source checkout](https://github.com/HashWarlock/censorate/tree/develop/0.13). Install the [native build prerequisites](https://github.com/HashWarlock/censorate/blob/develop/0.13/docs/build.md) and the [Debian 13 lab prerequisites](controllers.md#reproduce-in-a-cloud-checkout), including the shared libraries for Open vSwitch and FreeRADIUS. Install system Chromium for the browser checks. No capture privileges, host interface, hardware controller, cloud credentials or external RADIUS server are needed. The initial setup downloads public dependencies. The exercise uses only private Unix sockets, virtual Ethernet and loopback.

From the project root, review `mise.toml`, then run the following.

```sh
mise trust
mise install
mise run dev
mise run segmentation
```

If the toolchain is already present, use `make segmentation-lab LWIP_DIR=/path/to/lwip`. Add `FTLC_DIR=/path/to/ftlc` for a non-default compiler checkout. Use `make segmentation-test` to include the browser checks. The [build guide](https://github.com/HashWarlock/censorate/blob/develop/0.13/docs/build.md#optional-development-setup-with-mise) explains the dependencies and how to run native tests without Python.

## Follow the run

Open the **Segmentation.html** path printed at the end of a successful run. The file works offline and contains the corresponding capture. Select **Next stage** to advance. Select a numbered packet to see the original bytes and flow. **Access lab** returns to the same stage. The controls replay an earlier run and cannot send a command.

| Stage | Controller evidence | What to inspect |
| --- | --- | --- |
| 01 Baseline | FreeRADIUS accepts PR-01 on port 8 and rejects the guest. The switch reads Print only. | Open the `POST /jobs` and its `201 Created` reply. Job 1 is queued. Both finance and remediation are closed to the printer. |
| 02 Quarantine | A session-specific change of authorization receives CoA-ACK. The switch reads Quarantine. | The switch drops print and finance SYNs. The remediation service records completion and returns a receipt for PR-01 on LAB-01. |
| 03 Approval | A simulated operator approves one restore. The switch still reads Quarantine. | A separate `GET /remediation/PR-01` returns the stored receipt. A mismatch, missing approval or changed session stops the exercise before the restore. |
| 04 Restored | A second CoA-ACK and independent readback show Print only. | Job 2 is queued. Finance stays blocked, and the switch again drops the remediation SYN. |

The guest on port 9 tries to print at every checkpoint. The control on port 10 reads the same synthetic invoice at every checkpoint. Both clients remain attached to the same switch throughout the run. The five probes are sequential at each checkpoint, so a transient change between probes could be missed.

## Read the evidence

Each run creates a private `build/segmentation-lab/run-*/` directory. Keep the files together.

| File | Purpose |
| --- | --- |
| `Segmentation.html` | Offline TUI with four stages, counter deltas and direct links to the ingress frames. |
| `services.pcap` and `events.jsonl` | Virtual Ethernet traffic and the FTLC decoder output. Control exchanges use a separate loopback channel and are excluded from the capture. |
| `rules.json` | Independent switch reads, including the actions for individual flows. |
| `transaction.json` | The [recovery journal](recovery.md) with intent, response, readback and verification. The journal cites the first SYN and the HTTP reply for an allowed connection. |
| `result.json` | Application outcomes, SYN and HTTP packet IDs, switch counters, simulated approval, controller responses and the journal digest. |

```sh
run=build/segmentation-lab/run-REPLACE  # Use the directory printed by your run.
build/analyze "$run/services.pcap" | cmp - "$run/events.jsonl"
build/censorate controllers recovery "$run/transaction.json"
build/censorate mcp --recovery "$run/transaction.json"
```

The last command starts a read-only stdio server for a configured MCP client. It reviews the journal. The application details live in the HTML and `result.json`. For flow analysis in a separate session use `build/censorate mcp --pcap "$run/services.pcap"`.

A confirmed denial requires an exact switch rule, a one-packet increase on that rule, no egress and one captured SYN in the flow. An allowed check requires a linked HTTP pair in the same flow, expected endpoints, matching message bytes and a matching client result. The browser shows the SYN counter for both cases. Subsequent TCP segments can increase that counter again. Frame numbers and total ACK counts can change on every run.

A timeout, unexpected response or incomplete capture stops the run. Treat any partial directory as inconclusive. Only a fully checked run produces a replay. No saved file can authorize a new change.

## Scope

The application fixtures are deliberately small, plaintext HTTP/1.1 services inside an isolated lwIP network. The queue counts jobs, the finance service returns a fixed sample invoice and the remediation service records and reads one session-specific completion. The lab checks access and evidence handling. It does not install a patch, print a physical page, verify human identity or prove security on hardware. The controller, operator approval and receipt are synthetic. Production enforcement remains disabled. See the [roadmap](roadmap.md) for the remaining 0.13 work.
