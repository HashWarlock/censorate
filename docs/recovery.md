# Quarantine after a controller restart

Censorate 0.12.2 records what a lab operator authorized, what the controller attempted and which paths worked after restart. The private lab kills a native transaction worker and starts a new one against the same journal, emulated NAS and Open vSwitch instance. The installed viewer, CLI and agent can inspect results offline. Only the source lab can run the experiment.

## Review a recorded case

Open **Devices → Recovery journal → Open journal** in the TUI. From a native ZIP, choose `sample/recovery-rejected.json`. Look for **RETRY REQUIRED**. The virtual switch retained Quarantine after the restoration failed. The printer's print request was dropped at frame 32. The remediation probe received a reply at frames 37–38. The allowed finance client also received a reply. The failed change did not open finance or guest access.

Now load `sample/recovery-restored.json`. This separate run adds a lab operator's explicit retry. The print service replied at frames 46–47. The switch counted a drop on the remediation path at frame 52. The prior role was verified. Frame numbers are local to each recording. Use **Recovery.html** from the lab for clickable packet links and the associated PCAPs.

```sh
./bin/censorate controllers recovery sample/recovery-rejected.json
./bin/censorate controllers recovery sample/recovery-restored.json
./bin/censorate mcp --recovery sample/recovery-rejected.json
```

The CLI emits JSON and returns **2** for an operator follow-up, **0** for a valid review without a flag or **1** for invalid input. The agent sees one fixed report through `recovery_get` with empty arguments. It cannot issue changes. **Save review** saves the computed interpretation. To review the journal again, retain the original file or choose **Save journal** in the recorded queue.

| State | What the evidence supports | Next step |
| --- | --- | --- |
| `ready` | Approval only | Check identity and all paths before an initial change. |
| `unresolved` | A durable intent lacks a verified outcome | Check session and paths. Never resend on startup. |
| `contained` | The original session has restricted access and remediation replies | Keep quarantine until an authorized restoration. |
| `retry_required` | A restore was intended but quarantine remains | Investigate and approve a distinct retry on the same binding. |
| `held` | Missing evidence, expired authority or inconsistent facts | Investigate the named issue. Recheck missing evidence or obtain a new approval after drift. |
| `closed` | The original role remained after a quarantine intent | Review why restriction was absent and obtain a new approval. |
| `restored` | The prior role and its service paths were verified | No further changes for this transaction. |

## Run the private experiment

Use the Linux x86-64 [disposable controller lab setup](controllers.md#reproduce-in-a-cloud-checkout). The RADIUS fixture and lwIP test clients require only loopback UDP and local sockets. No host NIC, site credentials or standing cloud appliance are needed. From the source checkout, with the pinned dependencies available, run

```sh
make recovery-test
make recovery-lab FTLC_DIR=../ftlc LWIP_DIR=../lwip
```

Each run creates a new private directory under `build/recovery-lab`. The runner prints the exact path. Open its **Recovery.html**. Select **Needs review** to filter the queue. Select a checkpoint, then a frame to inspect it in the packet TUI. Choose **Recovery** to return. In the source checkout, `python3 tests/recovery_browser.py DIRECTORY` checks every case in offline Chromium. `python3 -m lab.recovery_report DIRECTORY` rebuilds the replay from the retained evidence.

The 15 independent runs include interrupted dispatch, readback and rollback, a lost reply, a rejected restore, a separately authorized retry, a duplicate ID, profile and target drift, policy change, expired approval, missing readback, withheld remediation proof and a new login on the same port. The worker never resends a committed intent at startup. The supervisor asserts the exact list of subsequent operator requests in each case. Every full check uses five UDP service probes.

| Private path | Print only | Quarantine |
| --- | --- | --- |
| Printer to print, UDP 9010 | Reply | Drop |
| Printer to finance, UDP 9020 | Drop | Drop |
| Guest to print, UDP 9010 | Drop | Drop |
| Control to finance, UDP 9020 | Reply | Reply |
| Printer to remediation, UDP 9030 | Drop | Reply |

The three services are echo fixtures. An explicit drop requires a matching switch rule, a count increase, no egress and an empty test socket. A permitted probe requires an application reply. FTLC decodes the PCAP and checks packet references. In the missing-proof case the independent supervisor records a reply and deliberately withholds that evidence from the worker. The worker must report an incomplete check.

## Understand the evidence boundary

- `queue.json` summarizes the run. Inside each case, `at-crash.json` contains the last committed snapshot before restart. `transaction.json` is the final journal. `result.json` records the independent supervisor's observations and dispatches. `rules.json` contains rule readback. `services.pcap` and `events.jsonl` provide the frame evidence. The replay contains only synthetic lab data.
- The worker accepts a single transaction per private directory. It locks the directory and writes each bounded snapshot through a new owner-only file. It flushes the file, renames it atomically and flushes the directory before returning a dispatch instruction. A restart reads only the committed snapshot. A crash before delivery cannot justify a resend. A file that fails validation blocks recovery.
- Each approval pins the role pair, operator, site, endpoint, RADIUS selectors, segment, session times, policy version, revision and exact mapping and inventory digests. The experiment uses a simulated clock and lab operator. There is no production approval service. Each operation has a unique request ID inside its transaction. The journal supports at most 48 events and 256 KiB. A SHA-256 over the compact, sorted JSON journal detects accidental changes. It cannot authenticate the author or prevent a privileged rollback of local files.
- Recorded reports describe what the harness supplied. A standalone journal cannot independently attest to a switch or prove a PCAP's authenticity. The development harness verifies the switch and packets. The operator controls retention of the run directory and downloads. Keep them private.
- This test kills only the transaction worker. The surrounding fixture, NAS, virtual switch and test clients remain up. It establishes behavior after a process crash. Machine power loss, a controller cluster restart, storage loss and physical hardware behavior still need separate qualification. Real adapters must obtain trustworthy readback and serialize changes across operators, processes and hosts. No production writes are enabled.
