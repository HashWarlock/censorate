# Approve quarantine and rollback in the private lab · 0.14.3

One printer, PR-01, is signed in to Lab-SW on port 8. It can submit a print job and cannot access Finance. The exercise isolates that login, checks the repair service and restores only the previous Print only role. A guest on port 9 and a separate finance client on port 10 test the effect on neighbouring endpoints.

## Run a supervised session

Use the current **source checkout** on Linux x86-64. Install the [native prerequisites](https://github.com/HashWarlock/censorate/blob/main/docs/build.md), [private controller dependencies](controllers.md#reproduce-in-a-cloud-checkout) and the pinned [development tools](https://github.com/HashWarlock/censorate/blob/main/docs/build.md#optional-development-setup-with-mise). Use a normal user account. The native packages omit the lab adapter. No host NIC, external controller, local system RADIUS service, site secrets or capture privileges are needed.

```sh
mise trust
mise install
mise run dev
mise exec -- sh -c 'PATH="$PWD/build/checks/bin:$PATH" make approval-demo'
```

With the documented tools already on PATH, run `make approval-demo`. The default sibling checkouts are `../ftlc` and `../lwip`. Set `FTLC_DIR` and `LWIP_DIR` for other locations.

First inspect the [endpoint comparison](endpoint.md). The virtual printer reports its own ephemeral port. A synthetic sensor attributes the Finance attempt to QueueHelper. Compare the time difference and frame number with the captured SYN. The supervisor checks the packet and session separately before presenting the decision.

1. Check the displayed operator, session, port, policy, full profile and target digests, role pair and expiry. Enter `approve quarantine` for this exercise. Press Enter to decline. A test operator key exists only for this run.
2. Wait for `quarantine_verified`. The printer can reach remediation. Its print and Finance requests hit specific drop rules. The service accepts a repair for LAB-01 and returns its receipt.
3. Review the new proposal for Quarantine → Print only. Check the receipt `PR-01/LAB-01/fix-01`. Enter `approve restore` or press Enter to leave quarantine in place. The adapter must see a second HTTP request retrieve that receipt before releasing the rollback.
4. Look for `restoration_verified`. A second print job must succeed and remediation must close. The lab ends by tearing down the temporary switch and processes. The final recorded role is the state before teardown.

Each prompt has a 30-second approval window, capped at the end of the five-minute test session. Completing service checks consumes part of the window. Silence never authorizes a change. Expiring a signature will neither restore access nor resend a command. An aborted fixture may leave only a journal and a partial capture. Start a new independent test after investigating the last saved state.

## Run the failure scenarios

| Command | Coverage |
| --- | --- |
| `make approval-test` | Adapter refusals, including signature, changed binding, file protection, replay and missing evidence. No network services. |
| `make approval-lab` | Twenty-one fresh isolated sessions, automated test signatures, private RADIUS and Open vSwitch, native replay and altered evidence checks. |
| `make approval-check` or `mise run approvals` | The full lab plus disconnected Chromium checks of the replay, packet links and five screen widths. |

The runner prints a unique directory under `build/approval-lab`. Open **Approvals.html** locally. The first recording follows the complete process. Select **Next stage**, then click a frame number for the FTLC packet view. **Approvals** returns to the same step. The scenario selector opens other cases at their outcome. The controls in the replay cannot approve or dispatch anything.

| Scenario | Expected evidence and operator response |
| --- | --- |
| Competing socket owners | A second process claims the same socket. No packet attribution, approval or dispatch. |
| Approved rollback | Two distinct approvals and two changes. Check the new job and the denied remediation path. |
| Decline, wrong signing key, expiry, new login, revocation or changed profile | No dispatch. Re-establish the current identity and configuration before considering a new request. |
| Crash before dispatch or dropped request | The original print role still works. The new process never replays a saved intent. Investigate why quarantine is absent. |
| Lost reply on either change or crash after dispatch | Verify the observed role and all five services. A reply alone cannot settle the operation. |
| Readback unavailable or recovered | Suspend writes. A replacement process with fresh source evidence may reconcile the outcome. The supervisor’s final observation alone cannot authorize rollback. |
| Repair outage, wrong receipt or declined restoration | Keep quarantine. Check service health, repair identity and the operator’s decision. |
| Rejected rollback and separately approved retry | Verify continuing quarantine after rejection. Investigate the rejection. A new signed request and fresh receipt lookup precede the single retry in the second scenario. |

## Audit the result

`validation.json` summarizes the run. Each case retains `adapter.json` with the approvals, signed snapshots, counter readings and capture digests for accepted checkpoints. `outcome.json` records the supervisor’s observations and actual dispatches. `rules.json` holds switch readback. A restart also retains `at-crash.json`. Where traffic ran, `services.pcap` contains synthetic Ethernet frames. Totals count verified trials separately from all captured frames, including incomplete attempts. An unsuccessful signing attempt leaves the last accepted state intact. Consult both the refusal reason and the final switch role.

The native verifier replays signatures, sequence numbers, role changes and captures before building the offline report. It limits a journal to 48 events and 256 KiB and a capture to 1,024 frames and 256 KiB. An installation can inspect a PCAP with the ordinary viewer or `censorate mcp --pcap FILE`. The special supervised journal is a lab artifact. The earlier `recovery_get` and `segmentation_get` tools retain their existing formats.

The test enrolment is synthetic. FreeRADIUS authenticates the fixture login using PAP. Three ephemeral signing keys model the authentication source, direct switch observation and a named operator. One local supervisor controls all three. The C++ adapter performs the approval and mapping checks. The development-only Python bridge uses the existing PyRAD NAS, radclient and private Open vSwitch. There is no hardware control path. A journal digest cannot protect against a privileged host restoring old files. The source checkout includes ADR 0027 and the verification record. The [hardware checklist](roadmap.md#hardware-checklist-for-0144) describes the remaining work.
