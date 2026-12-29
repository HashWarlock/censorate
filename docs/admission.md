# Admission lab · Censorate 0.12 beta 1

**One device, two approvals.** Change a printer’s role for its existing session, reverse it, then test a separate approval for a new connection. The exercise uses a small in-memory controller, a fixed training policy and a seven-frame Ethernet capture. The live viewer and [MCP server](mcp.md) have no network write adapter. An exercise cannot be submitted to a controller.

## Run the exercise

Open the offline viewer or run `./bin/censorate ui` in the extracted package. Choose **Devices → Admission lab**. Stop any live capture first. The lab does not need an interface, a registry file or a RADIUS exporter.

| Stage | Operator action | Inspect |
| --- | --- | --- |
| Review | Select packet #001, return with **D**, then compare #002 and #003. | PR-01 moved from .10 to .41. The guest now uses .10. The two senders have different MACs and sessions. |
| Assign | **Approve this session → Apply lab role → Read back role** | LAB-01 on port 8 changes from Onboarding to Print only. The write response alone leaves the role unknown. Check #004 and the guest on port 9. |
| Restore | **Restore Onboarding → Read back role** | The previous role is confirmed for LAB-01. Check #005. |
| Fresh join | **Approve one fresh join → Connect PR-01** | A new training authentication selects Print only for LAB-02 before its first data packet. Frame #006 shows .52. |
| Withdraw | **Withdraw policy → Reconnect without policy** | Withdrawal leaves the existing session alone. LAB-03 starts on Onboarding under version 2. Frame #007 shows .53. The guest remains on Onboarding. |

The packet links show where the printer and guest appeared. ARP packets cannot prove authentication, switch port, effective role or service reachability. The exercise supplies those session facts separately. The lab clock advances one second per operator step. It is separate from packet timestamps and visitor reading time. Approvals expire after 60 lab seconds or at the session deadline, whichever comes first.

**Save lab audit** downloads the current record. Open a packet and press **D** to return without losing progress. Starting another exercise or loading another capture discards unsaved steps. A file opened manually, even one named `admission.pcap`, opens as an ordinary replay. It cannot start an exercise or load a binding.

## Check failure handling

Use the alternate outcome menu and **Run test** at the relevant stage. For independent tests start a new exercise.

- After approval, advance to expiry, move the printer, replace the policy, duplicate the identity, simulate a different existing role or report packet loss. The original approval cannot be applied.
- Choose **Lose write response**. Only **Reconcile state** is available. The simulated controller received the write, but the client did not receive the acknowledgement. Readback identifies the actual lab role.
- After a successful readback, choose **Fail restoration → Run test**. Save the alert. Reconcile, verify the exact session, try restoration again and confirm the role. A replacement session or unexpected readback stops the exercise for operator review.
- For a fresh join, present another certificate or use another port. The unapproved connection stays on Onboarding. Withdrawing the policy and reconnecting tests the fallback. The earlier rejection remains in the audit.

## Review the audit with an agent

Use a separate stdio server for the example below, or replace the file with a downloaded `.admission.json`.

```sh
./bin/censorate mcp --admission sample/admission-example.json
```

Call `admission_get` with `{}`. This mode exposes only that read-only tool. Censorate decodes the bundled lab PCAP with FTLC, replays the reported steps in the same C++ exercise and compares all fields. Invalid actions, altered outcomes, duplicate keys, extra fields, oversized records and combinations with other sources fail. The result sets `reported` and `simulationOnly` to true and `enforced` to false.

The record has at most 24 actions plus the starting observation. It carries the random capture reference, frame numbers, role and session labels, lab time, approval scopes and versions. Labels and the operator identity are fixed training values. No production registry, packet bytes, address, secret or credential appears in the export. The file is unsigned. A consistent record cannot establish who performed an action. Keep or delete downloaded files according to the site’s policy.

## What to do in a real pilot

On Linux, use [signed session review](identity.md) with a trusted site exporter. Compare the original role against the rule. If an authorized site administrator changes the role separately, refresh **Sessions** to look for a new reported role on the same binding. Check the switch directly and test allowed and restricted services with a control endpoint. Preserve a verified restoration plan. The local lab never initiates or reverses an external change.

A live pilot still needs a switch or controller with a supported authorization hook at join time, narrowly scoped role changes, independent state readback, a named approver and an isolated test port. Confirm the site’s behavior during outages and how to restore access before enabling writes. Signed accounting alone supplies no authorization hook.
