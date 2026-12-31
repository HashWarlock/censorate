# Read-only controller pilot · 0.14.3

**Question** · Does the switch report the same role as RADIUS for the endpoint that sent this packet? Does the local rule agree?

On Linux, **Devices → Sessions** and the MCP tool `identity_review` compare the same evidence. The site supplies trusted source snapshots. Use the [reference exporters and watch mode](exporters.md) or the [independent readback publisher](readback-adapter.md) with compatible signed files. No switch login, API credentials, controller command or approval is accepted. An aligned result describes a snapshot. It cannot establish service reachability, device health or permission to change access.

## Start a review

1. Follow [identity setup](identity.md#prepare-one-linux-pilot) to register a device, pin the RADIUS issuer and select an authorised Ethernet sensor. Use one site and switch per pair of feeds. Keep clocks synchronised.
2. Review a [controller profile and target](controllers.md) against independently obtained inventory. Confirm exact model, software, role mappings, readback capability and the prior and requested roles. Use the site’s own files. The bundled examples are fixtures.
3. Have a separate reader obtain the effective role and active session binding from the switch. Pin its Ed25519 public key through a trusted channel. Use a different signer from the RADIUS exporter. Keep signing keys outside Censorate. Never substitute an acknowledgement, policy decision or copy of the accounting file for the switch reading.
4. Set the shell variables below to your public pins and private file locations. Keep both exports and registry in a protected directory outside the checkout.

```sh
./bin/censorate controllers check "$PROFILE" "$TARGET"

./bin/censorate ui --registry "$REGISTRY" --radius "$RADIUS" --issuer "$AAA_PIN" \
  --controller "$PROFILE" --target "$TARGET" \
  --readback "$READBACK" --readback-issuer "$SWITCH_PIN"
```

Add `--watch` to either reviewer command to sample both sources while capture runs. Without that option reviews are on demand. Use `./build/censorate` in a source checkout. Select the authorised interface, start capture and choose **Devices → Sessions → Refresh**. Inspect the reported roles, update times, sensor coverage and cited frame. The viewer clears the comparison at the earliest evidence deadline. A refresh after an error must revalidate both sources.

```sh
./bin/censorate mcp --live "$SENSOR" --registry "$REGISTRY" \
  --radius "$RADIUS" --issuer "$AAA_PIN" --controller "$PROFILE" --target "$TARGET" \
  --readback "$READBACK" --readback-issuer "$SWITCH_PIN"
```

Call `identity_review` with `{}`. Use `memory_get` on a returned packet citation. Only pagination is accepted. Check capture ID, policy version and both sequences across pages. The standalone `mcp --controller PROFILE --target TARGET` command still serves only offline compatibility.

## Interpret the evidence

| Result | Meaning | Operator check |
| --- | --- | --- |
| `aligned` | Every signed session reconciles and matches the local policy. | Check coverage and verify allowed and denied service paths separately. |
| `policy_drift` | The two independent role reports agree, but an eligible local rule differs. | Review the rule and intended role with the site owner. |
| `review` | At least one session is unresolved, either source has excess rows, or evidence is missing. Empty sets also require review. | Inspect `pilot.readback`, `pilot.issues`, the row reason and `controller.reason`. Obtain fresh evidence. |

The top-level `status` describes accounting. The separate `pilot` summary covers all signed sessions before pagination. It lists the profile revision, model, software, compatibility, readback status and, when available, source sequence, issue time and counts. `matched` counts eligible rows with a confirmed role. `unmatchedSwitch` counts switch rows without a unique verified attachment. A role conflict on a known attachment can therefore have zero unpaired rows. The TUI labels the selected row separately. A passive sender with no signed session has no controller verdict.

For each signed row Censorate requires a verified certificate binding, fresh packet, unique session, port, MAC, VLAN and start time. Switch state must be at least as recent as the accounting update. The effective role must map through the approved profile. The current role must belong to the approved pair and the rule must select its requested role. Disagreement, missing evidence or a rejected profile withholds the affected `proposed` role and sets `comparison` to `review`. `verified` concerns identity alone. `hardwareVerified` and `enforced` remain false. A role change in the accounting history alone cannot verify a switch transition.

## Switch export contract

Use the [signed RADIUS envelope](identity.md#signed-radius-export-contract) with a separate issuer, sequence and schema. Sign the exact UTF-8 JSON bytes. Prefix the payload with the 128 lowercase hexadecimal signature characters and one LF. Atomically replace a private, operator-owned regular file with one link and mode 0600. Maximum size is 256 KiB including the signature. Publish the complete current set of at most 128 sessions, including an empty array when none remain. Use exactly the fields below. This synthetic example uses the bundled Aruba target digest.

```json
{
  "schema": "censorate.readback.v1",
  "issued": 1800000001,
  "sequence": 31,
  "site": "Lab",
  "interface": "enp1s0",
  "NAS-Identifier": "Lab-switch",
  "target": {
    "subtype": "wired-access-switch",
    "vendor": "HPE Aruba Networking",
    "model": "CX 6200",
    "software": "10.13"
  },
  "targetSha256": "0ef1477a8f516335b5a8e69661548de09e30622556c4e574a5b8c9862eef21fe",
  "sessions": [
    {
      "id": "session-14",
      "port": "Port 14",
      "mac": "02:00:00:00:00:55",
      "segment": "30",
      "start": 1799999700,
      "roleValue": "lab-print-only"
    }
  ]
}
```

- The reader attests to the observed hardware fields and the SHA-256 of the exact reviewed **target inventory file**. That file in turn pins the profile. Changes to either file require review and a restart. In a site trial use the installed build and the corresponding inventory digest.
- Use Unix seconds for `issued` and session `start`. Use the same normalised session ID, port, MAC and VLAN or `untagged` as accounting. Supply the effective vendor role value. The RADIUS file reports the logical role, for example `Print only`.
- Each signed publication must be less than 30 seconds old. A lower sequence, earlier issue time, changed bytes under a reused sequence or future timestamp prevents use. Identical refreshes are allowed. Sequence history lasts for the process. After restart a still-fresh earlier publication can be accepted.
- A valid signature identifies the configured exporter. Independence, correct switch attribution and coverage remain site responsibilities. Reported packet loss prevents a match. Missing driver counters remain unknown. Session metadata and rendered reports can be sensitive. Do not publish private exports or send them to the development graph.

## Repeat the cloud checks

Run `make pilot-test` with the Linux test dependencies for isolated signed fixtures, native MCP and Chromium. Run `make pilot-lab` to rebuild the [three private switch scenarios](controllers.md) and inspect `build/pilot-review.json`. Tests replay selected lab frames through a fixture helper, rebase timestamps and generate ephemeral keys and synthetic identity. The Linux reference publishers sign the synthetic AAA collections and switch projections separately. The report compares the last acknowledged RADIUS role against sampled OpenFlow actions. A missing acknowledgement can leave them different.

These checks never use a physical interface. The [hardware checklist](roadmap.md#hardware-checklist-for-0144) remains open.
