# Third-party integrations in Censorate

A compatible switch should need a mapping and a separately reviewed inventory. A new endpoint SDK needs an isolated publisher. Both should leave packet decoding, evidence matching, identity decisions, access policy, approval, recovery, the TUI and MCP unchanged.

## Choose the smallest change that preserves meaning

| What changes | What to add | Example |
| --- | --- | --- |
| Values or labels on the same protocol, with identical semantics and safety checks | A versioned data profile and independent target | Another RADIUS string attribute for a wired switch |
| How observations arrive, how the source authenticates or how requests are sent | A separate producer or driver, its credential boundary and conformance cases | A new manager API that supplies verifiable process evidence |
| What the evidence proves or what an operation permits | An architecture decision, new contract version, consumer compatibility and migration tests | A file-only alert cannot stand in for a socket owner |

If a source cannot observe a required fact, withhold the result. A missing alert leaves the verdict unknown. Keep vendor product names as provenance or mapping data. Never use a name to change how the core interprets evidence.

## Inspect an integration

Use a Linux source checkout with the [native build dependencies](build.md). The offline checker needs a C++23 compiler, nlohmann JSON and OpenSSL development headers. Run these commands from the repository root as an ordinary Linux user. The tests also use Node 24, the pinned FTLC toolchain, the native host and the reference exporters.

```sh
make build/censorate-adapters
build/censorate-adapters check
build/censorate-adapters inspect profiles/example-32473.v1.json profiles/targets/example-32473.json
make adapter-test
```

`check` reads the [binding catalog](../adapters/catalog.v1.json) and [controller index](../profiles/catalog.json). It checks driver coverage and each target pin with the existing planner. Use `check CATALOG` to assess another complete catalog against the checkout's profiles. An invalid entry fails the whole check with no partial result. Each successful review has `enforced: false` and `hardwareVerified: false`. The checker has no dispatch, dynamic loading or credential facility.

For a prospective binding, save the following single object as `build/candidate.json` and run `build/censorate-adapters inspect build/candidate.json`.

```json
{
  "id": "example-scanner",
  "revision": 1,
  "family": "endpoint",
  "driver": "linux-scanner.v1",
  "contract": "censorate.endpoint-report.v1",
  "capabilities": ["socketOwner", "imageVerdict", "signedReport"]
}
```

This tests the declaration. It cannot install a scanner, establish its authenticity or grant access. A complete catalog uses `censorate.adapters.v1`, up to 64 bindings and at least one binding per reviewed driver. Keep each JSON document within 16 KiB. Use a unique lowercase identifier with digits or hyphens, up to 48 characters, starting with a letter or digit. Use integer revisions from 1 through 1,000,000. Increment a revision when changing a binding. A revision describes the mapping. Driver and contract versions describe interfaces.

The [JSON Schema](adapter-v1.json) describes a binding and a catalog for editors and code review. The [native checker](../adapters/catalog.cpp) owns the allowed combinations and scope. Capabilities form an exact set. Reject missing, duplicate or unrecognized entries and extra fields. Profiles cannot supply a script, module, file path, URL, secret, permission or support claim. The managed lab also requires an exact match to its reviewed provider implementations and revisions.

## Current boundaries

| Family and driver | Required input | Product output | Current limit |
| --- | --- | --- | --- |
| Endpoint · `linux-scanner.v1` | Observed socket owner and a scan of the same executable | `censorate.endpoint-report.v1` | ClamAV and YARA in disposable Linux guests |
| Endpoint · `managed-alert.v1` | Authenticated manager alert and independently signed socket witness | `censorate.endpoint-report.v1` | Wazuh lab profile with two explicit verdict rules |
| Identity · [`signed-auth-accounting.v1`](identity-adapter.md) | Two independently signed projections under separate pins | `censorate.radius.v2` | Source-only Linux driver. Vendor collection and certificate validation stay upstream. |
| Identity · `auth-accounting.v1` | `censorate.auth.v1` and `censorate.accounting.v1` from one collection | `censorate.radius.v2` | Reference publisher requires trusted local inputs |
| Inventory · [`asset-register.v1`](inventory-adapter.md) | Authenticated site inventory mapped to stable asset IDs, MACs and lifecycle | `censorate.inventory.v1` | Reference publisher. The operator controls the manual registry. |
| Management · [`device-posture.v1`](inventory-adapter.md) | Independently sourced enrollment and compliance snapshot | `censorate.posture.v1` | Reference publisher. Unknown compliance never becomes a verified login. |
| Readback · [`signed-switch-snapshot.v1`](readback-adapter.md) | Signed switch observation, three distinct pins, approved profile and pinned inventory | `censorate.readback.v1` | Source-only Linux driver. Effective state must come from an independent collector. |
| Readback · `switch-snapshot.v1` | `censorate.switch.v1` and a separately approved target | `censorate.readback.v1` | Reference publisher requires an independent observation |
| Remediation · [`signed-remediation.v1`](remediation-adapter.md) | Signed job claim, independently signed endpoint rescan and pinned approval context | `censorate.remediation-review.v1` | Linux source verifier for one process. The managed lab also checks packet evidence and independent switch state. |
| Controller · `radius-role.v1` | `censorate.controller.v1` and `censorate.target.v1` | `censorate.plan.v1` | Offline wired switch planning only |

For [endpoint adapters](evidence-provider.md), authenticate the upstream source inside the producer. Bind process, image, socket, policy, scope and observation time before signing. The [lab driver registry](../lab/managed/drivers.mjs) binds checked IDs to static hooks and reviewed fixtures. The supervisor holds the approval key separately. The [guest image builder](../lab/managed/image.sh) restricts allowed agent and policy pairs. Registering another engine still needs its implementation, pinned dependencies, test policy, image support and tests.

For [identity and readback](exporters.md), use distinct source keys and collection paths. Compare fresh scope, session, port and device evidence. A command reply cannot establish the effective role. A second signature on a copy of the command would still be the same observation.

For [controllers](controllers.md), copy an example into the build directory. Map the logical role to the installed string. Independently record vendor, model, software, capabilities, installed roles and the exact approved profile digest in the target. Check the pair with both the checker and `build/censorate controllers check PROFILE TARGET`. Never generate the site inventory from the profile under test. Only bundled examples need an index entry and packaging review. A plan describes reversible operations. [Supervised execution](approvals.md) remains confined to the pinned lab fixture.

Keep packet capture inside the existing helper. The fixed service fixture is limited to the lab. A completed job must still pass [independent remediation verification](remediation-adapter.md) and a separate service check before restoration.

## Demonstrate conformance

1. Run `make adapter-test` for a fourth synthetic profile, planner parity, independently signed publisher outputs, input rejection and managed driver coverage. The synthetic inventory is test data.
2. Run `make adapter-conformance` with the [development dependencies](build.md), [scanner libraries](managed-endpoint.md) and [Wazuh build inputs](wazuh.md). It includes the provider, endpoint, publisher, identity, readback, pilot, controller and approval suites. It runs locally without an attached switch.
3. For a managed provider, run `make managed-wazuh-compare` after provisioning the isolated lab. Check source rejection, signed evidence and packet citations. Compare verified restoration, failed repair and replay across providers. Run `make viewer` and `node tests/managed.mjs DIRECTORY` with the comparison directory to replay the same evidence in the offline TUI. Use `make readback-lab` for normal and ignored changes, restart and accounting disagreement. For new control mappings use `make controller-lab` with a corresponding isolated fixture and check independent outcomes.
4. Record the exact hardware and software, failure cases, and measured scope before any physical support claim. Record separately what remains untested. Update [the code map](areas/integrations.md), [milestone](changes/unreleased.md) and tests with every change.

Use `make remediation-test` for the verifier. Exercise `make remediation-lab` and `make remediation-clamav-lab` for false completions and the boundary between a verified repair and a verified rollback.

Use `make inventory-test` to exercise both [inventory and management](inventory-adapter.md) publishers. For a new upstream vendor, verify the collector's authentication, completeness and mapping independently.

Use `make identity-test` for the signed AAA publisher and packet MCP. Run `make identity-lab` for [guest EAP-TLS, accounting, quarantine and rollback](identity-adapter.md).

See [ADR 0033](decisions/ADR-0033-vendor-neutrality.md) and the [coding agent guide](agent.md). Query `trait:vendor-neutrality` on the development memory graph.

[[philosophy:design]] [[adr:0037-independent-remediation]] [[document:docs/remediation-adapter.md]] [[data:Remediation evidence]] [[rule:independent-verification]] [[adr:0036-inventory-posture]] [[document:docs/inventory-adapter.md]] [[data:Inventory and posture]] [[trait:vendor-neutrality]] [[component:Adapter catalog]] [[document:docs/adapter-v1.json]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[document:docs/evidence-provider.md]] [[document:docs/controllers.md]] [[document:docs/exporters.md]] [[rule:adapter-conformance]]
