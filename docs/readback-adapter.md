# Independent controller readback · 0.15.2

An acknowledgement tells the operator that the controller accepted a request. To find out whether the endpoint can still print, Censorate compares the active switch rules with a fresh session and probes the actual services in the lab. See the [four outcomes](verification.md#0152-independent-controller-readback).

## Reproduce the cloud lab

Use the [unprivileged Linux guest setup](identity-adapter.md#reproduce-the-private-lab) with the pinned FTLC and lwIP sources, FreeRADIUS, Open vSwitch, QEMU and YARA. Run in a private checkout.

```sh
make adapter-test readback-test
make readback-lab
make viewer
# Use the directory printed at the end of the run.
node tests/managed.mjs build/approval-lab/readback-XXXXXX
```

Each Linux guest tries an unregistered certificate, then the enrolled leaf. The fixture records the admitted session on virtual port 8. The observer runs separately, generates a temporary key and accepts only a sample request for one private switch directory. It reads the port and session from OVSDB, dumps the OpenFlow table and repeats the binding query. Only a stable attachment and the exact ten known rules qualify. A missing, duplicate, overlapping or unrecognized rule stops collection. The observer derives the role from the print and repair paths and checks the guest, Finance and control rules. No role, command or reply enters the observer from the supervisor.

A signed test approval permits one dispatch. The supervisor checks fresh identity and switch records at intent, release and verification. Both must be less than ten seconds old, advance their own sequences and be collected no earlier than the preceding journal event. A CoA-ACK leaves the workflow unresolved. When a change is ignored, a second print job or a repair receipt can show the prior role is still active. Conflicting account and switch roles stop verification before crediting any service checks for that step.

Start with `validation.json`. Each `sent` entry links the requested role, reply and effective role to an observation sequence. Each case retains raw rule dumps, signed input and publication in `readings.json`, signed AAA collections in `projections.json`, the approval journal in `adapter.json` and packet captures named by stage. Replay checks the signatures, rebuilds the role from the rules and compares accepted records to the journal. The viewer opens each signed endpoint report at its cited packet. This checks consistency under the recorded lab pins. The raw dump itself is a diagnostic artifact. The signed projection covers the effective role and binding.

## Connect another observer

Use `signed-switch` revision 1 from the [adapter blueprint](integrations.md) with a complete [switch input](exporters.md#switch-input). A compatible vendor can reuse the publisher. Isolate new protocols or credentials in a separate collector, provision it with read-only access to operational state and test failure cases on the intended model and software. Do not infer a role from the command, a successful reply, desired configuration or accounting. The lab collector only understands its private rules.

1. Obtain a reviewed [profile and separate inventory](controllers.md). Supply the SHA-256 of the exact inventory file in the [trust file](readback-trust-v1.json). The inventory pins the profile digest and installed roles. Use separate public Ed25519 pins for the switch observer, readback publisher and signed identity publisher. Obtain them through a trusted channel. Each pin is 64 lowercase hex characters encoding a raw public key.
2. Collect one complete snapshot for one site, interface and NAS. Give it its own increasing positive sequence and Unix collection time in seconds. Report up to 128 sessions. Each session ID, port and MAC must be unique. This version assumes one endpoint per port. Use an empty array to report a confirmed absence of sessions. Stop on an incomplete poll.
3. Prefix the exact UTF-8 JSON bytes with their Ed25519 signature in 128 lowercase hex characters and one LF. Keep the envelope within 256 KiB. Use an ordinary Linux account, an owned 0700 directory and 0600 private single-link files. Deliver snapshots atomically. Only the publisher needs its own PKCS#8 private key.
4. Invoke the publisher once per collection. Pass the output and separately provisioned publisher pin to the [read-only sensor](pilot.md#start-a-review). Keep the reference exporter on a separate path and key.

```json
{
  "schema": "censorate.readback-trust.v1",
  "site": "Lab",
  "interface": "enp1s0",
  "NAS-Identifier": "Lab-switch",
  "targetSha256": "<inventory SHA-256>",
  "observer": "<observer public pin>",
  "publisher": "<readback public pin>",
  "identity": "<identity publisher public pin>"
}
```

```sh
make readback-provider
umask 077
build/censorate-readback "$PUBLISHER_KEY" "$TRUST" "$PROFILE" "$TARGET" "$SWITCH_SIGNED" "$READBACK"
```

The publisher checks signature, scope, model, software, inventory digest, mapped roles, uniqueness and a non-future observation less than 30 seconds old. It signs the existing `censorate.readback.v1` projection with the original collection time and sequence. The previous signed output prevents regressions across publisher restarts. Protect this file against deletion and backup rollback. Use a new path and pins after state loss or rotation.

On refusal, stop the handoff and investigate. An invalid input cannot refresh the prior observation. The read-only reviewer may still display it until it ages out. Its comparison also requires the same device, session, port, MAC, segment and start, and a switch observation at least as recent as the accounting event. A conflict or missing binding withholds the proposal. Independent control of the upstream sources and physical enforcement remain site responsibilities. See [ADR 0035](decisions/ADR-0035-independent-readback.md).

[[trait:vendor-neutrality]] [[rule:independent-verification]] [[rule:adapter-conformance]] [[rule:reversible-control]] [[component:Session review]] [[data:Controller readback]] [[adr:0035-independent-readback]] [[document:docs/areas/controllers.md]] [[document:docs/readback-trust-v1.json]] [[document:docs/integrations.md]]
