# Compare device registration and posture

A device can appear in the register, meet its management policy and still send suspicious traffic. Use **Devices → Posture** or `inventory_review` to compare what each source says before investigating the packet. The Linux source build keeps the [manual registry](nac.md), [login evidence](identity.md) and [security verdict](endpoint.md) separate.

## Try it locally

From an unprivileged Linux [build checkout](build.md) with Node 24, run `make inventory-demo`. Open the printed private link, choose **Open** and load [sample/printer.pcap](../sample/printer.pcap). Choose **Devices → Posture**. Follow **Sender packet #2** back to the printer's address update. Open Devices again to continue.

Type one command at a time in the terminal running the demo. Select **Refresh** on the Posture tab after each change. The demo creates its own temporary registration and two signing keys. The reports expire after five minutes. Repeat a command to issue fresh observations.

| Command | What to check |
| --- | --- |
| `compliant` | PR-01 is registered, managed and compliant. A login still needs session evidence. |
| `noncompliant` | The sender stays the same. The management report changes. |
| `retired` | The external register marks the printer retired. Its manual registration stays active. |
| `mismatch` | The manager supplies a different MAC. The comparison withholds compliance and the packet link. |
| `withdraw` | The manager sends an empty snapshot. The previous claim disappears immediately on refresh. |
| `quit` | Stop the local viewer and discard the temporary files. |

Use the PCAP directly. The embedded printer and quarantine exercises use separate training inventories and hide the site comparison.

## Supply a new vendor

Start with the [adapter blueprint](integrations.md) and [JSON contracts](inventory-v1.json). The two catalog entries are reference publishers. An upstream collector must authenticate its vendor API, map a stable asset ID, preserve original observation times and provide a complete snapshot from one authority. The signing step authenticates that publisher. It cannot verify the upstream API or detect a dishonest source. No vendor credentials or private keys belong on the reviewer.

| Catalog driver | Snapshot | Required per asset |
| --- | --- | --- |
| `asset-register.v1` | `censorate.inventory.v1` | `id`, `mac`, `lifecycle` of `active` or `retired` |
| `device-posture.v1` | `censorate.posture.v1` | `id`, `mac`, `management` of `managed`, `unmanaged` or `unknown` and `compliance` of `compliant`, `noncompliant` or `unknown` |

Only managed assets can have known compliance. Use 32 lowercase hex digits for the registered ID and a lowercase, colon-separated unicast MAC. Each must be unique in its snapshot. Never guess a binding from an IP, vendor name or device label. A source that cannot supply these fields cannot claim compatibility.

Each complete document contains only `schema`, `site`, `source`, `sequence`, `issued`, `expires` and `assets`. The two labels are 1–48 ASCII characters. Each array holds 0–512 records. Omission withdraws a claim. Reject partial downloads instead of publishing an empty array. Times are positive Unix seconds. The inventory lifetime is at most 24 hours and management lifetime at most one hour. A valid report satisfies `issued <= now < expires`. Sequence numbers start above zero and cannot exceed 9007199254740991.

Build with `make inventory-provider`. Use a separate, unprivileged account and a different Ed25519 PEM key at each publisher. Keep files in owned 0700 directories with private 0600 regular files, no links, at most 256 KiB per signed file. Run the corresponding command at each source.

```sh
build/censorate-inventory inventory asset.pem assets.json inventory.signed
build/censorate-inventory posture manager.pem devices.json posture.signed
```

The publisher signs the exact compact JSON bytes and prefixes 128 lowercase signature hex digits and a newline. Keep the previous publication in place for restart checks. It must verify under the same key, schema, site and source. Identical publication is idempotent. A change requires a higher sequence and a nondecreasing issue time. Replace the reviewer's copy atomically. Protect the delivery path and last publication against rollback across restarts.

## Pin both issuers and inspect the result

Provision `trust.json` separately. Replace the placeholders with distinct 64-character lowercase hex encodings of the raw Ed25519 public keys. Use independent keys for session, switch and endpoint evidence too. The site must match the selected private registry. The reviewer fixes the pins at startup.

```json
{
  "schema": "censorate.inventory-trust.v1",
  "site": "Lab",
  "inventory": {"source": "Asset register", "issuer": "<inventory public key>"},
  "posture": {"source": "Device manager", "issuer": "<management public key>"}
}
```

Select existing files at startup. For the viewer, replace `mcp --pcap sample/printer.pcap` with `ui` and open the same capture. For authorized live observation use `mcp --live INTERFACE` with the [capture helper](build.md).

```sh
build/censorate mcp --pcap sample/printer.pcap --registry private/registry.json \
  --inventory private/inventory.signed --posture private/posture.signed \
  --inventory-trust private/trust.json
```

Call [`inventory_review`](mcp.md#compare-inventory-and-posture) with `{}`. Check both source names, sequence numbers, expiry and status. The host reads both files at each request. A missing file, invalid signature, bad schema, wrong scope, future date, expiry or rollback contributes no rows. Each process remembers the highest accepted sequence and rejects changed bytes at the same sequence. A later, expired snapshot still supersedes earlier claims. A restart clears that memory. The UI clears displayed results at the earliest current expiry. Refresh to observe new files.

The result contains the union of site registrations and current signed claims. Only `matched` active registrations with a corresponding posture row can expose management and compliance. A reused MAC or mismatched ID gives `binding_conflict`. Opposing retirement states give `lifecycle_conflict`. Other outcomes are `unregistered`, `retired` and `inventory_missing`. Resolve disagreements with the source owners. The comparison cannot update the registry, certify a session or authorize access. A sender citation is packet context. A current report says nothing about compliance at capture time.

## Check conformance

Run `make adapter-test inventory-test` for contract, signing, expiry, replay, live fixture and TUI checks. For the [four guest scenarios](verification.md#0153-inventory-and-device-posture), run `make readback-lab` using the [managed lab setup](readback-adapter.md), then pass the printed directory to both commands.

```sh
node tests/managed.mjs build/approval-lab/readback-XXXXXX
make inventory-lab RUN=build/approval-lab/readback-XXXXXX
```

The first checks signed guest evidence and service outcomes. The second overlays synthetic inventory and management claims on all 12 captures and checks the existing verdict and sender. Its `validation.json` records the guest validation digest, original switch outcomes, observed packet references and separate posture results. Only the guest lab can apply a change. No site adapter, vendor console or physical switch was tested.

[[trait:vendor-neutrality]] [[document:docs/inventory-v1.json]] [[document:docs/areas/inventory.md]] [[document:docs/areas/integrations.md]] [[adr:0036-inventory-posture]] [[data:Inventory and posture]] [[rule:trusted-identity]] [[rule:adapter-conformance]]
