# Authentication and accounting adapter · 0.15.1

Use `signed-radius` when two producers independently sign a single collection. The authentication producer knows which certificate was validated. The accounting producer observes which session is attached to a port. The native Linux publisher checks both signatures and emits the existing [signed RADIUS v2 feed](identity.md#signed-radius-export-contract). The packet TUI and MCP can read it without a new tool or permission.

## Reproduce the private lab

Use a private, unprivileged Debian 13 x86-64 checkout with the [native build prerequisites](build.md), [controller setup](controllers.md) and [managed guest dependencies](managed-endpoint.md#reproduce-the-cloud-lab). Include OpenSSL 3 with its legacy provider for Debian's test supplicant, libpcsclite1 and libdbus-1-3. Set `FTLC_DIR` and `LWIP_DIR` to the pinned source trees. The browser replay uses the same Chromium and Playwright setup as the managed lab.

```sh
sh lab/controller-deps.sh
make managed-deps
make adapter-test identity-test
make identity-lab
make viewer
# Replace the last argument with the directory containing validation.json.
node tests/managed.mjs build/approval-lab/identity-XXXXXX
```

The guest uses its actual virtual MAC. Its test supplicant attempts EAP-TLS first with an unregistered certificate and then with the enrolled leaf. Both certificates come from a new private CA. A dedicated virtual serial channel carries only bounded RADIUS exchanges to loopback FreeRADIUS. The software switch begins on Onboarding. Admission requires successful EAP, a matching enrollment and a signed accounting Start. Service traffic travels separately over the guest's isolated Ethernet link.

The fixture sends Start, Interim-Update and Stop requests with `radclient`, checks the server's authenticated response and matches one new accounting receipt per request. Two test signers project the accepted authentication and accounting records. The fixture knows the test VLAN, asset, management status, five-minute expiry and role mapping. YARA scans a harmless marked executable. The supervisor requires a signed operator decision, an independent switch observation and packet-backed service checks for each change. See [the seven cases](verification.md#0151-authentication-and-accounting).

Each scenario saves `projections.json` with the signed input pair and published feed for each collection. The replay checks all three signatures, compares the public enrollment and publisher pin with the recorded journal, and links every journal observation to its exact publication. The TUI verifies endpoint reports and opens their cited packets. The replay checks internal consistency using the lab's recorded pins. Establish operational trust through an independent channel.

The lab shares one supervisor, disposable issuer keys, an emulated NAS and a software switch. A signed revocation is injected at the authentication source. The gap and port change are controlled inputs. This exercise does not test a production PKI, revocation distribution, physical 802.1X port access or independent administration of the sources. Use only disposable credentials. Keep the run directory private.

## Connect another AAA system

Build with `make identity-provider` from the source tree. This standalone driver has no RADIUS listener, vendor SDK, capture or control API. An upstream collector must authenticate its vendor source, validate the client certificate and revocation status, and project only observed or independently provisioned facts. A compatible vendor can keep this driver and the same output contract. A new authentication protocol or different trust boundary needs an isolated collector and its own conformance checks under the [blueprint](integrations.md).

1. Configure a common collection ID, time and scope across the two producers. Use the exact [authentication](exporters.md#authentication-input) and [accounting](exporters.md#accounting-input) fields. Each snapshot is complete, with at most 128 sessions. Preserve the actual start and event times. Never convert a password login, a MAC observation or a controller acknowledgement into a verified certificate claim.
2. Sign each UTF-8 JSON body separately with its own Ed25519 key. Prefix the exact bytes with the 128 lowercase hex signature characters and a single LF. Each private input including its envelope is limited to 256 KiB. No bearer tokens, private credentials or additional fields belong in these projections.
3. Provision the [trust file](identity-trust-v1.json) separately. Replace all three placeholders below with distinct raw Ed25519 public pins of 64 lowercase hex characters. Use a separate PKCS#8 Ed25519 private key for publication. The publisher needs no source private keys. Use `build/censorate-export pin KEY.pem` at each key owner to obtain its public pin.
4. As an ordinary user, store the files in an owned 0700 directory with private single-link regular files, mode 0600. Use atomic delivery. Invoke once per complete collection and stop processing on any nonzero exit. Give the [read-only sensor](pilot.md#start-a-review) the output and an independently provisioned publisher pin. Keep the switch readback issuer separate.

```json
{
  "schema": "censorate.identity-trust.v1",
  "site": "Lab",
  "interface": "enp1s0",
  "NAS-Identifier": "Lab-SW",
  "authentication": "<authentication public pin>",
  "accounting": "<accounting public pin>",
  "publisher": "<publisher public pin>"
}
```

```sh
umask 077
build/censorate-identity "$PUBLISHER_KEY" "$TRUST" "$AUTH_SIGNED" "$ACCT_SIGNED" "$RADIUS_OUT"
```

## Interpret the result

A successful publication means that the snapshot passed the source checks. Inspect the session state separately. The signed output retains the original time and sequence. The sensor still checks its own asset registry, a recent sender packet and the [independent switch readback](pilot.md).

| Observation | Publisher behavior |
| --- | --- |
| Invalid signature, duplicate fields, wrong scope, stale or future collection, conflicting active attachments or sequence rollback | Refuse publication. The old file keeps its original deadline. Never use a failed refresh to authorize a change. |
| Same session ID, port, MAC, segment and start on both feeds | Use the earlier expiry. Only authentication supplies the certificate and management status. |
| Missing or conflicting authentication, Stop, expired proof, old event, moved port or broken continuity | Clear the fingerprint and managed claim. Retain an explicit matching revocation. Empty accounting removes the sessions. |
| Interim after a gap, stop or revocation | Withhold identity until a new matching authentication and Start. |
| Fresh Start after the previous collection | Begin a new binding. Prior approvals stay bound to the original session. |

Start the stream at sequence 1. Advance by one per collection and refresh well inside 30 seconds. A new Start must have an event time equal to its start time, later than the preceding collection. A contiguous snapshot may still report the exact same verified Start while it is fresh. An interim requires a previously verified unexpired binding, unchanged fingerprint and attachment, a nondecreasing event time and less than 30 seconds between collections. An event 30 seconds old no longer establishes trust. Sequence gaps invalidate continuity even if an intermediate collection was simply missed. A signed revocation must come from the authentication source.

Protect the output as the stream's last known state. One cooperating writer can update it under a directory lock. Replaying the same sequence is rejected. Deleting or restoring the output from a backup can lose continuity. After loss or key rotation, use new pins, a fresh stream and new logins. Keep the [reference exporter](exporters.md) on a separate key and path. See [ADR 0034](decisions/ADR-0034-authenticated-accounting.md).

[[trait:vendor-neutrality]] [[rule:trusted-identity]] [[rule:independent-verification]] [[rule:adapter-conformance]] [[component:Session review]] [[data:Signed sessions]] [[adr:0034-authenticated-accounting]] [[document:docs/areas/identity.md]] [[document:docs/identity-trust-v1.json]] [[document:docs/integrations.md]]
