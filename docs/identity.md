# Device identity review · Censorate 0.14.3

## Start with the two identity labs

Open **Devices → Try printer lab → Sessions**. PR-01 has a reported Onboarding role. The local rule proposes Print only. The guest on the old IP has no session. Open **Quarantine lab → Inspect burst → Check session** to see an example where the roles agree, yet the endpoint still needs investigation. Both feeds are synthetic and carry the **Training only** label. Both examples work offline.

**No access changes occur.** Live comparisons are read-only. A role match describes a policy calculation. It says nothing about the health of the host or service reachability. An alert alone does not establish compromise.

## Prepare one Linux pilot

1. Select one site, one wired switch and one authorized Ethernet sensor. Keep the source clock and the sensor clock synchronized. Use a dedicated issuer for this site and sensor. Choose the capture scope deliberately. VLAN tags can be stripped on the way to the sensor.
2. In **Devices → Registry**, enter the device's site, MAC, owner and group. Enter its SHA-256 certificate fingerprint from an independent enrolment record. Accept 64 hexadecimal digits or a colon-separated fingerprint in the form. Use **Policies** to set one matching rule. For a managed rule, require validated posture from the upstream system.
3. Have the existing authentication system export a complete, signed view of current sessions to a local private file. See the format below. Use the [reference publisher](exporters.md) with validated source snapshots or adapt your existing trusted exporter. The Linux host supports on-demand reads and optional continuous observation with independent switch readback. It does not listen for RADIUS packets or implement an EAP authenticator.
4. Pin the exporter's **public** Ed25519 key through a separate trusted channel. Set `ISSUER_HEX` to the raw 32-byte public key encoded as 64 lowercase hexadecimal digits. Keep the signing key exclusively at the exporter. Never pass passwords, shared secrets, private keys or controller credentials to Censorate.
5. Select the registry and export paths at launch. The registry and signed file must be private regular files owned by your user, with one link and no group or other permissions. Use mode 0600, a protected directory and atomic file replacement. The viewer creates a missing registry. The MCP server opens an existing registry.

```sh
./bin/censorate ui --registry "$HOME/censorate.nac.json" \
  --radius "$HOME/pilot.radius" --issuer "$ISSUER_HEX"
```

Choose the authorized interface, start capture and open **Devices → Sessions**. Use **Refresh** to reread the source, registry, counters and current packet window. Without `--watch`, the view is a point-in-time comparison. It expires at the earliest relevant deadline. Opening a PCAP, stopping capture or switching to a lab removes access to live evidence.

For an independent agent session, use this launch command. Replace `enp1s0` with the exact local interface name.

```sh
./bin/censorate mcp --live enp1s0 --registry "$HOME/censorate.nac.json" \
  --radius "$HOME/pilot.radius" --issuer "$ISSUER_HEX"
```

Call `identity_review` with `{}`. Inspect `status`, `coverage`, `sequence`, `version` and the rows. Each row includes the reported session and role, the proposed role if any, and a reason. Use `memory_get` on a returned `citation` for the retained packet. Pagination accepts `offset` and `limit`. Check the sequence and capture ID across pages. Registry changes require a new MCP process. File and snapshot mode cannot request signed identity. Tools cannot supply a path, pin, session or action.

To compare the signed role with effective switch state, add the [read-only pilot options](pilot.md). The two sources must use separate issuer keys. Without these options the original accounting comparison works as before.

## Compare reported roles

During a live review the Linux host compares the last two distinct signed exports it has read. Open **Devices → Sessions** and refresh after the access system reports a change. The TUI shows both roles and sequence numbers. The same `identity_review` row includes `roleChange` with `from`, `to`, `previousSequence`, the previous accounting time `updated` and the comparison deadline `until`. Refreshing the same file preserves the same comparison. A newer file with an unchanged role clears the notice.

The site, capture interface, scope, policy version, switch, port, VLAN, enrolled asset, MAC, session ID and start time must match. Both exported rows must be active, unique and recent. The update time must advance. A failed feed read, reported loss or a different scope breaks continuity. Only the current comparison has a packet citation. Role history stays in memory and is never a substitute for a fresh session. Missed updates, service access and the actor behind a change are unknown. Verify the outcome independently. To practise safely use the [admission lab](admission.md).

## Signed RADIUS export contract

The original v1 contract remains supported. The [reference exporter](exporters.md) publishes v2, which also includes `Auth-Status` in each row. A `verified` row requires a verified TLS certificate with a fingerprint. Both `revoked` and `unknown` require false verification, false management and a null fingerprint. A revoked row cannot produce an access recommendation.

Use a dedicated Ed25519 key. The file contains 128 lowercase hexadecimal characters encoding the 64-byte signature, one LF byte, then the exact signed UTF-8 JSON bytes. The signature covers the full payload including any trailing newline. JSON reformatting requires a new signature. Each publish replaces the entire previous set, including when all devices disconnect. Publish a new, increasing sequence before 30 seconds have elapsed.

This example shows the payload only. The values are synthetic. Replace timestamps with whole Unix seconds. The fingerprint is SHA-256 of the enrolled leaf certificate in DER format.

```json
{
  "schema": "censorate.radius.v1",
  "sequence": 81,
  "issued": 1800000000,
  "site": "Lab",
  "interface": "enp1s0",
  "NAS-Identifier": "Lab-switch",
  "sessions": [
    {
      "Acct-Session-Id": "session-14",
      "NAS-Port-Id": "Port 14",
      "Calling-Station-Id": "02:00:00:00:00:55",
      "Tunnel-Private-Group-Id": "30",
      "Acct-Status-Type": "Interim-Update",
      "Filter-Id": "Office",
      "EAP-Type": "TLS",
      "Cert-Verified": true,
      "Cert-SHA256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
      "Managed": true,
      "Start-Time": 1799999700,
      "Event-Timestamp": 1799999995,
      "Expires-At": 1800000600
    }
  ]
}
```

The exporter joins validated EAP-TLS admission records to the latest authenticated accounting status. Bind the switch, port, session and station before exporting. Populate `Cert-Verified` only after issuer, expiry, revocation and client identity checks by the trusted system. Use `false` and `null` for unverified certificates. Set `Managed` from independent posture evidence. Map the actual assigned access role to `Filter-Id`. Current role, certificate and posture fields require enrichment at the site. Raw accounting records alone are insufficient. Do not promote a username, a user-supplied attribute or an Access-Accept packet to a verified certificate.

- A snapshot has at most 128 session rows and 256 KiB including signature. One latest row per session. Use `Start`, `Interim-Update` or `Stop`. Use one VLAN string from `1` to `4094` or `untagged`. MACs use lowercase colon notation. Normalize switch, port, session and role labels to 1–48 letters, digits, spaces, dots, underscores or hyphens with no surrounding spaces. Preserve uniqueness when normalizing.
- The signing process can use an established Ed25519 implementation. For instance, `openssl pkeyutl -sign -rawin -inkey "$EXPORTER_KEY" -in payload.json -out signature.bin` runs at the trusted exporter. Hex encode the signature and add LF before appending the unchanged payload. The isolated test in `tests/radius_live.py` shows the byte layout with an ephemeral key.
- Empty, unreadable, malformed, wrongly scoped or unverified exports yield no comparison. Health and sequence are checked for each read. An older sequence or new content under the same sequence is rejected after a successful read. The high-water mark lives in memory. A process restart resets it. Within the 30-second window a first read cannot detect a newer unseen export.
- The session must be active and unexpired with an accounting update less than 90 seconds old. The matching packet must be at least as recent as the session start and less than 90 seconds old. Active conflicts over a port, MAC, certificate or asset suspend comparison. Unverified, unknown or retired assets cannot receive a proposed role. A reported packet drop requires review. Missing counters stay unknown. Partial sensors can miss activity even when counters are zero.
- The exporter is the trust boundary. Censorate verifies the source signature and compares the reported certificate fingerprint, site, MAC, VLAN and times with the registered asset and retained observations. The switch port comes from the exporter. An ordinary mirrored packet cannot independently prove a physical port. A compromised issuer or a misconfigured sensor can mislead this comparison.
- The files are plaintext. Keep them private and rotate them under site retention rules. Session IDs, port labels, role names, asset identifiers and frame references can be sensitive. The MCP comparison omits the fingerprint and the signed file. The simulation export cannot be used for live review.

## Investigate a DNS alert

A sender with five matched A or AAAA queries returning NXDOMAIN in a 60-second window is flagged. The retained query must precede its matching reply by at most ten seconds on the same input and VLAN. The latest 16 pairs per sender are retained for this view. The threshold is illustrative. Repeated retries, broken search suffixes and stale service configuration can all trigger it. Encrypted DNS may be invisible. Inspect the original packets and endpoint logs before escalating.

**Preview quarantine** illustrates a fixed response plan. Keep approved DNS, DHCP and remediation access available. Restrict peer traffic, other applications and Internet access. Confirm the exact session, critical dependencies, rollback role and operator authority before using an independent access controller. Check the controller's actual state and run allowed and denied service tests with a control endpoint. Repair and reassess the device, then verify a fresh authentication event before authorising a return. A silent capture cannot establish that a restriction worked. Neither lab changes access, installs a firewall rule or creates a VLAN.
