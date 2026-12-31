# Reference exporters and session monitoring · 0.14.2

Use this Linux pilot to answer two questions. Did the evidence change while nobody was looking? Does a current packet still support the same session and access proposal?

The standalone `censorate-export` program publishes signed files from trusted, local source snapshots. The site must supply authenticated facts from its authentication and accounting systems and a separate observation of switch state. The program does not perform EAP-TLS, validate certificates itself, poll a vendor API or change access. Only the two publisher processes need private keys. The viewer and MCP read the signed files using public pins.

For independently signed authentication and accounting snapshots, use the [0.15.1 identity adapter](identity-adapter.md). It emits the same v2 output with additional source and continuity checks.

For signed observations of effective switch state, use the [0.15.2 readback adapter](readback-adapter.md). It checks a separate observer pin and the inventory digest before publishing the same readback contract.

## Deploy at the sources

Use `bin/` from the Linux ZIP, `/usr/lib/censorate/bin/` on Debian or `build/` from the source checkout. Use an ordinary account for each independent publisher. Protect each input and output directory with mode 0700. Keep private inputs, output files and unencrypted PKCS#8 Ed25519 PEM keys under the owning account with mode 0600 and one link. Replace input snapshots atomically. Keep credentials and packet contents out of the snapshots. Treat the inventory as read-only.

1. On the AAA system, prepare a verified authentication snapshot and its corresponding accounting snapshot as described below. Use a dedicated source key.
2. On an independent system, collect the active switch bindings and effective vendor roles. Check the target against an independently approved inventory. Use a different source key.
3. Distribute only the resulting signed files to the sensor through the site's secure transfer mechanism. Use atomic replacement under the receiving operator's ownership. Distribute the two public pins independently. Check issuer identity and file permissions before enabling review.

For a disposable lab, run `umask 077` and generate each key independently on its own publisher with `openssl genpkey -algorithm ED25519 -out "$KEY"` using a new filename. Run `./bin/censorate-export pin "$KEY"` locally to print its public pin. Keep all private material outside the checkout.

```sh
# AAA publisher
./bin/censorate-export radius "$AAA_KEY" "$AUTH" "$ACCOUNTING" "$RADIUS_OUT" --watch

# Independent switch publisher
./bin/censorate-export readback "$SWITCH_KEY" "$SWITCH" "$TARGET" "$SWITCH_OUT" --watch
```

Omit `--watch` for a single publication. Watch mode checks input files approximately once per second. Stop with Ctrl+C. The publisher loads its key once. Rotate by restarting with a fresh output path and reviewing both pins. A successful write uses a private temporary file, atomic rename and directory sync. The publisher checks the existing signature, schema, site, interface, NAS, sequence and issue time before replacing a file. Identical snapshots make no change. An invalid or stale source leaves the last file untouched. It expires on its original deadline. A removed destination loses the publisher’s sequence history. Protect it from deletion.

## Source contract

The three inputs are complete UTF-8 JSON objects. Use the names and exact fields below. Each file has at most 128 sessions and 256 KiB. Use an empty array after all sessions end. No extra or duplicate fields are accepted. Set `issued` to the source collection time in Unix seconds. Use a positive, increasing collection sequence no larger than 9007199254740991. Publish a fresh collection well before 30 seconds even when no role changed. An old packet or accounting event keeps its actual time. Synchronise clocks.

These fragments show one synthetic collection. Replace the dates and example facts. Apply the [identity field limits](identity.md#signed-radius-export-contract). The AAA system must take both projections from one consistent collection with identical scope, sequence and time. Switch collections have their own sequence and clock.

### Authentication input

```json
{
  "schema": "censorate.auth.v1", "site": "Lab", "interface": "enp1s0",
  "NAS-Identifier": "Lab-switch", "sequence": 81, "issued": 1800000000,
  "sessions": [{
    "id": "session-14", "port": "Port 14", "mac": "02:00:00:00:00:55",
    "segment": "30", "start": 1799999700, "expires": 1800000600,
    "status": "verified", "managed": true,
    "fingerprint": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
  }]
}
```

Set `verified` only after the trusted system has validated EAP-TLS, the enrolment, issuer, certificate validity and revocation. Set `managed` from an independent posture assessment. For `revoked` or `unknown`, send a null fingerprint and false management status. Do not treat attributes supplied by the endpoint as proof. Expiry is the end of the authentication or posture validity period, whichever comes first.

### Accounting input

```json
{
  "schema": "censorate.accounting.v1", "site": "Lab", "interface": "enp1s0",
  "NAS-Identifier": "Lab-switch", "sequence": 81, "issued": 1800000000,
  "sessions": [{
    "Acct-Session-Id": "session-14", "NAS-Port-Id": "Port 14",
    "Calling-Station-Id": "02:00:00:00:00:55", "Tunnel-Private-Group-Id": "30",
    "Start-Time": 1799999700, "Event-Timestamp": 1799999995,
    "Acct-Status-Type": "Interim-Update", "Filter-Id": "Print only",
    "Expires-At": 1800000700
  }]
}
```

Provide the latest authenticated `Start`, `Interim-Update` or `Stop` and the actual logical role. Both collections must have unique session IDs. The publisher joins on ID, port, MAC, VLAN and start. Unmatched accounting remains unverified. Authentication alone creates no session. The signed `censorate.radius.v2` row adds `Auth-Status` to the [v1 contract](identity.md#signed-radius-export-contract) and caps expiry at the earlier source deadline. The reader still supports v1.

### Switch input

```json
{
  "schema": "censorate.switch.v1", "site": "Lab", "interface": "enp1s0",
  "NAS-Identifier": "Lab-switch", "sequence": 31, "issued": 1800000001,
  "target": {
    "subtype": "wired-access-switch", "vendor": "HPE Aruba Networking",
    "model": "CX 6200", "software": "10.13"
  },
  "sessions": [{
    "id": "session-14", "port": "Port 14", "mac": "02:00:00:00:00:55",
    "segment": "30", "start": 1799999700, "roleValue": "lab-print-only"
  }]
}
```

Collect the observed hardware labels and effective role from the switch itself. The publisher checks the labels against the target inventory and signs its exact digest with the [readback payload](pilot.md#switch-export-contract). The sensor checks the reviewed profile, target digest, coverage, role mapping and session binding. The example Aruba mapping remains a candidate for hardware testing.

## Monitor on the sensor

Prepare the [registry and pilot](pilot.md#start-a-review) first. Run one of these commands with public pins and the delivered files only.

```sh
./bin/censorate ui --registry "$REGISTRY" --radius "$RADIUS" --issuer "$AAA_PIN" \
  --controller "$PROFILE" --target "$TARGET" --readback "$READBACK" \
  --readback-issuer "$SWITCH_PIN" --watch

./bin/censorate mcp --live "$SENSOR" --registry "$REGISTRY" --radius "$RADIUS" \
  --issuer "$AAA_PIN" --controller "$PROFILE" --target "$TARGET" \
  --readback "$READBACK" --readback-issuer "$SWITCH_PIN" --watch
```

Start an authorised capture in the local viewer and open **Devices → Sessions**. Watch updates the window and source changes automatically. If the selected session disappears, select a current session to continue. In MCP call `identity_review` with `{}`. Read `watch.events` in time order, check source sequences and current row reasons, then follow a current packet citation with `memory_get`. Event history describes source observations. Only a fresh review checks the packet and policy. Omitting `--watch` keeps the on-demand workflow.

| Observation | Action |
| --- | --- |
| Renewed | Confirm the update and expiry advanced for the same binding. Check the cited packet. |
| Certificate revoked, session stopped or attachment moved | Withhold proposals for that session even after a missing row or later interim update. Investigate and require a fresh, independently verified join. |
| Role mismatch | Check both sources and the service independently. An acknowledgement cannot prove access. |
| Stale feed, invalid signature, missing proof or packet loss | Check the publisher, clock, pin and sensor. Recover valid evidence before relying on a result. |
| Capacity reached | Review the session volume and start another capture. No proposals are available once the binding limit is exceeded. |

Watch samples both sources roughly once a second during active capture and again on explicit reads. A short transition between samples can be missed. Source updates can race. The TUI polls only while reviewing sessions and clears a stalled comparison after five seconds. The current policy comparison also expires at earlier evidence deadlines. The host keeps up to 32 source events for five minutes in memory, with a discarded count. It remembers up to 512 distinct NAS and session ID pairs per capture scope to prevent an older start, late update or missing row from undoing an observed revocation, stop or move. A new ID or a later start still needs current proof, independent readback and a packet from that session. Restarting the reviewer or changing capture scope resets this history. The site must keep revocations authoritative across restarts. No durable audit or enforcement is provided.

Run `make pilot-test` in the source checkout for the deterministic clock checks, private publisher fixtures and TUI/MCP checks. `make pilot-lab` also compares against three isolated virtual switch mappings. No physical access is required.
