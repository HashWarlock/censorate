# Verify an endpoint report against a packet

Two optional Linux scanners use **ClamAV** and **YARA**. Each scans the executable associated with a selected TCP socket and signs its own observation. Only the chosen scanner is linked into a producer. The [packet matcher](endpoint.md) and the access policy use the same provider-neutral fields for every producer. The endpoint never receives a controller credential.

The [Wazuh adapter](wazuh.md) exercises the independent feed path with a separate manager, an authenticated agent and a signed process observation. See `make managed-wazuh-compare` for the three-provider run. The instructions below cover the two local scanners.

## Reproduce the cloud lab

Use the [Debian 13 x86-64 build setup](build.md) and [private switch prerequisites](controllers.md), including pinned FTLC and lwIP. Use an unprivileged account, a private checkout with a short path for Unix sockets and a host that allows QEMU software emulation.

```sh
sh lab/controller-deps.sh
make managed-deps
make provider-test
make managed-compare
make viewer
# Substitute the comparison directory printed by managed-compare.
node tests/managed.mjs build/approval-lab/compare-XXXXXX
```

For a single engine run `make managed-lab` (ClamAV) or `make managed-yara-lab` (YARA). Both write the original three-case layout, accepted by `node tests/managed.mjs build/approval-lab/managed-XXXXXX`. The comparison runs six guests sequentially. Its two subdirectories, `clamav/` and `yara/`, contain independent runs. The TUI checks need Chromium and Playwright.

The dependency tasks verify Debian package hashes and unpack into the checkout. No host interface, hardware accelerator or site controller is required. The run creates a fresh Linux guest per case. The lab provisions an Ed25519 key and enrollment, controls the guest clock and launches a harmless marked copy of QueueHelper. A separate virtual console carries management messages. The guest network port connects only to the private switch fixture. The service and control peers use lwIP.

| Case | Expected result |
| --- | --- |
| `restored` | Match the running image, correlate the attempted Finance connection, quarantine PR-01, permit repair, replace the executable and require a fresh scan of the approved replacement. A second approval restores Print only. Finance stays denied. |
| `unrepaired` | The service returns a repair receipt but the running image still matches. Keep quarantine and withhold the second change. |
| `replayed` | The source signature is genuine. A new proposal has a different challenge. Decline before the first change. |

The [supervisor](../lab/managed/run.mjs) requires a new proposal ID, expected sequence, current binding, matching policy digest, evidence under ten seconds old and a unique matching SYN. It checks eligibility again before dispatch. The [approval adapter](approvals.md) independently checks signed approval, records intent and verifies switch state and service trials. The lab supplies the operator signatures, accounting, certificate facts and a test NAS. The guest's untagged NIC maps to access port 8 on segment 30 in this fixture only. These tests exercise FreeRADIUS and an isolated Open vSwitch datapath. They do not validate enterprise enrollment, hardware attestation, physical enforcement or production threat coverage.

The [remediation exercise](remediation-adapter.md) adds a signed service completion, independent rescan and separate rollback signature over the exact reviewed inputs. The managed cases now use the v2 approval journal. Run `make remediation-lab` or `make remediation-clamav-lab` to add replayed evidence, withdrawn evidence and an unapplied rollback to the successful and failed repair cases.

## Review a run

For a comparison, open `comparison.json` first. It records each engine and policy digest, the largest observed packet-to-socket time difference, exchanged-pin rejections and the common outcomes. The [comparison](../lab/managed/compare.mjs) requires the same image digests, verdicts, recommendation reasons, decisions, changes, service outcomes and final roles. It fails on a shared key, repeated boot ID or identical scanner policy. Each observation has to cite one packet in its own capture. Ephemeral ports, clocks, IDs and packet numbers can differ.

Select a provider directory and open its `validation.json`. Each case contains public `trust.json`, the enrolled image and policy digests in `images.json`, and one set of files per observation. Use the same case and stage for both inputs. Captures grow as the exercise progresses.

1. Open `Censorate.html` in a fresh browser tab with local WebCrypto Ed25519 support. Load `restored/initial.pcap` and use **Devices → Import registry** with [printer.nac.json](../sample/printer.nac.json) in **Tab only** mode.
2. Choose **Pin source** with `restored/trust.json`, then **Endpoint telemetry** with `restored/initial.signed`. Inspect the engine, rule, process and packet link. A pin applies to one capture. **Clear pin** allows unverified imports again.
3. Repeat with `recheck.pcap` and `recheck.signed` in each repair case. Compare the two scan results and the change counts in `validation.json`. An offline signature can still verify in the replay case. Only the supervisor knows the active proposal.

For Linux MCP, set `CASE` to the restored directory and run from the native package root. Call `endpoint_review` with `{}` and follow the returned citation with `memory_get`. In a checkout use `build/censorate` instead of `bin/censorate`.

```sh
bin/censorate mcp --pcap "$CASE/initial.pcap" --registry sample/printer.nac.json \
  --endpoint-trust "$CASE/trust.json" --telemetry "$CASE/initial.signed"
```

The capture and report are frozen at startup. For live monitoring replace `--pcap FILE` with `--live INTERFACE`, use a private registry and publish signed files atomically with mode 0600. The live reviewer rereads the report on each call. Restart to change the enrollment. Neither the TUI nor MCP can change network policy.

## Connect a provider

Use the [adapter blueprint](evidence-provider.md) and `make provider-contract-test` to develop a scanner or an independent producer. The [provider map](areas/providers.md) links implementation files and tests.

1. Provision a distinct Ed25519 signing key per endpoint. Independently distribute the [enrollment](endpoint-trust-v1.json) to the reviewer. Bind the raw 32-byte public key in lowercase hex to a site, source label, asset ID, MAC and segment. Use one active registry entry for that MAC. Obtain this pin through trusted administration. The copy bundled with a lab report is for reproduction only.
2. Produce a [report](endpoint-report-v1.json) with one [socket and verdict](endpoint-v1.json) for the same process instance. Include a positive sequence, Unix issue time in microseconds, 32-byte challenge, executable and policy SHA-256 digests, engine and rule. All three binary identifiers use 64 lowercase hex characters. Events must precede or equal issue time by less than 30 seconds. The independent packet comparison allows 250 ms of skew.
3. Sign the exact UTF-8 JSON bytes with Ed25519. Write 128 lowercase hex signature characters, one LF and the unchanged body, at most 256 KiB in total. No extra keys, duplicates or unsigned fallback while pinned. The reviewer verifies the signature and scope. Live review also requires issue time within the last 30 seconds, rejects future timestamps and rejects decreasing time or sequence and altered repeats. This history lasts for one live session or browser pin.
4. Check `sourceVerified` and `sourceReport` separately from the packet result. A signature authenticates the enrolled key's statement. It cannot prove that the endpoint is uncompromised, the sensor saw every socket or the key is still under proper control. `identityVerified` and `enforced` stay false. A control supervisor must enforce its own challenge, freshness, independent session verification, approval, policy constraints and recovery checks.

A new producer implements this contract outside the packet engine. No vendor label, signature name or executable path selects an enforcement action.

## Run an optional scanner exporter

Build on Linux x86-64 with OpenSSL and the corresponding development headers, or use the pinned `managed-deps` tree.

| Engine | Build | Exporter | Trusted text policy |
| --- | --- | --- | --- |
| ClamAV | `make clamav-provider` | `build/censorate-clamav` | One local `.ndb` file |
| YARA | `make yara-provider` | `build/censorate-yara` | One local `.yar` or `.yara` file |

Set `EXPORTER` to one of these paths. When using the private tree, set `LD_LIBRARY_PATH` for the exporter to `$PWD/build/provider/root/usr/lib/x86_64-linux-gnu`. The standard reviewer package contains no scanner or signing key.

Use an ordinary account with existing access to the target's procfs entries. Keep the private PEM file owner-only (0600), unencrypted, outside this checkout. Check its public pin locally with `build/censorate-export pin "$KEY"`. Protect the enrollment, policy and output directory. A trusted local observer must supply the PID and socket descriptor, a strictly increasing sequence and a fresh challenge from the supervisor. For a single observation, with those variables set and `OUT` in a private directory, run the following.

```sh
umask 077
tmp=$(mktemp "$OUT.XXXXXX") || exit 1
if "$EXPORTER" "$KEY" "$TRUST" "$POLICY" "$NIC" "$PID" "$FD" "$SEQUENCE" "$CHALLENGE" >"$tmp"; then
  mv "$tmp" "$OUT"
else
  rm -f -- "$tmp"
  exit 1
fi
```

The [collector](../providers/collector.hpp) checks the socket inode in the process's network namespace, local address and enrolled interface, boot and process lifetime, executable inode and label across the scan. It supports one untagged outbound IPv4 TCP socket that remains in SYN_SENT throughout collection. Brief connections, established flows, VLAN tagging, forwarding, shared descriptors and NAT need separate evidence. A descriptor shows association with the process. Other processes may share it. Failure to publish is inconclusive. Expire old reports.

Both scanners limit the trusted policy to 256 KiB and the running executable to 16 MiB. A match maps to `malicious` and a successful scan without a match maps to `benign` for this policy only. Use rules where any match warrants review. The [ClamAV adapter](../providers/clamav/scanner.hpp) checks the policy digest across loading. The [YARA adapter](../providers/yara/scanner.hpp) compiles the exact hashed source in memory. It supports 1–256 public rules with identifiers up to 48 characters. Includes, imported modules, embedded NULs and private or global rules are unsupported. The two-second scan timeout, incomplete evaluation or scanner error prevents publication. The v1 label is the lexically first matching YARA identifier. YARA reports its build header version. Use matching library and header packages.

The [lab profiles](../lab/managed/providers.v1.json) describe expected output for [ClamAV](../lab/managed/marker.ndb) and [YARA](../lab/managed/marker.yar). YARA requires the ELF header as well as the harmless marker. Both use the same Linux process observer. The tests establish scanner interchangeability for these cases. They do not test a remote EDR feed, continuous fleet coverage, runtime memory or signature updates. Keep signing keys isolated from monitored applications in any pilot. Plan key rotation, revocation, clock monitoring and durable anti-replay state before any site trial.
