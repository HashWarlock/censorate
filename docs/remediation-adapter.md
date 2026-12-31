# Independent remediation verification

A repair service can confirm the same job twice while the affected device still runs the original executable. Keep it in quarantine until a separate endpoint observation confirms the expected replacement. Network access returns only after a second approval and a verified change to the switch.

## Run the exercise

Use an ordinary account in the [Linux source checkout](build.md). The verifier needs C++23, OpenSSL and nlohmann JSON. The tests use Node 24. The [managed guest setup](managed-endpoint.md) and [identity lab](identity-adapter.md) add the scanner, QEMU, FreeRADIUS and Open vSwitch prerequisites.

```sh
make adapter-test remediation-test
make remediation-lab
# Substitute the directory printed by the target.
node tests/managed.mjs build/approval-lab/remediation-XXXXXX
make remediation-clamav-lab
# Replay both and compare decisions and service results.
node tests/managed.mjs build/approval-lab/remediation-XXXXXX build/approval-lab/remediation-YYYYYY
```

The first lab uses YARA and the second uses ClamAV. Both exercise the same [five cases](verification.md#0154-independent-remediation-verification) with a harmless marker and a simulated repair service. Inspect `validation.json` first. In `unrepaired/`, compare the signed completion, `recheck.json`, the cited packet in `recheck.pcap`, and `repair-review.json`. The original verdict persists despite a genuine completion response and a successful lookup. In `ack-rollback/`, the replacement is verified but switch readings and application tests still show quarantine.

## Integrate a source

The [catalog](../adapters/catalog.v1.json) registers `repair-check` revision 1 under `remediation`. The `signed-remediation.v1` driver consumes the [closed v1 documents](remediation-v1.json) and an existing [endpoint report](endpoint-report-v1.json). Run it against **current** inputs. A saved exercise is normally expired by the time it is opened.

```sh
make remediation-provider
build/censorate-remediation repair-trust.json repair-request.json completion.signed endpoint.signed
```

| File | Who supplies it | Checks |
| --- | --- | --- |
| Trust | Operator | Pin independent service and endpoint Ed25519 public keys, site, asset, MAC, segment, source, process, approved image and policy SHA-256 digests. |
| Request | Supervisor | Bind transaction, quarantine approval, session and start, receipt, single-use rollback challenge, sequence, issue time and expiry. The caller owns challenge generation and replay protection. |
| Completion | Repair publisher | Sign the completed job with its scope, session, transaction, quarantine, receipt and completion time. |
| Observation | Separate enrolled publisher | Sign the actual socket and detection for the same process instance, image and scanner policy under the new challenge. Missing alerts cannot count as a benign verdict. |

Use private, single-link, operator-owned regular files (0600). Sign the exact JSON bytes. Store the 128 lowercase hexadecimal signature characters, one LF and those same JSON bytes in that order. Each signed file is limited to 8 KiB including the prefix. Reject duplicate fields and unknown properties. Session start, issue and expiry are Unix seconds. Fields ending in `Us` and event times `us` are Unix microseconds. The request lasts at most 30 seconds. Completion must be within the session and less than 30 seconds old. Both observations must follow completion, fall within the request and be less than 10 seconds old. Keep clocks synchronized.

| Exit | Meaning |
| --- | --- |
| 0 | `replacement_verified` supports further review. |
| 3 | Authenticated evidence shows `detection_persists`, `inconclusive_verdict` or `unexpected_image`. Hold. |
| 1 or 2 | Invalid evidence, local error or wrong invocation. No review on stdout. Hold. |

A review contains both input digests and the challenge. It always reports `enforced: false`. The verifier owns no private key, network transport or journal. A compatible vendor supplies an authenticated collector and a reviewed binding under the [adapter blueprint](integrations.md). Keep service credentials and translations there. A service unable to attest to a required field needs a different contract. Never generate the endpoint verdict from a job status.

## Supervised rollback

The managed lab starts with a pinned trust digest and uses `censorate.supervised.v2` and `censorate.lab-approval.v2`. Legacy v1 exercises stay separate. A v1 journal cannot authorize a managed v2 release. Use a fresh transaction when changing the pins.

1. Verify the current session, signature, switch state and five service paths. Obtain a distinct quarantine approval. In quarantine, the service signs its claim after the client receives the expected HTTP response.
2. Issue a new rollback challenge. Correlate the signed socket observation with the specific FTLC-decoded SYN after completion and before a fresh receipt lookup. Verify both signatures, the verdict, policy and image. A failed review produces no rollback approval.
3. The operator signature binds both complete signed-file digests and the trust configuration. Recompute the comparison at intent and before release. Missing or changed inputs block dispatch. Replay verifies the journal's original signed bytes and capture prefixes at the recorded microsecond verification times without sending another change. This preserves the ordering of a manager report and approval issued within the same second.
4. Confirm the effective role with [independent readback](readback-adapter.md) and the actual [service outcomes](segmentation.md). An ACK with unchanged quarantine requires a separate decision before retry.

This measures one running image at one point in time. Separate keys in this cloud lab do not prove independent administration, physical switch behavior, enterprise enrollment or whole-device health. The offline TUI and MCP have no dispatch capability. Retain signed records, journal and captures together under the operator's private storage policy.

[ADR 0037](decisions/ADR-0037-independent-remediation.md) · [Recovery code map](areas/recovery.md)

[[trait:vendor-neutrality]] [[rule:independent-verification]] [[rule:adapter-conformance]] [[rule:reversible-control]] [[component:Lab adapter]] [[component:Adapter catalog]] [[data:Remediation evidence]] [[document:docs/remediation-v1.json]] [[document:docs/endpoint-report-v1.json]] [[document:docs/areas/recovery.md]] [[adr:0033-vendor-neutrality]] [[adr:0037-independent-remediation]]
