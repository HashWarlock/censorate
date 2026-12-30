# Evidence provider adapter blueprint

Use the [integration guide](integrations.md) to select a contract and register the binding. Follow this blueprint when adding an endpoint security provider to Censorate. The adapter answers one question. **What did the source observe about the program that opened this connection?** Censorate verifies the signature and compares the observation to a packet. An independent supervisor decides whether to request an operator's approval.

```text
Local scanner ─── Linux socket collector ───┐
                                            ├── Observation ── Publisher ── signed v1 report
Independent feed ─ authenticated adapter ────┘                                     │
                                                                                  ▼
Enrollment + registry ────────────────────────────────────────────────────── scope check
                                                                                  │
FTLC packet evidence ────────────────────────────────────────────────────── unique SYN
                                                                                  │
                                                                          TUI and MCP
```

## Choose the smallest adapter

| What the source can prove | What to implement |
| --- | --- |
| It can scan the exact bytes of a running executable under a known policy. | Add a native `Scanner` and reuse the [Linux collector](../providers/collector.hpp). See [ClamAV](../providers/clamav/scanner.hpp) and [YARA](../providers/yara/scanner.hpp). |
| It independently observes an outbound socket and a verdict for the same process launch, including both digests. | Authenticate the upstream source and map its events to [`provider::Observation`](../providers/evidence.hpp). Reuse `provider::Publisher`. A separate exporter can also implement the [wire contract](managed-endpoint.md#connect-a-provider) directly. |
| It supplies an alert, device name or file path without the required evidence. | Keep the alert in the source system for investigation. Withhold the signed report. An explicitly selected [unsigned batch](endpoint.md) can describe a real socket with an unknown verdict. Never downgrade a pinned feed. |

**[Wazuh example](wazuh.md).** An ordinary file change and severity cannot identify the process that opened a connection. A signed kernel observation supplies the socket and process launch. A separate manager guest evaluates the executable digest under a pinned rule set. The [adapter](../providers/wazuh/main.cpp) requires both signatures and an exact event match. Only an explicit rule for the approved replacement can produce a benign result.

## Implement an independent exporter

Use the [working synthetic adapter](../tests/provider.cpp) and [round-trip test](../tests/provider.mjs) as a starting point. Run `make provider-contract-test` on a [Linux development checkout](build.md). This uses an ephemeral key and the public 48-frame trace. It requires neither scanner library nor a vendor account.

1. Put source-specific authentication, version checks, event parsing and any SDK inside a separate producer under `providers/<id>/`. Keep credentials in protected local storage. Restrict the source to the intended tenant, enrolled agent and host. Bound input, retries, event retention and clock error. Reject duplicate, ambiguous, partial or unsupported events.
2. Map the original socket and verdict independently. Check both belong to the same enrolled asset before joining. Preserve their distinct IDs and event times. Do not accept a request challenge, sequence or signing key from an event.
3. Hand one complete observation to the publisher. Give the reviewer the public [enrollment](endpoint-trust-v1.json) independently. Retain the private key only in the producer. An upstream login and the exporter's Ed25519 signature authenticate different steps.
4. Publish the returned envelope atomically to the operator-selected private file. On failure publish nothing, surface the fault and expire old data. Keep raw vendor events, paths, usernames, tokens and commands outside the report and the code graph.

```cpp
// Construct once per enrolled source. The supervisor supplies the request.
// The adapter has already authenticated and mapped both source events.
provider::Publisher publisher(keyPath, trustPath);
provider::Observation observation{scope, connection, detection};
auto envelope = publisher.publish(observation, sequence, challenge);
```

| Adapter output | Evidence required for signed v1 |
| --- | --- |
| `Scope` | Enrolled site, source and asset. Validate the upstream asset independently before supplying scope. A remote adapter must never relabel another agent with the publisher's enrollment. |
| `Connection` | Unique event ID, observed Unix microseconds, process reference, outbound `TCP` and canonical IPv4 `local` and `remote` addresses with ports. |
| Both `ProcessRef` values | Actual sender MAC, observed segment, short process label and launch-specific ID. A PID, hostname, nearby time or matching IP alone is insufficient. |
| `Detection` | Distinct ID, original Unix microseconds, process reference, explicit verdict, engine/version, rule identifier, executable SHA-256 and effective policy SHA-256. Keep a documented mapping for each accepted source version. |
| `Verdict` | `malicious` can prompt review. `suspicious` is an investigative lead. `benign` requires a complete assessment under the stated policy. The default `unknown` stops publication. |
| Request | Strictly increasing positive sequence and a fresh supervisor challenge for each proposal. Hashes and challenge are 64 lowercase hex characters and cannot be all zeroes. |

The [publisher](../providers/evidence.hpp) checks the pin, both process references, event shape, issue window, labels and sequence before signing. Its ordering state lasts for one instance. The caller serializes publications, owns sequence continuity across restarts and prevents replay of upstream events. Never reissue historical evidence as a fresh observation. The publisher cannot verify the upstream transport, the completeness of the feed or whether the source told the truth.

The [v1 report](endpoint-report-v1.json) contains exactly one socket and one verdict in a [v1 batch](endpoint-v1.json). Both events must be at or before issue and less than 30 seconds old. The separate [matcher](../native/telemetry.hpp) requires a unique SYN within 250 ms. A verified offline signature does not establish live freshness. If a new source needs different semantics, propose a versioned contract and parity tests before changing either reader.

## Implement a local scanner

Add `providers/<id>/scanner.hpp` with the interface used by [the collector](../providers/collector.hpp) and [guest agent](../lab/managed/agent.cpp). Compile a separate executable with one scanner. The local observer handles the socket, process lifetime, interface, image hash and publication.

- Construct `provider::Scanner` from one trusted policy path. Expose the exact policy digest as `policy`, a bounded engine and version label via `engine()`, and static `version()` and `extension` for the guest.
- Implement `std::optional<std::string> match(const std::string& bytes) const`. Scan the complete binary string, including NULs. Return a stable rule ID for a match or `std::nullopt` only for a completed no-match. Throw on timeout, truncation, unsupported policy or failure. Use this interface only when every match warrants a malicious verdict.
- Extend the optional targets in [Makefile](../Makefile), [pinned lab dependencies](../lab/managed/debian.sha256), [guest allowlists](../lab/managed/image.sh), [test profiles](../lab/managed/providers.v1.json) and [scanner tests](../tests/providers.mjs). The versioned profile records expected output. It grants no permissions and runs no code.

## Prove compatibility

| Check | Required observation |
| --- | --- |
| `make provider-contract-test` | The three synthetic verdicts cite frame 25. Only malicious yields `review_quarantine`. Invalid scope, timing, provenance or an unknown verdict produces no signature. |
| Adapter-specific tests | Map a valid event and reject forged, stale, duplicate, unsupported, incomplete and conflicting source events. For remote feeds include lost connectivity, a moved agent and missed events. Test credentials stay outside Git. |
| `make provider-test`, `make endpoint-test` and `make approval-test` | Exercise the reference engines, live and replay verification, clock bounds, ambiguity and consistent TUI/MCP results. Wrong keys, forged reports and unsigned downgrades fail. |
| [Managed comparison](managed-endpoint.md#reproduce-the-cloud-lab) | Run `make managed-compare` and replay with `node tests/managed.mjs <comparison-directory>`. Compare normalized decisions and actual services with a reference provider. Use `make managed-wazuh-compare` for both scanners and the independent Wazuh feed. |

For control validation, require all three outcomes. A repaired endpoint returns to Print only after an independent receipt, approved image, fresh observation and second approval. A failed repair stays quarantined. Replaying a valid report against another proposal sends zero changes. The provider cannot select a role, authorize a change or release quarantine. Keep `identityVerified` and `enforced` false in the packet review.

## Record the integration

Document the adapter ID, source version, authentication boundary, supported facts, missing cases, verdict mapping, dependencies, clock and coverage limits, and actual checks run. Link new source and test files in the [provider code map](areas/providers.md) and update [Unreleased](changes/unreleased.md). Run `hashstack sync --root .`, `make catalog-test` and `node tools/review.mjs --graph --changed origin/main`. Review any unmapped path directly.

[Validation results](verification.md#evidence-provider-adapter) · [Decision](decisions/ADR-0031-evidence-provider.md) · [Agent guide](agent.md) · [Design review](design-review.md)

[[adr:0032-wazuh]] [[document:docs/wazuh.md]] [[trait:evidence-provider]] [[rule:evidence-provider]] [[adr:0031-evidence-provider]] [[component:Evidence publisher]] [[data:Endpoint telemetry]] [[document:docs/areas/providers.md]] [[document:docs/managed-endpoint.md]] [[document:docs/endpoint-trust-v1.json]] [[document:docs/endpoint-report-v1.json]] [[document:docs/endpoint-v1.json]]
