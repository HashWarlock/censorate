# Endpoint detection · Signed RADIUS sessions, switch readback, endpoint telemetry, trusted identity and DNS alerts

## Change

For signed authentication and accounting, start at [the AAA adapter](../identity-adapter.md) and [trust schema](../identity-trust-v1.json). Check `verified` and `reconcile` in [adapters/identity/main.cpp](../../adapters/identity/main.cpp). Both issuer pins and scope must match before [native/publication.hpp](../../native/publication.hpp) joins records and replaces the signed feed. Preserve the reference exporter. Follow [ADR 0034](../decisions/ADR-0034-authenticated-accounting.md) for gaps, movement, reauthentication and revocation.

To add a source, follow the [provider map](providers.md). For ClamAV, YARA and signed endpoint reports, see the [provider contract](../managed-endpoint.md), [enrollment](../endpoint-trust-v1.json) and [report](../endpoint-report-v1.json). [native/endpoint_source.hpp](../../native/endpoint_source.hpp) checks scope, registry and timing. [native/signer.hpp](../../native/signer.hpp) stays in publishers. Follow the [shared collector](../../providers/collector.hpp) and [Linux exporter](../../providers/main.cpp) for executable and socket checks. The [ClamAV](../../providers/clamav/scanner.hpp) and [YARA](../../providers/yara/scanner.hpp) adapters scan the hashed bytes and identify matching rules. Only a complete no-match scan may report benign. The [development checks](../../tools/review-checks.mjs) apply the same capture and native runtime rules to scanner code as to the reviewer.

For packet and endpoint security correlation, follow `Correlator::observe` and `Correlator::review` in [native/telemetry.hpp](../../native/telemetry.hpp). [native/nac_worker.cpp](../../native/nac_worker.cpp) and [native/mcp.cpp](../../native/mcp.cpp) use the same code. Match [socket and verdict fields](../endpoint.md) against the [schema](../endpoint-v1.json), [example events](../../sample/traffic.endpoint.json) and [registry](../../sample/example-workstation.json).

Review `Radius` in [native/radius.hpp](../../native/radius.hpp) for issuer verification, freshness, sequence and role changes. `compare` in [native/review.hpp](../../native/review.hpp) binds observations, enrolled certificate fingerprints and sessions. Follow [viewer/nac.js](../../viewer/nac.js) for the quarantine preview. The [signed export contract](../identity.md) defines the required site facts.

For the read-only controller pilot, [native/signed_feed.hpp](../../native/signed_feed.hpp) verifies both issuers and [native/readback.hpp](../../native/readback.hpp) checks inventory and normalises vendor roles. Follow `reconcile` in [native/review.hpp](../../native/review.hpp), [startup flags](../../native/host.hpp) and the [readback contract](../pilot.md). The [controller map](controllers.md) covers the independent publisher, observer signatures and target pins. [Packet MCP](packet-graph.md) serves the result.

For continuous session monitoring, [native/export.cpp](../../native/export.cpp) joins authentication and RADIUS accounting or signs independently observed switch bindings. Check [native/watch.hpp](../../native/watch.hpp) for renewal, certificate revocation, stale evidence, expiry and movement across refreshes. Follow the [exporter guide](../exporters.md), [live viewer](../../native/ui.cpp), [TUI](../../viewer/nac.js) and [read-only MCP](../../native/mcp.cpp).

## Preserve

Authenticate the source separately from device identity. Keep provider credentials and engine APIs out of the reviewer. Preserve the distinction between historical verification and fresh, proposal-bound evidence.

Keep process verdicts separate from identity. Require a unique socket, matching process instance and cited SYN before suggesting a quarantine review. A suspicious verdict alone grants no authority.

Pin the public issuer key separately. Require a recent observed sender and a unique matching binding. Suspend recommendations when data is stale, ambiguous or lost. A DNS alert warrants investigation. A reported role change alone cannot prove enforcement. Keep private signing keys outside review. Never refresh the source timestamp at publication. Preserve revocation and movement blocks across gaps.

## Verify

Run `make identity-test` for [signature, scope and continuity tests](../../tests/identity.mjs) and [live fixture MCP](../../tests/pilot.mjs). Use `make identity-lab` for the [guest login and service checks](lab.md). Match enrollment separately on journal replay.

Run `make clamav-provider` and `make yara-provider` for standalone builds. Run `make provider-test` for [binary and policy checks](../../tests/providers.mjs) against the [real engines](../../tests/scanner.cpp), then `make managed-compare` for signed reports. Run `make endpoint-test` with [tests/telemetry.mjs](../../tests/telemetry.mjs). Check a 250 ms boundary, conflicting socket claims across pages and a changed live registry.

Run `make test` with [tests/test_review.py](../../tests/test_review.py) and `make nac-test` with [tests/radius_live.py](../../tests/radius_live.py). Exercise a stale export, changed attachment, conflicting certificate and an unchanged binding with a new role. Run `make pilot-test` with [tests/pilot.mjs](../../tests/pilot.mjs) for independent pins, stale data, mismatches, pagination and TUI parity. Run `make pilot-lab` with the three switch profiles for lost replies, policy withdrawal and recovery.

Run `make watch-test` with [tests/watch.cpp](../../tests/watch.cpp) for deadlines and bounded history. [tests/watch.mjs](../../tests/watch.mjs) exercises the packaged publisher and transient events between tool calls in `make pilot-test`.

## Graph

[[philosophy:design]] [[adr:0035-independent-readback]] [[document:docs/readback-adapter.md]] [[adr:0034-authenticated-accounting]] [[document:docs/identity-adapter.md]] [[document:docs/identity-trust-v1.json]] [[rule:independent-verification]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[document:docs/areas/providers.md]] [[rule:evidence-provider]] [[adr:0030-scanner-parity]] [[adr:0029-managed-endpoint]] [[document:docs/managed-endpoint.md]] [[adr:0028-endpoint-correlation]] [[document:docs/endpoint.md]] [[data:Endpoint telemetry]] [[adr:0026-session-watch]] [[document:docs/exporters.md]] [[data:Controller readback]] [[adr:0025-controller-readback]] [[document:docs/pilot.md]] [[document:docs/areas/controllers.md]] [[document:docs/areas/packet-graph.md]] [[rule:trusted-identity]] [[component:Session review]] [[component:Access simulator]] [[rule:evidence]] [[rule:mcp-contract]] [[data:Signed sessions]] [[data:Device registry]] [[adr:0015-signed-sessions]] [[adr:0017-admission-lab]] [[document:docs/areas/admission.md]]
