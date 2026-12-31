# Endpoint control · Quarantine journal, recovery worker restart, signed approvals, independent remediation verification and rollback

## Change

Follow `Transaction` and `replay` in [controller/recovery.hpp](../../controller/recovery.hpp). [lab/recovery_worker.cpp](../../lab/recovery_worker.cpp) persists and reconciles intent, [lab/recovery.py](../../lab/recovery.py) runs interruptions. Inspect `recovery_check` in [native/controllers.cpp](../../native/controllers.cpp), [viewer/controllers.js](../../viewer/controllers.js) and [native/nac_worker.cpp](../../native/nac_worker.cpp) for [journal review](../recovery.md). Check downstream service proofs before changing the format. Check the fixture [lab/recovery-switch.v1.json](../../lab/recovery-switch.v1.json) against [lab/recovery-target.json](../../lab/recovery-target.json) and inspect [lab/recovery_report.py](../../lab/recovery_report.py) and [lab/recovery.html](../../lab/recovery.html) for the operator queue.

For [supervised approvals](../approvals.md), trace `Workflow::proposal` and `apply` in [controller/approval.hpp](../../controller/approval.hpp), `Sources::read`, `Adapter::handle` and `recheck` in [lab/adapter.cpp](../../lab/adapter.cpp) and the shared atomic commits in [lab/journal.hpp](../../lab/journal.hpp). [lab/approval.mjs](../../lab/approval.mjs) owns the prompts and fault schedule. [lab/approval_sources.mjs](../../lab/approval_sources.mjs) signs synthetic evidence. The [private bridge](../../lab/approval_fixture.py) and [RADIUS fixture](../../lab/radius_fixture.py) handle the fixed transport.

The [endpoint fixture](../../lab/endpoint.mjs) correlates the client socket with a packet before selected decisions. The [socket source](../../lab/ethernet.hpp) records the local port before relay. The competing-claim scenario stops without signing or dispatching. For signed scanner evidence, inspect `bound` and `gate` in the [managed supervisor](../../lab/managed/run.mjs). Both producers use one policy digest check, a fresh challenge and a separate approval per change.

For [independent switch observations](../readback-adapter.md), verify the observation times at live collection and journal replay. An accepted request remains unresolved until fresh evidence arrives. The role and service results determine whether containment or restoration succeeded. A disagreement requires investigation.

To verify a repair independently before rollback, follow [the remediation contract](../remediation-adapter.md) and [schema](../remediation-v1.json). Compare the claim with the fresh endpoint observation in `compare` in [native/remediation.hpp](../../native/remediation.hpp). The [local verifier](../../adapters/remediation/main.cpp) and `assess` in [lab/remediation.hpp](../../lab/remediation.hpp) use that same comparison. The [managed driver](../../lab/managed/remediation.mjs) requests a review before the operator signs. Check the receipt, process socket and scan times, the exact signed input digests and the trust pin at intent, release and replay.

## Preserve

Persist intent before dispatch. Restart can request fresh verification but must never repeat a write. Check the same binding, policy, expiry, independent role and five service paths. Leave missing evidence unresolved. A rejected restore requires separate authorization to retry.

Require separate short-lived signatures for quarantine, rollback and each retry. Compare fresh signed observations with the original session and role just before release. Never give the agent, viewer or saved journal a dispatch capability.

## Verify

Run `make remediation-test` with [tests/remediation.mjs](../../tests/remediation.mjs) for mismatched scopes, signatures, recency, policy and image. Run `make remediation-lab` and `make remediation-clamav-lab` for failed repair, replay, withdrawal and unapplied rollback. Use [tests/managed.mjs](../../tests/managed.mjs) to verify both signed inputs and follow the captured packet.

Run `make readback-lab` for an unapplied quarantine, unapplied rollback, contradictory accounting and restart during a readback outage.

Run `make recovery-test` with [tests/test_recovery.py](../../tests/test_recovery.py) and `make recovery-lab` for crash boundaries. For shared changes rebuild `make wasm viewer`. Check [tests/recovery_browser.py](../../tests/recovery_browser.py) and run `make segmentation-test` when changing journal or service proof semantics.

Run `make approval-test` with [tests/approval.mjs](../../tests/approval.mjs) and `make approval-check` for the software switch and [browser](../../tests/approval_browser.mjs). Inspect the [replay builder](../../lab/approval_report.mjs) and [offline panel](../../lab/approval.html). Test both a dropped request and a lost acknowledgment.

## Graph

[[philosophy:design]] [[adr:0037-independent-remediation]] [[document:docs/remediation-adapter.md]] [[data:Remediation evidence]] [[rule:independent-verification]] [[adr:0035-independent-readback]] [[document:docs/readback-adapter.md]] [[data:Controller readback]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[adr:0030-scanner-parity]] [[adr:0028-endpoint-correlation]] [[document:docs/endpoint.md]] [[component:Lab adapter]] [[data:Supervised journal]] [[adr:0027-supervised-approval]] [[document:docs/approvals.md]] [[rule:trusted-identity]] [[rule:mcp-contract]] [[rule:reversible-control]] [[component:Recovery worker]] [[component:Controller planner]] [[rule:architecture]] [[rule:evidence]] [[data:Recovery journal]] [[adr:0020-recovery-journal]] [[adr:0022-segmentation-review]] [[document:docs/areas/segmentation.md]]
