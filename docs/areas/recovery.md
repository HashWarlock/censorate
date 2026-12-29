# Endpoint control · Quarantine journal, recovery worker restart and rollback

## Change

Follow `Transaction` and `replay` in [controller/recovery.hpp](../../controller/recovery.hpp). [lab/recovery_worker.cpp](../../lab/recovery_worker.cpp) persists and reconciles intent, [lab/recovery.py](../../lab/recovery.py) runs interruptions. Inspect `recovery_check` in [native/controllers.cpp](../../native/controllers.cpp), [viewer/controllers.js](../../viewer/controllers.js) and [native/nac_worker.cpp](../../native/nac_worker.cpp) for [journal review](../recovery.md). Check downstream service proofs before changing the format. Check the fixture [lab/recovery-switch.v1.json](../../lab/recovery-switch.v1.json) against [lab/recovery-target.json](../../lab/recovery-target.json) and inspect [lab/recovery_report.py](../../lab/recovery_report.py) and [lab/recovery.html](../../lab/recovery.html) for the operator queue.

## Preserve

Persist intent before dispatch. Restart can request fresh verification but must never repeat a write. Check the same binding, policy, expiry, independent role and five service paths. Leave missing evidence unresolved. A rejected restore requires separate authorization to retry.

## Verify

Run `make recovery-test` with [tests/test_recovery.py](../../tests/test_recovery.py) and `make recovery-lab` for crash boundaries. For shared changes rebuild `make wasm viewer`. Check [tests/recovery_browser.py](../../tests/recovery_browser.py) and run `make segmentation-test` when changing journal or service proof semantics.

## Graph

[[philosophy:design]] [[rule:reversible-control]] [[component:Recovery worker]] [[component:Controller planner]] [[rule:architecture]] [[rule:evidence]] [[data:Recovery journal]] [[adr:0020-recovery-journal]] [[adr:0022-segmentation-review]] [[document:docs/areas/segmentation.md]]
