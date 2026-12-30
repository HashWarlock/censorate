# Endpoint control · Admission, session approval and fresh joins

## Change

Start with `Exercise` and `audit` in [native/admission.hpp](../../native/admission.hpp). [viewer/admission.js](../../viewer/admission.js) drives the simulation through [native/nac_worker.cpp](../../native/nac_worker.cpp). [lab/admission_driver.cpp](../../lab/admission_driver.cpp) and [lab/admission.py](../../lab/admission.py) exercise the [private admission lab](../admission.md). Review [native/mcp.cpp](../../native/mcp.cpp) for audit-only access.

## Preserve

Bind approval to one session, attachment, policy version, prior role and expiry. Separate acknowledgments from independent readback. Block another change while the outcome is unknown. A fresh join needs its own approval. Reconstruct imported audits from ordered events.

## Verify

Run `make test` with [tests/test_admission.py](../../tests/test_admission.py), `make wasm viewer` for shared logic and `make nac-test` with [tests/admission_browser.py](../../tests/admission_browser.py). Run `make admission-wire` in the private lab for lost replies, rollback, withdrawal and rejoin.

## Graph

[[philosophy:design]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[rule:trusted-identity]] [[rule:reversible-control]] [[component:Admission lab]] [[component:Session review]] [[rule:architecture]] [[rule:mcp-contract]] [[data:Admission audit]] [[adr:0017-admission-lab]] [[document:docs/areas/controllers.md]] [[document:docs/areas/recovery.md]]
