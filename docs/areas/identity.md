# Endpoint detection · Signed RADIUS sessions, trusted identity and DNS alerts

## Change

Review `Radius` in [native/radius.hpp](../../native/radius.hpp) for issuer verification, freshness, sequence and role changes. `compare` in [native/review.hpp](../../native/review.hpp) binds observations, enrolled certificate fingerprints and sessions. Follow [viewer/nac.js](../../viewer/nac.js) for the quarantine preview. The [signed export contract](../identity.md) defines the required site facts.

## Preserve

Pin the public issuer key separately. Require a recent observed sender and a unique matching binding. Suspend recommendations when data is stale, ambiguous or lost. A DNS alert warrants investigation. A reported role change alone cannot prove enforcement.

## Verify

Run `make test` with [tests/test_review.py](../../tests/test_review.py) and `make nac-test` with [tests/radius_live.py](../../tests/radius_live.py). Exercise a stale export, changed attachment, conflicting certificate and an unchanged binding with a new role.

## Graph

[[philosophy:design]] [[rule:trusted-identity]] [[component:Session review]] [[component:Access simulator]] [[rule:evidence]] [[rule:mcp-contract]] [[data:Signed sessions]] [[data:Device registry]] [[adr:0015-signed-sessions]] [[adr:0017-admission-lab]] [[document:docs/areas/admission.md]]
