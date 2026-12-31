# Endpoint control · Vendor profiles, controller compatibility and independent controller readback

## Change

Follow the [integration decision](../decisions/ADR-0033-vendor-neutrality.md) when adding a driver. For a new vendor using the same driver, start with [controller-v1.json](../controller-v1.json), [profiles/aruba-cx-6200.v1.json](../../profiles/aruba-cx-6200.v1.json) and independent [profiles/targets/aruba-cx-6200.json](../../profiles/targets/aruba-cx-6200.json). Bundled examples also need [profiles/catalog.json](../../profiles/catalog.json) and [native/package.sh](../../native/package.sh). `review` and `plan` in [controller/profile.hpp](../../controller/profile.hpp) serve [controller/plan.cpp](../../controller/plan.cpp), [native/controllers.cpp](../../native/controllers.cpp) and [native/nac_worker.cpp](../../native/nac_worker.cpp). Check [viewer/controllers.js](../../viewer/controllers.js) and the [controller guide](../controllers.md). Compare [profiles/filter-id.v1.json](../../profiles/filter-id.v1.json) with [profiles/targets/filter-id.json](../../profiles/targets/filter-id.json) and [profiles/example-32473.v1.json](../../profiles/example-32473.v1.json) with [profiles/targets/example-32473.json](../../profiles/targets/example-32473.json) before expanding the [pilot scope](../roadmap.md).

For independent controller readback, review [the publisher](../readback-adapter.md) and [pinned trust](../readback-trust-v1.json). Follow `observation` and `checkStream` in [adapters/readback/main.cpp](../../adapters/readback/main.cpp), profile validation in [controller/profile.hpp](../../controller/profile.hpp) and atomic signing in [native/publication.hpp](../../native/publication.hpp). The [lab observer](../../lab/readback/observer.mjs) obtains effective switch state independently of the writer.

For signed controller readback, trace `controller_check` to [native/readback.hpp](../../native/readback.hpp) and the [session comparison](identity.md). Compare the two independently recorded sources in [tests/pilot.mjs](../../tests/pilot.mjs) with `make pilot-lab`.

For supervised lab changes check the [typed dispatch](../../lab/adapter.cpp), [user guide](../approvals.md) and [recovery map](recovery.md). The driver accepts a single pinned fixture. Run `make approval-check` after changing the shared planner.

## Preserve

Keep mappings declarative. A new transport requires a separate design review. Check exact target and profile, pinned digest, four capabilities, every role and a distinct rollback path. Reject drift before planning. Compatibility gives no authority to change a site. Aruba CX 6200 is a pilot candidate.

## Verify

Run `make readback-test` with [tests/readback.mjs](../../tests/readback.mjs) and [tests/pilot.mjs](../../tests/pilot.mjs) for signature, scope, restart and withheld proposals. Run `make readback-lab` for applied and ignored changes and [tests/managed.mjs](../../tests/managed.mjs) for replay.

Run `make wasm viewer` for shared changes and `make controller-test` with [tests/test_controller.py](../../tests/test_controller.py) and [tests/profile_browser.py](../../tests/profile_browser.py). In the private lab run `make controller-lab` with [lab/controllers.json](../../lab/controllers.json) and [lab/controller.py](../../lab/controller.py). Exercise a missing rollback role, mismatched build and lost acknowledgment. Check [lab/compatibility.py](../../lab/compatibility.py) for preflight and [lab/report.py](../../lab/report.py) and [lab/report.html](../../lab/report.html) for replay. Exercise packet links with [tests/controller_browser.py](../../tests/controller_browser.py) in the lab.

## Graph

[[philosophy:design]] [[adr:0035-independent-readback]] [[document:docs/readback-adapter.md]] [[data:Controller readback]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[adr:0027-supervised-approval]] [[document:docs/approvals.md]] [[adr:0025-controller-readback]] [[document:docs/areas/identity.md]] [[rule:reversible-control]] [[component:Controller planner]] [[rule:architecture]] [[rule:mcp-contract]] [[adr:0018-controller-profiles]] [[adr:0019-controller-compatibility]] [[document:docs/controller-v1.json]] [[document:docs/areas/recovery.md]] [[document:docs/roadmap.md]]
