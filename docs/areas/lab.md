# Development · Virtual Ethernet, live demo and controller lab fixtures

## Change

Build the pinned lwIP endpoints with [lab/build.sh](../../lab/build.sh), [lab/lwip.rev](../../lab/lwip.rev), [lab/lwipopts.h](../../lab/lwipopts.h) and [lab/endpoint.c](../../lab/endpoint.c). [lab/traffic.py](../../lab/traffic.py) and [lab/run.py](../../lab/run.py) feed isolated packets to the decoder. For the [live demonstration](../../live/README.md), see [live/engine.py](../../live/engine.py) and [live/serve.py](../../live/serve.py) for delivery, [live/index.html](../../live/index.html), [live/app.js](../../live/app.js) and [live/style.css](../../live/style.css) for playback and [live/record.py](../../live/record.py) for recording. For the controller lab check [lab/controller.sh](../../lab/controller.sh), [lab/radius_fixture.py](../../lab/radius_fixture.py) and [lab/virtual_switch.py](../../lab/virtual_switch.py). [lab/controller-deps.sh](../../lab/controller-deps.sh) uses [lab/controller-debs.sha256](../../lab/controller-debs.sha256) for its private dependencies.

For signed publisher replay, [tests/pilot.mjs](../../tests/pilot.mjs) uses separate projections of control acknowledgements and actual switch actions. [tests/watch.mjs](../../tests/watch.mjs) supplies synthetic authentication and temporary keys outside the product.

The [supervised lab](../approvals.md) pairs the [operator harness](../../lab/approval.mjs) and [signed sources](../../lab/approval_sources.mjs) with [lab/approval_fixture.py](../../lab/approval_fixture.py). The [adapter](../../lab/adapter.cpp) has no site destination or signing key. Use `make approval-check` for fresh controller and service evidence.

## Preserve

Keep fixtures independent from host interfaces, site controllers and customer traces. Preserve the guest and the independent control when altering policy exercises. Demo delays and virtual forwarding cannot establish site latency or physical enforcement.

## Verify

Run `make test` for the public fixture. Follow the [demo check](../../live/README.md#verify-or-record) with [live/test.py](../../live/test.py) or the relevant private `make controller-lab`, `make recovery-lab` or `make segmentation-test` suite. Inspect independent endpoint outcomes and packet counts.

## Graph

[[philosophy:design]] [[component:Lab adapter]] [[adr:0027-supervised-approval]] [[document:docs/approvals.md]] [[adr:0026-session-watch]] [[document:docs/exporters.md]] [[rule:reversible-control]] [[technology:lwIP]] [[component:Service fixtures]] [[component:Admission lab]] [[rule:architecture]] [[rule:evidence]] [[adr:0017-admission-lab]] [[adr:0018-controller-profiles]] [[adr:0021-application-evidence]] [[document:docs/areas/segmentation.md]] [[document:docs/areas/controllers.md]]
