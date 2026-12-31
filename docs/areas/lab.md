# Development · Virtual Ethernet, live demo and controller lab fixtures

## Change

Build the pinned lwIP endpoints with [lab/build.sh](../../lab/build.sh), [lab/lwip.rev](../../lab/lwip.rev), [lab/lwipopts.h](../../lab/lwipopts.h) and [lab/endpoint.c](../../lab/endpoint.c). [lab/traffic.py](../../lab/traffic.py) and [lab/run.py](../../lab/run.py) feed isolated packets to the decoder. For the [live demonstration](../../live/README.md), see [live/engine.py](../../live/engine.py) and [live/serve.py](../../live/serve.py) for delivery, [live/index.html](../../live/index.html), [live/app.js](../../live/app.js) and [live/style.css](../../live/style.css) for playback and [live/record.py](../../live/record.py) for recording. For the controller lab check [lab/controller.sh](../../lab/controller.sh), [lab/radius_fixture.py](../../lab/radius_fixture.py) and [lab/virtual_switch.py](../../lab/virtual_switch.py). [lab/controller-deps.sh](../../lab/controller-deps.sh) uses [lab/controller-debs.sha256](../../lab/controller-debs.sha256) for its private dependencies.

For signed publisher replay, [tests/pilot.mjs](../../tests/pilot.mjs) uses separate projections of control acknowledgements and actual switch actions. [tests/watch.mjs](../../tests/watch.mjs) supplies synthetic authentication and temporary keys outside the product.

The [supervised lab](../approvals.md) pairs the [operator harness](../../lab/approval.mjs) and [signed sources](../../lab/approval_sources.mjs) with [lab/approval_fixture.py](../../lab/approval_fixture.py). The [adapter](../../lab/adapter.cpp) has no site destination or signing key. Use `make approval-check` for fresh controller and service evidence.

The [managed endpoint exercise](../managed-endpoint.md) uses a [per-guest supervisor](../../lab/managed/run.mjs), [enrollment](../../lab/managed/guest.mjs), [pinned dependencies](../../lab/managed/debian.sha256), [RAM disk](../../lab/managed/image.sh) and [init script](../../lab/managed/init.sh). Trace the [management agent](../../lab/managed/agent.cpp), [service application](../../lab/managed/client.cpp), [virtual port](../../lab/managed/port.hpp), [packet review](../../lab/endpoint.mjs) and [approval report](../../lab/approval_report.mjs).

For the [Wazuh exercise](../wazuh.md), check [package pins](../../lab/managed/wazuh/deps.sh), [guest contents](../../lab/managed/wazuh/install.sh), [startup](../../lab/managed/wazuh/init.sh), [agent](../../lab/managed/wazuh/agent.conf), [manager](../../lab/managed/wazuh/manager.conf), [detection rules](../../lab/managed/wazuh/rules.xml), [expectations](../../lab/managed/wazuh/profile.v1.json) and [authenticated handoff](../../lab/managed/wazuh/bridge.mjs). The secure telemetry link is independent of the access port. A short retry covers the interval between QEMU creating its Unix socket and listening for the first connection. It never retries a control operation. The lab sends no Wazuh active response.

Before starting guests, the [driver registry](../../lab/managed/drivers.mjs) checks the [adapter catalog](../../adapters/catalog.v1.json) against the reviewed fixtures. Use the [integration map](integrations.md) for a new driver.

For scanner comparison, the [test profiles](../../lab/managed/providers.v1.json) name each expected engine, policy and rule. Inspect the [ClamAV signature](../../lab/managed/marker.ndb), [YARA rule](../../lab/managed/marker.yar) and [outcome comparison](../../lab/managed/compare.mjs). Each guest receives a separate pin. Compare service results and approvals across runs while preserving each capture’s own packet numbers.

For [guest authentication](../identity-adapter.md), the [guest login](../../lab/identity/login.sh) and [serial relay](../../lab/identity/relay.cpp) connect the test supplicant to [FreeRADIUS](../../lab/identity/radius.mjs). The [session fixture](../../lab/identity/session.mjs) signs each projection, checks the server receipts and invokes the [identity publisher](identity.md). Inspect the [journal replay](../../lab/approval_report.mjs) for enrollment pinning.

For [inventory and device posture](inventory.md), [lab/inventory.mjs](../../lab/inventory.mjs) signs temporary synthetic observations and replays the captures from four readback cases through the native host. Keep login proof and endpoint security verdicts independent.

For [independent switch observations](../readback-adapter.md), the [readback session](../../lab/readback/session.mjs) launches a separate [reader](../../lab/readback/observer.mjs) and publisher. Check the exact [OpenFlow table](../../lab/readback/flows.mjs), OVSDB binding and the ignored-write and accounting-only faults in [lab/radius_fixture.py](../../lab/radius_fixture.py). Keep faults in the fixed NAS fixture.

For [independent remediation verification](../remediation-adapter.md), inspect the one-use completion signer in [lab/services.cpp](../../lab/services.cpp) and the replacement and failure cases in [lab/managed/run.mjs](../../lab/managed/run.mjs). The service key stays outside the guest. Keep the reported completion identical when the guest retains the marked image.

## Preserve

Keep fixtures independent from host interfaces, site controllers and customer traces. Preserve the guest and the independent control when altering policy exercises. Demo delays and virtual forwarding cannot establish site latency or physical enforcement.

## Verify

Run `make remediation-lab` and `make remediation-clamav-lab` with [the managed replay checks](../../tests/managed.mjs). Inspect both the decision and the actual role after each change.

Run `make inventory-lab RUN=DIRECTORY` against an existing readback lab and `make inventory-demo` to change the printer's status by hand.

Run `make readback-lab` and replay with `node tests/managed.mjs DIRECTORY` for signature, attachment, switch state, acknowledgement, service checks and packet citations.

Run `make identity-lab` for guest certificate acceptance and rejection, accounting, supervised quarantine, withheld and verified rollback, session replacement and replay. Use [tests/managed.mjs](../../tests/managed.mjs) with the resulting directory to verify offline packet citations.

Run `make managed-wazuh-compare` for all three providers, `make managed-compare` for both scanners, `make managed-lab` for ClamAV or `make managed-yara-lab` for YARA. Use [tests/managed.mjs](../../tests/managed.mjs) to replay the resulting captures in the TUI and check exchanged pins and packet links. Run `make test` for the public fixture. Follow the [demo check](../../live/README.md#verify-or-record) with [live/test.py](../../live/test.py) or the relevant private `make controller-lab`, `make recovery-lab` or `make segmentation-test` suite. Inspect independent endpoint outcomes and packet counts.

## Graph

[[philosophy:design]] [[adr:0037-independent-remediation]] [[document:docs/remediation-adapter.md]] [[data:Remediation evidence]] [[rule:independent-verification]] [[adr:0036-inventory-posture]] [[document:docs/inventory-adapter.md]] [[data:Inventory and posture]] [[adr:0035-independent-readback]] [[document:docs/readback-adapter.md]] [[data:Controller readback]] [[adr:0034-authenticated-accounting]] [[document:docs/identity-adapter.md]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[adr:0032-wazuh]] [[document:docs/wazuh.md]] [[adr:0030-scanner-parity]] [[component:Lab adapter]] [[adr:0029-managed-endpoint]] [[document:docs/managed-endpoint.md]] [[adr:0027-supervised-approval]] [[document:docs/approvals.md]] [[adr:0026-session-watch]] [[document:docs/exporters.md]] [[rule:reversible-control]] [[technology:lwIP]] [[component:Service fixtures]] [[component:Admission lab]] [[rule:architecture]] [[rule:evidence]] [[adr:0017-admission-lab]] [[adr:0018-controller-profiles]] [[adr:0021-application-evidence]] [[document:docs/areas/segmentation.md]] [[document:docs/areas/controllers.md]]
