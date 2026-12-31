# Development · Third-party vendor integration, adapter catalog and conformance

## Change

Start with [docs/integrations.md](../integrations.md). Classify the change as a compatible data mapping, a new isolated driver or a change to contract semantics. Check [adapters/catalog.v1.json](../../adapters/catalog.v1.json) against the [binding schema](../adapter-v1.json) and `drivers` and `binding` in [adapters/catalog.cpp](../../adapters/catalog.cpp). The existing [controller index](../../profiles/catalog.json) supplies separate profile and target pairs. For the managed lab trace `managedProfiles` in [lab/managed/drivers.mjs](../../lab/managed/drivers.mjs) to [boot](../../lab/managed/guest.mjs) and the [supervisor](../../lab/managed/run.mjs).

Follow the [endpoint producer](providers.md), [identity exporter](identity.md), [control mapping](controllers.md) or [service verification](segmentation.md) map. Document unsupported facts and the minimum authority for the new adapter. Keep vendor-specific provisioning inside its own driver.

For [independent remediation verification](../remediation-adapter.md), follow the [recovery map](recovery.md) from the signed service claim to the independent endpoint rescan and the release decision. Keep the vendor publisher outside the verifier. Run `make remediation-test` and verify a completed job with a persistent detection.

For [inventory and management](inventory.md), verify the [source contracts](../inventory-adapter.md) and separate issuer pins. Run `make inventory-test` for conflicts, withdrawals and freshness. Treat posture as a current observation independent of session authentication.

For independent controller readback, check [the signed observer](../readback-adapter.md), [controller map](controllers.md) and [lab cases](lab.md). Require a separately measured effective role after a change. Repeat the same quarantine and rollback cases with a valid reply and no switch write.

For the identity family compare the [signed projections](../identity-adapter.md) with the [local source contract](../exporters.md). Use the [identity map](identity.md) for publisher changes and the [lab map](lab.md) for vendor-specific test collectors.

## Preserve

Keep mappings declarative and require a versioned contract with an exact capability set. Require new contract semantics to have a separate decision. No vendor SDK, credentials, command templates or dynamically loaded extensions in the core. Keep policy, verification, approval and recovery independent of the vendor. Preserve packet citations and read-only agent access.

## Verify

Run `make adapter-test` with [tests/adapters.mjs](../../tests/adapters.mjs) and `make adapter-conformance` using the [Makefile](../../Makefile). Check invalid, incomplete and cross-family declarations. Compare the same evidence and access outcomes under each implementation. For managed providers run `make managed-wazuh-compare` and [TUI replay](../../tests/managed.mjs). Distinguish structural checks, isolated lab outcomes and hardware qualification.

## Graph

[[philosophy:design]] [[adr:0037-independent-remediation]] [[document:docs/areas/recovery.md]] [[document:docs/remediation-v1.json]] [[document:docs/remediation-adapter.md]] [[data:Remediation evidence]] [[rule:independent-verification]] [[adr:0036-inventory-posture]] [[document:docs/inventory-adapter.md]] [[data:Inventory and posture]] [[document:docs/areas/inventory.md]] [[adr:0035-independent-readback]] [[document:docs/readback-adapter.md]] [[data:Controller readback]] [[adr:0034-authenticated-accounting]] [[document:docs/identity-adapter.md]] [[component:Adapter catalog]] [[document:docs/adapter-v1.json]] [[trait:vendor-neutrality]] [[rule:vendor-isolation]] [[rule:versioned-contracts]] [[rule:capability-validation]] [[rule:evidence-provider]] [[rule:independent-verification]] [[rule:reversible-control]] [[rule:adapter-conformance]] [[adr:0033-vendor-neutrality]] [[document:docs/integrations.md]] [[document:docs/areas/controllers.md]] [[document:docs/areas/providers.md]] [[document:docs/areas/identity.md]] [[document:docs/areas/segmentation.md]] [[document:docs/areas/recovery.md]] [[document:docs/areas/lab.md]] [[adr:0018-controller-profiles]] [[adr:0025-controller-readback]] [[adr:0027-supervised-approval]] [[adr:0031-evidence-provider]] [[rule:mcp-contract]] [[rule:capture-isolation]] [[rule:native-runtime]]
