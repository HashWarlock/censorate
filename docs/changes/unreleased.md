# Censorate Unreleased · 0.15.2 independent controller readback

The [signed switch adapter](../readback-adapter.md) verifies an independent observer, target inventory, profile and effective role before publishing the existing readback contract. The TUI and packet MCP remain read-only. The source publisher needs no vendor SDK or control credentials.

[Four cloud cases](../verification.md#0152-independent-controller-readback) compare normal quarantine and rollback with acknowledged changes that never reached the switch. Three of six accepted changes took effect. Independent observations caught the other three, including one where accounting also advanced. Run `make readback-test` and `make readback-lab` from source. The packaged host stays at 0.14.3.

**Where to change it** · [controllers](../areas/controllers.md) · [integrations](../areas/integrations.md) · [lab](../areas/lab.md) · [recovery](../areas/recovery.md)

**Why** · [ADR 0035](../decisions/ADR-0035-independent-readback.md) · [ADR 0033](../decisions/ADR-0033-vendor-neutrality.md)

[[document:docs/areas/controllers.md]] [[document:docs/areas/integrations.md]] [[document:docs/areas/lab.md]] [[document:docs/areas/recovery.md]] [[document:docs/readback-adapter.md]] [[document:docs/readback-trust-v1.json]] [[adr:0035-independent-readback]] [[adr:0034-authenticated-accounting]] [[adr:0033-vendor-neutrality]] [[adr:0027-supervised-approval]] [[adr:0025-controller-readback]] [[component:Adapter catalog]] [[component:Session review]] [[component:Lab adapter]] [[data:Controller readback]] [[trait:vendor-neutrality]] [[rule:trusted-identity]] [[rule:independent-verification]] [[rule:reversible-control]] [[rule:adapter-conformance]]
