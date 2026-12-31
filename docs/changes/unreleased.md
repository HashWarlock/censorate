# Censorate Unreleased · 0.15.4 independent remediation verification

A signed completion and a successful receipt lookup can coexist with a failed repair. The [remediation adapter](../remediation-adapter.md) compares the service claim with a fresh, separately signed observation of the running process. A clean verdict must match the approved image and scanner policy for this quarantine and session. The managed lab binds the exact records to a separate rollback approval and rechecks them before release.

Run `make remediation-test` for the source contract. The [cloud scenarios](../verification.md#0154-independent-remediation-verification) exercise a successful replacement, a persistent detection, an old report, a withdrawn report and an acknowledged rollback without a role change. The source milestone keeps the host at 0.14.3 and adds no production control path.

**Where to change it** · [recovery](../areas/recovery.md) · [integrations](../areas/integrations.md) · [segmentation](../areas/segmentation.md) · [lab](../areas/lab.md)

**Why** · [ADR 0037](../decisions/ADR-0037-independent-remediation.md) · [ADR 0033](../decisions/ADR-0033-vendor-neutrality.md)

[[document:docs/areas/recovery.md]] [[document:docs/areas/integrations.md]] [[document:docs/areas/segmentation.md]] [[document:docs/areas/lab.md]] [[document:docs/remediation-adapter.md]] [[document:docs/remediation-v1.json]] [[adr:0037-independent-remediation]] [[adr:0033-vendor-neutrality]] [[adr:0027-supervised-approval]] [[adr:0035-independent-readback]] [[component:Lab adapter]] [[component:Adapter catalog]] [[data:Remediation evidence]] [[trait:vendor-neutrality]] [[rule:independent-verification]] [[rule:reversible-control]] [[rule:adapter-conformance]]
