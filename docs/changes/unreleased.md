# Censorate Unreleased · 0.15.1 authentication and accounting

The [signed identity adapter](../identity-adapter.md) checks independent issuer pins and agreement on the same collection, certificate binding and attachment. The new driver uses the [adapter blueprint](../integrations.md) and emits the existing `censorate.radius.v2` contract for read-only packet review. Missing events, movement, Stop and revocation interrupt trust until a verified new login.

Seven disposable Linux guests exercised EAP-TLS, RADIUS accounting, detection, supervised quarantine and rollback. [The evidence](../verification.md#0151-authentication-and-accounting) includes a denied restoration after revocation and a fresh login after Stop. Run `make identity-test` and `make identity-lab` from source. The packaged host stays at 0.14.3.

**Where to change it** · [identity](../areas/identity.md) · [integrations](../areas/integrations.md) · [lab](../areas/lab.md) · [recovery](../areas/recovery.md)

**Why** · [ADR 0034](../decisions/ADR-0034-authenticated-accounting.md) · [ADR 0033](../decisions/ADR-0033-vendor-neutrality.md)

[[document:docs/areas/identity.md]] [[document:docs/areas/integrations.md]] [[document:docs/areas/lab.md]] [[document:docs/areas/recovery.md]] [[document:docs/identity-adapter.md]] [[document:docs/identity-trust-v1.json]] [[adr:0034-authenticated-accounting]] [[adr:0033-vendor-neutrality]] [[adr:0027-supervised-approval]] [[adr:0026-session-watch]] [[adr:0015-signed-sessions]] [[component:Adapter catalog]] [[component:Session review]] [[component:Lab adapter]] [[data:Signed sessions]] [[trait:vendor-neutrality]] [[rule:trusted-identity]] [[rule:independent-verification]] [[rule:reversible-control]] [[rule:adapter-conformance]]
