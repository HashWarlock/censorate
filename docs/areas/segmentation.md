# Endpoint control · Service segmentation, remediation receipts and packet evidence

## Change

Validate HTTP outcomes and the remediation receipt in `Applications` and `Exercise`. The response deadline is `deadlineUs` in [controller/services.hpp](../../controller/services.hpp). Check `transfer` in [lab/ethernet.hpp](../../lab/ethernet.hpp) for missing HTTP responses and delayed replies. [lab/services.cpp](../../lab/services.cpp), [lab/transition.hpp](../../lab/transition.hpp) and [lab/segmentation.py](../../lab/segmentation.py) generate the [six scenarios](../segmentation.md). Check `checkpoint`, `assemble` and `load` in [native/segmentation.hpp](../../native/segmentation.hpp) for offline reconstruction, [native/digest.hpp](../../native/digest.hpp) for file digests, `segmentation_review` in [native/mcp.cpp](../../native/mcp.cpp) for `segmentation_get` and [lab/segmentation.html](../../lab/segmentation.html) for replay.

The [supervised adapter](../../lab/adapter.cpp) shares `resolveTrials` and `observeTrials` with the six-scenario fixture. Run `make approval-check` to verify the new journal and the [recorded results](../../lab/approval_report.mjs).

The [remediation verifier](../remediation-adapter.md) checks what actually ran on the endpoint after the receipt. Keep the completion, new socket and lookup in capture order. Follow the [recovery map](recovery.md) for the signed inputs and the decision to restore.

## Preserve

A blocked SYN needs matching switch counters. Distinguish a 503, no reply and a late 201. Require a separately fetched receipt, fresh binding and separate approval before restore. An interrupted verification stays inconclusive. Re-decode one bounded capture and check every cited frame before returning metadata.

## Verify

Run `make services-test` with [tests/services.cpp](../../tests/services.cpp), then `make segmentation-test` with [tests/segmentation.mjs](../../tests/segmentation.mjs) and [tests/segmentation_browser.py](../../tests/segmentation_browser.py). Exercise all six outcomes, including rejection and interruption. Check altered or mismatched bundle files are refused.

## Graph

[[philosophy:design]] [[adr:0037-independent-remediation]] [[document:docs/remediation-adapter.md]] [[data:Remediation evidence]] [[rule:independent-verification]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[adr:0027-supervised-approval]] [[document:docs/approvals.md]] [[rule:reversible-control]] [[component:Service fixtures]] [[component:Packet graph]] [[component:Recovery worker]] [[rule:evidence]] [[rule:mcp-contract]] [[data:Segmentation recording]] [[adr:0021-application-evidence]] [[adr:0022-segmentation-review]] [[document:docs/areas/packet-graph.md]] [[document:docs/areas/recovery.md]] [[document:docs/segmentation.md]]
