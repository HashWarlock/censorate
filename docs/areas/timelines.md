# Packet analysis · Flow timelines and failure diagnosis

## Change

Add a conclusion in [flow-rules.json](../flow-rules.json). Keep `matches`, `collect` and `report` in [native/timeline.hpp](../../native/timeline.hpp) aligned with [viewer/timeline.js](../../viewer/timeline.js). Review [censorate.hpp](../../censorate.hpp) for missing operation codes and [native/failures.hpp](../../native/failures.hpp) before changing which replies qualify. See [timelines](../timelines.md).

## Preserve

Cite one exchange in capture order. Validate flow, direction, layer and request linkage. Prefer a final HTTP reply over an interim status. Label possible DNS associations and incomplete evidence. A TCP connection may carry multiple independent outcomes.

## Verify

Check [tests/test_timeline.py](../../tests/test_timeline.py) and [tests/test_failures.py](../../tests/test_failures.py) with `make test`. Run `make viewer` and `python3 viewer/test.py`. Compare TUI and MCP on HTTP 404, DNS failure, refusal and an encrypted exchange with unknown outcome.

## Graph

[[philosophy:design]] [[component:Viewer]] [[component:Packet graph]] [[rule:evidence]] [[data:Event]] [[ddr:0008-flow-evidence]] [[document:docs/flow-rules.json]] [[document:docs/areas/incidents.md]]
