# Packet analysis · Read-only packet MCP tools and citations

## Change

Change the [tool schemas](../mcp-tools.json) and `Session` in [native/mcp.cpp](../../native/mcp.cpp) together. [native/graph.hpp](../../native/graph.hpp) owns `Graph` and the rolling `Window`. Check source selection in [native/main.cpp](../../native/main.cpp) and the [MCP guide](../mcp.md). For application evidence follow `segmentation_review` to [native/segmentation.hpp](../../native/segmentation.hpp). For `identity_review` follow the [session comparison](identity.md) and the [controller pilot guide](../pilot.md). When the operator selects watch, expose bounded source events through the existing review. Check [native/watch.hpp](../../native/watch.hpp) and [watch tests](../../tests/watch.mjs). For `endpoint_review`, follow [the input contract](../endpoint.md) to [native/telemetry.hpp](../../native/telemetry.hpp) and run `make endpoint-test` against [the live fixture](../../tests/telemetry.mjs). Development questions go to [Hashstack](../agent.md).

## Preserve

The operator selects one source at startup. Advertise only the tools for that mode and validate every argument. Never expose raw bytes, accept a new path or interface, or dispatch a controller action. Preserve capture-scoped citations and mark missing evidence.

## Verify

Run `make test`, `make native-test` and `make native-live`. Exercise [tests/test_graph.py](../../tests/test_graph.py) and [tests/native.py](../../tests/native.py) for valid references and rejected arguments. For segmentation tools also run `make segmentation-test` with [tests/segmentation.mjs](../../tests/segmentation.mjs). Compare the independent [tests/reference_graph.py](../../tests/reference_graph.py) oracle.

## Graph

[[philosophy:design]] [[adr:0028-endpoint-correlation]] [[data:Endpoint telemetry]] [[adr:0026-session-watch]] [[document:docs/exporters.md]] [[adr:0025-controller-readback]] [[document:docs/areas/identity.md]] [[rule:capture-isolation]] [[rule:native-runtime]] [[component:Packet graph]] [[mcp:exposes:Censorate]] [[rule:mcp-contract]] [[rule:evidence]] [[data:Event]] [[adr:0003-native-host]] [[ddr:0007-snapshot-disclosure]] [[adr:0022-segmentation-review]] [[document:docs/mcp-tools.json]] [[document:docs/areas/segmentation.md]] [[document:docs/areas/snapshots.md]] [[document:docs/areas/timelines.md]]
