# Packet analysis · FTLC protocol decoder and wire readers

## Change

Define fixed fields in [wire.censorate](../../wire.censorate). The provider in [plugin/censorate.cpp](../../plugin/censorate.cpp) validates layouts at build time. Update [intents.csv](../../intents.csv) for operation labels. Parse variable lengths in `Decoder` in [censorate.hpp](../../censorate.hpp) (for example `dns` for DNS over UDP or TCP). [analyzer.cpp](../../analyzer.cpp) feeds both native and WebAssembly builds. Review the [decoder contract](../TAD.md) and downstream flow rules if the event shape changes.

## Preserve

Use one bounded decoder per stream. Account for every byte once and cite earlier contributing frames without rewriting them. A port alone cannot identify an encrypted operation. Packet text must never become compiler input.

## Verify

Cover a valid, truncated and misleading frame in [lab/test.py](../../lab/test.py) and [tests/test_stream.py](../../tests/test_stream.py). Check provider diagnostics in [tests/plugin.py](../../tests/plugin.py). Run `make test`, `make wasm viewer` and `python3 viewer/test.py`. Commit rebuilt [viewer/analyze.wasm](../../viewer/analyze.wasm) and [viewer/nac.wasm](../../viewer/nac.wasm) with source changes.

## Graph

[[philosophy:design]] [[rule:capture-isolation]] [[rule:native-runtime]] [[component:Decoder]] [[api:exposes:Decoder]] [[technology:FTLC]] [[rule:ftlc]] [[rule:evidence]] [[data:Packet]] [[adr:0001-compile-readers]] [[ddr:0002-evidence]] [[ddr:0004-capture-evidence]] [[document:docs/areas/timelines.md]] [[document:docs/areas/build.md]]
