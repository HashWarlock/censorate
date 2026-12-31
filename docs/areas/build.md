# Development · FTLC upgrades, native packaging and the Python migration

## Change

Review the compiler revision in [plugin/ftlc.rev](../../plugin/ftlc.rev), [plugin/build.sh](../../plugin/build.sh), [plugin/ftlc_plugins.inc](../../plugin/ftlc_plugins.inc) and [plugin/intents.awk](../../plugin/intents.awk). [Makefile](../../Makefile) owns compilation. [native/package.sh](../../native/package.sh) and [native/cross.sh](../../native/cross.sh) select distribution contents and targets. Keep [native/README.md](../../native/README.md) and [native/NOTICE](../../native/NOTICE) current. Check [native/debian.control](../../native/debian.control), [native/doctor.hpp](../../native/doctor.hpp) and [native/http.sh](../../native/http.sh). [mise.toml](../../mise.toml), [lab/sources.sh](../../lab/sources.sh) and [lab/checks.lock](../../lab/checks.lock) configure optional [development dependencies](../build.md). Check [Start.cmd](../../Start.cmd) for Windows launch and [lab/package-demo.sh](../../lab/package-demo.sh) for demo packaging. Regenerate the test lock from [lab/checks.in](../../lab/checks.in) when dependencies change.

The Linux package includes the standalone [reference exporter](../../native/export.cpp) and [operator guide](../exporters.md). Its signing code must stay outside the reviewer binaries. Check [tests/install.py](../../tests/install.py) and run `make pilot-test` with the copied runtime.

## Preserve

Pin reviewed sources. Use C++23 with a build-time FTLC provider and one native launcher. Keep native builds, packages and runtime free of Python and Wireshark. Maintain parity with WASI and previous snapshot metadata. Never grant capture privileges at install time.

## Verify

Run `make test`, `make smoke`, `make wasm viewer` and `python3 viewer/test.py` for a compiler upgrade. Verify package contents with `make native-install-test` and [tests/install.py](../../tests/install.py). Run `make native-rebuild` and the affected preview builds. Record which platforms ran on hardware. Review [tests/rebuild.sh](../../tests/rebuild.sh) for the two-build comparison.

## Graph

[[philosophy:design]] [[adr:0026-session-watch]] [[document:docs/exporters.md]] [[rule:native-runtime]] [[rule:capture-isolation]] [[technology:FTLC]] [[technology:Node.js]] [[technology:uv]] [[component:Decoder]] [[component:Capture helper]] [[rule:ftlc]] [[rule:architecture]] [[adr:0003-native-host]] [[adr:0009-linux-beta]] [[adr:0012-ftlc-050]] [[adr:0038-ftlc-059]] [[adr:0016-ftlc-053]] [[adr:0021-application-evidence]] [[document:docs/areas/snapshots.md]] [[document:docs/build.md]]
