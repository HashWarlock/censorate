# Build and test Censorate

Run commands from the project root. [Browser capture and replay](../README.md) use the included WebAssembly module and need no compiler. The native build below targets x86-64 Linux with GCC 14+, static C++ development libraries, Git, Make and Python 3.10+. The first build compiles FTLC itself and can take several minutes.

## Build the FTLC plugin

```sh
git clone https://github.com/rysana-os/ftlc.git ../ftlc
git -C ../ftlc checkout "$(cat plugin/ftlc.rev)"
make
build/ftlc-censorate --plugins
build/analyze sample/traffic.pcap > build/events.jsonl
cmp sample/events.jsonl build/events.jsonl
make test
```

If FTLC is already checked out elsewhere, set `export FTLC_DIR=/absolute/ftlc` before running Make. Use a clean checkout of the pinned revision. The build verifies its Git commit and leaves its source tree unchanged. Set `BOOTSTRAP` to the absolute path to an existing compatible FTLC compiler to speed up the first stage.

[The native provider](../plugin/censorate.cpp) is compiled into `build/ftlc-censorate` through [the plugin list](../plugin/ftlc_plugins.inc). Its registry lists `censorate provider .censorate` and `csv loader .csv`. FTLC's plugin API is experimental. Review the [pinned upstream API](https://github.com/rysana-os/ftlc/blob/2233c5577e30965c7735b2ea15bb3e5c34c0a0a5/docs/plugins.md) before changing the revision.

### Add or inspect a wire layout

Each line in [wire.censorate](../wire.censorate) contains a header name, minimum length in bytes and one or more field triples. A triple gives the name, zero-based offset and width in bytes. Integers are unsigned big-endian with widths 1, 2 or 4.

```text
Udp 8 source 0 2 destination 2 2 length 4 2
```

The declaration `__import("wire.censorate");` produces a `WireUdp` reader with an eight-byte guard and fields such as `f_destination`. The plugin reports invalid names, duplicate declarations, invalid widths and out-of-bounds fields at their layout source locations. Variable-length parsing, flow state and evidence live in [censorate.hpp](../censorate.hpp). Add operations to [intents.csv](../intents.csv). Never supply network data as a build input.

```sh
build/ftlc-censorate --plugin-trace -O0 analyzer.cpp -o build/debug
build/ftlc-censorate --diagnostics-format=json -O3 analyzer.cpp -o build/optimized
build/debug sample/traffic.pcap > build/debug.jsonl
build/optimized sample/traffic.pcap | cmp - build/debug.jsonl
```

For a C++ application include `censorate.hpp` in the translation unit that owns the decoder, and compile with `build/ftlc-censorate -std=c++23 -I. app.cpp -o build/app`. See the [frame API](TAD.md#decoder-contract). The [plugin test](../tests/plugin.py) compiles a minimal consumer and exercises two independent streams.

## Native streaming and agent access

`build/analyze` reads classic PCAP in either byte order with microsecond or nanosecond timestamps. It supports Ethernet, raw IP, loopback, Linux SLL and SLL2. It accepts a path or standard input and emits one flushed JSON line per frame. Keep PCAP and JSON files local. Use the [MCP setup](mcp.md) to query the graph.

```sh
build/analyze - < sample/traffic.pcap
```

To stream from an authorized adapter with Wireshark 4.4+, replace `eth0` with the device name. This example requests non-promiscuous capture and ends after 20 packets. Older versions use `-P` in place of `-F pcap`.

```sh
dumpcap -i eth0 -p -q -c 20 -F pcap -w - | build/analyze -
```

## Rebuild the browser decoder

```sh
make wasm viewer
python3 viewer/test.py
```

The native compiler builds a WASI cross-compiler carrying the same two plugins. `make wasm` writes `viewer/analyze.wasm`. `make viewer` embeds it with the lab fixture into `Censorate.html`. The tests use Python Playwright and a compatible Chromium installation. For UI-only changes, `make viewer` is sufficient.

## Portable comparison

```sh
make portable
build/portable sample/traffic.pcap | cmp - sample/events.jsonl
```

This GCC build runs the same layout generator as a standalone tool and generates the intent table from the CSV with Python. It is a useful comparison for compiler differences. The [Scapy checks](../lab/test.py) independently verify selected fields if Scapy is installed.

## Test fresh traffic without a device

After the native build, install OpenSSL, Wireshark's capture tools, Chromium and Python Playwright. The reference run used OpenSSL 3.5.

```sh
git clone --depth 1 --branch STABLE-2_2_1_RELEASE https://github.com/lwip-tcpip/lwip.git ../lwip
sh lab/build.sh ../lwip
python3 lab/traffic.py | build/analyze -
python3 -m local.test_live
```

The [integration test](../local/test_live.py) enumerates adapters, then sends traffic from the two isolated hosts into dumpcap over a named pipe. See [verification](verification.md) and the [live lab](../live/README.md). To regenerate the reference PCAP, use `make demo` in a working copy. This replaces the files in `sample/`. The benchmark script updates `sample/benchmark.json`. Exact packet timing and TLS segmentation vary.

## Catalog and packaging

Follow the [Hashstack guide](../AGENTS.md#hashstack-catalog) to check development records. Packet analysis has no Hashstack dependency.

- `python3 local/package.py` creates **Censorate-Local.zip** for the browser UI.
- After a native build in a clean Git checkout, `python3 local/package.py --native` creates **Censorate-Linux-x86_64.zip** with the tracked sources and native decoder. Use this build on compatible x86-64 Linux hosts.
- For a demonstration bundle, run `python3 viewer/export.py` and `python3 viewer/movie.py` with the generated HTML, Playwright, Chromium and FFmpeg with libx264. Follow [the live recording instructions](../live/README.md#verify-or-record) and run `python3 package.py`. Review all recordings before sharing.
