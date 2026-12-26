# Build, test and package

Run commands from the project root on Linux unless otherwise indicated. The [local viewer](../README.md) needs only Python, a browser and, for live capture, Wireshark. This guide covers the optional source builds and test suite.

## Replay without installing FTLC

From the project directory on Linux with Python 3 and a recent C++23 compiler, run

```sh
make portable
build/portable sample/traffic.pcap > build/replayed.jsonl
cmp sample/events.jsonl build/replayed.jsonl
python3 viewer/build.py sample/traffic.pcap build/replayed.jsonl build/replayed.html
```

For other small, trusted Ethernet captures the analyzer accepts a file or a pipe such as `build/portable - < capture.pcap > events.jsonl`. The input must be **classic PCAP**, link type Ethernet. PCAPNG and Linux cooked captures are unsupported. The program writes a flushed event for each frame. The viewer build step takes the matching PCAP, JSONL and output filename in that order. **Generated HTML embeds the full packet bytes**, including plaintext that the summary may omit. Keep any private captures and exports local.

## Build with the FTLC data plugin

The C++ code parses bytes and tracks flows in both builds. FTLC's CSV loader type-checks and embeds the operation titles, explanations and evidence ratings from intents.csv during compilation. The portable build uses a Python-generated include from the same CSV. No compiler is invoked on packet data. The HTML viewer adds packet-specific wording to some operations.

With a plugin-enabled compiler, run `make FTLC=/path/to/ftlc-plugins`. For the bootstrap used here, start in a fresh directory with Git, GCC 14+, static C++ development libraries and a checkout of this project. Set FTLC_DIR to a new directory outside the project. The pinned source is [rysana-os/ftlc](https://github.com/rysana-os/ftlc/tree/2233c5577e30965c7735b2ea15bb3e5c34c0a0a5).

```sh
export FTLC_DIR="$PWD/../ftlc-source"
git clone https://github.com/rysana-os/ftlc.git "$FTLC_DIR"
(
  set -e
  cd "$FTLC_DIR"
  git checkout 2233c5577e30965c7735b2ea15bb3e5c34c0a0a5
  mkdir -p build/gen
  printf '#include "data/csv.cpp"\n' > plugins/ftlc_plugins.inc
  g++ -std=c++23 -O1 src/tools/mkembed.cpp -o build/mkembed
  build/mkembed src build/gen
  g++ -std=c++23 -O0 -Isrc -Ibuild/gen src/tools/mkimage.cpp -o build/mkimage
  build/mkimage build/gen/libimage.bin build/gen/libimage_embed.cpp
  g++ -std=c++23 -O0 -w -DFTLC_PLUGINS -Isrc -Iplugins -Ibuild/gen src/unity.cpp -static -o ftlc-plugins
  ./ftlc-plugins --plugins
)
export FTLC="$FTLC_DIR/ftlc-plugins"
make test
```

Scapy is optional for the independent checks. Some restricted environments block its interface enumeration during import. The core test has no third-party Python dependency. The optional command `python3 lab/benchmark.py` regenerates sample/benchmark.json. It measures file replay and JSON output, excluding device capture.

## Stream to the native FTLC decoder

Once `build/analyze` and the lab's `build/host.so` are available, try a live exchange on the isolated link.

```sh
python3 lab/traffic.py | build/analyze -
```

For an authorized Ethernet interface, Wireshark 4.4 or later can also stream directly into the native decoder. Replace `eth0` with your own device. This example requests non-promiscuous capture and ends after 20 packets. Older dumpcap versions use `-P` in place of `-F pcap`.

```sh
dumpcap -i eth0 -p -q -c 20 -F pcap -w - | build/analyze -
```

The helper reads the adapter. The FTLC executable emits a JSON line per Ethernet frame. No browser, Python relay or on-disk capture is needed for this pipe. For other supported link types, use the local browser interface which normalizes their headers.

## Rebuild the browser decoder and UI

A compiled viewer/analyze.wasm is included. The browser runs the same C++ analysis code and CSV rules as the native FTLC build. After building the native compiler as above, rebuild the WebAssembly cross-compiler and decoder with

```sh
sh viewer/build-compiler.sh "$FTLC_DIR"
make wasm FTLC_WASM="$FTLC_DIR/build/ftlc-browser"
make viewer
python3 viewer/test.py
```

For UI-only changes, run `make viewer` with the included WASM file. Browser checks require Python Playwright and Chromium. The project contains no upload endpoint. The optional viewer/build.py CLI embeds the selected trace in a new HTML file. The interactive **Open PCAP** command only reads a local file in memory.

## Generate a new isolated capture

Use a **working copy** to preserve the supplied evidence. Running the demo replaces sample/traffic.pcap, events.jsonl, clients.log and run.json. From the project root with a C compiler, Linux, Python 3 and OpenSSL 3.5, run

```sh
git clone --depth 1 --branch STABLE-2_2_1_RELEASE https://github.com/lwip-tcpip/lwip.git ../lwip
sh lab/build.sh ../lwip
make demo
make test
python3 viewer/build.py
```

For the portable variant use `make portable` then `ANALYZER=build/portable python3 lab/run.py` in place of make demo. The generator uses two separate copies of the same shared library for isolated lwIP global state. It issues no raw socket calls. The test certificate and private key are temporary. Packet ordering, lengths, TLS record segmentation and timing vary across runs. The video script and its close-up captions refer to the supplied capture only.

## Recreate recording assets

Run `python3 viewer/export.py` from the project root with Chromium and Python Playwright installed. Run `python3 viewer/movie.py` with FFmpeg and libx264 available. The first command creates the 48 packet PNGs under build/frames and the additional close-ups in build. The second outputs a silent, chaptered MP4 with a slowed walkthrough of selected events.

## Test the local capture path

Install Python Playwright and a compatible Chromium browser in the test environment. For the live integration test also install Wireshark's `dumpcap`, build `build/analyze` as above and run `sh lab/build.sh /path/to/lwip` to build `build/host.so`. Use Linux with OpenSSL 3.5 for the reference run.

```sh
make viewer
python3 viewer/test.py
python3 -m local.test_live
```

The [integration test](../local/test_live.py) enumerates adapters, then feeds dumpcap over a named pipe. It never opens an adapter to collect packets. See [what these tests verify](verification.md).

## Package the viewer

From a fresh checkout, `python3 local/package.py` creates **Packet-Lens-Local.zip** with the local launcher, UI, compiled WebAssembly decoder, source, setup instructions and test fixture.

For a full Linux demonstration bundle, first build the native decoder and lab library, generate the offline viewer, run the recording steps above and follow the [live recording instructions](../live/README.md#verify-or-record). Then run `python3 package.py`. Review included files before sharing. Use only the isolated fixture and lab recordings.
