# Build and test Censorate

Use x86-64 Linux, GCC 14+, the static C++ development libraries, Git, Make, curl, tar, xz, the nlohmann JSON headers (3.11.3 tested) and libpcap development files (1.10.5 tested). On Debian 13, the packages include `g++`, `git`, `make`, `curl`, `xz-utils`, `nlohmann-json3-dev`, `libpcap-dev` and `libssl-dev`. Packaging uses `zip` and `unzip`. Python and Wireshark are absent from the native build and package. Development tests use Python 3.10+.

`make native` builds the FTLC provider, native analyzer, C++ host, capture helper and the standalone Linux [reference exporter](exporters.md). The first build retrieves a pinned cpp-httplib source archive from Debian and checks its SHA-256 before extracting the header. For offline builds, put `cpp-httplib_0.72.0+ds.orig.tar.xz` in `build/deps/` first. See [the pin](../native/http.sh) and [third-party notices](../native/NOTICE). The decoder-only target `make` needs just the compiler tools, Git, Make and the pinned FTLC checkout.

On Linux the host uses OpenSSL 3 libcrypto to verify signed accounting exports. `make nac-test` uses the `openssl` CLI to generate an ephemeral issuer for isolated tests. The browser labs and cross-compiled previews do not require that CLI.

Use `make watch-test` for the deterministic clock and capacity checks. Run `make pilot-test` on Linux to compare the signed fixtures through the native MCP host and the WASI viewer. The test needs Node 24, Chromium and Playwright from Node or the pinned test environment. `make pilot-lab` adds fresh [private controller lab](controllers.md) measurements. See the [readback guide](pilot.md).

Use `make endpoint-test` to check [endpoint correlation](endpoint.md) in the native graph, the private capture fixture and the WASI viewer with Node.js, Playwright and Chromium. Rebuild `make wasm viewer` when changing the shared correlator.

Use `make approval-test` for the separate native lab adapter and `make approval-demo` to approve one isolated change at a time. Run `make approval-check` to verify the full [approval and rollback lab](approvals.md), including offline packet links. The software switch uses the same dependencies as the service lab.

Run `make adapters` to inspect all [adapter bindings](integrations.md) and the pinned controller plans. Use `make adapter-test` as an ordinary Linux user with Node 24 for the offline checks. `make adapter-conformance` adds the real scanner, signature, pilot, browser, controller and approval tests. Use the private lab separately for end-to-end comparisons.

Use `make managed-deps`, `make provider-test` and `make managed-compare` for the [managed Linux endpoint exercise](managed-endpoint.md). Build either standalone exporter with `make clamav-provider` or `make yara-provider`. The Debian 13 YARA runtime also needs libmagic1t64 and libjansson4. The lab loads the selected scanner only inside its guest.

## Switch to the native commands

Censorate 0.13 retires the Python and dumpcap launcher and the duplicate viewer builder. Run the native tools as a normal user. Keep capture privileges confined to the separate capture helper. From the source root use these commands after `make native`. For a native ZIP substitute `bin/` for `build/`.

| Previous workflow | Current command |
| --- | --- |
| `python3 censorate.py` | `build/censorate ui` and select an authorized interface |
| `python3 censorate_mcp.py …` | `build/censorate mcp …` with the existing arguments |
| `python3 viewer/build.py` | `make viewer` for the sample, then **Open** for a local capture |
| `python3 local/package.py` | `make dist-native`, `make dist-windows` or `make dist-macos` |
| `python3 package.py` | `make dist-demo` after recording both demos |

The Windows preview includes `Start.cmd` for the native executable. The [platform instructions](../native/README.md) cover capture libraries and permissions. The old compatibility launcher remains available from the 0.12.2 source revision for migration.

## Optional development setup with mise

Make remains the build entry point. The optional [mise configuration](../mise.toml) pins Node for code questions and integration tests, and uv for the development sandbox. On Debian 13 x86-64 install the native packages above, the [lab runtime libraries](controllers.md#reproduce-in-a-cloud-checkout) and Chromium. Review the tasks before trusting a checkout.

```sh
mise trust
mise install
mise run dev
mise run build
mise run check
mise run test
mise run segmentation
mise run approvals
```

- `mise run sources` prepares FTLC and lwIP if absent. It checks the revisions in `plugin/ftlc.rev` and `lab/lwip.rev`. It never switches an existing checkout. Override `FTLC_DIR` and `LWIP_DIR` to use other locations. Use clean trees.
- `mise run dev` includes the source check. It creates a dedicated Python 3.12.14 environment in `build/checks` and syncs the [hash-locked test packages](../lab/checks.lock) using uv. It verifies and unpacks the [Debian lab packages](../lab/controller-debs.sha256), including PyRAD, under `build/cloud-deps`. It does not install system services. The first setup needs network access or populated caches. After changing `lab/checks.in`, regenerate the lock with the command in its header and review the diff.
- `mise run build` runs `make native viewer`. `mise run check` runs `make smoke`, which compares the FTLC and portable decoders against the 48-frame public fixture. `make services-test` runs the C++23 service and evidence tests. None of those Make targets needs Python. For a minimal native installation skip mise and follow the FTLC instructions below.
- `mise run test` adds independent checks including Scapy. `mise run segmentation` includes the fresh TCP service lab and browser tests. The test-only harness still uses Python for PyRAD, the switch relay, older UDP fixtures, browser automation and independent test oracles. For other development tasks prepend `$PWD/build/checks/bin` to `PATH`. Set `HASHSTACK` to the installed CLI for `mise run catalog`.

## Build the FTLC plugin

```sh
git clone https://github.com/rysana-os/ftlc.git ../ftlc
git -C ../ftlc checkout "$(cat plugin/ftlc.rev)"
make native
build/ftlc-censorate --plugins
build/analyze sample/traffic.pcap > build/events.jsonl
cmp sample/events.jsonl build/events.jsonl
build/censorate ui
```

If FTLC is already checked out elsewhere, set `export FTLC_DIR=/absolute/ftlc` before running Make. Use a clean checkout of the pinned revision. The build verifies its Git commit and leaves its source tree unchanged. Set `BOOTSTRAP` to the absolute path to an existing compatible FTLC compiler to speed up the first stage.

[The native provider](../plugin/censorate.cpp) is compiled into `build/ftlc-censorate` through [the plugin list](../plugin/ftlc_plugins.inc). Its registry lists `censorate provider .censorate`, `csv loader .csv` and `layout check · emitter`. FTLC's plugin API is experimental. Review the [pinned upstream API](https://github.com/rysana-os/ftlc/blob/299d60406e75694077feeba827a2e2b1acdf859a/docs/plugins.md) before changing the revision.

## FTLC 0.5.9

Use the exact pin in `plugin/ftlc.rev`. The [upgrade decision](decisions/ADR-0038-ftlc-059.md) covers the wasm32 pointer changes and snapshot compatibility across the [patch releases](https://github.com/rysana-os/ftlc/tree/0.5.9/docs/changes) since 0.5.3. The [layout checks and static PIE](decisions/ADR-0012-ftlc-050.md) remain enabled. After any pin change, run `make native wasm viewer` to regenerate all decoder assets including the checked-in WASM. The target-specific compiler must list `layout` alongside the provider and CSV loader.

- `file build/analyze` should report static PIE on Linux. `make test` also checks ELF type and the absence of a dynamic loader.
- Open `build/analyze.out/layout.svg` or `viewer/analyze.wasm.out/layout.svg`. Each shows the decoded fields and any padding. The build rejects padded generated reader structs, a cursor over 16 bytes or a flow over 192 bytes of fixed storage. These sizes exclude dynamically allocated content. The portable GCC reference uses the same byte readers without FTLC attributes.
- `make decoder-arm64` cross-compiles `build/a64-linux/analyze` on the Linux build host. `make check-arm64` uses `qemu-aarch64` from Debian's `qemu-user` package to compare the lab and split-message captures on emulated Cortex-A53 and Cortex-A72 CPUs. Set `QEMU_AARCH64` for a nonstandard path. This experimental target provides an offline decoder. A live host and physical ARM board tests are pending.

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

## Check flow and diagnosis agreement

Run `make wasm viewer` after changing status classifications. Run `make test`, `make native-test`, `make native-live` and `python3 viewer/test.py`. The tests exercise paired and unpaired responses, pipelined requests, incomplete data, encrypted controls, pagination and the earlier snapshot format. Compare all 48 demo selections through the two timelines, including citations and relative times. The device suite checks the same exported virtual traffic as both PCAP and redacted evidence. The [flow rules](flow-rules.json) ship with every runtime package.

## Verify investigation snapshots

`make test` checks the [snapshot contract](snapshots.md), native reader, sparse citations, missing references and input limits. Installing the optional Python `jsonschema` package adds an independent schema check. `make viewer` and `python3 viewer/test.py` exercise the browser, both export modes and MCP interoperability. The browser checks also generate the four [operator trial](operator-test.md) files under `build/operator-cases/`. `make native-live` verifies a filtered pin after more than one full window of rotation. `make native-device` compares a redacted four-frame evidence chain across the viewer and MCP using real traffic on the isolated virtual link.

## Verify delayed review

`make test` covers disabled and enabled native history, complete and missing exchanges, split and pipelined requests, expiry and citation scope. `make viewer && python3 viewer/test.py` compares the three demo cases against MCP, exercises both history limits and checks browser consent and export. `make native-live` keeps the view held while verified failures arrive and the original selection rotates out.

With the [isolated device lab](#validate-a-live-virtual-interface) available, run `make native-retention` for five seconds or `make native-retention SECONDS_PER_TRIAL=180` to model an operator arriving three minutes late. The packaged viewer and an independent MCP process capture on the same private virtual link. One request spans three segments and gets a 404. The peer then sends 4,000 numbered UDP datagrams per second. The test requires both readers to recover matching operations after rotation, excludes the expired raw packet from the graph, rejects a foreign citation and compares the exported case with native snapshot replay.

The test writes a measurement, a redacted example, timelines and screenshots under `build/retention/`. Screenshots include isolated lab addresses. Keep them out of Git. Check for loss and sequence gaps in the report. The elapsed review interval is measured by the harness and is separate from the untimed evidence. The test checks delayed recovery on virtual Ethernet. It cannot certify a physical port or sustained performance during an error storm.

## Reproduce a receipt incident

Use `make native-incidents` with the same [isolated device lab](#validate-a-live-virtual-interface). The sensor starts the packaged viewer and MCP on its private virtual Ethernet device. Its peer serves three 503 responses, a separate successful health check and a successful matching retry. The client validates the order in the response body. The harness checks the saved report, session isolation, native replay and retry evidence. It writes the lab PCAP, redacted cases, client checks, tool results and Chromium screenshots under `build/incidents/`. Keep them out of Git. Use `python3 tests/incidents.py` to skip video frames.

## Native streaming and agent access

`build/analyze` reads classic PCAP in either byte order with microsecond or nanosecond timestamps. It supports Ethernet, raw IP, loopback, Linux SLL and SLL2. It accepts a path or standard input and emits one flushed JSON line per frame. Keep PCAP and JSON files local. Use the [MCP setup](mcp.md) to query the graph.

```sh
build/analyze - < sample/traffic.pcap
```

For live input, follow the [restricted helper installation](../native/README.md#enable-live-capture-only-where-authorized) using the packaged binaries. List devices with `/opt/censorate/bin/censorate interfaces`. A local operator can pipe filtered PCAP directly into FTLC. This example uses loopback. Stop with **Ctrl+C**.

```sh
/opt/censorate/bin/censorate capture --live lo --scope icmp | build/analyze -
```

The launcher resolves binaries and assets relative to its installation. Run `build/censorate viewer > Censorate.html` to produce an offline HTML file without Python.

## Rebuild the browser decoder

```sh
make wasm viewer
python3 viewer/test.py
```

The native compiler builds a WASI cross-compiler carrying the same two plugins. `make wasm` writes `viewer/analyze.wasm` and `viewer/nac.wasm`. For the simulation worker set `NAC_INCLUDE` to a directory containing the nlohmann headers if these are outside `/usr/include`. `make viewer` uses the C++ host to embed both modules with the lab fixtures into `Censorate.html`. The tests use Python Playwright and a compatible Chromium installation. For UI-only changes, `make viewer` is sufficient.

## Test network access simulation

Run `make nac-test` after the native and WebAssembly builds. This checks sender limits, time, conflicts, scope, policy decisions, Linux private-file persistence, a second writer, read-only MCP handoff, input validation and the offline printer lab in Chromium. Run `make native-live` to check discovery against fresh traffic on the fixture stream, including a held packet display. The deterministic frames and matching training registry in `sample/printer.*` are checked against `tests/test_nac.py`.

## Test admission and virtual service access

`make nac-test` runs the [admission lab](admission.md) through Chromium and checks the downloaded audits in the native process. `make test` also checks the sample, invalid reports and the isolated MCP contract. Run `make admission-wire LWIP_DIR=/absolute/path/to/lwip` after obtaining the lwIP revision below. The target compiles a C++ driver for the shared exercise, rebuilds the disposable host library and drives four in-process virtual Ethernet endpoints. It needs no network privileges. Its UDP responders stand in for the print and finance services. Compare `build/admission-wire/services.json` with `build/admission-wire/services.pcap`. Each explicit deny identifies the ingress frame. A successful request also cites the reply. These checks are independent of the role label in the packet viewer.

## Test controller profiles

`make native` builds the offline CLI and read-only MCP reviewer. Regenerate `viewer/nac.wasm` with `make wasm` after changes to `controller/profile.hpp`. `make controller-test` checks the native and browser results, file import and export, and the legacy development planner. `make controller-lab` adds FreeRADIUS, a test NAS and private userspace Open vSwitch to the lwIP checks. Follow the [cloud lab guide](controllers.md) for dependencies, profile formats and packet replay. Only the local checker and examples ship in native packages.

## Test quarantine recovery

`make recovery-test` exercises the Linux C++23 worker, storage rules, malformed inputs, native review and restricted MCP interface. Regenerate the NAC worker with `make wasm` after changing `controller/recovery.hpp`. Run `make recovery-lab LWIP_DIR=../lwip` with the [controller prerequisites](controllers.md). The supervisor prints the unique evidence directory. Run `python3 tests/recovery_browser.py DIRECTORY` against that run for replay, mobile layout, malformed input and WASI comparisons. [Recovery guide](recovery.md) describes the outcomes and service fixtures. Native packages include two recorded journals and the read-only reviewer. The write-capable test harness stays in the source checkout.

## Test application access

See the [segmentation guide](segmentation.md) for the six-case lab. `make segmentation-lab` generates a private recording. `make segmentation-test` also checks the offline replay, CLI and MCP results, altered evidence and argument restrictions. The integration tests use the same Node runtime as the local code assistant. The C++23 fixture owns four virtual stacks, TCP clients, transition monitoring, packet recording, application verification and offline replay generation. `make services-test` covers the native application fixtures and their evidence rules without any network access.

## Portable comparison

```sh
make portable
build/portable sample/traffic.pcap | cmp - sample/events.jsonl
```

This GCC build runs the same layout generator as a standalone tool and generates the intent table from the CSV with POSIX awk. The comparison reader checks the four columns and accepts one CSV record per line. It is a useful comparison for compiler differences. The [Scapy checks](../lab/test.py) independently verify selected fields if Scapy is installed.

## Test fresh traffic without a device

Run `make test` for the compiler, offline graph and decoder tests. Run `make native-test` for the libpcap filter, MCP stream and local HTTP tests. The latter uses interface enumeration and localhost sockets. The helper in the test directory only reads a fixture. Never grant it capabilities. For fresh lwIP traffic and a browser check, install OpenSSL, Chromium and Python Playwright. The reference run used OpenSSL 3.5.

```sh
git clone --depth 1 --branch STABLE-2_2_1_RELEASE https://github.com/lwip-tcpip/lwip.git ../lwip
sh lab/build.sh ../lwip
python3 lab/traffic.py | build/analyze -
make native-live
```

The [integration test](../tests/native.py) streams fresh PCAP through libpcap over a named pipe, checks the agent graph while input is open, then verifies the TUI and re-exported bytes. See [verification](verification.md) and the [live lab](../live/README.md). To regenerate the reference PCAP, use `make demo` in a working copy. This replaces the files in `sample/`. The benchmark script updates `sample/benchmark.json`. Exact packet timing and TLS segmentation vary.

## Profile the native pipeline

Run `make native-benchmark` on Linux to repeat the 48-frame test trace 1,000 times per run through the isolated libpcap reader, native FTLC decoder and JSON counter. The harness checks delivered frames and captured bytes over five runs. It uses the name `lo` for input validation and opens only the lab file. Like `native-test` it needs local interface enumeration. No device privileges are required. Use [the profile command](../native/README.md#measure-a-session) to measure actual traffic separately.

## Validate a live virtual interface

Use Linux x86-64 with the packaging prerequisites, a working Docker engine on `/var/run/docker.sock`, `/usr/sbin/setcap`, the system CA bundle, `/usr/bin/curl` with HTTP/3, Chromium and Python Playwright. The reference host was Debian 13. Docker must support an internal bridge and file capabilities inside its containers. The test only uses the local Unix socket. Inspect the [suite](../tests/device.py) and [test peer](../tests/net_peer.cpp) before running on a machine with Docker access.

```sh
make native-device
# After building the package and test peer, select a shorter workload
python3 tests/device.py --quick
python3 tests/device.py --burst
```

The suite builds a local scratch image from the package and selected system libraries and utilities. It publishes no ports and uses no host mounts. Both containers run as UID 10001 with read-only filesystems. Only the capture container has NET_RAW in its capability bounding set. Only the packaged helper gets the file capability and drops it after opening the adapter. The receiver has no capabilities. Never grant capabilities to `build/net-peer` or `build/capture-fixture`.

The browser uses a test-only Playwright route to reach the app's private loopback HTTP endpoints inside the container. The production host and decoder are unchanged. Curl sends QUIC Initial packets to the isolated UDP sink and is expected to time out. The test compares the stopped PCAP with the WASM and native event streams and loads an offline replay in Chromium. A separate MCP session follows a real 404 response back to three request segments.

The default measurement sends 120,000 UDP datagrams over 30 seconds, then runs three 8,000-packet burst trials. `--quick` shortens the steady workload to two seconds and omits bursts. `--burst` runs just the three burst trials after the functional checks. Each run compares sender, receiver, helper and decoder counts. Failure can indicate host scheduling or receiver limitations. Inspect each count before assigning a cause.

Find `report.json`, `cloud.pcap`, `replay.html`, `split.png` and `quic.png` under `build/device/`. The report contains aggregates and frame numbers. The replay and PCAP include raw lab frames and ephemeral addresses. Keep them out of Git. The test removes the two containers, image tag and bridge on exit. For a physical port follow [the separate field check](../native/README.md#measure-a-session).

## Linux beta validation

Use the [operator guide](linux.md) for permissions, normal use and removal. These tests use a Linux x86-64 build and Debian 13 `dpkg` tools. The live tests also require the isolated Docker prerequisites above.

```sh
make dist-native dist-deb
make native-install-test
make native-deb-device
make native-soak
make native-soak SECONDS_PER_TRIAL=3600
make native-latency
```

* `native-install-test` unpacks the actual Debian package into a disposable, non-root `dpkg --root` directory. It checks every payload file against the ZIP, the launcher symlink, unprivileged diagnostics and saved capture analysis. It purges only the private package database. It does not test dependency resolution or run system package scripts.
* `native-deb-device` additionally stages that fresh `/usr` tree in the private lab before purge. The Docker build applies restricted group execution and only the helper capability. The tests verify member and nonmember diagnostics, stop a live session, compare the PCAP, reopen a redacted case and confirm the same citations over MCP. The result is `build/installed-device.json`.
* `native-soak` defaults to a five-second smoke test. It runs two simultaneous, independent private networks with an inbound steady stream and a burst stream. Each sensor starts one `profile` process, helper and decoder. The source waits for actual capture-library telemetry. The profile duration includes ten extra seconds for readiness and draining. A missing readiness signal or a divergent final count fails the test. For separate runs use `python3 tests/soak.py --mode steady --seconds 3600` and repeat with `--mode bursts`. Each mode writes aggregate progress and final results under `build/soak`. Use `--out` to keep different runs.
* `native-latency` runs two **separate** 30-second, outbound UDP passes at 4,000 packets/s. The viewer observer samples the selected packet at the first animation callback after each change. Its age uses the capture timestamp and browser wall clock on the same machine. The test counts intervals between updates separately. MCP sends one sequential set of summary, diagnosis, timeline and packet search requests approximately every 250 ms once the rolling window fills. Only requests completed during the load enter the nearest-rank percentiles. Results go to `build/latency.json`.
* The regular browser test starts a Docker command for each HTTP request. For timing, the test-only `ui-poll` client keeps a single Docker exec stream for the viewer's authenticated `/next` calls to container loopback. Startup and stop use the regular route. No port is published. Browser interception, copying and the lab transport still affect timings. To reproduce a slower consumer, run `python3 tests/latency.py --seconds 30 --slow-relay`. Inspect `build/latency-slow.json` even if the no-loss assertion fails.

The inbound traffic source sends 4 datagrams each millisecond or 200 every 50 ms. Both schedules target 4,000 datagrams per second, with a 512-byte payload containing a sequence number. The socket sink and capture library observe separate receive paths. The differences reported by `tests/soak.py` are arithmetic comparisons on this controlled link. Never add them or use them to assign blame on an arbitrary interface. The progress stream uses independently sampled values. Only the final report includes drained counts, CPU time, peak RSS and whole-interface deltas. The scores do not measure physical link performance.

## Cross-compile the native previews

On the same Linux machine install `file` and the official Zig 0.15.2 toolchain. Put `zig` on PATH or export `ZIG` as its absolute path. Use the checked-in WebAssembly module or run `make wasm` after decoder changes.

```sh
make dist-windows
make dist-macos
```

These commands build the Windows x64 and macOS 13+ arm64 previews. `plugin/build.sh` builds a target compiler from the pinned FTLC tree for each analyzer. `native/cross.sh` uses Zig C++23 for the host and separate helper. If the `pcap/` and `nlohmann/` headers are outside `/usr/include`, set `CROSS_INCLUDE` to their common parent. Avoid globally injecting host system headers when cross-compiling. Set `ZIG_HOME` for nonstandard toolchain layouts so packaging can locate Zig's LICENSE and lib directory.

The helper loads Npcap from the Windows system directory or the macOS system libpcap by absolute path. Neither driver nor library is redistributed. The unsigned previews require tests on the target OS. Extract into a clean directory, compare the sample analysis with `sample/events.jsonl`, replay the sample in `ui`, verify the MCP request link for frame 20 and run the [loopback check](../native/README.md#check-loopback) with authorization.

## Catalog and packaging

Use [code questions and change review](agent.md) to inspect the changelog and plan edits. Run `mise run catalog-test` after syncing Hashstack. Follow [design review](design-review.md) to check a proposal and compare the resulting diff with its target branch. Packet analysis has no Hashstack dependency.

- `make dist-deb` creates `censorate_0.15.4_amd64.deb` using `dpkg-deb`. The Debian and ZIP payloads match. Neither grants privileges. Use `make native-rebuild` from a Git checkout to compare two clean builds of **HEAD** using the same pinned FTLC checkout, compiler, system libraries, packaging tools and checked-in viewer WASM. A cached cpp-httplib source archive is reused after checksum verification. The default packaging epoch is 1767225600 (UTC). Set `SOURCE_DATE_EPOCH` consistently for both builds if overriding it. This test does not establish reproducibility across toolchains.
- `make dist-native` creates **Censorate-Linux-x86_64.zip** with only runtime assets, sample data, documentation and three executables. It does not set file capabilities. The [runtime guide](../native/README.md) covers installation.
- `make dist-windows` creates **Censorate-Windows-x64-preview.zip**. `make dist-macos` creates **Censorate-macOS-arm64-preview.zip**. All three native packages contain the same demo and viewer.
- For a demonstration bundle, run `python3 viewer/export.py` and `python3 viewer/movie.py` with the generated HTML, Playwright, Chromium and FFmpeg with libx264. Follow [the live recording instructions](../live/README.md#verify-or-record) and run `make dist-demo` from a Git checkout with FFprobe, ZIP and unzip. The archive includes committed sources from `HEAD` and the named demo inputs. Review all recordings before sharing.
