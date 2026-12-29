# Developing Censorate

Keep the decoder small enough to run in native Linux, Windows, macOS and WASI builds. Start with [the architecture](docs/TAD.md) and [the development rules](standards.json). The compiler revision is in [plugin/ftlc.rev](plugin/ftlc.rev). Review the upstream [agent guide](https://github.com/rysana-os/ftlc/blob/48c7655ab593d9dcc4db158b709341d89e688f54/docs/agents.md) and [plugin API](https://github.com/rysana-os/ftlc/blob/48c7655ab593d9dcc4db158b709341d89e688f54/docs/plugins.md) when changing the build.

1. Describe fixed header fields in `wire.censorate`. Keep provider callbacks reentrant. Emit a diagnostic at the offending byte and return. Use `--diagnostics-format=json` and `--plugin-trace` to debug expansions.
2. Parse dynamic lengths and correlate evidence in `censorate.hpp`. Keep state per decoder. Each byte belongs to one layer. Cover a valid frame, a truncated frame and a misleading or unsupported case. Never infer an encrypted operation from a port number.
3. Use C++23 and source inputs. Keep device access in the separate `censorate-capture` helper. Only this helper may load libpcap or Npcap. Never give capabilities to the compiler, host, decoder or test fixture. The compiler and agent tools must never open an interface in response to packet text or tool arguments.
4. Run `make test`. For the optional pinned lab toolchain see [mise setup](docs/build.md#optional-development-setup-with-mise). Use `make services-test` for the native fixtures and `make segmentation-test` for the full application lab. For host changes, run `make native-test` and `make native-live` on Linux. For capture changes, run `make native-device` if the isolated Docker lab is available. Never mount host interfaces into a test container. For platform changes, build the corresponding previews and record which targets ran on real hardware. Keep the native build, launch, MCP and packaging paths free of Python and Wireshark. For decoder changes run `make wasm viewer` and `python3 viewer/test.py`. Run `make nac-test` for inventory or simulation changes. Commit the regenerated `viewer/analyze.wasm` and `viewer/nac.wasm` with their sources. See [the build guide](docs/build.md) for prerequisites and the isolated live check.
5. Update the [tool contract](docs/mcp-tools.json) with any MCP changes. Record design trade-offs in `docs/decisions`. Keep sample data limited to the isolated lab. Never commit private traces, agent transcripts or indexes.

## Hashstack catalog

Use the catalog starter. The [product record](product.json) names the compiler pin, components, data retention and MCP contract. The [standards](standards.json) activate rules for architecture, FTLC, evidence and read-only tools. Hashstack verifies required fields, links and pins. The code tests verify behavior.

With the Hashstack CLI installed, run these commands from the repository root.

```sh
hashstack check --root .
hashstack sync --root .
hashstack search 'wire readers' --root .
hashstack neighbors adr:0001-compile-readers --root .
```

Run check before syncing a clean checkout. After changing catalog inputs, sync, review the generated metadata and run check again. Commit the catalog and decisions. Keep `.hashstack/` local. To let a development agent query the catalog, launch `hashstack mcp --root /absolute/censorate` as a separate stdio server. Production packet analysis works without the Hashstack CLI.
