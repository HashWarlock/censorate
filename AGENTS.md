# Developing Censorate

Keep the decoder small enough to run in native Linux, Windows, macOS and WASI builds. Start with [the architecture](docs/TAD.md) and [the development rules](standards.json). The compiler revision is in [plugin/ftlc.rev](plugin/ftlc.rev). Review the upstream [agent guide](https://github.com/rysana-os/ftlc/blob/48c7655ab593d9dcc4db158b709341d89e688f54/docs/agents.md) and [plugin API](https://github.com/rysana-os/ftlc/blob/48c7655ab593d9dcc4db158b709341d89e688f54/docs/plugins.md) when changing the build.

## Before changing code

Read the [coding agent guide](docs/agent.md) and [changelog](docs/CHANGELOG.md). Use the **censorate-code** Hashstack server for design questions. The separate Censorate MCP server only handles operator-selected evidence.

For any third-party integration, consult `trait:vendor-neutrality` and the [integration map](docs/areas/integrations.md). Decide whether the change needs a data mapping, an isolated driver or a newly versioned contract. Run `make adapter-test` and the relevant family checks before claiming compatibility.

1. Before implementation run `node tools/review.mjs "proposal" --path relative/file`. Use additional paths or explicit effects as needed. Resolve conflicts, confirm the scope and review the linked decisions and tests. See [design review](docs/design-review.md).
2. Identify packet analysis, endpoint detection or endpoint control as the affected pillar. Fetch `philosophy:design` with `memory_get`. Search concise terms with `memory_search`, then use `memory_neighbors` on the relevant milestone or code map. Follow the linked decisions and standards.
3. For local lookup use `node tools/ask.mjs "What changed in 0.13?"` or supply a repository path. Run `node tools/ask.mjs --changed` during review. Inspect unmapped files and confirm suggested symbols and callers in source.
4. Explain which paths need edits, which constraints must hold, what prior decision applies and which tests demonstrate the result. Cite paths and decision IDs. Keep unverified assumptions visible.
5. Before merge run `node tools/review.mjs --graph --changed origin/main` against the actual target. Report any uncovered or skipped paths and inspect them directly. Review rule and policy edits independently. A successful exit never grants approval.

## Implementation and checks

1. Describe fixed header fields in `wire.censorate`. Keep provider callbacks reentrant. Emit a diagnostic at the offending byte and return. Use `--diagnostics-format=json` and `--plugin-trace` to debug expansions.
2. Parse dynamic lengths and correlate evidence in `censorate.hpp`. Keep state per decoder. Each byte belongs to one layer. Cover a valid frame, a truncated frame and a misleading or unsupported case. Never infer an encrypted operation from a port number.
3. Use C++23 and source inputs. Keep device access in the separate `censorate-capture` helper. Only this helper may load libpcap or Npcap. Never give capabilities to the compiler, host, decoder or test fixture. The compiler and agent tools must never open an interface in response to packet text or tool arguments.
4. Run `make test`. For the optional pinned lab toolchain see [mise setup](docs/build.md#optional-development-setup-with-mise). Use `make services-test` for the native fixtures and `make segmentation-test` for the full application lab. For host changes, run `make native-test` and `make native-live` on Linux. For capture changes, run `make native-device` if the isolated Docker lab is available. Never mount host interfaces into a test container. For platform changes, build the corresponding previews and record which targets ran on real hardware. Keep the native build, launch, MCP and packaging paths free of Python and Wireshark. For decoder changes run `make wasm viewer` and `python3 viewer/test.py`. Run `make nac-test` for inventory or simulation changes. Commit the regenerated `viewer/analyze.wasm` and `viewer/nac.wasm` with their sources. See [the build guide](docs/build.md) for prerequisites and the isolated live check.
5. Update the [tool contract](docs/mcp-tools.json) with any MCP changes. Record design trade-offs in `docs/decisions`. Keep sample data limited to the isolated lab. Never commit private traces, agent transcripts or indexes.

## Hashstack catalog

Run `hashstack check --root .` on a clean checkout, then `hashstack sync --root .` for a local index. Update the affected code maps and [unreleased notes](docs/changes/unreleased.md) alongside design changes. Record trade-offs in `docs/decisions` and list new maps and milestones in [product.json](product.json). Follow [catalog maintenance](docs/agent.md#keep-the-graph-current), sync, review the generated metadata and run `make catalog-test`. Keep `.hashstack/` local. The native product needs no Hashstack installation.
