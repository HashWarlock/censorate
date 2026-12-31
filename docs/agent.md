# Ask about Censorate code and design

Use this guide before editing. Identify the product pillar, read the constraint, then check the implementation and its callers. Answer with the **proposed change**, **paths and symbols**, **behavior to preserve**, **decision and milestone**, and **tests and remaining uncertainty**. Separate recommendations from checks actually run.

## Review a proposal

Run `node tools/review.mjs "Add a vendor profile"` before editing. Follow the [design review guide](design-review.md) to check the actual changed paths and verify rule links with Hashstack before merge. Query `trait:design-review` for activated rules and `adr:0024-design-review` for the rationale.

For third-party work query `trait:vendor-neutrality` with `memory_neighbors`, then follow [ADR 0033](decisions/ADR-0033-vendor-neutrality.md) and the [integration guide](integrations.md). Check how the source authenticates facts, what it can actually observe, who decides, and how a second observation verifies the result. Keep hardware qualification separate from lab results.

## Ask in a checkout

Use the pinned Node 24.22.3 from the project root. No package install, network, model, Hashstack index or capture is needed.

```sh
node tools/ask.mjs "What is our design philosophy?"
node tools/ask.mjs "How do I integrate a third-party vendor?"
node tools/ask.mjs "What changed in 0.15.4?"
node tools/ask.mjs "Where do we verify a repair independently before rollback?"
node tools/ask.mjs "What changed in 0.15.3?"
node tools/ask.mjs "Where do we reconcile inventory and device posture?"
node tools/ask.mjs "What changed in 0.15.2?"
node tools/ask.mjs "Where do we verify independent controller readback?"
node tools/ask.mjs "Where do we verify signed authentication and accounting?"
node tools/ask.mjs "How do I implement a new evidence provider?"
node tools/ask.mjs "What changed in 0.13?"
node tools/ask.mjs "Where do we handle certificate revocation and session movement?"
node tools/ask.mjs "Where do we validate a remediation receipt?"
node tools/ask.mjs "native/readback.hpp"
node tools/ask.mjs "When did HTTP retry matching change?"
node tools/ask.mjs native/segmentation.hpp
node tools/ask.mjs --changed
node tools/ask.mjs --json --changed HEAD~1
```

With [mise](build.md#optional-development-setup-with-mise), `mise run ask -- "Where do I add a vendor profile?"` runs the same helper. Use `--json` first for machine-readable matches, paths, references, linked history, applicable rules and unmapped files.

- Version questions select [changelog entries](CHANGELOG.md). Use `0.12` for the series, `0.12.2` for one milestone and `FTLC 0.5.9` for a compiler upgrade.
- Topic questions rank up to three Markdown entries by matching words. Use specific nouns or a repository-relative file path for exact matches. This is local retrieval. The coding agent interprets the evidence.
- `--changed` compares the working tree with HEAD or a supplied commit, including staged, unstaged, deleted and non-ignored untracked paths. Moves appear as removal and addition. It uses Git filenames only. Check paths before sharing output. A match identifies a review area, never a complete call graph.
- Exit 1 means no matching entry. A mixed diff can include unmatched paths even when the command succeeds. Inspect `unmapped`. An empty diff succeeds. Exit 2 means a command or catalog error.

## Connect Hashstack over MCP

Build the [Hashstack CLI](https://github.com/HashWarlock/hashstack#build-and-try-it) in its own checkout and put `bin/hashstack` on PATH. The native CLI uses the host SQLite library with FTS5. This setup also works with the Node compatibility CLI. Use an absolute executable path for `HASHSTACK` in Make if needed.

From the **Censorate** checkout, check the committed metadata first. On a clean clone, sync once to build the local index. Investigate unexpected drift before syncing. Rebuild after switching branches or updating catalog documents. A metadata check alone cannot establish that the local index exists.

```sh
hashstack check --root .
hashstack sync --root .
make catalog-test
hashstack search 'remediation receipt' --kind document --root .
hashstack neighbors document:docs/changes/0.13.0.md --root .
```

Use a separate stdio server for code. The [packet server](mcp.md) shares some tool names, so select **censorate-code** explicitly in the client. For Codex CLI on Linux or macOS, register the local server from the Censorate root with Hashstack on PATH.

```sh
codex mcp add censorate-code -- "$(command -v hashstack)" mcp --root "$PWD"
```

For clients that use JSON, replace both absolute paths in this example.

```json
{
  "mcpServers": {
    "censorate-code": {
      "command": "/absolute/hashstack/bin/hashstack",
      "args": ["mcp", "--root", "/absolute/censorate"]
    }
  }
}
```

Hashstack exposes three read-only tools. Read the JSON in `content[0].text`. Full-text search requires all query terms and supports prefixes. Prefer short keyword groups, then follow explicit links. Use exact IDs for versions. A search for `0.5` alone can also find the compiler.

| Ask the coding agent | Call on `censorate-code` | What to inspect |
| --- | --- | --- |
| What principles govern this design? | `memory_get({"id":"philosophy:design"})` | Check the pillar, evidence and privilege boundaries. |
| Which contract fits a new vendor? | `memory_neighbors({"id":"trait:vendor-neutrality"})` | Follow the [guide](integrations.md) to the [binding schema](adapter-v1.json) and [family tests](areas/integrations.md). |
| How do I implement a new evidence provider? | `memory_neighbors({"id":"trait:evidence-provider"})` | Follow `rule:evidence-provider` to the [blueprint](evidence-provider.md), [code map](areas/providers.md) and [ADR 0031](decisions/ADR-0031-evidence-provider.md). |
| What proves a reported repair before rollback? | `memory_neighbors({"id":"adr:0037-independent-remediation"})` | Check the [remediation contract](remediation-adapter.md) and [recovery map](areas/recovery.md). Inspect both signatures and the observed replacement. |
| Where do we reconcile inventory and device posture? | `memory_neighbors({"id":"adr:0036-inventory-posture"})` | Follow the [source contracts](inventory-adapter.md) and [inventory map](areas/inventory.md). Keep login verification separate. |
| Where do we verify independent controller readback? | `memory_neighbors({"id":"adr:0035-independent-readback"})` | Follow the [publisher](readback-adapter.md) through the [controller map](areas/controllers.md) and test acknowledged changes with `make readback-lab`. |
| Where do we verify signed authentication and accounting? | `memory_neighbors({"id":"adr:0034-authenticated-accounting"})` | Use the [driver guide](identity-adapter.md) and [identity map](areas/identity.md). Check both pins, continuity, fresh readback and reauthentication after a Stop. |
| What can a Wazuh adapter publish? | `memory_get({"id":"document:docs/wazuh.md"})` | Follow [ADR 0032](decisions/ADR-0032-wazuh.md) to the [two signatures and explicit verdicts](wazuh.md). An incomplete alert stays outside signed v1. |
| What changed in 0.13? | `memory_get({"id":"document:docs/changes/0.13.0.md"})` | Read the milestone, commits and decisions. |
| Why can a late receipt block restore? | `memory_neighbors({"id":"document:docs/changes/0.13.0.md"})` | Follow `adr:0021-application-evidence` and `adr:0022-segmentation-review`. |
| Which code evaluates the receipt? | `memory_search({"query":"remediation receipt","kind":"document","limit":10})` | Choose a source under `docs/areas/`. A release entry also links directly to its maps. |
| Which files and tests need review? | `memory_get({"id":"document:docs/areas/segmentation.md"})` | Read **Change**, **Preserve** and **Verify**. Inspect actual symbols with the coding agent's normal repository tools. |
| What else could change? | `memory_neighbors({"id":"document:docs/areas/segmentation.md"})` | Check incoming milestones, related areas, design rules, data and components. Fetch `rule:mcp-contract` before editing an agent response. |

**Example assessment** · A request to increase the lab receipt deadline starts at `deadlineUs` and `Exercise` in [controller/services.hpp](../controller/services.hpp). Inspect [`transfer` in the producer](../lab/ethernet.hpp), [offline verification](../native/segmentation.hpp) and [service tests](../tests/services.cpp). Keep a late response distinct from a missing reply or counted drop. A valid receipt still needs a fresh binding and separate approval. Check [ADR 0021](decisions/ADR-0021-application-evidence.md), [ADR 0022](decisions/ADR-0022-segmentation-review.md) and [0.13.0](changes/0.13.0.md). Run `make services-test` and `make segmentation-test`. A passing lab cannot qualify a physical switch.

## Find code by product pillar

| Pillar | Code maps |
| --- | --- |
| Packet analysis | [Decoder](areas/decoder.md) · [Capture](areas/capture.md) · [Measurements](areas/measurements.md) · [Viewer](areas/viewer.md) · [Packet MCP](areas/packet-graph.md) · [Timelines](areas/timelines.md) · [Snapshots](areas/snapshots.md) · [Failure history and retries](areas/incidents.md) |
| Endpoint detection | [Inventory and policy simulation](areas/inventory.md) · [Signed identity](areas/identity.md) · [Evidence providers](areas/providers.md) |
| Endpoint control | [Admission](areas/admission.md) · [Controller profiles](areas/controllers.md) · [Recovery](areas/recovery.md) · [Service segmentation](areas/segmentation.md) |
| Development | [Third-party integrations](areas/integrations.md) · [Build and packaging](areas/build.md) · [Virtual lab](areas/lab.md) · [Code memory](areas/catalog.md) |

## Keep the graph current

1. Update the affected map and [Unreleased](changes/unreleased.md). Use the existing section headings and ordinary relative Markdown links for files. Link the applicable philosophy, rules, decisions and components using Hashstack double brackets.
2. For a milestone, add `docs/changes/VERSION.md` with the exact Git revisions, relevant decisions and current maps. Link it from the [changelog](CHANGELOG.md) in Markdown and with a Hashstack reference. Keep the release tag status accurate. Update the unreleased notes.
3. Declare new maps and milestones in `product.json` under `documents.other`. Hashstack picks up ADR and DDR files in `docs/decisions` automatically. Review intentional `mise.toml` changes before `hashstack pin --root .`. Keep the FTLC source pin separate.
4. Run `hashstack sync --root .`, review `git diff -- product.json`, then run `make catalog-test`. The catalog checks metadata, links, question examples and real MCP calls. Run the product tests in [AGENTS.md](../AGENTS.md) for behavior. Commit reviewed documents and metadata. Leave `.hashstack/`, private captures and agent conversations local.

The [design decision](decisions/ADR-0023-code-memory.md) explains the limits of this catalog. The agent server does not crawl source files or accept live packet inputs.

[[philosophy:design]] [[adr:0037-independent-remediation]] [[document:docs/remediation-adapter.md]] [[adr:0036-inventory-posture]] [[document:docs/inventory-adapter.md]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[document:docs/areas/providers.md]] [[document:docs/evidence-provider.md]] [[trait:evidence-provider]] [[rule:evidence-provider]] [[rule:traceability]] [[trait:design-review]] [[rule:design-review]] [[document:docs/design-review.md]] [[document:docs/CHANGELOG.md]] [[adr:0023-code-memory]] [[document:docs/areas/catalog.md]]
