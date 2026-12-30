# Review a proposed change

Run the review before editing. Use the proposal to identify affected pillars and paths, then inspect the implementation. After editing, compare the actual diff with the proposal. The reviewer is a local Node 24 development tool. It never selects packet inputs or applies network changes.

## Before implementation

```sh
mise run review -- "Add a vendor profile" --path profiles/aruba-cx-6200.v1.json
mise run review -- "Let MCP change a device role"
node tools/review.mjs --json --effect mcp-write --path native/mcp.cpp
node tools/review.mjs "Add a remote evidence provider" --path providers/new/adapter.cpp
node tools/review.mjs --effect provider-missing-evidence
node tools/review.mjs "Add a third-party adapter" --path adapters/catalog.v1.json
node tools/review.mjs --effect self-verification
node tools/review.mjs --help
```

The vendor example needs a high-risk review. Check the independent inventory, prior role and lab readback before changing a mapping. An MCP write conflicts with [[rule:mcp-contract]]. Resolve it by returning evidence for an operator to review.

- Supply a quoted proposal, one or more `--path` arguments, or repeatable `--effect` names. Paths are repository-relative. Planning reads no proposed source files. Use exact paths when known. With only a description, the reviewer selects the highest-ranked code map and detects common conflicting phrases. Confirm the match.
- Use `--effect` for an explicit, machine-readable conflict. The [effect table](design-review.json) lists supported names, corrective actions and links. Phrasing and negation can cause misses or false alarms. For example, testing a forbidden operation differs from enabling it. Describe those cases precisely.
- Inspect **Preserve**, the decisions and milestones, and the related maps. Related maps are explicit incoming or outgoing neighbors, a single hop. Confirm callers in the source. **Verify** lists recommended checks. Record actual results separately.

For any [vendor integration](integrations.md), `trait:vendor-neutrality` brings seven rules into review. The [map](areas/integrations.md) covers new paths under `adapters/` and preserves an unmapped warning. Check for SDKs crossing into the core (`adapter-boundary`), unversioned inputs (`contract-downgrade`), assumed capabilities (`capability-escalation`), the same system verifying its own actions (`self-verification`) and skipped tests (`skip-conformance`). Run `make adapter-test` to validate actual declarations with the native checker. Proposal checks use phrasing and diff checks cover selected fields and includes.

For an [evidence provider](evidence-provider.md), the reviewer surfaces the [provider map](areas/providers.md) even for a planned path under `providers/`. It reports that path as unmapped until a maintainer links the file. `provider-control` flags direct access changes or imports that cross the producer boundary. `provider-missing-evidence` flags treating missing alerts as clean or guessing a socket from a packet. These checks cover common wording and direct includes. Inspect the adapter's upstream authentication and mapping separately.

## Before merge

```sh
node tools/review.mjs --changed
node tools/review.mjs --json --changed origin/main
node tools/review.mjs --graph --changed origin/main
make design-review
```

The first command compares HEAD to the working tree. A supplied base replaces HEAD. Both include staged, unstaged, deleted and non-ignored untracked paths. Review the combined result. A staged edit canceled in the working tree needs a separate index review. `make design-review` checks the catalog and reviews the working tree against HEAD through Hashstack. For a committed branch, pass the actual target branch to the CLI.

`--graph` uses the [Hashstack setup](agent.md#connect-hashstack-over-mcp) and requires a current index. It checks the active traits and rules, design philosophy, effect table and map links through the read-only server. A failed lookup stops the review. The default uses the same versioned catalog inputs locally without SQLite. Neither mode sends a proposal or diff to a model. Keep generated reports private. They can contain filenames.

Diff mode inspects selected regular files up to 1 MiB each. It checks for capture APIs outside the helper, Python or Wireshark dependencies in native sources and Make recipes, unsafe MCP annotations and input selectors, executable profile fields and missing readback or reversal. Test targets can still use Python. Sensitive filenames trigger a review without reading their contents. The report identifies files inspected for content, skipped files, deletions and unmapped paths. The remaining files receive path-based review. These checks do not parse arbitrary source semantics, authenticate site facts or replace the native profile validator. Always inspect changes to rules, tests and pins independently.

## Interpret the result

| Status | Meaning | Default exit |
| --- | --- | --- |
| `blocked` | A declared effect or possible conflict needs resolution. Inspect the rule, decision and proposed correction. | 1 |
| `review` | Implementation, an uncertain proposal or incomplete coverage needs human review. `--strict` returns 3. | 0 |
| `low-risk` | Only mapped Markdown changed, with no policy edit, deletion or detected conflict. | 0 |
| `empty` | The compared trees have no changed paths. | 0 |

Exit 2 indicates a command, policy, parsing or graph error. No report grants approval. High risk marks a possible conflict or a sensitive boundary such as capture privileges, identity or enforcement. Other proposals and unknown paths require at least medium review. Changes to the rules and review machinery themselves need independent scrutiny.

See [ADR 0024](decisions/ADR-0024-design-review.md) for the reasoning. Use `memory_neighbors` on `trait:design-review` to see activated rules. Follow `document:docs/design-review.json` to the affected maps and decisions.

[[trait:vendor-neutrality]] [[document:docs/areas/integrations.md]] [[adr:0033-vendor-neutrality]] [[trait:evidence-provider]] [[rule:evidence-provider]] [[document:docs/areas/providers.md]] [[trait:design-review]] [[rule:design-review]] [[philosophy:design]] [[adr:0024-design-review]] [[document:docs/design-review.json]] [[document:docs/areas/catalog.md]]
