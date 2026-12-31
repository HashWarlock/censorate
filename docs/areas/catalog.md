# Development · Hashstack code memory, changelog and design philosophy

## Change

Start at [AGENTS.md](../../AGENTS.md) and the [agent guide](../agent.md). [standards.json](../../standards.json) defines principles and active rules. [product.json](../../product.json) declares components and documents. Align the [architecture](../SAD.md), [network diagram](../network.mmd) and [validation results](../verification.md) with the changes. Add milestone entries to the [changelog](../CHANGELOG.md) and update affected area links. [tools/ask.mjs](../../tools/ask.mjs) reads these Markdown files for local questions and changed paths. Keep the [project README](../../README.md) and [packaged README](../../native/README.md) focused on operator tasks. Put release numbers and history in the [changelog](../CHANGELOG.md) and future plans in the [roadmap](../roadmap.md).

For [design review](../design-review.md), map new effects in [design-review.json](../design-review.json) and [tools/review-checks.mjs](../../tools/review-checks.mjs). Check policy activation, risk and output in [tools/review.mjs](../../tools/review.mjs). [tools/hashstack.mjs](../../tools/hashstack.mjs) queries the read-only development graph.

## Preserve

Cite reviewed paths and decisions. Treat recommendations as a starting point for source review. Restrict development memory to the declared catalog. Never index packet captures, controller credentials, private exports, working diffs or conversations. Keep private file patterns in [.gitignore](../../.gitignore) with the associated data contracts. Keep runtime MCP independent of Hashstack.

## Verify

After editing inputs run `hashstack sync --root .` and review the metadata. Run `make catalog-test` with [tests/catalog.mjs](../../tests/catalog.mjs) to check links, questions and read-only MCP traversal. Exercise [tests/review.mjs](../../tests/review.mjs) for both permitted and blocked proposals. Keep the SQLite index local.

## Graph

[[philosophy:design]] [[trait:vendor-neutrality]] [[document:docs/areas/integrations.md]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/providers.md]] [[trait:evidence-provider]] [[rule:evidence-provider]] [[rule:design-review]] [[trait:design-review]] [[adr:0024-design-review]] [[document:docs/design-review.md]] [[document:docs/design-review.json]] [[rule:traceability]] [[rule:architecture]] [[adr:0023-code-memory]] [[document:docs/agent.md]] [[document:docs/CHANGELOG.md]]
