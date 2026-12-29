# Development · Hashstack code memory, changelog and design philosophy

## Change

Start at [AGENTS.md](../../AGENTS.md) and the [agent guide](../agent.md). [standards.json](../../standards.json) defines principles and active rules. [product.json](../../product.json) declares components and documents. Align the [architecture](../SAD.md) and [validation results](../verification.md) with the changes. Add milestone entries to the [changelog](../CHANGELOG.md) and update affected area links. [tools/ask.mjs](../../tools/ask.mjs) reads these Markdown files for local questions and changed paths. Keep [README.md](../../README.md) focused on the operator workflow.

## Preserve

Cite reviewed paths and decisions. Treat recommendations as a starting point for source review. Restrict development memory to the declared catalog. Never index packet captures, controller credentials, private exports, working diffs or conversations. Keep runtime MCP independent of Hashstack.

## Verify

After editing inputs run `hashstack sync --root .` and review the metadata. Run `make catalog-test` with [tests/catalog.mjs](../../tests/catalog.mjs) to check links, questions and read-only MCP traversal. Keep the SQLite index local.

## Graph

[[philosophy:design]] [[rule:traceability]] [[rule:architecture]] [[adr:0023-code-memory]] [[document:docs/agent.md]] [[document:docs/CHANGELOG.md]]
