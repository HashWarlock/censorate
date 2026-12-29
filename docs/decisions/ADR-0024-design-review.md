# Review design effects before implementation and check the resulting diff

A list of files can locate the controller planner, but it cannot say whether a new profile embeds a command or a change would bypass rollback. A cautious design review must separate a stated conflict, a sensitive boundary and a missing piece of evidence.

Activate [[trait:design-review]] in the product. Use [[rule:design-review]] and [[philosophy:design]] to evaluate the proposed effect, find relevant code maps and cite the decisions and tests that govern them. The [effect table](../design-review.json) ties each named conflict to one active rule, decision and corrective action. Keep a separate path for changes to the rulebook itself. Review edits to the policy and its maps directly in Git.

Use local deterministic checks and an optional read-only Hashstack comparison. A proposal may name planned files before they exist. Only diff mode inspects selected current implementation files, MCP schemas and profiles. Never send a proposal, patch or customer data through MCP. A missing, stale or inconsistent graph must fail an explicitly requested graph check. Leave the runtime packet interface unchanged.

Treat keyword matches as possible intent and disclose unmapped paths. No match proves safety. Require a reviewer to inspect the current code, downstream consumers, test results and uncertainty. The [review guide](../design-review.md) describes the limits of the checks and exit codes. A report cannot approve a site action.

[[adr:0023-code-memory]] [[document:docs/design-review.json]] [[document:docs/design-review.md]] [[document:docs/areas/catalog.md]] [[rule:traceability]] [[rule:mcp-contract]]
