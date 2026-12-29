# Connect change history to design constraints and code

A request to change a receipt check can affect the lab producer, the offline reviewer and the evidence served to an agent. A commit message describes an earlier edit. A list of filenames alone cannot explain why a late response must still leave a device quarantined.

Keep one [milestone entry](../CHANGELOG.md) per change in version or direction. Link it to the decisions at the time and to current [code maps](../agent.md). Each map names implementation and test paths, an observable constraint from [[philosophy:design]], and the checks that can disprove a proposed change. Use explicit Hashstack edges for components, data, decisions and rules. Keep ordinary Markdown links for paths that a reviewer can open in Git.

The development agent reads these records through Hashstack. A local helper can match a question or changed filenames to the same reviewed Markdown before an index is available. This is a curated map. A moved symbol or a new dependency can escape it. Report unmapped paths and verify every suggested change against the current source and tests. Keep historical constraints in context when a newer decision refines them.

Apply [[rule:traceability]] to catalog maintenance. Keep development tools outside the product build. Never give the code server captures or the [[component:Packet graph]] a repository reader. The runtime contract remains [[rule:mcp-contract]]. Exclude private inputs and generated indexes from Git.

[[document:docs/agent.md]] [[document:docs/CHANGELOG.md]] [[document:docs/areas/catalog.md]] [[document:docs/areas/segmentation.md]]
