# Censorate changelog

This history tracks [project milestones](roadmap.md) on the current branch. The [published releases](https://github.com/HashWarlock/censorate/releases) are **v0.5.0** and **v0.15.4**. Other milestones describe source revisions. Each entry links to its commits, design decisions and current code maps. See [validation results](verification.md) for test conditions and limits.

| Milestone | Change |
| --- | --- |
| [Unreleased](changes/unreleased.md) | Changes since the last release. |
| [0.15.4](changes/0.15.4.md) | Independent verification of reported repairs before supervised rollback and an upgrade to FTLC 0.5.9. |
| [0.15.3](changes/0.15.3.md) | Signed inventory and device posture, conflicts and packet references in the TUI and MCP. |
| [0.15.2](changes/0.15.2.md) | Independent switch readback and detection of acknowledged but unapplied quarantine and rollback in four cloud cases. |
| [0.15.1](changes/0.15.1.md) | Signed authentication and accounting, session continuity, guest EAP-TLS, supervised quarantine and rollback in seven cloud cases. |
| [0.15.0](changes/0.15.0.md) | Vendor adapter catalog, contract checks and Hashstack rules across four families. Signed endpoint correlation and Wazuh comparison with ClamAV and YARA. |
| [0.14.3](changes/0.14.3.md) | Signed approvals, supervised quarantine and verified rollback on a private software switch |
| [0.14.2](changes/0.14.2.md) | Reference exporters and continuous session monitoring in the TUI and MCP |
| [0.14.1](changes/0.14.1.md) | Read-only controller pilot and signed switch reconciliation |
| [0.13.0](changes/0.13.0.md) | Service segmentation and packet evidence |
| [0.12.2](changes/0.12.2.md) | Quarantine recovery after restart |
| [0.12.1](changes/0.12.1.md) | Offline controller compatibility |
| [0.12.0 beta 1](changes/0.12.0.md) | Admission, rollback and vendor profiles |
| [0.11.0 beta 1](changes/0.11.0.md) | Trusted identity and FTLC 0.5.3 |
| [0.10.0 beta 1](changes/0.10.0.md) | Passive discovery and policy simulation |
| [0.9.1](changes/0.9.1.md) | Stricter HTTP retry matching |
| [0.9.0 beta 1](changes/0.9.0.md) | Cross-flow incidents and FTLC 0.5.0 |
| [0.8.0 beta 1](changes/0.8.0.md) | Failure history after packet rotation |
| [0.7.0 beta 1](changes/0.7.0.md) | Debian installation and throughput checks |
| [0.6](changes/0.6.md) | Flow timelines and failure diagnosis |
| [0.5.0](changes/0.5.0.md) | Pinned investigation snapshots |
| [0.4](changes/0.4.md) | QUIC headers and virtual Ethernet validation |
| [0.3](changes/0.3.md) | Native previews and TCP reassembly |
| [Origins](changes/origins.md) | From Packet Lens to native Censorate |

## Ask about a change

Try `node tools/ask.mjs "What changed in 0.13?"` from the project root. To compare two versions, look up each milestone and follow the linked decisions. [Coding agent setup](agent.md) covers exact IDs, search and impact review.

<details>
<summary>Hashstack links</summary>

[[document:docs/changes/unreleased.md]] [[document:docs/changes/0.15.4.md]] [[document:docs/changes/0.15.3.md]] [[document:docs/changes/0.15.2.md]] [[document:docs/changes/0.15.1.md]] [[document:docs/changes/0.15.0.md]] [[document:docs/changes/0.14.3.md]] [[document:docs/changes/0.14.2.md]] [[document:docs/changes/0.14.1.md]] [[document:docs/changes/0.13.0.md]] [[document:docs/changes/0.12.2.md]] [[document:docs/changes/0.12.1.md]] [[document:docs/changes/0.12.0.md]] [[document:docs/changes/0.11.0.md]] [[document:docs/changes/0.10.0.md]] [[document:docs/changes/0.9.1.md]] [[document:docs/changes/0.9.0.md]] [[document:docs/changes/0.8.0.md]] [[document:docs/changes/0.7.0.md]] [[document:docs/changes/0.6.md]] [[document:docs/changes/0.5.0.md]] [[document:docs/changes/0.4.md]] [[document:docs/changes/0.3.md]] [[document:docs/changes/origins.md]]
[[document:docs/agent.md]] [[rule:traceability]]

</details>
