# Check profile mappings against separate inventory before planning

An edited profile can claim the right vendor and revision while assigning the wrong role. A device can also be missing the original role needed for recovery. The [profile mapping decision](ADR-0018-controller-profiles.md) keeps device-specific translation in data. This decision adds a second input that an operator can verify independently.

[[component:Controller planner]] reads [two bounded JSON documents](../controller-v1.json). The inventory pins the reviewed profile ID, revision and exact file digest. The planner compares the model and software, four required capabilities, attribute and every role value. Both prior and requested roles must exist and differ. Only a compatible pair produces a lab plan. Inspection alone returns no plan. A missing role blocks even when that role is outside the requested pair, so the approval scope remains the reviewed set of mappings.

A file digest makes drift visible, including whitespace changes. It gives no assurance about who created the files or which role is actually active. The reviewer must obtain target facts and the approved digest through a trusted process. The cloud lab also checks a separately provisioned virtual switch fixture. The lab journal and replay bind to both file digests.

The same C++ implementation runs in the native host and browser worker. A report includes the supplied hardware labels and roles, which can disclose site details. Files are selected by the operator. No automatic upload or persistent registry entry is made. A dedicated stdio session exposes one read-only report for its lifetime. Future site adapters need fresh session verification, approval and durable recovery in a separate process.
