# Endpoint detection · Evidence provider adapter blueprint for scanners and remote EDR

## Change

Start with [docs/evidence-provider.md](../evidence-provider.md). To implement a new evidence provider, classify the endpoint security source as a local scanner or independent feed. A local scanner uses [providers/collector.hpp](../../providers/collector.hpp), [providers/main.cpp](../../providers/main.cpp) and one scanner header, as in [ClamAV](../../providers/clamav/scanner.hpp) and [YARA](../../providers/yara/scanner.hpp). A remote EDR adapter such as a proposed Wazuh exporter authenticates its own source, then maps independently observed events to `provider::Observation`. Use `Publisher::publish` in [providers/evidence.hpp](../../providers/evidence.hpp) and the [tests/provider.cpp](../../tests/provider.cpp). Alert-only providers cannot fill the signed contract.

Follow the [v1 enrollment](../endpoint-trust-v1.json), [events](../endpoint-v1.json) and [report](../endpoint-report-v1.json) to [signature creation](../../native/signer.hpp), [verification](../../native/endpoint_source.hpp) and [packet correlation](../../native/telemetry.hpp). Extend [optional builds](../../Makefile) and [lab expectations](../../lab/managed/providers.v1.json) only for supported capabilities. Link new files here.

## Preserve

Keep source authentication and credentials inside the producer. Bind a real socket and verdict to the same process launch, scope, times, executable and policy. Withhold incomplete or conflicting evidence. Never infer a benign verdict from silence. The reviewer, TUI, MCP and approval policy stay vendor neutral. A provider cannot verify a login, grant access or dispatch quarantine.

## Verify

Run `make provider-contract-test` with [tests/provider.mjs](../../tests/provider.mjs) and the [MCP harness](../../lab/endpoint.mjs), then test the new source mapping itself. Run `make provider-test` with [scanner fixtures](../../tests/scanner.cpp) and [negative cases](../../tests/providers.mjs), then `make endpoint-test`. For control claims compare verified repair, failed repair and replay using the [managed lab](../managed-endpoint.md), [result comparison](../../lab/managed/compare.mjs) and [TUI replay](../../tests/managed.mjs). Run `make managed-compare` for the two reference engines. A remote integration needs equivalent evidence from its own isolated run.

## Graph

[[philosophy:design]] [[trait:evidence-provider]] [[rule:evidence-provider]] [[adr:0031-evidence-provider]] [[document:docs/evidence-provider.md]] [[component:Evidence publisher]] [[data:Endpoint telemetry]] [[document:docs/endpoint-report-v1.json]] [[document:docs/endpoint-trust-v1.json]] [[document:docs/endpoint-v1.json]] [[document:docs/managed-endpoint.md]] [[document:docs/areas/identity.md]] [[document:docs/areas/packet-graph.md]] [[document:docs/areas/recovery.md]] [[document:docs/areas/lab.md]] [[adr:0030-scanner-parity]] [[adr:0029-managed-endpoint]] [[adr:0028-endpoint-correlation]] [[rule:evidence]] [[rule:trusted-identity]] [[rule:mcp-contract]] [[rule:reversible-control]] [[rule:native-runtime]] [[rule:capture-isolation]]
