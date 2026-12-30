# Wazuh evidence adapter

**What can a Wazuh adapter publish?** A signed v1 endpoint report for one observed outbound TCP socket and one explicit executable verdict. This Linux lab profile pairs a real Wazuh 4.14.12 agent and manager with a separate signed observation of the running program. Ordinary file integrity alerts, vulnerability findings and rule severity alone cannot establish which process sent a packet.

## Run the isolated lab

Use the [managed endpoint prerequisites](managed-endpoint.md#reproduce-the-cloud-lab) on Debian 13 amd64 with the pinned FTLC and lwIP sources, Bash, dpkg-deb and GNU tar. Allow about 653 MB for the two Wazuh archives, several GB for the extracted dependencies and memory for two concurrent QEMU software guests. Use an unprivileged private checkout. No site network, controller, service account or host daemon is required.

```sh
sh lab/controller-deps.sh
make wazuh-deps
make wazuh-test
make managed-wazuh-lab
```

For the three-provider comparison use `make managed-wazuh-compare` in place of the last command. `make managed-compare` still runs just ClamAV and YARA. For offline TUI replay run `make viewer` and `node tests/managed.mjs build/approval-lab/compare-XXXXXX` with the actual directory printed by the comparison. The [managed lab guide](managed-endpoint.md#review-a-run) also covers manual TUI and MCP review. Choose the `wazuh/` subdirectory when using a comparison.

The [dependency task](../lab/managed/wazuh/deps.sh) checks SHA-256 before extracting the guest inputs from the two pinned 4.14.12-1 packages from the [Wazuh stable APT repository](https://packages.wazuh.com/4.x/apt/). It runs no maintainer scripts. The guests check version 4.14.12 and commit `885499b` in the package metadata. The lab uses only the required daemons and rules, with no indexer, dashboard, active response or automatic enrollment. A new version needs a reviewed pin and an alert schema check.

## How a report reaches Censorate

1. **Provision.** The [lab supervisor](../lab/managed/wazuh/bridge.mjs) provisions one endpoint and one manager in separate, disposable VMs. Each pair has a fresh Wazuh shared key, agent ID `001`, name `PR-01` and telemetry IP `198.51.100.2`. The [agent](../lab/managed/wazuh/agent.conf) connects over secure TCP 1514 to the [manager](../lab/managed/wazuh/manager.conf) at `198.51.100.1`. Their private Unix socket network has no host uplink. The monitored application uses a different interface at `192.0.2.41` on the isolated service switch.
2. **Observe.** The [Linux observer](../providers/observer.hpp) reads the socket inode in SYN_SENT, verifies its namespace, source address and interface, hashes the running executable and rechecks ownership. The [witness](../providers/wazuh/witness.hpp) signs these facts, including the launch instance, sequence and supervisor challenge. It writes only the [event projection](../providers/wazuh/protocol.hpp) to a root-owned file. The projection includes the digest of the complete signed witness. Packet data never supplies these facts.
3. **Detect.** Wazuh logcollector and agentd forward the event. Remoted authenticates the enrolled key with message ID checks. Analysisd decodes JSON and applies the [custom rules](../lab/managed/wazuh/rules.xml). A local [manager exporter](../providers/wazuh/manager.cpp) reads complete alerts from the protected JSON log and signs the alert, version and digest of the exact rendered XML. The exporter supplies this Ed25519 signature. Wazuh does not natively sign each JSON line.
4. **Bind.** The [adapter](../providers/wazuh/main.cpp) verifies the separate endpoint and manager signatures, then checks both decoded and original event text against the signed observation. The manager, agent ID, name, address, process launch, sender, enrollment, request, policy, hash and rule must agree. A supervisor-owned sequence and a fresh challenge for each proposal bind both observations. Reusing a report against another proposal fails.
5. **Review.** Only the existing [publisher](../providers/evidence.hpp) signs the final report with a third key. The reviewer sees the normal enrollment and report. It verifies this issuer and independently requires a unique packet match within 250 ms. Source verification cannot establish device identity. The separate supervisor, operator approval, signed readback, repair and service proof requirements still apply. The TUI and MCP remain read-only for control.

| Wazuh rule | Independent requirement | Published result |
| --- | --- | --- |
| 110201, level 12 | Hash of the harmless marked lab binary | `malicious` under this test policy, eligible for quarantine review |
| 110202, level 3 | Hash of the exact approved replacement | `benign` under this test policy, requires separate rollback checks |
| Any other, missing, late or conflicting evidence | No complete match | No report. No release based on that evidence. |

The [versioned expectations](../lab/managed/wazuh/profile.v1.json) describe output labels. They grant no authority. The program evaluates one harmless indicator and a specific replacement. It cannot certify an arbitrary endpoint as clean.

## Exporter contract and limits

`make wazuh-provider` builds the native adapter, guest witness agent and manager exporter separately from the reviewer. The supervisor invokes the adapter once per request.

```sh
build/censorate-wazuh KEY.pem trust.json binding.json socket.signed manager.signed SEQUENCE CHALLENGE
```

The supervisor supplies the current decimal sequence and 64-character lowercase hexadecimal challenge. Provision the publisher key and [enrollment](endpoint-trust-v1.json) independently of both events. The private `censorate.wazuh-binding.v1` file contains the exact enrollment, distinct manager and witness public keys, manager name, agent tuple, policy digest, marked and approved image digests. See the [synthetic test](../tests/wazuh.mjs) for a complete example. Use owner-only files for the private key, binding and signed inputs. Capture stdout only on success and publish atomically. On failure discard the result and expire the previous observation. No unsigned fallback is supported.

- Both inputs use the same Ed25519 framing as the v1 report. The raw records remain in the private lab for audit. Only allowlisted report fields reach the reviewer.
- The guest reads at most 16 MiB per executable. The manager exporter accepts lines up to 8 KiB in a single protected log of at most 256 KiB. It checks both Wazuh hard links to the file. Rotation, truncation or changed rules stop export. Each run is short and must fit within one UTC day.
- The adapter preserves the manager alert ID and UTC timestamp. It accepts at most 2 seconds of negative clock skew or 8 seconds of delay relative to inspection. Future and stale observations fail the publisher's 30-second window. The supervisor waits up to 8 seconds for the next alert, rejects repeated IDs and checks report age under 10 seconds. The one-shot adapter itself stores no replay state.
- The wrong-key control starts a fresh guest pair without a NAS. It requires Wazuh error 1404 and zero signed alerts. The three managed scenarios exercise actual session changes on the software switch. See [validation results](verification.md#wazuh-manager-and-agent).
- The lab trusts the provisioning host, guest kernels, protected logs and local processes. An independent manager checks the reported digest against policy. It cannot attest to the integrity of a compromised endpoint. Pilot work includes durable sequencing, authenticated provisioning, key rotation and revocation, multi-agent coverage, log rotation, feed health and clock monitoring. Hardware and enterprise policy validation remain open.

[Adapter blueprint](evidence-provider.md) · [ADR 0032](decisions/ADR-0032-wazuh.md) · [Provider code map](areas/providers.md) · [Lab code map](areas/lab.md)

[[trait:evidence-provider]] [[rule:evidence-provider]] [[adr:0032-wazuh]] [[adr:0031-evidence-provider]] [[component:Evidence publisher]] [[data:Endpoint telemetry]] [[document:docs/evidence-provider.md]] [[document:docs/managed-endpoint.md]] [[document:docs/areas/providers.md]] [[document:docs/areas/lab.md]] [[document:docs/endpoint-report-v1.json]] [[document:docs/endpoint-trust-v1.json]]
