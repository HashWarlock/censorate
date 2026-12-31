# Censorate network access roadmap

## Where 0.14.3 stands

| Pillar | Implemented | Evidence still needed |
| --- | --- | --- |
| Packet analysis | FTLC 0.5.3 ties admission exercises and device investigations to original frames. MCP and the TUI connect application outcomes and switch decisions to captured frames. | Validate sensor coverage and loss reporting at the pilot site. |
| Device and endpoint detection | Site inventory, passive observations, signed RADIUS and independently signed switch readback tied to a fresh sender and an enrolled certificate. Reference exporters and watch mode track changes between reviews. | Match a real exporter to the device registration, session lifetime, physical port and independent readback. |
| Device and endpoint control | A read-only pilot report checks the controller profile, session binding and effective role. The lab adapter requires a signed decision for each change and independently checks quarantine and rollback after restarts. | Prove the complete sequence against one supported controller on an isolated site port. |

## Endpoint correlation in development

[Packet and endpoint comparison](endpoint.md) now links a registered sender, a TCP SYN, one recorded socket and one security verdict in the TUI and MCP. The cloud fixture adds a competing claim to the original approval scenarios. The [managed Linux lab](managed-endpoint.md) compares ClamAV, YARA and a [Wazuh manager](wazuh.md) through one signed contract, including supervised isolation, failed repair, replay and verified rollback. Wazuh also needs a signed socket witness. Measure missed connections and clock skew and exercise key revocation and reauthentication before a physical trial.

## Integration strategy

Apply [one vendor integration rule](integrations.md) across all three pillars. Keep packet capture and interpretation in Censorate, normalize external observations before making identity decisions, and require independent verification for control. Qualify each new integration at the level it actually demonstrates. Work on the adapter series can proceed while the hardware trial awaits an isolated port.

## Delivery plan

| Milestone | Outcome | Evidence required to advance |
| --- | --- | --- |
| **0.14.1 · Implemented in cloud** | [Read-only controller reconciliation](pilot.md) in the TUI and MCP | Compare signed fixtures with virtual switch records. Withhold proposals for unresolved sessions. |
| **0.14.2 · Implemented in cloud** | [Reference exporters and continuous observation of identity changes](exporters.md) | Reconcile authentication and accounting with a separate readback. Test renewal, revocation, loss, stale data and device movement across refreshes. |
| **0.14.3 · Implemented in cloud** | [Signed operator approvals, quarantine and rollback](approvals.md) with a separate native adapter | Bind one expiring approval to the session, profile and prior role. Test restart and ambiguous replies before any hardware work. |
| **0.14.4 · Hardware pending** | Supervised physical switch trial | Complete the hardware checklist below on one approved test port. Keep production writes disabled. |
| **0.15.0 · Implemented in cloud** | [Versioned adapter catalog and conformance](integrations.md) | Check each contract and capability set. Show agreement across the three endpoint publishers and demonstrate a new data-only controller mapping. |
| **0.15.1 · Implemented in cloud** | [Signed authentication and accounting](identity-adapter.md) | [Seven guest exercises](verification.md#0151-authentication-and-accounting) tested EAP-TLS, loss, movement, Stop, reauthentication, revocation, quarantine and rollback. |
| **0.15.2 · Implemented in cloud** | [Independent controller readback](readback-adapter.md) | [Four guest exercises](verification.md#0152-independent-controller-readback) verified service changes, caught unapplied acknowledgements and held conflicting accounting. |
| **0.15.3 · Implemented in cloud** | [Inventory and device management adapters](inventory-adapter.md) | [12 guest captures](verification.md#0153-inventory-and-device-posture) paired with signed synthetic observations. Confirmed conflict handling and unchanged login requirements. Vendor API validation remains open. |
| **0.15.4 · Implemented in cloud** | [Independent remediation verification](remediation-adapter.md) | [Five scenarios per scanner](verification.md#0154-independent-remediation-verification) test successful repair, false completion, replay, withdrawal and ineffective rollback. Vendor repair APIs remain untested. |
| **0.16 · Next** | Supervised multi-vendor enforcement | Verify approved quarantine and restoration independently. Demonstrate that an adjacent endpoint retains its original access. |
| **0.17** | Operational resilience | Test controller outage, host failure, operator separation and audit recovery. Measure sensor loss against a site capacity target. |
| **0.18** | Multivendor validation | Qualify a second physical vendor. Reuse declarative mappings for the same driver and review any new transport separately. |
| **1.0** | Controlled site pilot | A second operator installs, reproduces and safely recovers the supported configuration. |

The later milestones describe planned outcomes. No date or equipment approval is implied. Keep the agent read-only. Review proposed changes and their diffs against the active Hashstack rules throughout the cycle.

## Evidence from earlier milestones

### 0.12.1 · Vendor-neutral profile checks and cloud lab

The CLI and TUI check the profile against a separately reviewed target. The read-only MCP reviewer exposes the same decision. Missing readback, a changed digest, an unknown rollback role or a target mismatch prevents planning. New string-role mappings for the same driver can be reviewed from local files.

The development checkout tests a standard RADIUS filter, an Aruba role and an example vendor attribute on independent Open vSwitch instances. The 120 service requests across ten stages per profile included a lost acknowledgment, rejection of rollback, verified recovery and an obsolete session request. FreeRADIUS made login decisions and a simulated NAS handled active-session changes. The software switch forwarded and dropped actual lab frames.

### 0.12.2 · Recover a controller operation after restart

The [recovery lab](recovery.md) killed and restarted a native controller worker in 15 independent scenarios. It checked the current session, exact profile and target digests, policy, expiry and five service paths. The worker recorded intent before dispatch. A new process never replayed a write on startup. Five cases verified restoration. One preserved quarantine after a duplicate request. Nine recorded a specific follow-up, including missing evidence and a rejected restore. The TUI and read-only agent review the saved journal.

These runs preserve the emulated NAS and private switch across worker restarts. A supervised hardware pilot still needs to test controller reboot, host power failure, issuer trust, identity revocation and operator authorization.

### 0.13 · Service segmentation

The [service lab](segmentation.md) now covers verified restoration, a service outage, late and missing replies, a rejected restore and interruption after switch readback. Continuous five-path rounds sample both rule updates. Each transition also tests a connection established under the old role. The worker requires an independent observation of the same binding and a verified repair receipt before a separately authorized restore.

Operators and agents can review the same recorded run offline. The native reviewer checks the journal, re-decodes the capture and links application results, switch counters and packet references. The lab is the only component that can dispatch changes. The [validation record](verification.md) describes the remaining limits of software evidence.

### 0.14.3 · Supervised controller changes

The [approval lab](approvals.md) compared a dropped request with an applied change whose reply was lost. It exercised operator refusal, expiry, revocation, profile drift, a new login, interrupted dispatch, failed remediation and rejected rollback. Across 20 scenarios six adapter restarts caused no duplicate writes. Every verified round kept guest printing blocked and the separate finance client working.

A single supervisor controls three independent test keys, the mock NAS and the virtual switch. The [evidence](verification.md) covers software behaviour. The move to equipment still requires a named owner for the test port, separate operators, a way to recover out of band and an agreed outage procedure.

## Hardware checklist for 0.14.4

Start with HPE Aruba Networking CX 6200 as the proposed wired pilot. The 10.13 profile is a candidate based on documentation. Confirm the exact installed model and software build, its supported API for changing a single active session, how it returns the assigned role during authentication and how to read effective state independently. Obtain lab approval, a dedicated test port, an adjacent control, preconfigured Onboarding and Print only roles, a rollback owner and the site's outage policy. Keep credentials outside the viewer, agent, capture helper and repository.

1. Validate the signed source read-only. Perform a supervised role change and restore it using the site’s existing administrative tools. Compare session, port, start time, enrolled certificate, reported role and a fresh packet. Reconcile any disagreement.
2. Introduce a separate controller adapter limited to that site, port and role pair. Require a named operator, explicit approval, expiry, durable intent before the write and independently verified readback. Refuse a changed session or stale policy. Investigate ambiguous responses before retrying.
3. Change one active connection and restore it. Test a fresh connection with the approved policy, withdraw the rule and reconnect. Prove admission precedes general connectivity with independent controller and service evidence. Test an unapproved device on the former address. Require zero unintended changes.
4. Repeat expiry, attachment change, role drift, controller outage and failed rollback. A second operator must reconcile state and recover the lab using the documented fallback. Keep production writes disabled until these checks pass.

## 1.0 · Site pilot

Validate registrar, author, viewer and approver separation, audit retention, recovery, revocation and exception expiry. Measure sensor loss and failure handling on supported equipment. Have a second site operator reproduce the run from the installation guide. Physical throughput work remains on hold until a deployment has a concrete capacity target.
