# Censorate network access roadmap

## Where 0.12.2 stands

| Pillar | Implemented | Evidence still needed |
| --- | --- | --- |
| Packet analysis | FTLC 0.5.3 ties admission exercises and device investigations to original frames. The development lab logs explicit switch decisions alongside a fresh PCAP. | Validate sensor coverage and loss reporting at the pilot site. |
| Device and endpoint detection | Site inventory, passive observations, signed session comparison and a before-and-after view of a reported role change on the same binding. | Match a real exporter to the device registration, session lifetime, physical port and independent readback. |
| Device and endpoint control | A durable lab journal, independent service checks and a recovery queue cover quarantine, restart and restoration. The admission exercise covers fresh join and withdrawal. | Prove the complete sequence against one supported controller on an isolated site port. |

### 0.12.1 · Vendor-neutral profile checks and cloud lab

The CLI and TUI check the profile against a separately reviewed target. The read-only MCP reviewer exposes the same decision. Missing readback, a changed digest, an unknown rollback role or a target mismatch prevents planning. New string-role mappings for the same driver can be reviewed from local files.

The development checkout tests a standard RADIUS filter, an Aruba role and an example vendor attribute on independent Open vSwitch instances. The 120 service requests across ten stages per profile included a lost acknowledgment, rejection of rollback, verified recovery and an obsolete session request. FreeRADIUS made login decisions and a simulated NAS handled active-session changes. The software switch forwarded and dropped actual lab frames.

### 0.12.2 · Recover a controller operation after restart

The [recovery lab](recovery.md) killed and restarted a native controller worker in 15 independent scenarios. It checked the current session, exact profile and target digests, policy, expiry and five service paths. The worker recorded intent before dispatch. A new process never replayed a write on startup. Five cases verified restoration. One preserved quarantine after a duplicate request. Nine recorded a specific follow-up, including missing evidence and a rejected restore. The TUI and read-only agent review the saved journal.

These runs preserve the emulated NAS and private switch across worker restarts. A supervised hardware pilot still needs to test controller reboot, host power failure, issuer trust, identity revocation and operator authorization.

### 0.13 · Service segmentation

The [first development run](segmentation.md) uses three isolated HTTP services and the existing RADIUS controller lab. The printer queues one job, loses print access, completes remediation, retrieves its receipt and regains only print access after a simulated approval. A permitted finance client and a denied guest stay attached. The TUI pairs the application outcome with the controller event, switch counter and packets. The earlier UDP suites continue to test controller mappings and crash recovery.

Before a 0.13 release, exercise application outages, late or missing replies and a failed restore on the wire. Preserve a reviewable inconclusive result for interrupted runs. Test existing connections across a role change and probe continuously for transient access. Correlate the report and capture in a read-only agent review. Keep all dispatch inside the isolated lab.

### 0.14 · Supervised controller pilot

Start with HPE Aruba Networking CX 6200 as the proposed wired pilot. The 10.13 profile is a candidate based on documentation. Confirm the exact installed model and software build, its supported API for changing a single active session, how it returns the assigned role during authentication and how to read effective state independently. Obtain lab approval, a dedicated test port, an adjacent control, preconfigured Onboarding and Print only roles, a rollback owner and the site's outage policy. Keep credentials outside the viewer, agent, capture helper and repository.

1. Validate the signed source read-only. Perform a supervised role change and restore it using the site’s existing administrative tools. Compare session, port, start time, enrolled certificate, reported role and a fresh packet. Reconcile any disagreement.
2. Introduce a separate controller adapter limited to that site, port and role pair. Require a named operator, explicit approval, expiry, durable intent before the write and independently verified readback. Refuse a changed session or stale policy. Investigate ambiguous responses before retrying.
3. Change one active connection and restore it. Test a fresh connection with the approved policy, withdraw the rule and reconnect. Prove admission precedes general connectivity with independent controller and service evidence. Test an unapproved device on the former address. Require zero unintended changes.
4. Repeat expiry, attachment change, role drift, controller outage and failed rollback. A second operator must reconcile state and recover the lab using the documented fallback. Keep production writes disabled until these checks pass.

### 1.0 · Site pilot

Validate registrar, author, viewer and approver separation, audit retention, recovery, revocation and exception expiry. Measure sensor loss and failure handling on supported equipment. Have a second site operator reproduce the run from the installation guide. Physical throughput work remains on hold until a deployment has a concrete capacity target.
