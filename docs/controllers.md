# Wired access profiles and the controller lab

## Which controller to start with

Use **FreeRADIUS** as the reference authorization server. Start with one interface for join-time authorization and active session changes. Existing sites can keep their AAA platform if they can supply equivalent session and policy hooks. The reference lab uses FreeRADIUS for login, its `radclient` for dynamic authorization, an emulated network access server (NAS) for session tracking and **Open vSwitch** to forward or drop Ethernet frames.

For the first physical test choose an **HPE Aruba Networking CX 6200** with a supported AOS-CX build. The [AOS-CX 10.13 Security Guide](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.13/PDF/security_6200-6300-6400.pdf) documents dynamic authorization on p. 282, `show port-access clients detail` on p. 579 and the supported session selectors and role attribute on pp. 711–714. It requires the role to exist on the switch. Other session authorization attributes can be ignored when that role is present. Verify the exact hardware, software build and role definitions before a pilot. The guide provides a candidate mapping, independent of any hardware approval.

## How a profile changes a request

An approved operation targets one authenticated session. The profile translates its role into a single RADIUS value. The client binds the request to the NAS identifier, authenticated username, accounting session ID, NAS port and calling station. The driver handles message authentication, response processing and independent readback. A failure never falls back to a port bounce or a device-wide change.

| Profile | Print only on the wire | Onboarding on the wire |
| --- | --- | --- |
| `filter-id.v1.json` | `Filter-Id = printer-filter` | `Filter-Id = onboarding-filter` |
| `aruba-cx-6200.v1.json` | `Aruba-User-Role = lab-print-only` | `Aruba-User-Role = lab-onboarding` |
| `example-32473.v1.json` | Vendor 32473, type 7, `print-group` | Vendor 32473, type 7, `restricted` |

The wire identifier for Aruba is enterprise 14823, type 1. The driver derives a local dictionary alias from the numbers. Independent virtual NAS fixtures decode them with their own attribute names. Enterprise 32473 is [reserved for examples](https://www.rfc-editor.org/rfc/rfc5612). It demonstrates a new single-string role attribute with the same adapter. No physical product uses the example profile in this lab.

Use `make controller-plan` and run the offline compiler against an independently supplied target from the repository root.

```sh
build/censorate-plan profiles/aruba-cx-6200.v1.json "HPE Aruba Networking" "CX 6200" "10.13"
```

The tool emits a lab-only JSON plan to stdout, without opening a network connection. Its versioned contract is intentionally small.

- `schema` selects the file syntax. `id` and `revision` identify the mapping. Increment the revision when role values or behavior change. `driver` selects the reviewed protocol implementation.
- `target` requires exact subtype, vendor, model and software labels. There is no prefix or nearest-version selection. The lab pins a revision and logs the profile digest. A digest alone cannot authenticate a publisher.
- `capabilities` must include join authorization, session change, session readback and prior-role restoration. These declarations must be proven independently. The current exercise rejects missing capabilities.
- `roleAttribute` is `Filter-Id` or a numeric enterprise and type for a single string VSA using the standard one-byte type and length encoding. `roles` maps logical names to distinct local values. The lab exercises two roles. The planner rejects unknown fields, duplicate keys, malformed types and unsafe tokens. Profiles cannot choose hosts, credentials, shell commands, templates or privileges.

For compatible equipment, copy a profile and update the target, revision, identifiers and role values. That file supplies all vendor translation data. Separately add the expected inventory, attribute number and preinstalled role names to `lab/controllers.json` to test it. The fixture represents the other end of the wire. A profile typo must fail against the independently provisioned switch. The lab runs each profile in a separate process.

If a device can only force reauthentication, apply a port-wide VLAN, use multiple authorization attributes, or expose a different readback API, it needs a corresponding capability and driver. For REST, NETCONF or gNMI equipment, extend the driver library only when a concrete pilot needs it. Keep the planner, state checks, policy and audit semantics shared. Avoid arbitrary vendor scripts in a configuration file.

## Reproduce in a cloud checkout

Run as an ordinary user on a disposable Linux x86-64 runner. The reference run used Debian 13, FTLC 0.5.3, Open vSwitch 3.5.0, FreeRADIUS 3.2.7, PyRAD 2.4 and lwIP 2.2.1. It needs a compiler toolchain, nlohmann JSON headers, Git, Python 3.10+, curl, dpkg-deb, standard Debian runtime libraries including libbpf, libnuma, libcap-ng and libunbound, permission for private Unix sockets and IPv4 loopback UDP. It needs no root, host NIC access, VPN, public port, paid appliance or cloud account. The helper unpacks pinned packages into `build/cloud-deps` without installing or starting system services. Its checksums are tied to the Debian 13 archive. If the mirror retires those versions, use a verified local package set or update the manifest after review.

From a clean checkout with the project build prerequisites, prepare the two pinned source dependencies once. Skip clones for existing checkouts.

```sh
git clone https://github.com/rysana-os/ftlc.git ../ftlc
git -C ../ftlc checkout "$(cat plugin/ftlc.rev)"
git clone --depth 1 --branch STABLE-2_2_1_RELEASE https://github.com/lwip-tcpip/lwip.git ../lwip
sh lab/controller-deps.sh
make controller-lab FTLC_DIR=../ftlc LWIP_DIR=../lwip
```

Alternatively, provide the Open vSwitch tools, FreeRADIUS 3 server and client, and Python PyRAD on PATH with the distribution dictionaries. The native product and capture helper do not depend on this test environment. Each invocation builds fresh disposable switches, starts a loopback-only server for each join, runs the probes, saves results and stops the processes. No daemon or cloud resource is kept running after completion.

Open `build/controller-lab/Replay.html` locally. Select a profile and a stage, then a request or reply to inspect the FTLC packet. **Lab results** returns to the same stage. Run `python3 tests/controller_browser.py` with Chromium and Playwright installed for the bundled three-profile replay. `make test` includes offline profile validation.

## Evidence and recovery

The native admission fixture supplies the expected decisions and synthetic approvals. Login uses random temporary PAP credentials on loopback and a Message-Authenticator. This does not exercise EAP-TLS, 802.1X or a physical NAS. The ephemeral NAS handles real [RADIUS Change of Authorization](https://www.rfc-editor.org/rfc/rfc5176) datagrams. The datapath uses private OpenFlow 1.3 rule updates and OVS test ports. Each probe passes through the software switch. No host interface is connected. The services echo test messages on UDP 9010 and 9020. These are stand-ins for printing and finance applications.

The 3-profile run produced 216 service-trace frames, 120 requests, 48 replies and 72 explicit drops. Every phase tested printer to print, printer to finance, guest to print and a separate permitted finance client. The control succeeded in all 30 phases. The guest never reached print. The printer never reached finance. This suite measures service behavior. Throughput requires a separate test.

| Phase | What the operator should see |
| --- | --- |
| Initial join | Onboarding with no print access |
| Change one session | Acknowledgment, Print only readback and a reply |
| Restore | The previously observed role and a counted print drop |
| Lost acknowledgment | Writes suspended until readback finds Print only |
| Rejected restore | Alert, continued access, then an independent state check |
| Verified retry | A scripted operator retry restores Onboarding |
| Fresh join | A second approval sets Print only before the first new client frame |
| Obsolete request | The old session ID is rejected even with matching port and station |
| Policy withdrawal | Existing session retains its role |
| Reconnect | Onboarding resumes without the grant |

Each profile directory contains `plan.json`, `journal.jsonl`, `rules.json`, `results.json`, `services.pcap` and `events.jsonl`. The journal flushes intent to disk before the exchange. A switch rule counter must advance exactly once for each request. The harness checks the egress frame, application response and FTLC packet references. For a drop it checks the matching drop rule, absence of egress and an empty receiving socket. The service PCAP omits AAA traffic and secrets. The journal records selected outcomes only.

## Before enabling a site adapter

Obtain the exact switch build, approved test port, onboarding and print role definitions, independent session readback and a recovery owner. Recheck the role definitions on the target. Pin the reviewed profile digest, verified target and policy revision to each approval. Use secure AAA transport where supported, trusted session evidence and a journal that survives restart. Require reconciliation before additional writes and manual review if the binding changes. Prove the scope, fresh authentication, timeout, controller outage, recovery and service outcomes under supervision. No production adapter, site credentials or write-capable MCP tool ships with this lab.
