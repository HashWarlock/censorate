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

## Check a profile in 0.12.2

In **Devices → Controller profiles**, choose a mapping and try **Matching target**, **Firmware drift**, **No session readback**, **Rollback role missing** and **Edited profile**. Only the match should produce a plan. Expand **SHA-256** to compare the reviewed pin with the current file. **Save profile** and **Save target** preserve the original bytes. **Save report** includes both inputs as parsed JSON and both digests. Treat exports as inventory data.

For your own equipment, use **Load profile** followed by **Load target**. Replacing a profile clears the old target. The viewer checks files in a disposable local worker and discards the review on close. The terminal and read-only MCP server use the same C++ checks. From the extracted native ZIP run these commands. In a source checkout use `build/censorate` after `make native`.

```sh
./bin/censorate controllers list
./bin/censorate controllers inspect profiles/aruba-cx-6200.v1.json
./bin/censorate controllers check profiles/aruba-cx-6200.v1.json profiles/targets/aruba-cx-6200.json
./bin/censorate mcp --controller profiles/aruba-cx-6200.v1.json --target profiles/targets/aruba-cx-6200.json
```

`list` checks the installed catalog. `inspect` and `check` accept arbitrary local files, including profiles absent from the catalog. The MCP command waits for a client on stdio. It exposes only `controller_get` with `{}`. The legacy development command `make controller-plan` checks a training profile against three labels. Only the full two-file checker feeds the lab.

| Command and result | Exit | Meaning |
| --- | --- | --- |
| `inspect` → `unchecked` | 0 | Structural review only. The report has no plan. |
| `check` → `compatible` | 0 | A typed lab plan names both role values and both digests. |
| `check` → `blocked` | 2 | Read each issue’s code, field and message. The plan is null. |
| Invalid input or usage | 1 | Diagnostic on stderr. No report or plan is returned. |

`censorate.compatibility.v1` always reports `labOnly: true`, `hardwareVerified: false` and `enforced: false`. A match means the declarations agree. It cannot establish the current session, ownership of the device, physical capability or permission to make a change.

## Add a mapping for another vendor

1. Copy a `censorate.controller.v1` profile. Set `id`, positive `revision`, exact `target` labels, `roleAttribute` and logical `roles`. Keep the driver `radius-role.v1` and subtype `wired-access-switch`. Increment the revision whenever the mapping changes. No rebuild or catalog entry is required to review a new file.
2. Independently review the profile and use `controllers inspect` to record its exact SHA-256. A `censorate.target.v1` inventory record pins that ID, revision and lowercase digest in `profile`. The hash covers every byte, including whitespace, line endings and an optional UTF-8 BOM. Obtain the reviewed pin through a trusted process. Anyone able to change both files can replace it.
3. Record the observed subtype, vendor, model, software build, role attribute, installed roles and capabilities in the target. Use a separate inventory or operator review for these facts. Set `priorRole` from independent session readback and `requestedRole` from the proposed decision. The examples in `profiles/targets` are synthetic. Their version labels are test values.
4. Run `controllers check`. Resolve any drift at the source. A missing or incorrect mapping for **any** profile role blocks planning. Extra installed roles are allowed. Both selected roles must be mapped and distinct. Join, change, session readback and prior-role restoration must all be declared true on both sides.

The [JSON Schema](controller-v1.json) describes both inputs. The runtime also checks byte limits, integer encoding, nesting, duplicate keys, unique role values and cross-file consistency. Use a regular UTF-8 JSON file of 1–16,384 bytes per input. A profile has 2–32 logical roles. A target can describe 0–32. The role attribute is either `Filter-Id` or an enterprise number and type for one string-valued RADIUS VSA. Files have no commands, host addresses, expressions, credentials or privileges.

In a development checkout, add a matching pair to `profiles/catalog.json` to expose a bundled example. To exercise the fixed Onboarding and Print only scenario on the wire, also provision the virtual switch's **independent** expected identifiers, attribute and role values in `lab/controllers.json`. The lab compares the native plan with those expectations before starting each switch. Never treat a self-consistent pair of files as switch evidence.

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

Open `build/controller-lab/Replay.html` locally. Select a mapping and use **Check profile** to inspect the pair behind that recording. Close it to return to the same stage. Select a request or reply to inspect the FTLC packet. **Lab results** returns to the same stage. Run `python3 tests/controller_browser.py` with Chromium and Playwright installed for the bundled three-profile replay. `make test` includes offline profile validation. `make controller-test` runs the focused native and Chromium tests.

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

Each profile directory contains `compatibility.json`, `plan.json`, `journal.jsonl`, `rules.json`, `results.json`, `services.pcap` and `events.jsonl`. The replay builder matches the profile and inventory digests against the recorded plan and journal. The journal flushes intent to disk before the exchange. A switch rule counter must advance exactly once for each request. The harness checks the egress frame, application response and FTLC packet references. For a drop it checks the matching drop rule, absence of egress and an empty receiving socket. The service PCAP omits AAA traffic and secrets. The journal records selected outcomes only.

## Quarantine after restart

The [separate recovery lab](recovery.md) uses a fixed three-role fixture, a disposable approval and a Linux worker that persists each operation. Its private controller exercises probe remediation as well as the print and finance paths. The original ten-stage controller lab remains the comparison for three different RADIUS encodings.

## Before enabling a site adapter

Obtain the exact switch build, approved test port, onboarding and print role definitions, independent session readback and a recovery owner. Recheck the role definitions on the target. Pin the reviewed profile digest, verified target and policy revision to each approval. Use secure AAA transport where supported, trusted session evidence and a journal that survives restart. Require reconciliation before additional writes and manual review if the binding changes. Prove the scope, fresh authentication, timeout, controller outage, recovery and service outcomes under supervision. No production adapter, site credentials or write-capable MCP tool ships with this lab.
