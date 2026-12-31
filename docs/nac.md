# Network access preview · 0.13.0

Censorate discovers senders from observed packets, connects them to operator registrations and previews a role. Registration is a candidate match. The policy simulator uses hypothetical proof. **Sessions** also supports [read-only review of a signed RADIUS export](identity.md) on Linux. Censorate never changes network access.

## Compare a registration with a device manager

Run `make inventory-demo` on Linux and follow [the local exercise](inventory-adapter.md#try-it-locally). In **Devices → Posture**, check both source names and expiry times. A conflict hides the management verdict. The manual record, policy simulation and login checks remain separate.

## Exercise single-session admission

Choose **Devices → Admission lab** to check an assignment and its reversal, then approve one fresh authentication. [Try the failed rollback and recovery](admission.md#check-failure-handling). This lab keeps a dedicated exercise registry separate from both the printer lab and operator data.

## Investigate WS-14

Open **Devices → Quarantine lab → Inspect burst**. The workstation received six DNS name errors in eleven seconds. Follow a packet citation to inspect the query and the corresponding NXDOMAIN response. A broken application can produce the same pattern.

Choose **Check session**. Confirm the workstation, port and current role in this synthetic feed. An approved role can coexist with suspicious behaviour. Choose **Inspect DNS alert → Preview quarantine** to see what a restricted zone would allow and deny. Review the release criteria before restoring access through your own controller. See [the investigation guide](identity.md#investigate-a-dns-alert) for limitations. The lab uses its own registry and never writes to the production inventory.

## Try the printer lab

Open **Devices** or press **D**, then **Try printer lab**. The embedded, synthetic Ethernet capture and its training registry are separate from your registry. No capture permission is needed.

1. Select **PR-01**. The sender announced `192.0.2.10` in frame 1 and `192.0.2.41` in frame 2 on VLAN 30. Click either address to inspect the original packet, then reopen **Devices**.
2. Notice the pending review for a device with no session. Choose **Device certificate** under **Test proof**, leave **Onboarding** as the starting role and click **Simulate**. The single Printers rule proposes **Print only** for the print service. The certificate is an assumption for this example.
3. Click **Save redacted decision** and retain it for the agent check below. A changed proof or starting role requires a new simulation.
4. Select the guest at `192.0.2.10`. Frame 3 has another sender. It remains unknown and receives no printer recommendation. A reused IP never selects an asset.
5. On PR-01 try **Expired session** or **Identity mismatch**. Both require review. Add a second active Printers rule and repeat the certificate case to see the conflicting-rule result.
6. Close and choose **Demo** or open your own capture to leave the lab. Training edits stay in memory until you leave or reset. A deliberate registry download includes training entries.

## Work with your inventory

The standalone HTML and ordinary `ui` keep registrations and rules in this tab. Use **Save registry** to download a sensitive `.nac.json` file and **Import registry** to restore it. Import replaces the inventory and policies after validation and confirmation. Keep downloads in a private location. They contain MACs, names, sites, owner details, optional certificate fingerprints and rule labels. No observations, session proofs or credentials are saved with them.

On Linux, choose a private file in your own directory to persist edits across restarts. Run from the extracted directory as your normal account.

```sh
./bin/censorate ui --registry "$HOME/censorate.nac.json"
```

The local host creates the file at mode 0600. Use your own regular file with no group or other access. Symlinks and additional hard links are rejected. A newer file version prevents overwriting another editor's changes. Refresh the inventory before trying again. Each save increments the version and replaces the previous file. Keep dated copies for longer-lived history. The registry is plaintext and survives removal of the application.

- **Choose the observation site** with **Set site**. This assigns the selected capture to one site for comparison. Use separate captures for multiple sites. A different site cannot match the same asset automatically.
- **Register before connection** with **Registry → Register device**. Enter a name, owner, site, group and unicast MAC. A random asset ID survives edits and address changes. Select an asset to edit or retire it. A second active registration for a sender requires review.
- **Register after discovery** with **Devices → Register sender**. Confirm the MAC and ownership independently. The sender may be a gateway. The lookup uses the current site and link-layer source, and never infers a device type, owner or trust from IP traffic.
- **Create a rule** with **Policies → Add policy**. Enter a site, group, service and role, then select the required proof. Site and group must match exactly. Managed proof represents both a certificate and a managed device. Service and role are proposed policy labels. Reachability is untested.
- **Review observations** after opening an Ethernet PCAP or PCAPNG or starting an authorized interface. **Devices** takes a snapshot of the current window including packets hidden by filters or a held screen. **Refresh** takes a new view and clears test inputs. A packet may have rotated out of the displayed window. Follow the stream to see current evidence.

## Limits and interpretation

The decoder emits sender observations only from usable Ethernet sources carrying supported ARP or IP headers. Zero and multicast MACs, incomplete frames and synthetic headers on cooked, raw and loopback input do not create senders. DHCP can identify activity with an unspecified IP. A router may forward many IPs under one MAC. Spoofing, randomized MACs, shared links and capture placement all limit visibility.

A sender is scoped to one capture, input, VLAN stack and MAC. Up to eight recent source addresses have packet links. The first and latest observed frame and total cover the retained data. The viewer reads up to 50,000 file frames. Live windows and native MCP hold up to 4,096 packets or 16 MiB. The 1,024-sender limit suspends proposals if other sender observations were omitted. A stale sender, ambiguous ARP, multiple active VLANs or interfaces for one MAC, missing evidence or conflicting identities cannot yield a role.

The five-minute age limit uses the latest capture timestamp plus elapsed idle time during live analysis. Replays use capture time only. Untimed observations and time discontinuities can invalidate a match. A frozen result describes the time it was computed. Refresh before relying on a new window. Nothing in a replay can authorize live access.

A workspace permits 512 assets and 64 rules within 256 KiB. Use 1–48 ASCII letters, digits, spaces, dots, underscores and hyphens in labels. The pilot supports one MAC per registration, one candidate session at a time and one rule per site and group. Duplicate rules require review. Controller integration, production identity verification and service enforcement remain future work.

## Inspect through MCP

For the packaged scenario, launch the stdio server from the extracted directory.

```sh
./bin/censorate mcp --pcap sample/printer.pcap --registry sample/printer.nac.json
```

Call `device_list`, then `policy_simulate` with the returned device `id`, its `asset`, `proof` set to `certificate` and `current` set to `Onboarding`. Call `memory_get` with the observation's `citation` for the last packet. Tools accept no file paths or interfaces. The server reads the registry once at launch. Restart after edits. The source and inventory remain independent of any viewer session.

For a narrower review, launch `./bin/censorate mcp --decision /absolute/review.decision.json`. Only `decision_get` is available. It re-evaluates the reported identity state, match count, required proof and test proof. It checks the reported reason and result. It cannot establish the authenticity of the file or verify the original packets or site. The export preserves capture-scoped frame numbers and policy version. It omits actual names, roles, addresses, IDs of assets, timestamps, file paths and packet contents. See [tool usage](mcp.md) for details.
