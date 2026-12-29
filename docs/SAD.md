# Censorate solution architecture

An operator needs to know what a packet shows, which asset might be connected and what access policy would apply. The viewer and a read-only agent can follow original evidence and inspect a hypothetical role.

- The local [[component:Controller planner]] compares a versioned mapping with a separate target inventory. The CLI, viewer and read-only agent can inspect both role values or the reasons a plan was withheld. Only the [development lab](controllers.md) exercises the mapping against virtual devices. Open vSwitch counters and private test clients verify which services each endpoint can reach.

- The [service segmentation lab](segmentation.md) runs [[component:Service fixtures]] on an isolated network. A simulated restore requires both fresh proof of remediation and approval for the same binding. Operators and agents can inspect the application outcome, switch counters and cited packets in the same recording. An interrupted verification preserves an inconclusive checkpoint.

- The [supervised lab](approvals.md) exercises one active virtual session. A [[component:Lab adapter]] validates a separate signed approval for each change and reconciles a [[data:Supervised journal]] after restart. The replay links each verified application outcome to the original packet. Only the disposable fixture can deliver a change.

- The private [recovery lab](recovery.md) interrupts a [[component:Recovery worker]] during quarantine or restoration. The replacement process verifies the session and service paths before further changes. The browser and the read-only agent reconstruct the recorded outcome from a [[data:Recovery journal]]. They have no path to the lab driver.

- The [admission exercise](admission.md) keeps a virtual printer session and a guest on separate ports. [[component:Admission lab]] evaluates active-session and fresh-join approvals in training. The read-only agent can independently reconstruct the [[data:Admission audit]]. See [the deployment gates](roadmap.md).

- The Linux [[component:Session review]] reads [[data:Signed sessions]] from the site’s RADIUS exporter. A reviewer can compare reported and proposed roles with the observed sender, inspect a DNS alert and plan a response. [Identity review](identity.md) describes the trust boundary and limits. The optional [controller pilot](pilot.md) checks [[data:Controller readback]] against the approved inventory and active session. The Linux [reference exporters](exporters.md) can sign the site’s independently collected snapshots. An operator can enable continuous source checks while capturing. The reviewer never receives a signing key.

- The [network access preview](nac.md) groups passive senders per input and VLAN. An administrator maintains the [[data:Device registry]] separately. [[component:Access simulator]] compares an explicit test session with one policy version. No network controller is connected.

- The operator selects one input before analysis. Only [[component:Capture helper]] needs adapter access. It uses system libpcap on Linux or macOS and an existing Npcap installation on Windows. The host and decoder run as ordinary processes. A saved file can be analyzed without device privileges.
- The C++23 host serves [[component:Viewer]] over a key-protected loopback session. The browser runs the decoder as WebAssembly and displays the original [[data:Packet]]. The separate stdio server runs the native decoder and answers questions about [[data:Event]] through [[mcp:exposes:Censorate]].
- A [flow timeline](timelines.md) shows packet direction, capture order and the frames supporting a diagnosis. [[component:Viewer]] and [[component:Packet graph]] apply the same operation rules and distinguish a possible DNS match from a verified response link.
- The capture helper reports session counters separately from the packet stream. The viewer tracks its own queue drops. The local operator can run `profile` to measure native throughput and inspect counters without retaining a trace.
- With opt-in [failure retention](failures.md), a linked protocol failure can outlive the packet window. The [[data:Failure history]] keeps redacted observations, relative intervals and a temporary matching index. [Incidents](failures.md#follow-an-incident) connect failures to one later matching retry. Capacity, evidence availability and capture loss limit what can be recovered.
- The viewer and graph own separate sessions. For the same linked observations, pin an event and supply the saved [[data:Investigation snapshot]] to the server. Citations preserve the session and original frame IDs. Reopening a classic PCAP decodes original bytes with frame numbers starting at one.
- The [cloud device suite](build.md#validate-a-live-virtual-interface) runs the release binaries on a private virtual Ethernet bridge. Physical hardware verification requires a separately authorized port and independent device inventory.
- The [development catalog](agent.md) links [[philosophy:design]], [change history](CHANGELOG.md) and code through [[adr:0023-code-memory]]. The [design review](design-review.md) applies [[trait:design-review]] to proposed effects and changes before merge. The catalog never ingests captures. Its local index can be rebuilt from Git.

The [data path](network.mmd) and [technical contract](TAD.md) describe where privileges and retained data live.
