# Install the Linux runtime without granting capture access

Keep the same allowlisted C++ host, FTLC decoder, [[component:Capture helper]], viewer and reviewed sample data in the ZIP and the Debian package. Normalize timestamps, file order and modes. Verify two clean builds with the same compiler and system dependencies. The Debian package owns the runtime and launcher symlink. It creates no accounts, capabilities or background services. This keeps removal predictable and allows a file-only deployment.

An administrator can opt in to live capture after reviewing membership, binary provenance and filesystem protections. Only the root-owned production helper receives `cap_net_raw=ep` and group execution. Replacing the binary can revoke access. This requires deliberate reauthorization after an upgrade. `doctor` performs static checks locally and is never callable through the [[component:Packet graph]]. An explicit authorized profile is the separate runtime check.

Measure native capture, [[component:Viewer]] behavior and MCP queries independently. Kernel counters, helper writes, the socket sink, decoder completions and live queue losses observe different boundaries. Read counters only after draining for a final comparison. Unsupported measurements stay unknown. A test bridge can introduce its own delays. Report those conditions with each result. No virtual test qualifies physical hardware.

See the [Linux operator guide](../linux.md) and [repeatable tests](../build.md#linux-beta-validation).
