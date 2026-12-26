# Keep Linux device access in a small native helper

The original live path launched dumpcap from Python. Linux users needed both tools even though [[technology:FTLC]] already supplied the packet decoder. FTLC accepts source inputs and cannot link the distribution's prebuilt libpcap. A separate C++23 host can use the system libraries and leave FTLC responsible for the protocol code.

[[component:Capture helper]] is the only executable that opens an adapter. It accepts a local interface, a filter preset and a viewer port to exclude. It gives up its capabilities immediately after activation. It cannot open a capture file, change a device in response to a packet or run a command. Its stdout carries classic PCAP. The operator controls the source.

[[component:Viewer]] reads whole records into a bounded queue. The browser runs the existing FTLC WebAssembly worker. [[component:Packet graph]] feeds a separate native FTLC process and retains only decoded metadata. Both paths must work with an empty executable search path. File replay must work without device privileges or libpcap. The native ZIP excludes interpreted launchers, test helpers, traces from outside the lab and build tools.

The compatibility launcher remains available for Windows and macOS. Test new platform capture backends against the same filter, lifecycle and byte-level checks before retiring it.
