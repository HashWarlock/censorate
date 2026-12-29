# Join application and packet evidence in one read-only session

A successful role change says little about an application. A successful TCP connection can end in a 503 or a late receipt. A silent request needs different evidence from a dropped SYN. Keep the application observation, controller history and packet capture together for [service review](../segmentation.md).

Use a bounded directory selected once by the operator. The [[component:Decoder]] processes a single in-memory copy of the PCAP. The reviewer checks the journal, endpoint binding, expected application bytes and packet references, recounts client ingress, then reconstructs the report. The graph receives only the verified packet metadata. A query can narrow the review to a frame in this session. No tool accepts an alternative source or requests a change.

Keep the [[component:Recovery worker]] journal compatible. A failed repair remains visible in the service report while the worker receives only the verified probes. Preserve a separate, inconclusive recording after quarantine readback and before verification. A killed worker cannot imply that services were checked. Reject an incomplete or contradictory bundle.

The [[component:Service fixtures]] own the lab TCP clients, receipt state, measurement and recording. The supervisor retains PyRAD, switch setup, the normal Ethernet relay and worker lifecycle. Five-path rounds sample the two-step update continuously. The private monitor uses inherited Unix sockets, never a host interface. A separate request on the existing TCP stream tests whether the old permission survives. The client aborts its socket after the test. The switch provides no guaranteed session termination on other equipment.

SHA-256 binds files and detects accidental substitution. The lab operator controls the files, credentials, mock controller and fixtures. Replaying a coherent recording cannot authenticate the source, validate production identity, prove an absence of brief unsampled access or authorize a site change.
