# Keep capture loss separate from TCP sequence gaps

[[component:Capture helper]] reports complete records and the counters provided by the current capture library. Drivers differ in whether they count packets before filtering or support interface loss. An unavailable value remains unknown. [[component:Viewer]] counts the whole records it discards under load. Rotating a decoded frame out of the retained window is a separate operation.

[[component:Decoder]] can observe missing or overlapping sequence ranges. Reordering, a late capture start, a duplicate observation and a dropped packet can leave similar evidence. Keep a bounded amount of unfinished data and wait for missing bytes. Discard ambiguous overlaps. Report the frame that completed an operation and keep its byte offsets local to that frame.

[[component:Packet graph]] links earlier contributors while they remain in memory. Do not attribute a TCP gap to the interface, the host queue or the remote endpoint without independent evidence. This applies [[rule:evidence]] to both live sessions and replay.
