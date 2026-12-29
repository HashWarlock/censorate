# Packet analysis · TUI, PCAP replay and packet diagrams

## Change

Start with [viewer/index.html](../../viewer/index.html) and [viewer/view.js](../../viewer/view.js) for selection, keyboard shortcuts, protocol layers, hex and PNG export. For the recorded demo check [viewer/tour.js](../../viewer/tour.js), [viewer/export.py](../../viewer/export.py) and [viewer/movie.py](../../viewer/movie.py). `parseFile` in [viewer/decode.js](../../viewer/decode.js) handles PCAP and PCAPNG normalization. [native/ui.cpp](../../native/ui.cpp) builds the offline viewer and serves loopback. Live controls use [local/controls.html](../../local/controls.html), [local/capture.js](../../local/capture.js), [local/capture.css](../../local/capture.css) and [local/stream.js](../../local/stream.js).

## Preserve

Use original byte offsets and frame numbers after normalization, filtering and rotation. Bound file sizes and live queues. Render decoded strings as untrusted data. Keep local controls behind the session key and the offline viewer independent of device access.

## Verify

Run `make viewer` and `python3 viewer/test.py` using [viewer/test.py](../../viewer/test.py). Check filtered packet 20 against request 19 and the reordered stream at frame 12. For host changes run `make native-test` and `make native-live`.

## Graph

[[philosophy:design]] [[rule:native-runtime]] [[component:Viewer]] [[component:Decoder]] [[rule:evidence]] [[rule:architecture]] [[ddr:0002-evidence]] [[adr:0003-native-host]] [[ddr:0004-capture-evidence]] [[document:docs/areas/snapshots.md]] [[document:docs/areas/timelines.md]]
