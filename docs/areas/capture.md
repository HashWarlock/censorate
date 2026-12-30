# Packet analysis · Live capture, interface permissions and loss

## Change

Start with `run`, `drop_privileges` and `Reporter` in [native/capture.cpp](../../native/capture.cpp). Library loading belongs in [native/pcap_api.hpp](../../native/pcap_api.hpp) and device and filter checks in [native/device.hpp](../../native/device.hpp). Check [native/host.hpp](../../native/host.hpp) and [native/process.hpp](../../native/process.hpp) for child process and pipe lifetimes. Review `profile` in [native/main.cpp](../../native/main.cpp), `Capture` in [native/ui.cpp](../../native/ui.cpp) and the queue in [local/stream.js](../../local/stream.js) when changing counters. See the [Linux guide](../linux.md).

## Preserve

Only the helper opens an operator-selected interface. Drop privileges after activation. Keep PCAP on stdout and statistics separate. Preserve unknown counters. A TCP gap, queue drop, driver drop and window eviction have different meanings.

## Verify

Run `make native-test` and `make native-live` with [tests/native.py](../../tests/native.py). In the isolated Docker lab, run `make native-device` with [tests/device.py](../../tests/device.py). Check burst loss and missing counters. Virtual Ethernet cannot qualify a physical NIC.

## Graph

[[philosophy:design]] [[trait:vendor-neutrality]] [[adr:0033-vendor-neutrality]] [[document:docs/areas/integrations.md]] [[rule:capture-isolation]] [[component:Capture helper]] [[component:Viewer]] [[rule:architecture]] [[rule:evidence]] [[data:Capture profile]] [[adr:0003-native-host]] [[ddr:0004-capture-evidence]] [[ddr:0005-live-device-validation]] [[adr:0009-linux-beta]] [[document:docs/areas/viewer.md]]
