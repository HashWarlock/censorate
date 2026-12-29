# Censorate Origins · From Packet Lens to native Censorate

Start with a two-host packet lab. Rename Packet Lens to Censorate, compile wire readers with a native FTLC provider and add standalone link assertions. Move Linux live capture, the viewer host and the read-only packet graph to native processes. Only the separate capture helper opens an interface.

**Where to change it** · [decoder](../areas/decoder.md) · [capture](../areas/capture.md) · [viewer](../areas/viewer.md) · [packet graph](../areas/packet-graph.md) · [lab](../areas/lab.md)

**Why** · [ADR 0001](../decisions/ADR-0001-compile-readers.md) · [DDR 0002](../decisions/DDR-0002-evidence.md) · [ADR 0003](../decisions/ADR-0003-native-host.md)

Commits [905138b](https://github.com/HashWarlock/censorate/commit/905138b22c3c2b31a78ec3c975f5207e98ad58f5) · [a2a3820](https://github.com/HashWarlock/censorate/commit/a2a38208ab3c8f1ac1a25dd567fe3627d23a158a) · [250a566](https://github.com/HashWarlock/censorate/commit/250a566b48080b897394a8f7225a5f566b3e7c40) · [0b209d3](https://github.com/HashWarlock/censorate/commit/0b209d3cc27fafe0ada2d86c0034bd1665f2b359)

[[document:docs/areas/lab.md]] [[document:docs/areas/decoder.md]] [[document:docs/areas/capture.md]] [[document:docs/areas/viewer.md]] [[document:docs/areas/packet-graph.md]] [[adr:0001-compile-readers]] [[ddr:0002-evidence]] [[adr:0003-native-host]] [[component:Decoder]] [[component:Capture helper]] [[rule:ftlc]]
