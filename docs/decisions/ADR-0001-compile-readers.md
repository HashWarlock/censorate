# Compile wire readers and decode streams at runtime

FTLC providers run at build time. Use [[technology:FTLC]] to reject invalid offsets and widths at the source line and emit checked readers for both targets. Keep capture privileges in dumpcap and variable-length parsing in [[api:exposes:Decoder]]. This lets the same layout drive offline analysis and live traffic.

Rebuild the two targets and compare the lab events after any layout change. A change to the experimental plugin API requires review of the revision pin and diagnostics tests.
