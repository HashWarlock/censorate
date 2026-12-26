# Packet Lens live lab

Generate a fresh DNS, HTTP and TLS exchange on an isolated virtual Ethernet link. To monitor your own adapter, use the [local capture launcher](../local/README.md).

## Start a new live session

From a source checkout, [build the native FTLC decoder](../docs/build.md#build-with-the-ftlc-data-plugin) and then run the following from the project root. The reference environment used Linux x86-64, Python 3.13 and OpenSSL 3.5.

```sh
git clone --depth 1 --branch STABLE-2_2_1_RELEASE https://github.com/lwip-tcpip/lwip.git ../lwip
sh lab/build.sh ../lwip
python3 viewer/build.py
python3 live/serve.py
```

Open http://127.0.0.1:3000/live/ in a modern browser. The server listens on loopback by default. The live demo requires no capture or administrator privileges.

The full **Packet-Lens-PoC.zip** demonstration bundle includes `build/analyze`, `build/host.so` and the offline viewer for recent x86-64 Linux systems with AVX2. In that bundle, start directly with `python3 live/serve.py`. The `live-demo` directory in the bundle contains a recording, its PCAP and four screenshots. These generated artifacts are excluded from the source repository.

## Present the run

- Each opening of the live page starts two isolated lwIP hosts, a temporary certificate and a fresh native FTLC decoder process. The client and server exchange actual packets over a user-space Ethernet link. The lab does not sample traffic on the host's network interfaces or on your LAN.
- The application deliberately spaces out requests and replies so the audience can read them. A 35 ms delivery delay applies to each frame. These presentation delays make the timeline unsuitable for measuring production latency. All captured frames are passed immediately to the decoder, whose JSON results are polled by the page. A run normally takes about 41 seconds.
- The packet stream lists every frame. Auto focus follows the most useful operations and leaves the explanation visible during routine acknowledgments. The green progress marker shows which packet is selected. Select a stage, row or protocol layer to hold the inspector as more packets arrive. Press Space to resume following the stream. Use H for raw bytes and the arrow keys to step.
- At the end, select **PCAP** to save the exact capture or **New run** to repeat the demonstration. A run stays available to download for up to 15 minutes of inactivity, subject to the server's small session cache. Download before starting a new one. The server does not accept packet uploads. Imported captures stay inside the separate browser viewer.

## What to look for

1. Match the DNS reply to the query by transaction ID. In this exercise the same host provides DNS and web services.
2. Check the three TCP handshake messages, then the successful HTTP request for /health.
3. Compare the 404 for /missing with the later missing DNS name and TCP reset. Only the 404 proves the HTTP service received and answered the request.
4. During TLS, the ClientHello can expose the hostname. Protected records do not establish the path or response status. Segmentation can vary with OpenSSL versions.

## Verify or record

With the server running, Chromium and Python Playwright installed, run `python3 live/test.py http://127.0.0.1:3000/live/`. The check compares every live event to a re-decode of the downloaded capture and tests inspection, stopping and restarting. With FFmpeg and libx264 available, `python3 live/record.py` captures a new run and regenerates the video, PNGs, PCAP and events in live-demo. Run it in a working copy if preserving the original recording.

The lab uses [lwIP 2.2.1](https://github.com/lwip-tcpip/lwip/tree/77dcd25a72509eb83f72b033d219b1d40cd8eb95). See lwIP-LICENSE.txt for redistribution terms.
