# Censorate for Linux x86-64

Extract the entire ZIP into a new folder. From the extracted `censorate` directory, run as a normal user.

```sh
./bin/censorate ui
```

Open the private link printed by the launcher on this computer. The **DEMO** has 48 packets. Press **/** and enter **#20** to follow the HTTP 404 back to the request. **Open PCAP** reads local PCAP and PCAPNG files in the browser. Press **H** for hex, **F** for the selected flow, **I** for statistics and **S** to export a diagram. **Ctrl+C** in the terminal ends the session.

The bundle targets Linux x86-64 with glibc 2.38 or later. It was built on Debian 13. The viewer needs a recent desktop browser. File analysis, the offline viewer and the MCP server on saved files require no capture permissions, Python, Wireshark or libpcap. Keep the sibling folders together. Use `build/` in place of `bin/` for a source build.

## Work with files or an agent

```sh
./bin/censorate viewer > Censorate.html
./bin/censorate analyze sample/traffic.pcap
./bin/censorate interfaces
```

The first command creates a standalone HTML file with the lab example. The second prints one JSON record per frame. For the read-only packet graph, configure an MCP client with the full executable path and the argument `mcp`. See [agent setup](https://github.com/HashWarlock/censorate/blob/main/docs/mcp.md). The tool schema is in `docs/mcp-tools.json`.

## Enable live capture only where authorized

Live input requires the system libpcap runtime (`libpcap0.8t64` on Debian 13) and permissions for the **censorate-capture** helper. The helper accepts a real local interface and a fixed filter, requests non-promiscuous capture and drops capabilities after opening the device. It reads no user-supplied file paths. Keep the browser, launcher, FTLC decoder and agent unprivileged.

Have an administrator review the build and install the helper in a root-owned directory on a filesystem supporting file capabilities. Grant execute access only to a dedicated capture group. Membership allows observing sensitive traffic. For example, if `censorate` is an existing restricted group for authorized users, run the following from a trusted extracted directory. The destination must be a fresh, root-controlled path.

```sh
sudo install -d -o root -g root -m 0755 /opt/censorate/bin
sudo install -o root -g root -m 0755 bin/censorate bin/analyze /opt/censorate/bin/
sudo install -o root -g censorate -m 0750 bin/censorate-capture /opt/censorate/bin/
for dir in docs local sample viewer
do
    sudo install -d -o root -g root -m 0755 "/opt/censorate/$dir"
    sudo install -o root -g root -m 0644 "$dir"/* "/opt/censorate/$dir/"
done
sudo setcap cap_net_raw=ep /opt/censorate/bin/censorate-capture
getcap /opt/censorate/bin/censorate-capture
```

Never grant capabilities to a test build, a user-writable copy or the entire application. Do not use setuid. A container, a managed machine or a `nosuid` mount can prevent file capabilities from taking effect. Check with the administrator if access fails. Recheck permissions after updates. An administrator can revoke device access with `sudo setcap -r /opt/censorate/bin/censorate-capture`.

As a group member, run `/opt/censorate/bin/censorate ui`. Select **lo** and **ICMP / v6**, start capture and run `ping -c 3 127.0.0.1` in another terminal. Look for echo requests and replies. Stop capture before selecting another interface. **Space** holds or follows the view. **Save PCAP** exports the retained window with raw bytes, including rows hidden by search.

The viewer excludes its own loopback port. A separate agent session has its own source and does not share that exclusion. To inspect the exact same packets, save the window and point the agent at the saved PCAP. The live window retains at most 4,096 packets or 16 MiB. A held snapshot can temporarily retain another window. Queue drops exclude OS and adapter loss.

Only share saved captures, private links and agent results with authorized recipients. The [source, build instructions and limitations](https://github.com/HashWarlock/censorate) describe supported protocols and what the decoder can infer.
