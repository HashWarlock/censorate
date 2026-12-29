# Censorate 0.14.3 on Linux

Target system is Debian 13 on x86-64. This is an unsigned evaluation build. Verify its origin and compare its checksum with the copy supplied by the builder before installation. A checksum alone cannot authenticate a publisher. An administrator should review the source and package before granting access to live traffic.

For live role comparison, follow [the signed session guide](identity.md). Supply a private registry, a signed file from your own RADIUS exporter and its pinned public key. Add the [switch readback options](pilot.md) for independent role comparison. Both embedded labs work without these files.

## Start with a file

For an unprivileged trial, extract the Linux ZIP into a new folder, change into `censorate` and substitute `./bin/censorate` for `censorate` below. No root access is needed. Alternatively, install the Debian package on a test machine.

```sh
dpkg-deb --info ./censorate_0.14.3_amd64.deb
dpkg-deb --contents ./censorate_0.14.3_amd64.deb
sudo apt install ./censorate_0.14.3_amd64.deb
censorate doctor
censorate ui
```

The package installs `/usr/bin/censorate` and its files under `/usr/lib/censorate`. It has no maintainer scripts, startup service or automatic permission grant. Debian installs the helper's libpcap dependency. The unprivileged ZIP can analyze saved files without libpcap.

Run the viewer as your ordinary account and open the private loopback address it prints. Keep the URL private. Choose **Demo**, then **Errors** and the 404 at frame 20. Press **T** to toggle the packet and timeline. **P** pins the evidence. Choose **Save redacted**, then **Open** the saved case. Check that both frames 19 and 20 remain linked. Press **Ctrl+C** in the launcher terminal to finish.

For persistent local inventory, launch `censorate ui --registry "$HOME/censorate.nac.json"`. Keep your file private. It contains sensitive registration and rule data and survives uninstall. The [NAC guide](nac.md) covers offline discovery, registration, simulation and redacted review.

The [reference exporters](exporters.md) run separately at the two trusted sources. Keep private keys away from the reviewer. The Debian package installs the publisher at `/usr/lib/censorate/bin/censorate-export`.

### Interpreting doctor

`censorate doctor` prints JSON. It does not open an adapter, load libpcap, change permissions or start a background service. The default package should exit **2** with `offlineChecksPassed` true and `captureChecksPassed` false. The viewer and file analysis are available.

| Exit | Interpretation |
| --- | --- |
| 0 | The checked files, helper capability, path and process policy passed static checks. Confirm actual live access below. |
| 1 | Offline files or their permissions failed a check. Reinstall from a trusted package and inspect the reported issues. |
| 2 | Offline checks passed. Live access is disabled or a permission check failed. |

These checks cover selected runtime files and permission bits. They cannot verify package authenticity, all system libraries, kernel or container policies, group membership policy or adapter availability. On Debian use `dpkg --verify censorate` as an additional check of package file contents.

## Grant capture access deliberately

Device access allows observing sensitive network data. Use only authorized adapters. Example for an administrator using the installed Debian package and an existing ordinary login. Replace `alice` with the approved operator. Review an existing group's membership before reusing it. Use a dedicated group and a trusted root-owned installation on a filesystem supporting file capabilities.

```sh
helper=/usr/lib/censorate/bin/censorate-capture
getent group censorate || sudo groupadd --system censorate
sudo usermod -aG censorate alice
sudo chown root:censorate "$helper"
sudo chmod 0750 "$helper"
sudo setcap cap_net_raw=ep "$helper"
getcap "$helper"
```

The grant goes only on the production helper. Never give capabilities to the host, decoder, compiler or a user-writable copy. Do not use setuid. Recheck permissions after upgrades. The operator must sign out and sign in again after a group change.

```sh
censorate doctor
censorate interfaces
censorate profile --live lo --scope icmp --seconds 10
```

If loopback is authorized, run `ping -c 3 127.0.0.1` in another terminal during the profile. Then start `censorate ui`, select **lo** and **ICMP / v6**, start capture and repeat the ping. Stop capture, inspect the request and reply and open the export preview. If appropriate, save the retained PCAP to a private directory and reopen it with **Open**. A zero count can mean no matching traffic. A failed preflight or adapter open warrants checking local policy with the administrator.

## What stays on the machine

* The browser viewer and the read-only MCP server use separate sources. The operator chooses the file or adapter and filter at launch. MCP tools cannot switch sources or grant capture access. A client or agent can retain or transmit results under its own policy.
* No background collection or automatic capture files. The rolling viewer and agent each hold up to 4,096 frames or 16 MiB of their respective records. The viewer also has a separate input queue, a held view and an optional pin. A capture filter limits what reaches the decoder. Display filters hide rows.
* Opt into [failure history](failures.md) with **Keep failures** before capture or `censorate mcp --keep-failures` at launch. Each history keeps up to 32 redacted exchanges or 1 MiB of serialized observations in memory. Successful retries share the same byte budget. Incident reports include elapsed intervals. Save selected cases before leaving the session. A scan of a demo or file is a separate, explicit action.
* Saving a pin defaults to redacted JSON, including the capture ID, original frame numbers, lengths, layer names, opaque peers and relationships. Redaction removes addresses, raw bytes, timing and private decoded fields. Even redacted metadata can be sensitive. Sensitive snapshots and PNG exports can expose visible details. Only share reviewed evidence.
* A saved PCAP contains raw bytes and hidden rows in the retained window. The CLI `capture` stream contains raw PCAP. `analyze` emits decoded fields. Browser downloads, redirected output and client logs are controlled by the operator. Use restrictive permissions and an approved location.
* `profile` prints aggregates. Optional `--progress` writes aggregate samples to stderr. Neither saves packet contents. End active capture and close the browser tab, launcher and MCP processes when finished.

## Revoke access and remove

First stop open sessions. Revoking a file capability affects later executions. An administrator can remove an existing grant, remove the operator from the group if appropriate, then purge the package.

```sh
helper=/usr/lib/censorate/bin/censorate-capture
sudo setcap -r "$helper"
sudo gpasswd -d alice censorate
sudo apt purge censorate
```

Skip the first two administrative commands if access was never granted. A group change requires a fresh login. Remove the dedicated group only if it is empty and unused elsewhere. For a ZIP trial, delete only the extracted application folder after checking it for saved work. Neither removal procedure deletes exported evidence or agent logs. Apply your retention policy to those files separately.
