# netmon: home network intrusion monitor

A Python tool for Windows. It watches your home network and this PC for signs of intrusion, and works out what each device on the network is. It needs no installs beyond Python 3.9+ (3.11+ to use a `netmon.toml` settings file) and uses only built-in Windows tools (ping, arp and the PowerShell networking cmdlets). A Raspberry Pi version that watches every device's traffic is planned in [PLAN.md](PLAN.md).

## What it checks

| Check | Severity | What it catches |
|---|---|---|
| New devices | MEDIUM | Any MAC address that isn't in your inventory joins the LAN (a neighbour on your Wi-Fi, a rogue device) |
| Router MAC change | HIGH | The gateway's MAC changes, the classic sign of ARP spoofing / man-in-the-middle |
| Router MAC on several IPs | HIGH | Another host answers for your router's address |
| DNS change | HIGH | Your DNS servers change (DNS hijacking by malware or a compromised router) |
| New listening program | MEDIUM | A new program on this PC starts accepting network connections (backdoors, unexpected servers) |
| Risky services | MEDIUM | Telnet, FTP, RDP, VNC or WinRM is open on this PC, or Telnet/FTP is open on the router |
| Suspicious connections | HIGH | Connections to ports that malware and RATs favour (4444, 6667, 31337, …) |
| Inbound from internet | HIGH | A public IP is connected to RDP/SSH/SMB/VNC on this PC |
| Failed logons | HIGH if 5+ | Windows event 4625 bursts (password guessing). **Requires an Administrator prompt.** |

Alerts are printed, stored in `data/netmon.db` (shown in the dashboard), copied to `data/alerts.log` and shown as a Windows notification. Each alert fires once. It fires again only if the condition clears and then comes back.

## Watching for suspicious traffic

`traffic.py` runs all the time, started hidden at logon by the **netmon-traffic** scheduled task. Every 5 seconds it reads this PC's connection table, including which program owns each connection, and alerts on:

| Check | Severity | What it catches |
|---|---|---|
| Known-bad servers | HIGH | Connections to botnet command servers (abuse.ch Feodo Tracker) or criminal networks (Spamhaus DROP) |
| Malware ports | HIGH | Connections to ports like 4444, 6667 or 31337 |
| Remote access from the internet | HIGH | Someone on the internet connected to Remote Desktop, SSH, SMB, VNC… on this PC |
| Programs in risky folders | HIGH | A program running from Temp, Downloads or Public talking to the internet |
| Worm-like spreading | HIGH | An unsigned program contacting 30+ internet hosts on the same non-web port within a minute. Programs with a valid digital signature are skipped, because VPNs and game launchers legitimately do this. |
| Exposed services | MEDIUM | Someone on the internet connected to a service on this PC (port forwarding / UPnP) |
| Beaconing | MEDIUM | An unsigned program calling the same server at a steady rhythm (malware "checking in") |
| New unsigned programs | MEDIUM | An unsigned program starts talking to the internet. The first 10 minutes are spent learning which programs are normal. |
| Network sweep | MEDIUM | A program on this PC contacting 40+ devices on your network within a minute |
| Port scan | MEDIUM | Another machine probing 6+ services on this PC within a minute |
| Malware domains | HIGH | This PC looked up a domain on abuse.ch URLhaus, or a name pointing at a known-bad server. Needs the extras below. |

Some background services (antivirus, VPNs) can't be inspected without Administrator rights. For those, the watcher reads the service's program file from Windows' service list and checks that file's signature. It only does this when the file name matches the running process.

Alerts appear in the app (prefixed "Traffic:") and as Windows notifications, at most one notification a minute. An identical alert repeats at most once a day. The app's **Traffic watcher** panel shows whether the watcher is running.

The threat lists are kept in `data/threat/` and refresh once a day.

**Two optional extras:**

- **Malware-domain checks (URLhaus).** abuse.ch now requires a free Auth-Key. Create one at https://auth.abuse.ch/, save it in `data/threat/abusech-auth-key.txt`, then run `python traffic.py update-lists`.
- **DNS checks.** This version of Windows lets only elevated programs read the DNS cache. To make the watcher run as Administrator, open an **Administrator** PowerShell and run:

  ```powershell
  Set-ScheduledTask -TaskName netmon-traffic -Principal (New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -RunLevel Highest)
  ```

**Commands:**

```powershell
python traffic.py status
```
Show whether the watcher is running, what it sees right now, and which unsigned programs use the internet.

```powershell
python traffic.py ignore "Sonarr"
```
Stop program alerts for software you trust (use `unignore` to undo).

```powershell
python traffic.py update-lists
```
Refresh the threat lists now.

**Limits:** it sees only this PC's traffic. Your ASUS router's **AiProtection** (Trend Micro) protects every device at the router, and the dashboard can show whether it's on (see below).

## AiProtection status (ASUS router)

The dashboard's Overview has an **AiProtection** panel. Click **Set up** and enter the router's admin username and password. While the app is open, it signs in to the router every 30 minutes and shows:

- whether AiProtection is on
- whether each protection is on, and since when: malicious sites blocking, two-way IPS, and infected device prevention and blocking
- how many threats each protection has blocked, when the router reports it

If AiProtection or any protection is off, the Overview's attention list says so. Turn protections on at `https://<router>:8443` > **AiProtection**.

**How the login is protected:**
- It is encrypted with Windows (DPAPI) in `data/router.cred`, so only your Windows account on this PC can decrypt it. On a Pi the file is readable only by the `netmon` service account.
- It is only ever sent to the router over HTTPS (port 8443). The router's certificate is remembered on first use. If it ever changes, the login is **not** sent and the panel warns you, because something may be impersonating the router. If you reset or updated the router, just save the login again.
- After a wrong password, a login lockout or a CAPTCHA request, it stops trying until you save the login again, so it can't lock you out of your router.
- The ASUS router allows one admin session at a time, so a check may sign you out of the router's web page if you have it open.

```powershell
python router.py check
```
Check AiProtection now and print the result (`status` shows the last check; `forget` deletes the saved login).


## Identifying devices

When a device is first seen, netmon works out what it is. It uses only your local network and sends nothing to the internet:

- **Manufacturer**, from the first half of the MAC address, looked up in an offline list (`data/manuf`, from Wireshark).
- **Names the device gives itself**: Windows (NetBIOS) name, Bonjour/mDNS name, DNS name, UPnP "friendly name".
- **What it advertises**: Google Cast, AirPlay, HomeKit, printing, Sonos, Spotify Connect and similar.
- **Its UPnP description** (maker and model, e.g. "Samsung QN43QN90FAFXZA").
- **Tell-tale open ports**, e.g. 62078 (iPhone/iPad), 8060 (Roku), 9100 (printer), 1400 (Sonos).
- **The title of its built-in web page**, and its **ping TTL** (a hint at the operating system).

Each device gets a type (Phone, TV / streaming, Printer, Smart home …), a description and a confidence level. Every clue behind the guess is listed in the app. New-device alerts include the guess, e.g. *looks like: Epson ET-8550 Series (Seiko Epson)*.

Devices with a private (random) MAC address and nothing to advertise, usually phones, can only be identified as "Phone, tablet or laptop". Phones that are asleep reveal little, so wake the phone and click **Identify again**.

```powershell
python netmon.py identify aa:bb:cc:dd:ee:ff
```
Identify one device and print the evidence.

```powershell
python netmon.py identify all
```
Re-identify everything online now (about 20 seconds).

```powershell
python netmon.py update-vendors
```
Refresh the manufacturer list. It refreshes at most weekly.

## Dashboard (Network Devices app)

Double-click **Network Devices** on your desktop or in the Start menu, or run:

```powershell
python app.py
```

It opens in its own window with five tabs. Every number, bar and alert is clickable and takes you to the details.

- **Overview** shows everything at a glance:
  - an **All clear** banner, or a list of what needs your attention: devices you marked "not mine" that are online, programs hitting threat lists, high alerts, new devices, a stopped watcher or overdue scans
  - key numbers
  - an **alerts per day** chart for the last 14 days, by severity. Hover for counts, or switch to **Table**.
  - **Protection status**: which checks are on, and which need setup
  - **devices by type**: click a type to list those devices
  - **programs using the internet right now**
  - the latest alerts
- **Devices** is the device manager:
  - **New devices to review**, each showing what it looks like and why. The name and type are pre-filled from the guess, so you can correct them and choose **It's mine** or **Not mine**.
  - the full device list, with search, filters (Online / Unknown / Blocked / type) and sorting
  - click a row to see the identification evidence, click **Identify again**, rename the device, add notes, change its status or forget it
- **Traffic** shows this PC's live connections grouped by program, refreshed every 5 seconds:
  - whether each program is signed, and how many connections it has to the internet, to your network and incoming
  - anything suspicious
  - click a program to see its file, its publisher and who it's talking to (devices are shown by name), and to **ignore** it
  - the traffic watcher's status and its alerts
- **This PC** shows network details (IP, router, DNS), the background tasks and when they last and next run, how fresh the threat lists are, and every program accepting connections.
- **Alerts** is the full alert history, searchable, with filters for severity, source (network scan or traffic watcher) and time range.

The **Scan now** button runs a scan, which takes about 30 seconds.

**Not mine** marks a device as an intruder. Every scan that finds it online then raises a HIGH alert and a desktop notification. The app can't kick a device off your network. Block it in your router's admin page and change your Wi-Fi password.

The app's icon is `netmon.ico`. The desktop shortcut and the app window both use it. To redraw it after changing the design, run `python make_icon.py`.

The dashboard page is `netmonitor/web/ui.html`; `app.py` serves it and its data. The app runs only on this PC: it listens on `127.0.0.1:8765` and can't be reached from other machines. It stops by itself a couple of minutes after you close the window. The background scans keep running whether the app is open or not.

## Usage

```powershell
python netmon.py scan
```
Run one pass. The first run records everything as your trusted baseline.

```powershell
python netmon.py devices
```
List every device seen. **UNKNOWN** marks one you haven't approved.

```powershell
python netmon.py trust aa:bb:cc:dd:ee:ff --name "Kids iPad"
```
Approve a device and give it a name. `trust all` approves every unknown device.

```powershell
python netmon.py listeners
```
Show the programs on this PC that accept connections.

```powershell
python netmon.py watch --interval 300
```
Scan every 5 minutes until you press Ctrl+C.

```powershell
python netmon.py baseline
```
Accept the current router, DNS, devices and ports as normal. Run it after you replace your router or change DNS on purpose.

```powershell
python netmon.py forget aa:bb:cc:dd:ee:ff
```
Remove a device from the inventory.

Add `--no-toast` before the command to turn off desktop notifications.

## Run it automatically

A Task Scheduler task named **netmon** runs `pythonw netmon.py scan` every 15 minutes as your user, with no console window. Notifications appear while you're logged in. Every alert is also stored in `data/netmon.db` and copied to `data/alerts.log`.

A second task, **netmon-traffic**, starts the traffic watcher at logon and restarts it if it stops.

The scan task doesn't run elevated, so the failed-logon check is off. To turn it on, open an **Administrator** PowerShell and run:

```powershell
Set-ScheduledTask -TaskName netmon -Principal (New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -RunLevel Highest)
```

To run a scan right away:

```powershell
Start-ScheduledTask -TaskName netmon
```

To remove the task:

```powershell
Unregister-ScheduledTask -TaskName netmon -Confirm:$false
```

## Running it on a Raspberry Pi

On a Pi, netmon runs as two background services: a scan every 15 minutes, and the dashboard, always on and reachable from any computer on your network over HTTPS, with a password. The per-program traffic watcher is Windows-only.

Requires Raspberry Pi OS Trixie or Bookworm (Python 3.11+). **Step-by-step setup and hardware requirements: [docs/raspberry-pi.md](docs/raspberry-pi.md).** In short, copy this folder to the Pi, then:

```sh
sudo ./deploy/pi/install.sh
```

It asks for a dashboard password, starts both services and prints the dashboard address (for example `https://192.168.50.2:8765`). The certificate belongs to the Pi itself, so your browser warns that it isn't trusted the first time. Check the fingerprint the installer printed, then continue.

To bring over the names, notes and trust decisions you made on Windows, copy `data\netmon.db` from the PC to the Pi and add `--import-devices netmon.db` to the install command (running the installer again later works too). Names you already set on the Pi are kept unless you add `--overwrite`.

On the Pi, use the `netmon` command instead of `python netmon.py`: `netmon devices`, `netmon trust MAC --name "..."`, `netmon password`, `netmon router status`, `netmon status`, `netmon log -f`. Set up the router login from the dashboard, as on Windows. Settings are in `/etc/netmon/netmon.toml`; restart with `sudo systemctl restart netmon-web` after changing them. To update, copy the new version over and run the installer again; your data and settings are kept. To remove it, run `sudo ./deploy/pi/uninstall.sh` (add `--purge` to delete the data too).

The services run under their own `netmon` account, which can't log in, can't use sudo and can write only to `/var/lib/netmon`. Being in the `systemd-journal` group lets them see failed SSH logins. The saved router login (`router.cred`) is readable only by that account; Linux has no equivalent of Windows' per-user encryption for it.

## Where things are

`netmon.py`, `traffic.py`, `app.py` and `router.py` are small entry points kept for the scheduled tasks and the desktop shortcut. The code is in the `netmonitor` package:

| Path | What it holds |
|---|---|
| `netmonitor/core/` | settings, the SQLite database, alerts, shared helpers |
| `netmonitor/platform/` | everything specific to the operating system: `windows.py` (PowerShell, Win32 APIs, DPAPI, notifications) and `linux.py` (started for the Raspberry Pi) |
| `netmonitor/scan.py` | the network scan and its checks |
| `netmonitor/traffic.py` | the traffic watcher |
| `netmonitor/threats.py` | threat lists |
| `netmonitor/identify.py` | device identification |
| `netmonitor/router.py` | ASUS AiProtection status |
| `netmonitor/web/` | the dashboard server and page |

**Data.** Everything netmon knows is in `data/netmon.db`, an SQLite database: devices, alerts, listening programs, the traffic watcher's programs and ignore list, and router status. The scan, the traffic watcher, the dashboard and the commands can all use it at the same time without overwriting each other's changes. The first time the new version runs, it imports the old `state.json`, `traffic.json`, `router.json` and `alerts.log`, then renames the JSON files to `*.pre-sqlite`. Nothing is deleted. `data/alerts.log` is still written, as a plain-text copy.

**Settings.** Copy `netmon.example.toml` to `netmon.toml` to change thresholds, the dashboard port or notifications. Leave out anything you want to keep at its default.

**Tests.** Run the tests with:

```powershell
python -m unittest discover -s tests -t .
```

They use recorded tool output and a throwaway data folder, so they don't touch your network or your real data.

## Tips

- **Review the first baseline.** It assumes everything on the network right now belongs to you. Go through `devices` and use `forget` on anything you don't recognise. Phones, smart-home gadgets and TVs often sleep through the first sweep, so expect a few "new device" alerts for your own kit in the first day or two. Approve them with `trust`.
- **"random MAC"** means the device uses a private Wi-Fi address (normal for iPhones, Android and Windows laptops). These devices can come back as "new" when the address rotates.
- **Limits:** it sees devices on your own subnet only, and it watches the ports and logons of this PC only. It is not a substitute for keeping the router firmware updated, using a strong Wi-Fi password (WPA2/WPA3) and turning off WPS and UPnP on the router.

## Licence

Copyright (C) 2026 Fred Feldman

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [GNU General Public License](LICENSE) for more details.

SPDX-License-Identifier: GPL-3.0-or-later
