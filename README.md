# Network Monitor

A home-network intrusion monitor for Windows and the Raspberry Pi. It finds every device on your network and works out what it is, watches which programs on your PC connect where, checks your ASUS router's AiProtection, and shows it all in one dashboard.

It's written in plain Python 3 with no packages to install. It uses only the tools built into Windows (or Linux on the Pi). The one exception is the optional packet sensor, which needs Wireshark.

**Version 1.0.0** · [Quick start](QuickStart.md) · [User manual](UserManual.md) · [Raspberry Pi guide](docs/raspberry-pi.md) · Licence: GPL-3.0-or-later

![The dashboard's Overview tab: devices online, alerts over the last 14 days, router AiProtection status, protection checks and devices by type](docs/images/dashboard.png)

*The Overview tab, shown with example data.*

## Features

- **Network scan, every 15 minutes.** Alerts on new devices, devices you've marked as not yours coming back, ARP spoofing (a change to your router's hardware address), DNS changes, new programs accepting connections on your PC, and risky services such as Telnet or Remote Desktop.
- **Device identification.** Names each device's maker, model and type from its hardware address, the names it announces, the services it offers and its open ports. It uses only your own network.
- **Traffic watcher.** Watches this PC's connections all the time, program by program. Alerts on connections to known botnet servers (abuse.ch Feodo Tracker) and criminal networks (Spamhaus DROP), unsigned programs going online, programs running from Temp or Downloads, worm-like spreading, network sweeps, port scans and "beaconing". With Wireshark installed, an optional packet sensor also checks every DNS lookup and the site name of each HTTPS connection ([setup](UserManual.md#packet-sensor-wireshark)).
- **Router AiProtection status.** Shows whether each of your ASUS router's protections is on, and how many threats it has blocked. The router login is encrypted and sent only to the router, over HTTPS.
- **Dashboard.** Overview, Devices, Traffic, This PC and Alerts tabs. Name devices, mark them as yours or not, ignore programs you trust, and search the alert history.
- **Alerts** appear in the dashboard and as desktop notifications, and are kept in the history.

## Quick start (Windows)

You need Python 3.9 or newer (3.11 or newer for a settings file).

```powershell
git clone https://github.com/fredfeldman/NetworkMonitor.git
```

```powershell
cd NetworkMonitor
```

```powershell
python netmon.py scan
```

```powershell
python app.py
```

The first scan treats everything on your network as yours. Review the devices in the dashboard and name them. To run the scan every 15 minutes and the traffic watcher at logon, follow the [quick start guide](QuickStart.md).

## Quick start (Raspberry Pi)

On Raspberry Pi OS Trixie or Bookworm, copy the folder to the Pi and run:

```sh
sudo ./deploy/pi/install.sh
```

The scan and dashboard then run as services, with the dashboard reachable from your network over HTTPS and protected by a password. The traffic watcher is Windows-only. See the [Raspberry Pi guide](docs/raspberry-pi.md) for hardware and step-by-step setup.

## Documentation

| Document | What's in it |
|---|---|
| [QuickStart.md](QuickStart.md) | Get it running in about 10 minutes, and what to do about your first alerts |
| [UserManual.md](UserManual.md) | Setup, the dashboard, everyday tasks, every alert and what to do about it, settings, commands, privacy and troubleshooting |
| [docs/raspberry-pi.md](docs/raspberry-pi.md) | Hardware, installing on a Pi, everyday use and security settings |
| [PLAN.md](PLAN.md) | The roadmap for the Raspberry Pi version |
| [netmon.example.toml](netmon.example.toml) | Every setting, with its default |
| [SECURITY.md](SECURITY.md) | How to report a security problem privately |

## Project layout

`netmon.py`, `traffic.py`, `app.py` and `router.py` are small entry points kept for the scheduled tasks and shortcuts. The code is in the `netmonitor` package:

| Path | What it holds |
|---|---|
| `netmonitor/core/` | Settings, the SQLite database, alerts, shared helpers |
| `netmonitor/platform/` | Operating-system specifics: `windows.py` (PowerShell, Win32 APIs, DPAPI, notifications) and `linux.py` (Raspberry Pi) |
| `netmonitor/scan.py` | The network scan and its checks |
| `netmonitor/traffic.py` | The traffic watcher |
| `netmonitor/sniffer.py` | The traffic watcher's optional packet sensor (Wireshark's tshark) |
| `netmonitor/threats.py` | Threat lists |
| `netmonitor/procs.py` | Finds the program behind each connection |
| `netmonitor/identify.py` | Device identification |
| `netmonitor/router.py` | ASUS AiProtection status |
| `netmonitor/web/` | The dashboard server and page |
| `deploy/pi/` | The Raspberry Pi installer, uninstaller and services |
| `tests/` | Unit tests |

Runtime data (devices, alerts, threat lists, the saved router login) goes in `data/`, which is never committed.

## Tests

```powershell
python -m unittest discover -s tests -t .
```

The tests use recorded tool output and a throwaway data folder, so they don't touch your network or your real data.

## Licence

Copyright (C) 2026 Fred Feldman

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [GNU General Public License](LICENSE) for more details.

SPDX-License-Identifier: GPL-3.0-or-later
