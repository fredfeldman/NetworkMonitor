# Network Monitor user manual

Version 1.0.0

This manual explains how to set up Network Monitor, read its dashboard, act on its alerts and change its settings. To get going in a few minutes, see the [quick start guide](QuickStart.md). For a short overview of the project, see the [README](README.md). To run it on a Raspberry Pi, see [Running netmon on a Raspberry Pi](docs/raspberry-pi.md).

## Contents

1. [What it does](#1-what-it-does)
2. [Setting it up on Windows](#2-setting-it-up-on-windows)
3. [The dashboard](#3-the-dashboard)
4. [Everyday tasks](#4-everyday-tasks)
5. [Alerts and what to do about them](#5-alerts-and-what-to-do-about-them)
6. [How devices are identified](#6-how-devices-are-identified)
7. [Router AiProtection status](#7-router-aiprotection-status)
8. [Settings](#8-settings)
9. [Command reference](#9-command-reference)
10. [Running on a Raspberry Pi](#10-running-on-a-raspberry-pi)
11. [Your data and privacy](#11-your-data-and-privacy)
12. [Troubleshooting](#12-troubleshooting)
13. [Removing it](#13-removing-it)

## 1. What it does

Network Monitor watches your home network and your PC for signs of intrusion. It has four parts:

| Part | What it does | When it runs |
|---|---|---|
| **Network scan** | Finds every device on your network, works out what each one is, and checks your router, DNS and this PC's open ports | Every 15 minutes |
| **Traffic watcher** | Watches which programs on this PC connect where, and checks those connections against botnet and criminal-network lists | All the time, from logon |
| **Router check** | Reads whether your ASUS router's AiProtection is switched on | Every 30 minutes while the dashboard is open |
| **Dashboard** | Shows all of the above in one window, and lets you name devices and act on alerts | When you open it |

When something looks wrong, you get an **alert**. Alerts appear in the dashboard and as Windows notifications, and are saved in the alert history.

What it can't do:
- It can't block devices or connections. It tells you about them, and you block them in your router.
- On Windows it sees only this PC's traffic, not other devices' traffic. Your router's AiProtection covers the whole network.
- It sees only devices on your own network (your subnet).

## 2. Setting it up on Windows

### 2a. What you need

- Windows 10 or 11.
- Python 3.9 or newer. 3.11 or newer is needed only to use a settings file (`netmon.toml`). Python from the Microsoft Store or from python.org both work. Nothing else needs to be installed.

### 2b. Get the code

Put the project folder somewhere permanent, for example `D:\source\repos\NetworkMonitor`. The scheduled tasks and shortcut point at this folder, so don't move it afterwards. All the commands in this manual run from inside it.

### 2c. Run the first scan

```powershell
python netmon.py scan
```

The first scan takes about 30 seconds. It treats everything it finds as yours and saves it as your **baseline**: your devices, your router's address, your DNS servers and the programs accepting connections on this PC. Later scans alert you about anything that differs from the baseline.

### 2d. Review your devices

```powershell
python netmon.py devices
```

Look through the list. Give each device a name you'll recognise, either in the dashboard or with `trust`:

```powershell
python netmon.py trust aa:bb:cc:dd:ee:ff --name "Kids iPad"
```

If you see something you don't recognise, don't trust it. Remove it from the baseline so it alerts you next time it appears:

```powershell
python netmon.py forget aa:bb:cc:dd:ee:ff
```

Phones, TVs and smart-home gadgets often sleep through the first scan. Expect a few "new device" alerts for your own things in the first day or two, and approve them as they come in.

### 2e. Make it run automatically

Open PowerShell in the project folder and run the following. It creates the two background tasks.

The network scan, every 15 minutes:

```powershell
$dir = (Get-Location).Path
$py = (Get-Command pythonw.exe).Source
$action = New-ScheduledTaskAction -Execute $py -Argument "`"$dir\netmon.py`" scan" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName netmon -Action $action -Trigger $trigger -Settings $settings
```

The traffic watcher, started at logon and restarted if it stops:

```powershell
$dir = (Get-Location).Path
$py = (Get-Command pythonw.exe).Source
$action = New-ScheduledTaskAction -Execute $py -Argument "`"$dir\traffic.py`"" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0 -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName netmon-traffic -Action $action -Trigger $trigger -Settings $settings
Start-ScheduledTask -TaskName netmon-traffic
```

`pythonw.exe` runs both without a console window.

### 2f. Add a desktop shortcut

```powershell
$dir = (Get-Location).Path
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut("$([Environment]::GetFolderPath('Desktop'))\Network Devices.lnk")
$lnk.TargetPath = (Get-Command pythonw.exe).Source
$lnk.Arguments = "`"$dir\app.py`""
$lnk.WorkingDirectory = $dir
$lnk.IconLocation = "$dir\netmon.ico"
$lnk.Save()
```

To add it to the Start menu as well, copy `Network Devices.lnk` from your desktop to `%APPDATA%\Microsoft\Windows\Start Menu\Programs`.

### 2g. Optional extras

| Extra | What it adds | How to turn it on |
|---|---|---|
| Router AiProtection status | Shows whether your ASUS router's protections are on | Dashboard > Overview > AiProtection > **Set up**. See [section 7](#7-router-aiprotection-status). |
| Malware-domain checks | Alerts when this PC looks up a known malware site (abuse.ch URLhaus) | Get a free Auth-Key at https://auth.abuse.ch/, save it in `data\threat\abusech-auth-key.txt`, then run `python traffic.py update-lists`. Also needs the next row. |
| DNS lookup checks | Lets the traffic watcher read which sites this PC looks up | Run the watcher as Administrator (below) |
| Failed-logon checks | Alerts on bursts of wrong Windows passwords | Run the scan as Administrator (below) |
| Packet sensor (Wireshark) | Reads every DNS lookup as it happens, and the site name of each HTTPS connection with the program that opened it. Checks both against the malware-domain list. Doesn't need Administrator. | See [Packet sensor](#packet-sensor-wireshark) below |

To run a task as Administrator, open an **Administrator** PowerShell and run the command for that task:

```powershell
Set-ScheduledTask -TaskName netmon-traffic -Principal (New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -RunLevel Highest)
```

```powershell
Set-ScheduledTask -TaskName netmon -Principal (New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -RunLevel Highest)
```

#### Packet sensor (Wireshark)

The traffic watcher normally reads the connection table every 5 seconds, so it misses connections that open and close in between, and it sees DNS lookups only through the DNS cache. The packet sensor uses Wireshark's command-line tool, tshark, to read those from the network itself:

- **every DNS lookup** and its answer, checked against the malware-domain and botnet lists
- **the site name of each HTTPS connection**, with the program that opened it, checked against the malware-domain list.

Most of what it catches comes from the **malware-domain list**, which needs a free abuse.ch Auth-Key (see the table above). Without the key, it can only check where each lookup points against the botnet and criminal-network lists, and `traffic.py status` shows `0 malware domains`.

To turn it on:

1. **Install [Wireshark](https://www.wireshark.org/), including Npcap.** In the Npcap installer, leave "Restrict Npcap driver's access to Administrators only" unticked, or the watcher will need to run as Administrator.
2. **Update Network Monitor.** Version 1.0.0 doesn't include the packet sensor, and older versions ignore the setting without any warning. In the project folder, run:

   ```powershell
   git switch main
   ```

   ```powershell
   git pull
   ```

   Run every command in this list from the project folder (the one with `traffic.py` in it), because that's where Network Monitor looks for `netmon.toml`.
3. **Add the malware-domain list**, if you haven't already: get a free Auth-Key at https://auth.abuse.ch/, save it in `data\threat\abusech-auth-key.txt`, then run `python traffic.py update-lists`.
4. **Turn the sensor on in `netmon.toml`**, in the project folder. If you don't have a `netmon.toml` yet, create one:

   ```powershell
   Set-Content -Encoding utf8 netmon.toml "[traffic]`npacket_sensor = true"
   ```

   If you already have a `netmon.toml`, don't run that, because it would replace your settings. Open the file and add `packet_sensor = true` under its `[traffic]` heading (add the heading if it isn't there). Settings files need Python 3.11 or newer.
5. **Restart the traffic watcher:**

   ```powershell
   Stop-ScheduledTask -TaskName netmon-traffic; Start-ScheduledTask -TaskName netmon-traffic
   ```

6. **Check it's working:**

   ```powershell
   python traffic.py status
   ```

   Within about 30 seconds this shows `Packet sensor: on`, and how many DNS lookups and HTTPS site names it has read. In the dashboard it appears under **Traffic watcher** on the **Traffic** tab, and as a row on the **Overview**. If the output has no `Packet sensor` line at all, the watcher is still running a version without the sensor: go back to step 2.

By default it watches every connected network adapter, because a VPN carries the readable traffic on its own adapter. Set `capture_interfaces` to watch only some. It runs tshark with its own settings in `data\tshark`, so your Wireshark profile doesn't affect it.

What it doesn't do: it doesn't read page contents (HTTPS is encrypted), it doesn't record or save packets, and it doesn't see sites that hide their name, such as those using Encrypted Client Hello or HTTP/3 (QUIC). A program that runs for less than a second may have closed before the sensor can name it. The alert then says so.

## 3. The dashboard

Open it from the **Network Devices** shortcut, or run:

```powershell
python app.py
```

It opens in its own window. If it's already running, this just brings the window back. The dashboard is reachable only from this PC, at `http://127.0.0.1:8765`. It closes itself about two and a half minutes after you close the window. The background scans and the traffic watcher keep running whether it's open or not.

Almost every number, bar and alert can be clicked to see the details behind it.

### Overview

- **The banner** says **All clear**, or lists what needs your attention: devices you marked "Not mine" that are online, programs connecting to listed servers, HIGH alerts, new devices to review, a stopped traffic watcher, overdue scans, or router protections that are off.
- **Key numbers**: devices online, new devices, programs online, alerts today.
- **Alerts per day** for the last 14 days, by severity. Hover over a bar for the counts, or click **Table** to see the numbers.
- **Protection status**: which checks are running and which still need setting up.
- **AiProtection**: your router's protection status (see [section 7](#7-router-aiprotection-status)).
- **Devices by type**: click a type to list those devices.
- **Programs using the internet right now**.
- **Latest alerts**.

### Devices

- **New devices to review** shows each device that appeared since you last looked, what it seems to be, and why. The name and type are filled in from the guess. Correct them if needed, then choose **It's mine** or **Not mine**.
- **The device list** can be searched, sorted and filtered by Online, Unknown, Blocked or type.
- **Click a device** to see the evidence for what it is, rename it, change its type, add notes, change its status, run **Identify again**, or **Forget** it.

### Traffic

Shows this PC's live connections, grouped by program, updated every 5 seconds.

- For each program: whether it's **Signed**, **Unsigned** or **Protected** (a Windows-protected service whose file can't be read), and how many connections it has to the internet, to your network and incoming.
- Anything suspicious is highlighted.
- **Click a program** to see its file, its publisher, and who it's talking to (your own devices are shown by name). You can **Ignore** it from here.
- **Traffic watcher** shows whether the watcher is running and how fresh its threat lists are.

### This PC

Your network details (IP address, router, DNS servers), the background tasks and when they last ran and run next, the threat lists, and every program accepting network connections on this PC.

### Alerts

The full alert history. Filter it by severity, by source (**Network** for the scan, **Traffic** for the watcher), by text and by time range.

### Scan now

The **Scan now** button runs a network scan straight away. It takes about 30 seconds.

## 4. Everyday tasks

### A new device appeared

1. Open **Devices**. The device is under **New devices to review**.
2. Look at what it seems to be. If you're not sure, check which of your devices was recently switched on or reconnected. Phones with private Wi-Fi addresses show only as "Phone, tablet or laptop". Wake the phone and click **Identify again** to learn more.
3. If it's yours, correct the name and type and click **It's mine**.
4. If it isn't yours, click **Not mine**. See [below](#a-device-isnt-yours).

### A device isn't yours

**Not mine** marks the device as an intruder. Every scan that finds it online then raises a HIGH alert and a notification.

Network Monitor can't remove a device from your network. To do that:
1. Block it in your router's admin page. On an ASUS router this is under **Network Map** > **Clients**.
2. Change your Wi-Fi password, and turn off WPS on the router.

### An unsigned program started using the internet

Most legitimate software is digitally signed by its publisher, but some isn't. Self-hosted tools and many open-source programs aren't, for example.

1. Open **Traffic** and click the program to see its file location.
2. If you installed it and the location makes sense (for example under `Program Files` or `ProgramData`), ignore it. Click **Ignore**, or run:

   ```powershell
   python traffic.py ignore "Sonarr"
   ```

3. If you don't recognise it, or it runs from Temp or Downloads, don't ignore it. Scan the PC with your antivirus.

Ignoring a program stops the "unsigned program", worm-spreading and network-sweep alerts for it. Ignoring also stops **threat-list** alerts, but only for programs with a valid digital signature. An ignored unsigned program still alerts you if it connects to a known botnet or criminal network. To stop ignoring a program:

```powershell
python traffic.py unignore "Sonarr"
```

### You changed your router or DNS on purpose

After replacing the router or changing DNS servers yourself, accept the new setup as normal:

```powershell
python netmon.py baseline
```

### Remove old alerts

The dashboard doesn't delete alerts. They're stored in `data\netmon.db`, with a plain-text copy in `data\alerts.log`. The alert chart and lists show only the most recent alerts.

## 5. Alerts and what to do about them

Each alert has a severity:
- **HIGH**: look at it now.
- **MEDIUM**: worth a look today.

The scan raises each alert once. It raises it again only if the problem goes away and then comes back. The traffic watcher repeats an identical alert at most once a day, and shows at most one notification a minute.

### Network scan alerts

| Alert | Severity | What it means | What to do |
|---|---|---|---|
| New device on network | MEDIUM | A device that isn't in your list joined the network | See [A new device appeared](#a-new-device-appeared) |
| Device marked "Not mine" is online | HIGH | An intruder you flagged is back | Block it in the router and change your Wi-Fi password |
| Router MAC address changed | HIGH | Something else may be pretending to be your router (ARP spoofing) | If you didn't replace the router, disconnect from Wi-Fi and check the router's client list |
| Router address on several devices | HIGH | Another device answers for your router's address | As above |
| DNS servers changed | HIGH | Malware or a compromised router may be redirecting your lookups | Check the router's DNS settings. If you changed them yourself, run `python netmon.py baseline`. |
| New program accepting connections | MEDIUM | A program on this PC started listening for network connections | If you just installed something that does this, run `python netmon.py baseline`. Otherwise, check the program. |
| Risky service open | MEDIUM | Telnet, FTP, Remote Desktop, VNC or WinRM is open on this PC, or Telnet/FTP is open on the router | Turn it off unless you use it |
| Suspicious connection | HIGH | This PC is connected to a port malware favours (such as 4444, 6667, 31337) | Check the program, and scan for malware |
| Remote access from the internet | HIGH | Someone on the internet is connected to Remote Desktop, SSH, file sharing or VNC on this PC | Disconnect from the network if you don't expect it, and check the router's port forwarding |
| Failed logons | HIGH (5 or more) | Repeated wrong Windows passwords (needs Administrator, see [2g](#2g-optional-extras)) | Check who's trying to log on |
| Disk nearly full | MEDIUM | The disk holding the data is 90% full or more | Free up space, or the monitor will stop recording |
| Running hot (Raspberry Pi) | MEDIUM | The Pi is at 80 °C or more | Check its cooler and airflow |
| Power supply too weak (Raspberry Pi) | MEDIUM | The Pi detected under-voltage | Use the official 27 W USB-C power supply |

### Traffic watcher alerts

These are labelled **Traffic** in the dashboard.

| Alert | Severity | What it means | What to do |
|---|---|---|---|
| Connected to a botnet server or criminal network | HIGH | A program connected to an address on the abuse.ch Feodo Tracker or Spamhaus DROP list | If you don't recognise the program, disconnect the PC from the network and run a malware scan. VPN apps sometimes trip this when they connect to servers on rented address ranges; check the program is genuine (Traffic tab > its publisher). |
| Malware port | HIGH | A program connected to a port malware favours | Check the program |
| Program in a temporary or download folder | HIGH | A program running from Temp, Downloads or Public is using the internet | Installers and uninstallers do this briefly. Otherwise, scan for malware. |
| Remote access from the internet | HIGH | Someone on the internet connected to a remote-access service on this PC | As in the scan table |
| Worm-like spreading | HIGH | An unsigned program contacted 30 or more internet hosts on the same unusual port within a minute | Check the program. Signed programs are skipped, because VPNs and game launchers do this legitimately. |
| Malware domain | HIGH | This PC looked up a site on the URLhaus list (needs the extras in [2g](#2g-optional-extras)) | Find which program made the lookup, and scan for malware |
| Encrypted connection to a malware domain | HIGH | A program opened an HTTPS connection to a site on the URLhaus list (needs the packet sensor and an abuse.ch Auth-Key, see [2g](#2g-optional-extras)) | If you don't recognise the program, disconnect the PC from the network and run a malware scan |
| Exposed service | MEDIUM | Someone on the internet connected to a service on this PC, usually through port forwarding or UPnP | Turn off the port forward, or UPnP on the router, unless you need it |
| Beaconing | MEDIUM | An unsigned program contacts the same server at a steady rhythm, the way malware checks in with its controller | Many legitimate tools poll on a timer too (TV guide or media downloaders, for example). Ignore it if you know the program. |
| New unsigned program | MEDIUM | An unsigned program started using the internet. The watcher learns what's normal for its first 10 minutes. | See [An unsigned program started using the internet](#an-unsigned-program-started-using-the-internet) |
| Network sweep | MEDIUM | A program on this PC contacted 40 or more devices on your network within a minute | Check the program. Network scanners and media servers can do this. |
| Port scan | MEDIUM | Another device probed 6 or more services on this PC within a minute | Find the device in **Devices** and check whether it's yours |

## 6. How devices are identified

When a device first appears, Network Monitor works out what it is. It uses only your own network and sends nothing to the internet. It looks at:

- **The manufacturer**, from the first half of the device's hardware (MAC) address, using an offline list from Wireshark.
- **Names the device gives itself**: its Windows name, Bonjour name, DNS name and UPnP name.
- **What it advertises**: Google Cast, AirPlay, HomeKit, printing, Sonos, Spotify Connect and similar.
- **Its UPnP description**, which often gives the maker and model.
- **Tell-tale open ports**, such as 62078 (iPhone or iPad), 8060 (Roku), 9100 (printer) or 1400 (Sonos).
- **Its built-in web page title**, and how it answers a ping (a hint at its operating system).

Each device gets a type, a description and a confidence level. The dashboard lists every clue behind the guess.

**Private (random) addresses.** Most phones, and many laptops and watches, use a private Wi-Fi address that changes from time to time. These devices can show as "new" again when it changes, and can be hard to identify. Wake the device and click **Identify again**.

## 7. Router AiProtection status

If you have an ASUS router with AiProtection, the dashboard can show whether it's protecting your network.

**Setting it up.** In the dashboard, go to **Overview** > **AiProtection** > **Set up**, and enter the router's admin username and password. While the dashboard is open, it then checks the router every 30 minutes and shows:

- whether AiProtection is on
- whether each protection is on, and since when: malicious site blocking, two-way IPS, and infected device prevention
- how many threats each protection has blocked, where the router reports it

If any protection is off, the Overview banner says so. Turn protections on in your router's admin page under **AiProtection**.

**How your router login is kept safe:**
- It's encrypted with your Windows account (DPAPI), so only you, on this PC, can read it.
- It's sent only to your router, and only over HTTPS. The router's certificate is remembered the first time. If it ever changes, the login isn't sent and the dashboard warns you. If you reset or updated the router, just enter the login again.
- After a wrong password, a lockout or a CAPTCHA, it stops trying until you enter the login again, so it can't lock you out of the router.

ASUS routers allow one admin session at a time, so a check may sign you out of the router's admin page if you have it open.

## 8. Settings

The defaults suit most homes. To change them, copy `netmon.example.toml` to `netmon.toml` in the project folder and edit the values you want to change. Leave out anything you want to keep at its default. This needs Python 3.11 or newer.

| Setting | Default | What it controls |
|---|---|---|
| `[scan] max_sweep_hosts` | 1024 | The largest network it will ping-sweep |
| `[scan] watch_interval` | 300 | Seconds between scans for `netmon.py watch` |
| `[traffic] interval` | 5 | Seconds between reads of the connection table |
| `[traffic] list_refresh_hours` | 24 | How often threat lists are refreshed |
| `[traffic] learning_minutes` | 10 | Learning time before "new unsigned program" alerts start |
| `[traffic] alert_repeat_hours` | 24 | How often an identical traffic alert can repeat |
| `[traffic] fanout_limit` | 30 | Hosts on one port within a minute that count as worm-like spreading |
| `[traffic] lan_sweep_limit` | 40 | Devices within a minute that count as a network sweep |
| `[traffic] inscan_ports` | 6 | Services probed within a minute that count as a port scan |
| `[traffic] packet_sensor` | false | Also read DNS lookups and HTTPS site names with Wireshark's tshark. See [Packet sensor](#packet-sensor-wireshark). |
| `[traffic] tshark` | empty | Where tshark is. Empty looks on the PATH and in `C:\Program Files\Wireshark`. |
| `[traffic] capture_interfaces` | empty | Adapters the packet sensor watches, such as `["Wi-Fi"]`. Empty watches every connected adapter. |
| `[dashboard] host` | `127.0.0.1` | Where the dashboard listens. Anything else makes it reachable from your network and requires a password (`python app.py set-password`). |
| `[dashboard] port` | 8765 | The dashboard's port |
| `[dashboard] idle_shutdown` | 150 | Seconds after the window closes before it stops. 0 keeps it running. |
| `[dashboard] tls_cert`, `tls_key` | empty | Certificate files for HTTPS |
| `[dashboard] allowed_hosts` | empty | Extra names the dashboard answers to, such as a Tailscale name |
| `[router] check_minutes` | 30 | Minutes between AiProtection checks |
| `[notify] desktop` | true | Windows notifications |

Restart the dashboard and traffic watcher after changing settings. The next scan picks them up by itself.

## 9. Command reference

Run these from the project folder. Add `--no-toast` straight after the script name to turn off notifications for that run.

### Network scan (`netmon.py`)

| Command | What it does |
|---|---|
| `python netmon.py scan` | Run all checks once |
| `python netmon.py watch --interval 300` | Scan every 5 minutes until you press Ctrl+C |
| `python netmon.py devices` | List every device seen. **UNKNOWN** marks devices you haven't approved. |
| `python netmon.py trust MAC --name "Name"` | Approve a device and name it. `trust all` approves every unknown device. |
| `python netmon.py forget MAC` | Remove a device from the list |
| `python netmon.py listeners` | List programs on this PC that accept connections |
| `python netmon.py baseline` | Accept the current router, DNS, devices and ports as normal |
| `python netmon.py identify MAC` | Work out what a device is and print the evidence |
| `python netmon.py identify all` | Re-identify every online device (about 20 seconds) |
| `python netmon.py update-vendors` | Refresh the manufacturer list (at most weekly) |
| `python netmon.py import-devices FILE` | Copy device names and decisions from another `netmon.db` |

Add `--no-identify` to skip identifying new devices during a scan.

### Traffic watcher (`traffic.py`)

| Command | What it does |
|---|---|
| `python traffic.py` | Run the watcher (the scheduled task does this) |
| `python traffic.py status` | Show whether it's running, what it sees now, and which unsigned programs use the internet |
| `python traffic.py ignore NAME` | Ignore a program, by name or full path |
| `python traffic.py unignore NAME` | Stop ignoring it |
| `python traffic.py update-lists` | Refresh the threat lists now |

### Router (`router.py`)

| Command | What it does |
|---|---|
| `python router.py status` | Show the last AiProtection check |
| `python router.py check` | Check now |
| `python router.py forget` | Delete the saved router login |

### Dashboard (`app.py`)

| Command | What it does |
|---|---|
| `python app.py` | Open the dashboard |
| `python app.py --no-window` | Start the dashboard without opening a window |
| `python app.py set-password` | Set the dashboard password (needed only when it's reachable from other machines) |

### Scheduled tasks

| Command | What it does |
|---|---|
| `Start-ScheduledTask -TaskName netmon` | Run a scan now |
| `Start-ScheduledTask -TaskName netmon-traffic` | Start the traffic watcher |
| `Get-ScheduledTask netmon*` | Check both tasks |

## 10. Running on a Raspberry Pi

A Raspberry Pi can run the network scan and the dashboard around the clock, so you don't need a PC switched on. The dashboard is then reachable from any computer on your network, over HTTPS and with a password. The traffic watcher is Windows-only, because it watches the programs on one PC.

Setup takes about 20 minutes and is described step by step in [Running netmon on a Raspberry Pi](docs/raspberry-pi.md). It covers the hardware, installing Raspberry Pi OS (Trixie recommended), the installer, carrying over your device names from Windows, and everyday commands.

## 11. Your data and privacy

**Where your data is.** Everything is kept in the project's `data` folder:

| File | What it holds |
|---|---|
| `netmon.db` | Devices, alerts, listening programs, the traffic watcher's programs and ignore list, router status |
| `alerts.log` | A plain-text copy of every alert |
| `router.cred` | Your encrypted router login |
| `manuf` | The manufacturer list |
| `threat\` | The threat lists, and your abuse.ch Auth-Key if you added one |
| `tshark\` | The packet sensor's own Wireshark settings (normally empty) |

To back up, copy the `data` folder. The router login in `router.cred` can be decrypted only by your Windows account on this PC, so you'll need to enter it again on another PC.

**What leaves your PC.** Network Monitor contacts only:
- **abuse.ch** and **Spamhaus**, once a day, to download the threat lists
- **Wireshark's website**, at most once a week, to download the manufacturer list
- **your router**, for the AiProtection check, if you set it up

It never sends your devices, alerts or traffic anywhere. The packet sensor, if you turn it on, reads only DNS names, HTTPS site names, addresses and ports. It never stores packets.

## 12. Troubleshooting

| Problem | What to try |
|---|---|
| The dashboard says the traffic watcher has stopped | Run `Start-ScheduledTask -TaskName netmon-traffic`. If it stops again, run `python traffic.py` in a console to see the error. |
| The dashboard window doesn't open | Run `python app.py` in a console to see the error. If another program uses port 8765, change `[dashboard] port` in `netmon.toml`. |
| Scans are overdue | Check the **netmon** task in Task Scheduler. Scans don't run while the PC is asleep. |
| My own phone keeps showing as new | It uses a private Wi-Fi address that changes. Turn off private addressing for your home network in the phone's Wi-Fi settings, or approve it again. |
| "DNS lookup checks: needs Administrator" | Expected. See [2g](#2g-optional-extras) to turn DNS checks on. |
| `traffic.py status` has no "Packet sensor" line | The watcher is running a version without the packet sensor. Update it and restart the watcher: steps 2 and 5 of [Packet sensor](#packet-sensor-wireshark). |
| "Packet sensor: off" after setting `packet_sensor = true` | `netmon.toml` isn't being read. Check it's in the project folder (beside `traffic.py`), that the setting is under `[traffic]`, and that Python is 3.11 or newer. Then restart the watcher. |
| "Packet sensor: tshark not found" | Install Wireshark, or set `[traffic] tshark` to the full path of `tshark.exe` |
| "Packet sensor: error: … Admin-only mode" (or another capture error) | Npcap was installed for Administrators only. Reinstall it with that option unticked, or run the watcher as Administrator (see [2g](#2g-optional-extras)). |
| "0 malware domains" in `traffic.py status` | The URLhaus list needs an abuse.ch Auth-Key. See [2g](#2g-optional-extras). |
| AiProtection says the router's certificate changed | If you reset or updated the router, enter the login again under **Set up**. If you didn't, something may be impersonating the router: don't enter the login, and check your network. |
| AiProtection stopped checking after a wrong password | Enter the correct login under **Set up**. It deliberately stops retrying, so it can't lock you out. |
| A program I trust keeps raising alerts | Ignore it: see [An unsigned program started using the internet](#an-unsigned-program-started-using-the-internet). |

## 13. Removing it

Remove the scheduled tasks:

```powershell
Unregister-ScheduledTask -TaskName netmon -Confirm:$false
```

```powershell
Unregister-ScheduledTask -TaskName netmon-traffic -Confirm:$false
```

Stop the traffic watcher and dashboard if they're running (or sign out), then delete the **Network Devices** shortcuts and the project folder. Deleting the folder also deletes your data, so copy the `data` folder first if you want to keep it.
