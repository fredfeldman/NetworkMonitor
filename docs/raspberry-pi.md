# Running netmon on a Raspberry Pi

This guide covers the hardware you need, preparing the Pi, installing netmon, and checking that it works. Once installed, the Pi scans your network every 15 minutes and serves the dashboard to any computer on your network over HTTPS, behind a password.

The commands marked **PowerShell** run on your Windows PC from the netmon folder (`D:\source\repos\NetworkMonitor`). The ones marked **Pi** run on the Pi, either over SSH or at its own keyboard.

## 1. Hardware

### What you need now (netmon scans and dashboard)

| Item | Requirement | Notes |
|---|---|---|
| Raspberry Pi | **Pi 5** recommended. A Pi 4 or Pi 3B+ also works. | netmon itself uses about 100 MB of RAM and very little CPU. |
| Operating system | **Raspberry Pi OS Trixie (Debian 13) or Bookworm (Debian 12), 64-bit**. The Lite version is enough. Trixie, the current release, is recommended for a new install. | It must come with Python 3.11 or newer: Trixie has 3.13, Bookworm 3.11. Bullseye and older won't work. |
| Power supply | **The official 27 W USB-C supply** for a Pi 5 (15 W for a Pi 4) | Weak supplies cause crashes and corrupted data. netmon alerts you when the Pi reports under-voltage. |
| Storage | A 32 GB or larger **high-endurance microSD card**, or an SSD | netmon's database is only a few MB. An SSD is needed later, for Pi-hole and Suricata logs. |
| Network | **Wired Ethernet** to a LAN port on the ASUS router | Wi-Fi works, but a cable makes scans more reliable and keeps the Pi's address stable. |
| Cooling | Pi 5: the official **Active Cooler**, or a case with a fan | netmon alerts you at 80 °C, where the Pi starts slowing itself down. |

### What later phases add (see PLAN.md)

| Item | For | Approx. |
|---|---|---|
| **8 GB** of RAM (Pi 5) | Suricata with the full ruleset (Phase 4) needs 2–3 GB | have |
| **NVMe SSD** on an M.2 HAT+, 256 GB, or a USB 3 SSD | DNS and traffic logs (Phases 3–4) wear out SD cards within months | $30–45 |
| **USB 3 gigabit Ethernet adapter** (Realtek RTL8153 chip) | A second port that only listens to mirrored traffic (Phase 4) | $15 |
| **Managed switch with port mirroring** (TP-Link TL-SG105E or Netgear GS305E) | Copies the modem-to-router traffic to the Pi (Phase 4) | $30 |

### Sharing the Pi with other things

netmon can share a Pi with other services, such as the PiAware flight tracker already on yours. It needs TCP port **8765** to be free for the dashboard. It doesn't touch ports 80 or 8080, and it runs under its own account with its own folders. Suricata (Phase 4) keeps all four cores busy, so a Pi 5 running both will run warmer.

## 2. Prepare the Pi

Skip any step that is already done.

### 2a. Install the operating system

1. On your PC, open **Raspberry Pi Imager**. Choose your Pi model, then **Raspberry Pi OS Lite (64-bit)**, then the card or SSD to write to.
2. Click **Edit settings** and set:
   - **Hostname**, for example `netmon` (the Pi is then also reachable as `netmon.local`)
   - **Username and password**. Remember the username.
   - **Services → Enable SSH → Allow public-key authentication only**. Paste in the contents of your public key. To show it, run this in **PowerShell**:
     ```powershell
     Get-Content "$env:USERPROFILE\.ssh\netmon_pi.pub"
     ```
3. Write the image, put the card or SSD in the Pi, connect Ethernet and power, and wait about two minutes for the first boot.

### 2b. Or: turn on SSH on a Pi that's already set up

**Pi** (at its own keyboard and screen):
```sh
sudo systemctl enable --now ssh
```
Then add the key from your PC. Replace `USER` with your username on the Pi; it asks for that user's password once. **PowerShell**:
```powershell
Get-Content "$env:USERPROFILE\.ssh\netmon_pi.pub" | ssh USER@192.168.50.23 "umask 077; mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
```

### 2c. Give the Pi a fixed address

In the ASUS router (`http://192.168.50.1`), go to **LAN → DHCP Server → Manually Assigned IP**. Add the Pi's MAC address with the address it has now (for example `192.168.50.23`) and click **Apply**. The dashboard address then never changes.

### 2d. Check you can log in without a password

**PowerShell** (replace `USER` and the address with yours):
```powershell
ssh -i "$env:USERPROFILE\.ssh\netmon_pi" USER@192.168.50.23 "cat /etc/os-release | head -1; python3 --version"
```
It should print `Debian GNU/Linux 13 (trixie)` or `12 (bookworm)`, and `Python 3.11` or later, without asking for a password.

### 2e. Update the Pi

**Pi**:
```sh
sudo apt update && sudo apt full-upgrade -y && sudo reboot
```

## 3. Install netmon

### 3a. Package the code and your device names

**PowerShell**, from the netmon folder. `phase2` is the branch with Pi support; use `main` once it has been merged:
```powershell
git archive --format=tar.gz -o "$env:TEMP\netmon.tar.gz" phase2
```
The next command takes a copy of your device names, notes and trust decisions from the Windows database. It's safe to run while netmon is running, and it doesn't change the database:
```powershell
python -c "import sqlite3; s = sqlite3.connect('data/netmon.db'); d = sqlite3.connect(r'$env:TEMP\netmon-export.db'); s.backup(d); d.close()"
```

### 3b. Copy both files to the Pi

**PowerShell**:
```powershell
scp -i "$env:USERPROFILE\.ssh\netmon_pi" "$env:TEMP\netmon.tar.gz" "$env:TEMP\netmon-export.db" USER@192.168.50.23:
```

### 3c. Run the installer

**PowerShell**. The `-t` lets the installer ask you questions:
```powershell
ssh -t -i "$env:USERPROFILE\.ssh\netmon_pi" USER@192.168.50.23 "rm -rf netmon && mkdir netmon && tar -xzf netmon.tar.gz -C netmon && sudo netmon/deploy/pi/install.sh --import-devices ~/netmon-export.db"
```
The installer:

- creates a `netmon` account that can't log in or use sudo
- puts the code in `/opt/netmon`, the data in `/var/lib/netmon` and the settings in `/etc/netmon`
- makes an HTTPS certificate for the Pi
- downloads the device-maker list
- copies in your device names from Windows
- **asks you to choose a dashboard password**, at least 8 characters, which you type yourself
- starts the 15-minute scan timer and the dashboard, then runs a first scan

At the end it prints the dashboard address and the certificate's **fingerprint**. Keep that window open for the next step.

Then delete the copies. **PowerShell**:
```powershell
Remove-Item "$env:TEMP\netmon.tar.gz", "$env:TEMP\netmon-export.db"
```

## 4. Open the dashboard

1. On your PC, go to `https://192.168.50.23:8765`, or `https://<hostname>.local:8765`.
2. The browser warns that the connection isn't private. That's expected: the certificate was made by the Pi itself, not by a public authority. To make sure it's really your Pi, click the warning's certificate details and compare the **SHA-256 fingerprint** with the one the installer printed. If they match, choose **Advanced → Continue**.
3. Sign in with the dashboard password.

The **This Pi** tab shows the Pi's temperature, power, memory and disk, and whether the background services are running.

## 5. Check that it works

**Pi**:
```sh
netmon status          # both services and the timer: "active"
netmon devices         # your devices, with the names from Windows
netmon log -n 30       # the latest scan's output
systemctl list-timers netmon-scan.timer   # when the next scan runs
```

**Done when:** a new scan appears every 15 minutes (the "Last scan" time in the dashboard header moves on), the dashboard lists your devices with their names, and **Protection status** shows *Scheduled scan* and *Dashboard service* in green.

Your Windows PC can keep running its own scans as well. When you're happy with the Pi, you can turn off the PC's scheduled `netmon` task.

## 6. Everyday use

| Task | Command (on the Pi) |
|---|---|
| Show devices | `netmon devices` |
| Name and trust a device | `netmon trust aa:bb:cc:dd:ee:ff --name "Lounge TV"` |
| Scan now | `netmon scan` (or **Scan now** in the dashboard) |
| Change the dashboard password | `netmon password` (signs everyone out) |
| Router AiProtection status | `netmon router` (set up the login in the dashboard) |
| Service status / logs | `netmon status`, `netmon log -f` |
| Change settings | `sudo nano /etc/netmon/netmon.toml`, then `sudo systemctl restart netmon-web` |

**Updating:** repeat steps 3a–3c. You can leave out `--import-devices` and the export. Your data, settings, password and certificate are kept.

**Removing:** run `sudo ~/netmon/deploy/pi/uninstall.sh` from the copy you unpacked in step 3c. Your data and settings are kept; add `--purge` to delete them and the `netmon` account as well.

## 7. Recommended security settings

- **SSH keys only.** Once key login works (step 2d), turn off SSH passwords. **Pi**:
  ```sh
  echo "PasswordAuthentication no" | sudo tee /etc/ssh/sshd_config.d/10-no-passwords.conf
  sudo systemctl reload ssh
  ```
  netmon alerts you about failed SSH logins in any case.
- **Don't forward port 8765** (or 22) from the internet on the router. For access away from home, use a VPN such as Tailscale or the ASUS router's own VPN server. If you reach the dashboard by another name, such as a Tailscale name, add it to `allowed_hosts` in `/etc/netmon/netmon.toml`.
- Keep the Pi updated: `sudo apt update && sudo apt full-upgrade`.

## 8. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Installer says "needs Python 3.11 or newer" | The Pi runs an older OS (Bullseye or earlier). Install Raspberry Pi OS Bookworm or later (step 2a). |
| The dashboard address doesn't load | Check `netmon status`. If netmon-web isn't running, set a password with `netmon password`, then run `sudo systemctl enable --now netmon-web`. If you run a firewall (ufw), allow the port: `sudo ufw allow 8765/tcp`. |
| "forbidden" in the browser | You used a name the Pi doesn't know about. Use its IP address or `<hostname>.local`, or add the name to `allowed_hosts`. |
| "Too many wrong passwords" | Wait 15 minutes, or run `sudo systemctl restart netmon-web`. |
| Few or no devices found | The Pi must be on the same network (`192.168.50.x`) as your devices. Check with `ip -br addr` on the Pi. |
| Alert about under-voltage | Use the official power supply and avoid unpowered USB hubs. |
| *Failed sign-in check* shows "off" | The `netmon` account can't read the system log. Run the installer again; it adds the account to the `systemd-journal` group. |
| Something else | `netmon log -n 100` shows what the services did. |
