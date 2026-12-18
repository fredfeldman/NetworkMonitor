# Network Monitor quick start

Get Network Monitor watching your home network in about 10 minutes. For everything else, see the [user manual](UserManual.md).

## On Windows

### 1. Check you have Python

Open PowerShell and run:

```powershell
python --version
```

You need Python 3.9 or newer. If Windows offers to open the Microsoft Store instead, install Python from there.

### 2. Get Network Monitor

Download **Source code (zip)** from the [latest release](https://github.com/fredfeldman/NetworkMonitor/releases/latest) and unzip it somewhere permanent, such as `C:\NetworkMonitor`. Or clone it with Git:

```powershell
git clone https://github.com/fredfeldman/NetworkMonitor.git C:\NetworkMonitor
```

Then go into the folder. All the commands below run from there.

```powershell
cd C:\NetworkMonitor
```

### 3. Run the first scan

```powershell
python netmon.py scan
```

It takes about 30 seconds. It records everything on your network right now as yours: your devices, your router and your DNS settings. From now on, it alerts you about anything new or changed.

### 4. Open the dashboard and name your devices

```powershell
python app.py
```

The dashboard opens in its own window. Go to **Devices**, and for each device:
- give it a name you'll recognise, and check its type
- if you don't recognise it, click **Not mine**. You'll get an alert whenever it comes back.

### 5. Make it run by itself

Copy the commands in [section 2e of the user manual](UserManual.md#2e-make-it-run-automatically) into PowerShell, still in the Network Monitor folder. They create two background tasks:
- **netmon** scans your network every 15 minutes
- **netmon-traffic** watches this PC's connections from the moment you log on

To add a **Network Devices** shortcut to your desktop, use the commands in [section 2f](UserManual.md#2f-add-a-desktop-shortcut).

**That's it.** Alerts now pop up as Windows notifications, and the dashboard shows everything that's happened.

### Optional extras

| To get | Do this |
|---|---|
| Your ASUS router's AiProtection status | Dashboard > **Overview** > **AiProtection** > **Set up**, then enter the router's admin login |
| Checks for known malware sites | Get a free Auth-Key from https://auth.abuse.ch/ and see [section 2g of the manual](UserManual.md#2g-optional-extras) |
| Failed-logon and DNS checks | Run the background tasks as Administrator, as in [section 2g](UserManual.md#2g-optional-extras) |

## On a Raspberry Pi

A Pi can run the scans and the dashboard around the clock. You open the dashboard from any computer on your network.

1. Install **Raspberry Pi OS Trixie** (or Bookworm) on the Pi and connect it to your router with a cable.
2. Copy the Network Monitor folder to the Pi.
3. On the Pi, from that folder, run:

   ```sh
   sudo ./deploy/pi/install.sh
   ```

4. Choose a dashboard password when asked. The installer prints the dashboard's address, such as `https://192.168.50.2:8765`.

The full steps, including hardware and how to bring over your device names from Windows, are in the [Raspberry Pi guide](docs/raspberry-pi.md).

## When you get an alert

| Alert | First thing to do |
|---|---|
| New device on network | Open **Devices**. If it's yours, name it and click **It's mine**. If not, click **Not mine**, block it in your router and change your Wi-Fi password. |
| Unsigned program started talking to the internet | Open **Traffic** and click the program. If you installed it, click **Ignore**. If you don't recognise it, scan the PC for malware. |
| Anything marked **HIGH** | Read the alert and look it up in [section 5 of the manual](UserManual.md#5-alerts-and-what-to-do-about-them). |
