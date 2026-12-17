# Plan: netmon on a Raspberry Pi 5 (8 GB), a whole-network monitor

## Goal

Move netmon from "watches this Windows PC and the devices on its subnet" to **a dedicated Raspberry Pi 5 that watches traffic from every device on the home network** (phones, TVs, smart plugs, the PCs). It should alert you on your phone wherever you are, and keep the dashboard you already have.

The Windows version stays as it is. Both run from one codebase, with the Windows-only parts behind a platform layer.

## What carries over from the current code

| Today (Windows) | On the Pi |
|---|---|
| `identify.py`: vendor lookup, NetBIOS, mDNS, UPnP, port hints, web title, TTL | **Reused almost as-is.** Only `ping` flags (`-n/-w` → `-c/-W`) and `arp` parsing change. |
| `netmon.py` device inventory, new-device, ARP-spoof, DNS-change and router checks | **Reused.** ARP comes from `ip neigh`, routes from `ip route`, DNS from `/etc/resolv.conf` or Pi-hole. |
| `traffic.py` `Threats` (Feodo, Spamhaus DROP, URLhaus) | **Reused**, now matched against *every device's* flows and DNS lookups, not only this PC's. |
| `traffic.py` pattern detectors (beaconing, fan-out/worm, LAN sweep, inbound scan) | **Reused logic, new input.** They take network flows from Suricata instead of the Windows connection table, keyed by device instead of by program. |
| `app.py` + `ui.html` dashboard | **Reused.** It gets LAN/Tailscale access with a login, and new per-device traffic views. |
| Windows toasts, Task Scheduler, iphlpapi, Authenticode, event 4625 | **Windows-only.** On the Pi: phone push notifications (ntfy/Telegram), systemd, and no per-program view (a network sensor sees devices, not programs). |
| `data/state.json`, `traffic.json`, `alerts.log` | **Moved to SQLite**, because flow data from a whole network is too big for JSON files. |

## Network layout: how the Pi sees traffic

Your router is an ASUS (subnet `192.168.50.0/24`) with built-in Wi-Fi. That matters: **Wi-Fi devices talk to the internet inside the router**, so their traffic never crosses a switch port you could mirror on the LAN side.

| Option | What the Pi sees | Effort / risk |
|---|---|---|
| **A. Mirror the WAN link (recommended start)**. Put a managed switch with port mirroring (TP-Link TL-SG105E or Netgear GS305E) between the modem and the ASUS router, and mirror that port to the Pi. | All internet traffic from every device, Wi-Fi included. IPv4 is NAT'd, so every flow shows the router's address. Per-device attribution comes from Pi-hole DNS logs (device X looked up `foo.com`, then a flow to `foo.com`'s IP followed). IPv6 flows, if your ISP gives IPv6, keep each device's own address. | Low. Passive: if the Pi dies, nothing breaks. |
| **B. Pi becomes the router**. The ASUS goes into Access Point mode; the Pi 5 routes between the modem (USB 3 gigabit NIC) and the LAN (built-in port). | Everything with real per-device IPs, including device-to-device traffic on the LAN. Can also block, not just alert. | Higher. The Pi becomes a single point of failure for your internet; NAT, DHCP and firewall all move to the Pi. |
| **C. DNS only (Pi-hole)** | Domains each device looks up. | Lowest. Part of A anyway. |

**Plan: start with A plus C (phases 1–6). Treat B as an optional later phase (phase 8)** once the sensor has proven itself.

Pi wiring for option A:

- **Built-in Ethernet (eth0)**: management. It plugs into the ASUS LAN and gets a DHCP reservation, e.g. `192.168.50.2`. The dashboard, SSH, Pi-hole and LAN scans use this port.
- **USB 3 gigabit adapter (eth1)**: capture. It plugs into the switch's mirror port, has no IP address, and runs in promiscuous mode.

## Hardware and budget

| Item | Why | Approx. |
|---|---|---|
| Raspberry Pi 5, 8 GB | Suricata with the full ET Open ruleset needs about 2–3 GB of RAM | have |
| Official 27 W USB-C PSU | The Pi 5 throttles USB power on weaker supplies | $12 |
| Active Cooler | Suricata keeps all four cores busy | $5 |
| NVMe SSD (M.2 HAT+ with 256 GB) or USB 3 SSD | Flow and DNS logs wear out SD cards in months | $30–45 |
| USB 3 gigabit NIC (Realtek RTL8153 based) | Separate capture port | $15 |
| Managed switch with port mirroring | Option A | $30 |

### Resource budget on the Pi

| Component | RAM | CPU |
|---|---|---|
| Suricata (af-packet, ET Open, 4 threads) | 2–3 GB | most of it, scales with traffic |
| Pi-hole | ~100 MB | low |
| netmon (collectors, detectors, dashboard) | ~200–400 MB | low–moderate |
| SQLite and OS | ~500 MB | low |

Expected throughput is a few hundred Mbps up to about 1 Gbps of inspected traffic, depending on ruleset size. **Phase 4 measures the real figure on your line**, using Suricata's packet-drop counters.

## Software architecture

```
                  ┌───────── Pi 5 ─────────────────────────────────────────┐
mirror port ─eth1─► Suricata ──eve.json (alert, flow, dns, tls, http)──┐   │
                  │                                                     ▼   │
LAN ─────────eth0─► Pi-hole (DNS for all devices) ──FTL query log──► netmon │
                  │ ASUS syslog (udp/514) ───────────────────────────► collectors
                  │ LAN scanner (ping/ip neigh/identify.py) ────────►   │   │
                  │                                                     ▼   │
                  │                              detectors ──► SQLite ◄── dashboard (app.py + ui.html)
                  │                                  │                       │  over LAN / Tailscale
                  │                                  └──► notifier: ntfy / Telegram / email
                  └─────────────────────────────────────────────────────────┘
```

Code layout. Phase 1 built everything not marked *later*; those parts arrive with the phases that need them:

```
netmon.py, traffic.py, app.py, router.py   entry points (scheduled tasks and shortcuts use these)
netmonitor/
  core/        config (netmon.toml), db (SQLite schema, import of the old JSON), store (all SQL), alerts, util
  platform/    windows.py (PowerShell, iphlpapi, DPAPI, toasts, Task Scheduler), linux.py (iproute2, ss, journald, systemd)
  scan.py      network scan and its checks          traffic.py   per-program traffic watcher (Windows)
  identify.py  device identification                threats.py   threat lists
  router.py    ASUS AiProtection                    web/         app.py + ui.html + auth.py (sign-in)
  collectors/  later: suricata_eve, pihole, router_syslog
  detectors/   later: flow-based behaviour checks (Phase 5)
  notify/      later: ntfy, telegram, email (Phase 6)
deploy/pi/     install.sh, uninstall.sh, netmon command, systemd units (later: suricata overrides)
tests/         unittest suite with recorded fixtures (no installs needed)
```

Native services under **systemd**, no Docker: Suricata from apt, Pi-hole from its installer, and netmon on the system Python (it uses only the standard library, so it needs no venv). That keeps capture performance high and makes debugging simpler on a Pi.

## Phases

Each phase ends with something working that you can use.

### Phase 0: Hardware and base OS (about half a day)

- Flash **Raspberry Pi OS Lite 64-bit**, boot from the SSD, and set up SSH key login only.
- Give eth0 a DHCP reservation on the ASUS. Leave eth1 unconfigured.
- Wire the managed switch between modem and router, then mirror the uplink port to the eth1 port.
- **Done when:** `sudo tcpdump -i eth1 -c 50` on the Pi shows internet traffic from other devices, e.g. a phone loading a web page.

### Phase 1: Portability refactor, on Windows: DONE (2026-12-17)

- Split the flat files into the `netmonitor` package above. Windows calls (PowerShell, iphlpapi, Authenticode, toasts, event log, DPAPI, Task Scheduler) now live only in `platform/windows.py`.
- Replaced `state.json`, `traffic.json` and `router.json` with SQLite (`data/netmon.db`, WAL mode). Tables: `devices`, `forgotten`, `listeners`, `flags`, `alerts`, `programs`, `ignored`, `kv`, `meta`. Each writer touches only its own rows and columns, so a scan no longer races with edits from the dashboard. A one-time importer carries over every device, name, trust setting, alert and ignore entry, then renames the old files to `*.pre-sqlite`. `alerts.log` stays as a plain-text copy. `flows` and `dns_queries` tables arrive with phases 3 and 4.
- Added `netmon.example.toml`. Settings are optional; defaults match the old built-in values.
- Added an 85-test `unittest` suite (standard library, so still no installs) using recorded command output: checks, storage concurrency, the JSON import, traffic detectors, identification, platform parsers and the dashboard API.
- `platform/linux.py` already parses `ip route`, `ip addr`, `ip neigh` and `resolv.conf`; everything else there raises a clear "Phase 2" error.
- **Verified** on a copy of the real data: import counts match, a real scan found 45 devices, the watcher read the live connection table, and every dashboard tab works with the same JSON as before.

### Phase 2: netmon running on the Pi: BUILT (2026-12-17), waiting to deploy

Built on branch `phase2` and tested on Windows and in WSL Ubuntu. Deploying to the Pi is the remaining step.

- `platform/linux.py` is complete for the scan and dashboard: `ip` for the network, `ss` for the Pi's own listening ports, the journal for failed SSH logins, systemd for the background-tasks panel, and `/sys` and `vcgencmd` for health. The per-program traffic watcher stays Windows-only; on the Pi, Suricata covers every device instead (Phase 4).
- Dashboard: listens on the LAN over **HTTPS** with a **password** (`netmon password`; PBKDF2 hash in the database; HttpOnly, SameSite=Strict, Secure session cookie; 5 wrong passwords per address locks it for 15 minutes and raises an alert). The POST guard (custom header + JSON) stays, and SameSite=Strict covers the login form. A host-name allow-list (the Pi's names and addresses plus `allowed_hosts`) keeps blocking DNS rebinding. It refuses to listen on the LAN without a password. The page shows "This Pi", hides Windows-only parts, and has Sign out.
- Pi self-checks in every scan: failed SSH logins, new listening ports, disk ≥ 90 % full, temperature ≥ 80 °C, under-voltage. Each alerts once and re-arms when fixed.
- `deploy/pi/install.sh`: a `netmon` service account, code in `/opt/netmon`, data in `/var/lib/netmon`, settings and a self-signed certificate in `/etc/netmon`, sandboxed units `netmon-scan.timer` (every 15 min) and `netmon-web.service` (`systemd-analyze security`: 2.0 OK), a `netmon` command, and `--import-devices` to carry over the Windows device names and decisions. `uninstall.sh` removes it (`--purge` also deletes data).
- **Done when:** the Pi runs scans every 15 minutes, finds and identifies all devices, and the dashboard opens from your PC's browser at `https://<pi>:8765` after login.

### Phase 3: DNS visibility with Pi-hole (1–2 days)

- Install Pi-hole. Set it as the DNS server in the ASUS DHCP settings, so every device uses it and each query carries the device's own IP.
- Write the `collectors/pihole` reader for Pi-hole's FTL database: per-device query history, stored in `dns_queries`.
- Detectors:
  - lookups of URLhaus domains, plus the threat feeds Pi-hole blocks
  - DGA-looking names (high-entropy random domains)
  - a burst of NXDOMAIN replies, a sign of malware hunting for its command server
  - devices that bypass Pi-hole: DNS to other servers on port 53, or DoH to known resolvers, seen in Suricata flows from phase 4
- Dashboard: a "Domains" panel on each device page.
- **Done when:** a phone looking up a test-listed domain raises an alert naming that phone.

### Phase 4: Traffic sensor with Suricata (2–3 days)

- Install Suricata and configure af-packet on eth1 with cluster_flow and 4 threads. Turn on `eve.json` types: alert, flow, dns, tls (SNI), http.
- Add `suricata-update` with **ET Open** on a daily systemd timer, plus a disable list for rules that are noisy at home.
- Write `collectors/suricata_eve`: tail `eve.json`, which is rotated by logrotate, and write flows and alerts into SQLite.
- **Device attribution** (option A): IPv6 uses its address directly. For IPv4 behind NAT, match each flow's destination IP to the most recent Pi-hole answer containing that IP, and take the device that asked. If several devices asked, mark it "probably X". When nothing matches, the flow belongs to "unattributed".
- Map Suricata severities onto netmon's HIGH, MEDIUM and INFO levels. Each alert fires once and repeats only if the condition clears and comes back, as today.
- Sensor health: packet-drop %, capture errors and eve.json lag, shown on the dashboard. Alert if the sensor stops or drops more than 5 %.
- **Done when:** `curl http://testmynids.org/uid/index.html` from any device raises a Suricata alert in netmon, and drop rate stays under 1 % at your normal internet load. Record the measured throughput here.

### Phase 5: Behaviour detectors on network flows (3–4 days)

Port and extend the `traffic.py` logic so it works per device instead of per program:

| Detector | Source | Severity |
|---|---|---|
| Known-bad IPs (Feodo, Spamhaus DROP) | flows | HIGH |
| Beaconing: steady-interval connections to one server | flows + `statistics` (as today) | MEDIUM |
| Worm-like fan-out: many internet hosts on one non-web port | flows (today's `FANOUT_LIMIT`) | HIGH |
| Inbound connections from the internet reaching a device (port forward / UPnP exposure) | flows | MEDIUM–HIGH |
| Unusual upload volume: a device sends far more than its own 14-day baseline | flow bytes per device per hour | MEDIUM |
| New country or network (ASN) for a device that normally talks to a fixed set, e.g. a smart plug | flows + offline GeoLite2/ip2asn database | MEDIUM |
| IoT profile breach: a device classed as Smart home or TV opens SSH/Telnet or other ports it never used | flows + `identify` type | HIGH |
| Tor, anonymiser or VPN use from a device that never did before | Tor exit list, TLS SNI | INFO–MEDIUM |
| Old, self-signed or expired TLS certificates to odd ports | eve tls | INFO |

- A learning period of 7 days per new device before the baseline detectors alert. Per-device and per-detector "ignore" options, like today's `traffic.py ignore`.
- **Done when:** each detector has unit tests on synthetic flows, and three live tests on the Pi alert correctly:
  - an `nmap` scan from a laptop
  - a script that beacons every 60 s
  - a large upload

### Phase 6: Alerts on your phone and remote access (1 day)

- Notifiers:
  - **ntfy** (self-hosted on the Pi or ntfy.sh) as the default phone push
  - Telegram bot and email (SMTP) as alternatives
  - an optional daily digest
- Rate limits: HIGH alerts go out right away. MEDIUM alerts are batched every 15 minutes. INFO alerts appear only in the digest.
- **Tailscale** on the Pi lets you reach the dashboard from anywhere. No ports are opened on the ASUS.
- **Done when:** an alert reaches your phone on mobile data within a minute, and the dashboard opens over Tailscale.

### Phase 7: Dashboard updates (2–3 days)

- **Overview**: add a sensor health card (drop rate, CPU temperature, disk) and an "Internet traffic today by device" chart.
- **Devices**: each device gets new tabs: *Traffic* (top destinations, bytes, countries), *Domains*, *Alerts*, and a 24 h activity timeline.
- **Traffic** tab: the per-program view stays for the Windows PC. On the Pi it shows live flows by device, plus Suricata alerts with the rule text and a link to the rule.
- **Settings** page: thresholds, ignore lists, notification targets, and the password, so day-to-day changes need no SSH.
- Mobile-friendly layout, since you'll open it from your phone.

### Phase 8 (optional): Pi as router, with blocking

- ASUS goes into AP mode. The Pi 5 takes over routing, NAT (nftables), DHCP and DNS.
- Gains:
  - exact per-device attribution
  - visibility of LAN-to-LAN traffic
  - real **blocking**: "Not mine" devices get quarantined through an nftables set, and known-bad IPs are dropped
- Only worth doing once phases 1–7 have run stably for a few weeks. Keep a written rollback (re-enable router mode on the ASUS).

### Phase 9: Reliability and upkeep (1 day, then ongoing)

- Retention:
  - raw flows for 14 days
  - hourly per-device summaries for 1 year
  - DNS for 30 days
  - alerts forever
  - nightly SQLite `VACUUM` and an integrity check
- systemd watchdogs and restart-on-failure for every service. netmon alerts if Suricata, Pi-hole or the scanner stops reporting.
- Unattended security updates for the OS. Suricata rules refresh daily, threat lists daily, the vendor list weekly.
- Nightly backup of config and database to your PC or NAS.
- Firewall on the Pi (nftables or ufw): dashboard, SSH and DNS reachable from the LAN and Tailscale only.

## Testing approach

- **Unit tests** (`python -m unittest discover -s tests -t .`) for every collector and detector, using recorded fixtures (`ip neigh` output, eve.json lines, Pi-hole rows).
- **Replay tests**: `tcpreplay` of public malware-traffic pcaps (e.g. malware-traffic-analysis.net samples) onto eth1 on the Pi, to check end-to-end alerts.
- **Live checks** in each phase's "Done when" list: testmynids.org, nmap, the beacon script and a large upload.
- **False-positive review**: one week of normal family use after phase 5. Tune thresholds and the rule disable list until there are no more than about 2 MEDIUM alerts a day.

## Rough timeline

| Phase | Effort |
|---|---|
| 0 Hardware and OS | ½ day |
| 1 Refactor (Windows) | 2–3 days |
| 2 netmon on the Pi | 2 days |
| 3 Pi-hole / DNS | 1–2 days |
| 4 Suricata sensor | 2–3 days |
| 5 Behaviour detectors | 3–4 days |
| 6 Phone alerts and Tailscale | 1 day |
| 7 Dashboard | 2–3 days |
| 9 Reliability | 1 day |
| **Total (without phase 8)** | **about 3 weeks of focused work** |

## Open questions

1. **Internet speed?** It decides whether full ET Open fits or the ruleset needs trimming. Up to about 500 Mbps should be comfortable.
2. **Does your ISP give IPv6?** If yes, per-device attribution in option A is much better.
3. **ASUS model and firmware** (stock or Asuswrt-Merlin)? Merlin allows richer syslog and scripts, and AiProtection can stay on alongside the Pi.
4. **Notifications:** ntfy, Telegram or email?
5. **Keep the Windows traffic watcher running too?** Recommended. It is the only part that can say *which program* on the PC made a connection, which the Pi cannot see.
