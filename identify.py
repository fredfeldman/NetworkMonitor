"""
identify - work out what a device on the home network is.

Everything here runs on the local network only. It gathers these clues:

  * manufacturer, from the MAC address (offline vendor list in data/manuf)
  * the device's own names: NetBIOS, reverse DNS, mDNS/Bonjour host name
  * services it advertises over mDNS (Google Cast, AirPlay, HomeKit, printers ...)
  * UPnP/SSDP self-descriptions (friendly name, maker, model)
  * a short list of tell-tale open TCP ports (iPhone sync, Roku, printers ...)
  * web page titles of any built-in admin page
  * ping TTL, which hints at the operating system

It then scores the clues into a category plus a plain-English description.
"""
from __future__ import annotations

import html
import re
import socket
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
MANUF_FILE = DATA_DIR / "manuf"
MANUF_URL = "https://www.wireshark.org/download/automated/data/manuf"
CREATE_NO_WINDOW = 0x08000000

CATEGORIES = ["Computer", "Phone", "Tablet", "TV / streaming", "Speaker", "Smart home", "Camera",
              "Printer", "Game console", "Network gear", "Server / NAS", "Other"]

PROBE_PORTS = {
    22: "SSH", 53: "DNS server", 80: "web page", 139: "Windows file sharing", 443: "secure web page",
    445: "Windows file sharing", 515: "LPD printing", 548: "Apple file sharing", 554: "RTSP video stream",
    631: "IPP printing", 1400: "Sonos control", 3389: "Remote Desktop", 5000: "UPnP / Synology",
    5001: "Synology web", 7000: "AirPlay", 8008: "Google Cast", 8009: "Google Cast", 8060: "Roku control",
    8080: "web page", 8443: "secure web page", 9100: "raw printing", 9999: "TP-Link Kasa control",
    32400: "Plex server", 62078: "iPhone/iPad sync",
}

# ----------------------------------------------------------------------------- rule tables
# Each rule: (regex, {category: weight}, label or None). Matched against vendor names,
# device names, models and page titles (case-insensitive).

VENDOR_RULES = [
    (r"\bapple\b", {}, "Apple device"),
    (r"amazon", {"Speaker": 1, "TV / streaming": 1}, "Amazon device (Echo, Fire TV, Kindle or Ring)"),
    (r"google", {"TV / streaming": 1, "Speaker": 1, "Phone": 1}, "Google device (Nest, Chromecast or Pixel)"),
    (r"tp-?link", {"Network gear": 1, "Smart home": 1}, "TP-Link device (router, extender or Kasa/Tapo plug)"),
    (r"asustek", {"Network gear": 1, "Computer": 1}, None),
    (r"netgear|ubiquiti|cisco|linksys|eero|mikrotik|aruba|d-link|zyxel|arris|technicolor|sagemcom|"
     r"juniper|ruckus|cambium|tenda|actiontec|commscope|calix|askey|sercomm|gl technologies|plume|"
     r"edgewater|adtran|nokia shanghai bell", {"Network gear": 3}, None),
    (r"hewlett|hp inc", {"Printer": 1, "Computer": 1}, None),
    (r"resideo|honeywell", {"Smart home": 4}, "Thermostat or alarm panel (Honeywell / Resideo)"),
    (r"orbit irrigation|rachio|rain bird|hunter industries", {"Smart home": 4}, "Sprinkler controller"),
    (r"ecobee|nest labs|mysa|tado", {"Smart home": 4}, "Smart thermostat"),
    (r"signify|philips lighting", {"Smart home": 4}, "Philips Hue lighting"),
    (r"lutron", {"Smart home": 4}, "Lutron lighting hub"),
    (r"chamberlain|myq", {"Smart home": 4}, "Garage door opener"),
    (r"irobot|ecovacs|roborock", {"Smart home": 4}, "Robot vacuum"),
    (r"espressif|tuya|itead|shelly|allterco|meross", {"Smart home": 3}, "Smart plug or IoT gadget"),
    (r"ring llc", {"Camera": 4}, "Ring doorbell or camera"),
    (r"flexradio", {"Other": 4}, "FlexRadio software-defined radio"),
    (r"nuvyyo", {"TV / streaming": 4}, "Tablo TV DVR"),
    (r"danfoss", {"Smart home": 3}, "Heating controller (Danfoss)"),
    (r"brother|seiko epson|\bepson|canon|xerox|lexmark|kyocera|ricoh|konica", {"Printer": 4}, None),
    (r"resideo|honeywell|ecobee|nest labs|signify|philips lighting|lutron|tuya|espressif|shelly|allterco|"
     r"orbit irrigation|rachio|ikea|belkin|chamberlain|august home|schlage|tado|irobot|ecovacs|roborock|"
     r"leviton|control4|savant|itead|meross|govee|lifx|nanoleaf|wyze|ring llc|mysa|emporia|rheem|sense labs|"
     r"flume|aqara|lumi united|hunter douglas|myq|smartthings|samjin|wiz connected|generac|enphase|"
     r"tesla|chargepoint|rain bird|ezviz|sengled|feit|kwikset|yale|level home|wemo|ge appliances|"
     r"bsh hausger|miele|whirlpool|electrolux|lg innotek", {"Smart home": 3}, None),
    (r"hikvision|dahua|axis comm|reolink|amcrest|arlo|eufy|lorex|uniview|foscam|vivotek|hanwha|blink",
     {"Camera": 4}, None),
    (r"roku|vizio|\btcl\b|hisense|tivo|silicondust|universal electronics|funai|sling media|nvidia",
     {"TV / streaming": 4}, None),
    (r"samsung|lg electronics|sony corp|sony mobile|panasonic|sharp corp|philips",
     {"TV / streaming": 1, "Phone": 1}, None),
    (r"sonos|bose|harman|sound united|denon|marantz|yamaha|bang & olufsen|libratone|bluesound|lenbrook",
     {"Speaker": 4}, None),
    (r"nintendo|sony interactive|valve", {"Game console": 5}, None),
    (r"synology|qnap|western digital|seagate|super micro|supermicro|asustor|terramaster|drobo|netapp",
     {"Server / NAS": 4}, None),
    (r"raspberry pi", {"Computer": 3}, "Raspberry Pi"),
    (r"vmware|parallels|xensource|qemu|proxmox|virtualbox|oracle virtual", {"Computer": 4}, "Virtual machine"),
    (r"microsoft", {"Computer": 2, "Game console": 1}, None),
    (r"intel corp|realtek|micro-star|gigabyte|giga-byte|asrock|\bdell\b|lenovo|hon hai|lite-?on|azurewave|"
     r"rivet|framework|\bacer\b|toshiba|elitegroup|biostar|evga|clevo|quanta|compal|wistron|pegatron",
     {"Computer": 3}, None),
    (r"oneplus|xiaomi|motorola|huawei|oppo|vivo mobile|realme|nothing tech|fairphone|\bzte\b|honor device",
     {"Phone": 3}, None),
]

# Names, models, UPnP descriptions and page titles.
TEXT_RULES = [
    (r"iphone", {"Phone": 6}, "iPhone"),
    (r"ipad", {"Tablet": 6}, "iPad"),
    (r"macbook|imac|mac ?mini|mac ?pro|mac ?studio|^mac\d", {"Computer": 6}, "Mac"),
    (r"appletv|apple tv", {"TV / streaming": 6}, "Apple TV"),
    (r"audioaccessory|homepod", {"Speaker": 6}, "HomePod"),
    (r"watch\d", {"Other": 4}, "Apple Watch"),
    (r"galaxy|sm-[a-z]\d|pixel|android|oneplus|moto ", {"Phone": 4}, "Android phone"),
    (r"galaxy-?tab|sm-t\d|kindle|fire ?hd|\btab\b", {"Tablet": 4}, "Tablet"),
    (r"desktop-|laptop-|\bpc\b|workstation", {"Computer": 4}, "Windows PC"),
    (r"chromecast", {"TV / streaming": 6}, "Chromecast"),
    (r"google (home|nest)|nest (mini|audio|hub)|home mini", {"Speaker": 6}, "Google Nest speaker"),
    (r"\broku\b", {"TV / streaming": 6}, "Roku"),
    (r"fire ?tv|aft[a-z]{1,4}\b", {"TV / streaming": 6}, "Fire TV"),
    (r"\becho\b|alexa", {"Speaker": 5}, "Amazon Echo"),
    (r"webos|lgwebostv|bravia|tizen|smart ?tv|\b[\w-]*tv\b|television|shield", {"TV / streaming": 5}, "Smart TV"),
    (r"hdhomerun", {"TV / streaming": 5}, "HDHomeRun TV tuner"),
    (r"sf8008|vu\+|vuplus|dreambox|enigma|gigablue|zgemma|octagon|formuler", {"TV / streaming": 5},
     "Satellite / TV receiver (Enigma2)"),
    (r"sonos", {"Speaker": 6}, "Sonos speaker"),
    (r"soundbar|speaker|audio", {"Speaker": 3}, None),
    (r"xbox", {"Game console": 6}, "Xbox"),
    (r"playstation|ps[345]\b", {"Game console": 6}, "PlayStation"),
    (r"nintendo", {"Game console": 5}, "Nintendo console"),
    (r"printer|laserjet|officejet|deskjet|envy|pixma|ecotank|workforce|^brw|^brn|mfc-|hl-l", {"Printer": 6}, "Printer"),
    (r"camera|\bipc\b|\bnvr\b|\bdvr\b|doorbell|\bcam\b", {"Camera": 5}, "Camera"),
    (r"diskstation|rackstation|\bds\d{3,4}\+?|\brs\d{3,4}|synology|qnap|\bnas\b|truenas|unraid|openmediavault", {"Server / NAS": 6}, "NAS"),
    (r"plex", {"Server / NAS": 3}, None),
    (r"router|gateway|access point|\bmesh\b|extender|repeater|rt-[a-z]{1,2}\d|archer|orbi|deco|unifi",
     {"Network gear": 5}, "Router / Wi-Fi equipment"),
    (r"thermostat|ecobee|nest-?learning", {"Smart home": 6}, "Thermostat"),
    (r"\bhue\b|bridge", {"Smart home": 4}, "Smart-home hub"),
    (r"^esp[_-]|esp32|esp8266|tasmota|shelly|wled|tuya|smartplug|smart plug|\bplug\b|\bbulb\b|kasa|tapo",
     {"Smart home": 5}, "Smart plug / IoT gadget"),
    (r"raspberrypi|raspberry", {"Computer": 5}, "Raspberry Pi"),
    (r"irrigation|sprinkler|b-hyve|rachio", {"Smart home": 6}, "Sprinkler controller"),
    (r"vacuum|roomba|roborock|deebot", {"Smart home": 5}, "Robot vacuum"),
    (r"washer|dryer|dishwasher|fridge|refrigerator|oven", {"Smart home": 5}, "Appliance"),
]

SERVICE_RULES = {
    "googlecast": ({"TV / streaming": 4}, "Google Cast"),
    "androidtvremote": ({"TV / streaming": 5}, "Android TV"),
    "androidtvremote2": ({"TV / streaming": 5}, "Android TV"),
    "airplay": ({"TV / streaming": 2}, "AirPlay"),
    "raop": ({"Speaker": 1}, "AirPlay audio"),
    "ipp": ({"Printer": 5}, "printing"), "ipps": ({"Printer": 5}, "printing"),
    "printer": ({"Printer": 5}, "printing"), "pdl-datastream": ({"Printer": 5}, "printing"),
    "uscan": ({"Printer": 3}, "scanning"), "uscans": ({"Printer": 3}, "scanning"),
    "scanner": ({"Printer": 3}, "scanning"),
    "hap": ({"Smart home": 4}, "HomeKit"),
    "matter": ({"Smart home": 4}, "Matter"), "matterc": ({"Smart home": 4}, "Matter"),
    "hue": ({"Smart home": 6}, "Philips Hue"),
    "sonos": ({"Speaker": 6}, "Sonos"),
    "spotify-connect": ({"Speaker": 1}, "Spotify Connect"),
    "amzn-wplay": ({"Speaker": 2, "TV / streaming": 1}, "Amazon Alexa"),
    "amzn-alexa": ({"Speaker": 2}, "Amazon Alexa"),
    "smb": ({"Computer": 1, "Server / NAS": 1}, "file sharing"),
    "afpovertcp": ({"Computer": 1, "Server / NAS": 1}, "Apple file sharing"),
    "adisk": ({"Server / NAS": 2}, "Time Machine disk"),
    "companion-link": ({"Phone": 1, "Tablet": 1, "Computer": 1}, "Apple Continuity"),
    "rdlink": ({"Phone": 1, "Computer": 1}, "Apple remote"),
    "workstation": ({"Computer": 3}, "Linux workstation"),
    "ssh": ({"Computer": 1}, "SSH"), "sftp-ssh": ({"Computer": 1}, "SSH"),
    "rfb": ({"Computer": 2}, "screen sharing"),
    "nvstream": ({"Computer": 2}, "NVIDIA GameStream"),
    "airport": ({"Network gear": 6}, "AirPort base station"),
    "meshcop": ({"Smart home": 2}, "Thread border router"),
    "ewelink": ({"Smart home": 5}, "eWeLink"),
    "elg": ({"Smart home": 3}, "Elgato"),
    "plexmediasvr": ({"Server / NAS": 3}, "Plex"),
    "daap": ({"Computer": 1}, "iTunes sharing"),
}

PORT_RULES = {
    62078: ({"Phone": 3, "Tablet": 2}, None),
    8008: ({"TV / streaming": 2, "Speaker": 1}, None),
    8009: ({"TV / streaming": 2, "Speaker": 1}, None),
    8060: ({"TV / streaming": 5}, "Roku"),
    9100: ({"Printer": 4}, None), 631: ({"Printer": 3}, None), 515: ({"Printer": 3}, None),
    1400: ({"Speaker": 5}, "Sonos speaker"),
    554: ({"Camera": 2}, None),
    32400: ({"Server / NAS": 2}, None),
    5000: ({"Server / NAS": 1}, None), 5001: ({"Server / NAS": 2}, None),
    3389: ({"Computer": 4}, "Windows PC"),
    445: ({"Computer": 2, "Server / NAS": 1}, None), 139: ({"Computer": 1}, None),
    548: ({"Computer": 1, "Server / NAS": 1}, None),
    22: ({"Computer": 1, "Server / NAS": 1}, None),
    9999: ({"Smart home": 3}, "TP-Link Kasa smart plug"),
    53: ({"Network gear": 2}, None),
    7000: ({"TV / streaming": 1}, None),
}


# ----------------------------------------------------------------------------- helpers

def _run(cmd, timeout=10) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, creationflags=CREATE_NO_WINDOW).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def is_random_mac(mac: str) -> bool:
    return len(mac) > 1 and mac[1].lower() in "26ae"


_vendors: dict[int, dict[str, str]] | None = None


def load_vendors() -> dict[int, dict[str, str]]:
    global _vendors
    if _vendors is None:
        db: dict[int, dict[str, str]] = {24: {}, 28: {}, 36: {}}
        if MANUF_FILE.exists():
            with open(MANUF_FILE, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip() or line.startswith("#"):
                        continue
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) < 2:
                        continue
                    prefix, _, bits_s = parts[0].strip().partition("/")
                    bits = int(bits_s) if bits_s.isdigit() else 24
                    if bits not in db:
                        continue
                    key = re.sub(r"[^0-9A-F]", "", prefix.upper())[: bits // 4]
                    full = parts[2].strip() if len(parts) > 2 and parts[2].strip() else parts[1].strip()
                    db[bits][key] = full
        _vendors = db
    return _vendors


def vendor_for(mac: str) -> str:
    if is_random_mac(mac):
        return ""
    hexs = re.sub(r"[^0-9A-F]", "", mac.upper())
    db = load_vendors()
    for bits in (36, 28, 24):
        hit = db[bits].get(hexs[: bits // 4])
        if hit:
            return hit
    return ""


def short_vendor(name: str) -> str:
    s = re.sub(r"[,.]?\s*\b(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|s\.?a|"
               r"technologies|technology|electronics|international|holdings|group|pte|plc|bv|kg)\b\.?",
               "", name, flags=re.I)
    s = re.sub(r"[\s,.]+$", "", re.sub(r"\s{2,}", " ", s)).strip() or name
    return s.title() if s.isupper() and len(s) > 4 else s


def update_vendors(force: bool = False) -> str:
    """Refresh data/manuf (the publisher asks for at most one download a week)."""
    if MANUF_FILE.exists() and not force:
        age_days = (time.time() - MANUF_FILE.stat().st_mtime) / 86400
        if age_days < 7:
            return f"Vendor list is {age_days:.1f} days old; it is refreshed at most weekly."
    DATA_DIR.mkdir(exist_ok=True)
    tmp = MANUF_FILE.with_suffix(".download")
    req = urllib.request.Request(MANUF_URL, headers={"User-Agent": "netmon"})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        f.write(r.read(50_000_000))
    text = tmp.read_text(encoding="utf-8", errors="replace")
    if text.count("\t") < 10_000:
        tmp.unlink()
        raise ValueError("Downloaded vendor list looks wrong; kept the old one.")
    tmp.replace(MANUF_FILE)
    global _vendors
    _vendors = None
    return f"Vendor list updated ({len(load_vendors()[24]):,} manufacturers)."


# ----------------------------------------------------------------------------- probes

def ping_ttl(ip: str) -> int | None:
    m = re.search(r"TTL=(\d+)", _run(["ping", "-n", "1", "-w", "800", ip], 5), re.I)
    return int(m.group(1)) if m else None


def netbios_name(ip: str, timeout: float = 1.0) -> str:
    """NetBIOS node-status query (what `nbtstat -A` does): returns the computer name."""
    query = struct.pack(">6H", 0x4E42, 0, 1, 0, 0, 0) + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + \
        struct.pack(">HH", 0x21, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(query, (ip, 137))
        data, _ = s.recvfrom(2048)
        count = data[56]
        for i in range(count):
            entry = data[57 + i * 18: 57 + (i + 1) * 18]
            name, suffix, flags = entry[:15], entry[15], struct.unpack(">H", entry[16:18])[0]
            if suffix == 0 and not flags & 0x8000:
                return name.decode("ascii", "replace").strip()
    except (OSError, IndexError, struct.error):
        pass
    finally:
        s.close()
    return ""


def _gethostbyaddr(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return "" if name == ip else name
    except OSError:
        return ""


_dns_pool = ThreadPoolExecutor(max_workers=32)


def reverse_dns(ip: str, timeout: float = 2.5) -> str:
    """Windows falls back to slow NetBIOS/LLMNR lookups (~16 s) for names it can't find,
    so give up after a couple of seconds and let the lookup finish in the background."""
    try:
        return _dns_pool.submit(_gethostbyaddr, ip).result(timeout)
    except Exception:
        return ""


# --- mDNS (unicast "legacy" queries straight to the device, RFC 6762 6.7)

def _enc_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode("utf-8")[:63]
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _read_name(data: bytes, off: int) -> tuple[str, int]:
    labels, end, jumps = [], None, 0
    while True:
        length = data[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((length & 0x3F) << 8) | data[off + 1]
            jumps += 1
            if jumps > 30:
                raise ValueError("pointer loop")
            continue
        labels.append(data[off + 1: off + 1 + length].decode("utf-8", "replace"))
        off += 1 + length
    return ".".join(labels), (end if end is not None else off)


def _parse_dns(data: bytes) -> list[tuple[str, int, object]]:
    qd, an, ns, ar = struct.unpack(">4H", data[4:12])
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    records = []
    for _ in range(an + ns + ar):
        name, off = _read_name(data, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[off: off + 10])
        off += 10
        rd_off, off = off, off + rdlen
        if rtype == 12:
            value = _read_name(data, rd_off)[0]
        elif rtype == 16:
            value, i, rd = [], 0, data[rd_off:off]
            while i < len(rd):
                value.append(rd[i + 1: i + 1 + rd[i]].decode("utf-8", "replace"))
                i += 1 + rd[i]
        elif rtype == 33:
            value = _read_name(data, rd_off + 6)[0]
        else:
            continue
        records.append((name, rtype, value))
    return records


def mdns_query(ip: str, questions: list[tuple[str, int]], timeout: float = 1.0) -> list:
    packet = struct.pack(">6H", 0, 0, len(questions), 0, 0, 0) + b"".join(
        _enc_name(n) + struct.pack(">HH", t, 1) for n, t in questions)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    records = []
    try:
        s.sendto(packet, (ip, 5353))
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            s.settimeout(left)
            data, addr = s.recvfrom(9000)
            if addr[0] == ip:
                try:
                    records += _parse_dns(data)
                except (ValueError, IndexError, struct.error):
                    pass
    except OSError:  # timeout, or port unreachable (device doesn't speak mDNS)
        pass
    finally:
        s.close()
    return records


def mdns_info(ip: str) -> dict:
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    recs = mdns_query(ip, [("_services._dns-sd._udp.local", 12), (rev, 12)])
    types = sorted({v for n, t, v in recs if t == 12 and n.lower().startswith("_services._dns-sd")})
    host = next((v for n, t, v in recs if t == 12 and n.lower().endswith("in-addr.arpa")), "")
    info = {"hostname": host.rstrip(".").removesuffix(".local"), "services": [], "instances": [], "txt": {}}
    info["services"] = sorted({t.split(".")[0].lstrip("_").lower() for t in types})
    if not types:
        return info
    recs2 = mdns_query(ip, [(t, 12) for t in types[:12]], timeout=1.2)
    instances = sorted({v for n, t, v in recs2 if t == 12})
    txt = {n.lower(): v for n, t, v in recs2 if t == 16}
    missing = [i for i in instances if i.lower() not in txt][:10]
    if missing:
        txt.update({n.lower(): v for n, t, v in mdns_query(ip, [(i, 16) for i in missing], 1.0) if t == 16})
    info["instances"] = instances
    info["txt"] = txt
    return info


# --- UPnP / SSDP

def ssdp_discover(local_ip: str, timeout: float = 3.0) -> dict[str, dict]:
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    found: dict[str, dict] = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
        s.bind((local_ip, 0))
        for _ in range(2):
            s.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                data, addr = s.recvfrom(4096)
            except ConnectionResetError:
                continue
            headers = {}
            for line in data.decode("utf-8", "replace").split("\r\n")[1:]:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
            d = found.setdefault(addr[0], {"server": "", "locations": [], "types": []})
            d["server"] = d["server"] or headers.get("server", "")
            if headers.get("location") and headers["location"] not in d["locations"]:
                d["locations"].append(headers["location"])
            if headers.get("st") and headers["st"] not in d["types"]:
                d["types"].append(headers["st"])
    except OSError:
        pass
    finally:
        s.close()
    return found


def _opener():
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None  # never follow a device's redirect off to the internet
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # home devices use self-signed certificates
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect,
                                       urllib.request.HTTPSHandler(context=ctx))


def _fetch(url: str, limit: int = 262_144, timeout: float = 2.5) -> tuple[bytes, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (netmon device identifier)"})
    try:
        with _opener().open(req, timeout=timeout) as r:
            return r.read(limit), dict(r.headers)
    except urllib.error.HTTPError as e:
        try:
            return e.read(limit), dict(e.headers or {})
        except Exception:
            return b"", dict(e.headers or {})
    except Exception:
        return b"", {}


def _tag(xml: str, tag: str) -> str:
    m = re.search(rf"<{tag}>\s*([^<]{{1,200}}?)\s*</{tag}>", xml, re.I)
    return html.unescape(m.group(1)).strip() if m else ""


def upnp_describe(ip: str, location: str) -> dict:
    if urllib.parse.urlparse(location).hostname != ip:
        return {}
    body, _ = _fetch(location)
    xml = body.decode("utf-8", "replace")
    return {k: _tag(xml, k) for k in ("friendlyName", "manufacturer", "modelName", "modelDescription",
                                      "modelNumber", "deviceType")} if xml else {}


def http_info(ip: str, port: int) -> dict:
    scheme = "https" if port in (443, 8443, 5001) else "http"
    body, headers = _fetch(f"{scheme}://{ip}:{port}/", limit=65_536)
    headers = {k.lower(): v for k, v in headers.items()}
    m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    title = html.unescape(m.group(1).decode("utf-8", "replace")).strip()[:120] if m else ""
    title = re.sub(r"\s+", " ", title)
    return {"port": port, "title": title, "server": headers.get("server", "")[:80]}


def probe_ports(ips: list[str], timeout: float = 0.8) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {ip: [] for ip in ips}

    def check(pair):
        try:
            with socket.create_connection(pair, timeout=timeout):
                return pair
        except OSError:
            return None
    pairs = [(ip, p) for ip in ips for p in PROBE_PORTS]
    with ThreadPoolExecutor(max_workers=128) as pool:
        for hit in pool.map(check, pairs):
            if hit:
                found[hit[0]].append(hit[1])
    return {ip: sorted(p) for ip, p in found.items()}


# ----------------------------------------------------------------------------- scoring

class Evidence:
    def __init__(self):
        self.scores: dict[str, float] = {}
        self.labels: list[tuple[float, str]] = []
        self.notes: list[str] = []

    def add(self, cats: dict[str, float], note: str | None = None, label: str | None = None):
        for c, w in cats.items():
            self.scores[c] = self.scores.get(c, 0) + w
        if label:
            self.labels.append((max(cats.values(), default=0.5), label))
        if note and note not in self.notes:
            self.notes.append(note)

    def match_text(self, text: str, source: str, rules=TEXT_RULES):
        if not text:
            return
        for pattern, cats, label in rules:
            if re.search(pattern, text, re.I):
                self.add(cats, f"{source}: “{text}”", label)
                return True  # first (most specific) rule wins for each piece of text
        return False


def _txt_dict(values) -> dict[str, str]:
    out = {}
    for item in values or []:
        k, _, v = str(item).partition("=")
        out[k.lower()] = v
    return out


def identify_one(ip: str, mac: str, open_ports: list[int], ssdp: dict | None,
                 local_ip: str, gateway_ip: str) -> dict:
    ev = Evidence()
    vendor = vendor_for(mac)
    names: list[str] = []
    model = ""

    if ip == gateway_ip:
        ev.add({"Network gear": 10}, "It is your network's gateway (router)", "Router")
    if ip == local_ip:
        ev.add({"Computer": 10}, "This is the PC running netmon", "This PC")
        names.append(socket.gethostname())

    if vendor:
        if not ev.match_text(vendor, "Manufacturer (from MAC address)", VENDOR_RULES):
            ev.add({}, f"Manufacturer (from MAC address): “{vendor}”")
    elif is_random_mac(mac):
        ev.add({"Phone": 2, "Tablet": 1, "Computer": 1},
               "Uses a private (randomized) Wi-Fi address, as phones, tablets and laptops do",
               "Phone, tablet or laptop")

    if ip != local_ip:
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_ttl = pool.submit(ping_ttl, ip)
            f_nb = pool.submit(netbios_name, ip)
            f_dns = pool.submit(reverse_dns, ip)
            f_md = pool.submit(mdns_info, ip)
            ttl, nb, rdns, md = f_ttl.result(), f_nb.result(), f_dns.result(), f_md.result()
    else:
        ttl, nb, rdns, md = None, "", "", {"hostname": "", "services": [], "instances": [], "txt": {}}

    # --- names
    for source, name in (("NetBIOS name", nb), ("mDNS name", md["hostname"]), ("DNS name", rdns)):
        if name:
            short = name.split(".")[0] if source == "DNS name" else name
            names.append(short)
            ev.match_text(short, source)

    # --- mDNS services and TXT records
    for svc in md["services"]:
        rule = SERVICE_RULES.get(svc)
        if rule:
            ev.add(rule[0], f"Advertises {rule[1]} ({svc})")
    txt_all: dict[str, str] = {}
    apple_ok = "apple" in vendor.lower() or not vendor
    for inst, values in md["txt"].items():
        if "_device-info." in inst and not apple_ok:
            continue  # NAS boxes borrow Apple model icons here (e.g. "Xserve")
        txt_all.update({k: v for k, v in _txt_dict(values).items() if v and k not in txt_all})
    for key in ("md", "model", "am", "ty", "usb_mdl", "product", "mdl"):
        if txt_all.get(key):
            model = txt_all[key].strip("()")
            ev.match_text(model, "Model")
            break
    if txt_all.get("fn"):
        names.insert(0, txt_all["fn"])
    for inst in md["instances"]:
        friendly = inst.split("._")[0]
        friendly = friendly.split("@", 1)[1] if "@" in friendly else friendly
        if friendly and not re.fullmatch(r"[0-9A-Fa-f-]{12,}", friendly):
            names.append(friendly)
            ev.match_text(friendly, "Advertised name")

    # --- UPnP
    upnp = {}
    if ssdp and ip != local_ip:
        if ssdp.get("server"):
            ev.match_text(ssdp["server"], "UPnP server")
        types = " ".join(ssdp.get("types", []))
        if re.search(r"InternetGatewayDevice|WANDevice|WANConnection", types):
            ev.add({"Network gear": 5}, "Announces itself as an internet gateway (UPnP)", "Router")
        if "MediaRenderer" in types:
            ev.add({"TV / streaming": 2, "Speaker": 1}, "Can play media sent to it (UPnP renderer)")
        if "MediaServer" in types:
            ev.add({"Server / NAS": 1, "Computer": 1}, "Shares media (UPnP media server)")
        for loc in ssdp.get("locations", [])[:2]:
            upnp = upnp_describe(ip, loc)
            if upnp.get("friendlyName") or upnp.get("modelName"):
                break
        if upnp:
            if upnp.get("friendlyName"):
                names.insert(0, upnp["friendlyName"])
                ev.match_text(upnp["friendlyName"], "UPnP name")
            maker, mname = upnp.get("manufacturer", ""), upnp.get("modelName", "")
            mm = mname if maker and maker.split()[0].lower()[:4] in mname.lower() else " ".join(
                x for x in (short_vendor(maker) if maker else "", mname) if x)
            if mm:
                model = model or mm
                ev.match_text(mm, "UPnP model")
                ev.match_text(upnp.get("manufacturer", ""), "UPnP maker", VENDOR_RULES)
            ev.match_text(upnp.get("modelDescription", ""), "UPnP description")

    # --- ports and web pages
    for port in open_ports:
        rule = PORT_RULES.get(port)
        ev.add(rule[0] if rule else {}, f"Port {port} open ({PROBE_PORTS[port]})", rule[1] if rule else None)
    pages = []
    for port in [p for p in (80, 8080, 443, 8443, 5001) if p in open_ports][:2]:
        page = http_info(ip, port)
        if page["title"] or page["server"]:
            pages.append(page)
            ev.match_text(page["title"], "Web page title")
            ev.match_text(page["server"], "Web server")

    # --- TTL
    os_guess = ""
    if ttl:
        if ttl > 128:
            os_guess = "network equipment"
            ev.add({"Network gear": 1}, f"Ping TTL {ttl} (typical of routers and network gear)")
        elif ttl > 64:
            os_guess = "Windows"
            ev.add({"Computer": 2}, f"Ping TTL {ttl} (typical of Windows)")
        else:
            os_guess = "Linux, Android, Apple or embedded"
            ev.add({}, f"Ping TTL {ttl} (Linux, Android, Apple or embedded device)")

    # --- conclusion
    ranked = sorted(ev.scores.items(), key=lambda kv: -kv[1])
    category, score = ranked[0] if ranked and ranked[0][1] > 0 else ("", 0)
    confidence = "high" if score >= 6 else "medium" if score >= 3 else "low"
    best_label = max(ev.labels, key=lambda x: x[0])[1] if ev.labels else ""
    vshort = short_vendor(vendor) if vendor else ""
    what = model or best_label or category
    if what and vshort and vshort.split()[0].lower() not in what.lower():
        description = f"{what} ({vshort})"
    else:
        description = what or (f"{vshort} device" if vshort else "")
    if not description:
        description = "Unknown: the device didn't reveal anything about itself"
        confidence = "none"
    elif confidence == "low":
        description = "Possibly: " + description

    seen, unique_names = set(), []
    for n in names:
        n = n.strip()
        if n and n.lower() not in seen and not re.fullmatch(r"[0-9a-f-]{12,}", n, re.I):
            seen.add(n.lower())
            unique_names.append(n)

    return {
        "category": category,
        "confidence": confidence,
        "description": description,
        "suggested_name": unique_names[0] if unique_names else "",
        "names": unique_names[:6],
        "vendor": vendor,
        "model": model,
        "os": os_guess,
        "services": md["services"],
        "ports": open_ports,
        "pages": pages,
        "hostname": nb or md["hostname"] or (rdns.split(".")[0] if rdns else ""),
        "evidence": ev.notes[:14],
        "identified_at": datetime.now().isoformat(timespec="seconds"),
    }


def identify_devices(targets: list[tuple[str, str]], local_ip: str, gateway_ip: str = "") -> dict[str, dict]:
    """targets: [(ip, mac)]. Returns {mac: identification}."""
    if not targets:
        return {}
    ssdp = ssdp_discover(local_ip)
    ports = probe_ports([ip for ip, _ in targets if ip != local_ip])

    def one(target):
        ip, mac = target
        try:
            return mac, identify_one(ip, mac, ports.get(ip, []), ssdp.get(ip), local_ip, gateway_ip)
        except Exception as e:  # never let one odd device break a scan
            return mac, {"category": "", "confidence": "none", "description": f"Identification failed: {e}",
                         "evidence": [], "identified_at": datetime.now().isoformat(timespec="seconds")}
    with ThreadPoolExecutor(max_workers=24) as pool:
        return dict(pool.map(one, targets))
