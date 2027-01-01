# ------------------------------- Helper/Tools -------------------------------
# def check_port(port)
#     checks if port is available or occupied
#     return true if port is available
#     returns false if port is occupied
# 
# def get_local_ip()
#     returns the local IP. not hardened against a network change !!
#
# def pick_best_xaddr(xaddrs: str) -> str:
#
#
# def list_scanners():
#
#
# def calc_w3c_duration(duration: str) -> int:
#
#
# def marry_endpoints(uuid_a: str, uuid_b: str):
#
#
# def find_scanner_by_endto_addr(endto_addr: str):
#
#
# def save_scanned_image(scanjob_id: str):
#
#
# def load_pinned_scanners():
#
#
# def create_pinned_scanners():
#
#
# def create_heartbeat_xml_UDP_3702_WSD(port: int):
#
#
#
#
# async def disk_monitor():
#    checks for enough disk space, sets global.SCANS_BLOCKED to FALSE/TRUE
#
#
# ----------------------------------------------------------------------------

import datetime
import json
import logging
import os
import re
import socket
import uuid
import xml.etree.ElementTree as ET
import globals
from globals import SCANS_BLOCKED, SCAN_FOLDER
from templates import TEMPLATE_HEARTBEAT
from urllib.parse import urlparse
import shutil
import asyncio
import aiohttp

# ---------------- lokale IP abfragen ----------------
def get_local_ip():
    try:
        # UDP-Socket zu einer externen Adresse öffnen (wird nicht gesendet)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # Google DNS, nur für Routing
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        globals.logger.warning(f"[TOOLS:local_ip] Could not obtain Host IP: {e}")
        return "undefined"


# ---------------- Portprüfung ----------------
def check_port(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(('', port))
            return True
        except OSError:
            return False


#    Wählt aus einer Liste von XAddrs den besten Kandidaten:
#    - bevorzugt IPv4
#    - ignoriert IPv6, wenn IPv4 vorhanden ist
#    - nimmt den Hostnamen, falls keine IP vorhanden ist
# ---------------- Pick Best XADDR from String ----------------
def pick_best_xaddr(xaddrs: str) -> str:
    globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}[TOOLS:xaddr] received {xaddrs}")
    if not xaddrs:
        return None

    candidates = xaddrs.split()

    ipv4 = None
    hostname = None

    for addr in candidates:
        if addr.startswith("http://["):  
            # IPv6 -> ignorieren
            continue
        elif addr.startswith("http://") and any(c.isdigit() for c in addr.split("/")[2].split(":")[0]):
            # IPv4 gefunden
            ipv4 = addr
        else:
            # vermutlich Hostname
            hostname = addr

    globals.logger.debug(f"[TOOLS:xaddr] extracted {ipv4 or hostname or None}")
    return ipv4 or hostname or None

# -----------------  Nach jedem Update: Liste loggen  -----------------
def list_scanners():
    if globals.SCANNERS:
        globals.logger.info("[TOOLS:list]   ------>   known Scanners   <------")
        for i, s in enumerate(globals.SCANNERS.values(), start=1):
            globals.logger.info(f"   [{i}] {s.friendly_name or s.uuid} @ {s.ip}, pinned={s.pinned}, state={s.state} ({s.state.value})")
            globals.logger.debug(f"       --->  XADDR={s.xaddr}, online_since={s.online_since}, last_seen={s.last_seen}, subscr_timeout={s.subscription_timeout}")
    else:
        globals.logger.info("[TOOLS:list] no known Scanners in list")  


#    Wandelt W3C/ISO8601 Duration (z.B. 'PT1H30M') in Sekunden um.
#    Unterstützt Tage, Stunden, Minuten, Sekunden.
#    parse_w3c_duration("PT1H")   # -> 3600
# ---------------- parse w3c timer ----------------
def calc_w3c_duration(duration: str) -> int:
    globals.logger.debug(f"[TOOLS:w3c_duration] duration to calculate: {duration}")

    pattern = (
        r'P'                                  # Beginn 'P'
        r'(?:(?P<days>\d+)D)?'                # Tage
        r'(?:T'                               # Beginn Zeitabschnitt
        r'(?:(?P<hours>\d+)H)?'
        r'(?:(?P<minutes>\d+)M)?'
        r'(?:(?P<seconds>\d+)S)?'
        r')?'
    )

    m = re.match(pattern, duration)
    if not m:
        return 0
    d = m.groupdict(default='0')

    seconds = int(d['days']) * 86400 + int(d['hours']) * 3600 + int(d['minutes']) * 60 + int(d['seconds'])

    globals.logger.debug(f"[TOOLS:w3c_duration]   ---> d={d}")
    globals.logger.info(f"[TOOLS:w3c_duration]   ---> seconds={seconds}")

    return seconds


# ---------------- which scanner notified to end_to? ----------------
def find_scanner_by_endto_addr(endto_addr: str):
    """
    Findet den Scanner anhand des EndTo-Identifier-Teils (z.B. '4de2dca3-c3cf-4fff-8b66-bbfac4c3bd50').
    """

    globals.logger.debug(f"[TOOLS:find_scanner] searching for {endto_addr} in all known scanners")

    for uuid, scanner in globals.SCANNERS.items():
        endto_compare = getattr(scanner, "end_to_addr", "")
        endto_compare = endto_compare.split('/')[-1]
        globals.logger.debug(f"   ---> endto_comp: {endto_compare}")
        if endto_compare and endto_addr in endto_compare:    # Teilstring-Suche
            globals.logger.debug(f"[TOOLS:find_scanner] match found for {globals.SCANNERS[uuid].friendly_name or uuid} @ {globals.SCANNERS[uuid].ip}")
            return uuid

    globals.logger.warning(f"[TOOLS:find_scanner] could not find {endto_addr} in any known scanners")
    return None


#    Speichert das empfangene Scan-Image auf der Festplatte mit
#    - automatisch erkannter Dateiendung
#    - bereinigtem Dateinamen
#    - Zeitstempel
# ---------------- saving scanned image to floppy ----------------
def save_scanned_image(scanjob_identifier):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [TOOLS:sv_img] saving image from {globals.SCANNERS[globals.SCAN_JOBS[scanjob_identifier].scan_from_uuid].friendly_name}")
    globals.logger.info(f"   ---> doc_length: {len(globals.SCAN_JOBS[scanjob_identifier].document)} Bytes")

    if not globals.SCAN_JOBS[scanjob_identifier].document:
        globals.logger.warning(f" No data to save for job ID {scanjob_identifier}")
        return False

    # FilePath checken
    globals.logger.info(f"   --->  scan_path: {globals.SCAN_FOLDER}")
    globals.logger.info(f"   --->  from_uuid: {globals.FROM_UUID}")

    # Friendly-Name säubern
    safe_name = re.sub(r"[^A-Za-z0-9_\-]", "_", globals.SCANNERS[globals.SCAN_JOBS[scanjob_identifier].scan_from_uuid].friendly_name.strip())
    globals.logger.debug(f"   --->  safe_name: {safe_name}")

    # Zeitstempel
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    globals.logger.debug(f"   --->  timestamp: {timestamp}")

    # Dateityp erkennen
    header = globals.SCAN_JOBS[scanjob_identifier].document[:8]
    if header.startswith(b"\xFF\xD8\xFF"):
        ext = "jpg"
    elif header.startswith(b"\x89PNG"):
        ext = "png"
    elif header.startswith(b"II*\x00") or header.startswith(b"MM\x00*"):
        ext = "tiff"
    elif header.startswith(b"%PDF"):
        ext = "pdf"
    else:
        ext = "bin"  # Fallback
    globals.logger.info(f"   --->  extension: {ext}")
    
    # Zielpfad
    filepath = f"{globals.SCAN_FOLDER}/{safe_name}_{timestamp}.{ext}"
    globals.logger.info(f"   --->   filepath: {filepath}")
    os.makedirs(os.path.dirname(filepath), exist_ok=True)

    # Datei speichern
    try:
        with open(filepath, "wb") as f:
            f.write(globals.SCAN_JOBS[scanjob_identifier].document)
        globals.SCAN_JOBS[scanjob_identifier].filepath = filepath
        globals.logger.info(f" Image saved to {globals.SCAN_JOBS[scanjob_identifier].filepath}")
        return True
    except Exception as e:
        globals.logger.error(f"[TOOLS:sv_img] Could not save image to {filepath} : {e}")
        return False

# ---------------- load the pinned scanners ----------------
def load_pinned_scanners():
    if not os.path.exists(globals.PINNED_FILE):
        globals.logger.error(f"Could not find file {globals.PINNED_FILE}")
        return []
    try:
        with open(globals.PINNED_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        globals.logger.debug(f"[TOOLS:load_scanners] Found any pinned scanners in {globals.PINNED_FILE}")
        return data.get("scanners", [])
    except Exception as e:
        globals.logger.error(f"[TOOLS:load_scanners] Could not load pinned scanners: {e}")
        return []


# ---------------- create the pinned scanners ----------------
def create_pinned_scanners():
    from scanner import Scanner
    for entry in load_pinned_scanners():
        globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [TOOLS:create_pinned] creating pinned scanner: {entry}")
        uuid      = entry["uuid"]
        xaddr     = entry["xaddr"]
        ip        = urlparse(xaddr).hostname

        last_seen = None
        raw = entry.get("last_seen")        # missing in files written by older versions
        if raw:
            try:
                last_seen = datetime.datetime.fromisoformat(raw)
            except ValueError:
                globals.logger.warning(f"[TOOLS:create_pinned] invalid last_seen {raw!r} for {uuid}, ignoring it")

        globals.SCANNERS[uuid]               = Scanner(uuid=uuid, ip=ip, xaddr=xaddr)
        globals.SCANNERS[uuid].friendly_name = entry["friendly_name"]
        globals.SCANNERS[uuid].pinned        = True
        globals.SCANNERS[uuid].last_seen     = last_seen
        globals.SCANNERS[uuid].online_since  = None
        globals.SCANNERS[uuid].set_state(globals.STATE.PINNED)

# ---------------- check disk space ----------------
async def disk_monitor():
    globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [TOOLS:disk_monitor] entering disk_monitor loop")
    while True:
        sleep_for = globals.DISK_CHECK_INTERVAL_SECONDS
        try:
            now = datetime.datetime.now()
            usage = shutil.disk_usage(SCAN_FOLDER)
            globals.DISK_FREE_PCT = 100 - (usage.used / (usage.used + usage.free) * 100)
            globals.DISK_FREE_GB = usage.free / 1024 ** 3
            globals.DISK_FULL = globals.DISK_FREE_PCT < globals.DISK_MIN_FREE_PCT and globals.DISK_FREE_GB < globals.DISK_MIN_FREE_GB
            globals.logger.debug(f"[TOOLS:disk_monitor] {globals.DISK_FREE_PCT:.1f}% free, {globals.DISK_FREE_GB:.1f} GB free, DISK_FULL={globals.DISK_FULL}")

            if not globals.DISK_FULL:
                globals.DISK_OVERRIDE_UNTIL = None
            override_active = globals.DISK_OVERRIDE_UNTIL is not None and now < globals.DISK_OVERRIDE_UNTIL
            if globals.DISK_OVERRIDE_UNTIL is not None and not override_active:
                globals.logger.info("[TOOLS:disk_monitor] manual release is over")
                globals.DISK_OVERRIDE_UNTIL = None

            was_blocked = globals.SCANS_BLOCKED
            globals.SCANS_BLOCKED = globals.DISK_FULL and not override_active
            if globals.SCANS_BLOCKED and not was_blocked:
                globals.logger.error(f"[TOOLS:disk_monitor] only {globals.DISK_FREE_GB:.1f} GB free ({globals.DISK_FREE_PCT:.1f}% free), scans are blocked")
            elif was_blocked and not globals.DISK_FULL:
                globals.logger.info("[TOOLS:disk_monitor] enough free space again, scans are allowed")

            if override_active:    # wake up exactly when the release ends
                sleep_for = max(1, min(sleep_for, (globals.DISK_OVERRIDE_UNTIL - now).total_seconds() + 1))
        except Exception as e:
            globals.logger.warning(f"[TOOLS:disk_monitor] could not read disk usage: {e}")

        await asyncio.sleep(sleep_for)

    globals.logger.warning(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [TOOLS:disk_monitor] left disk_monitor loop !!")



# ---------------- heartbeat procedure ------------------
async def port_heartbeat():
    await asyncio.sleep(3)      # give the listeners time to bind
    globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [TOOLS:port_heartbeat] entered port_heartbeat loop")

    async with aiohttp.ClientSession() as session:
        while True:
            sent_at = datetime.datetime.now().replace(microsecond=0)
            msg_id = uuid.uuid4()
            payload = TEMPLATE_HEARTBEAT.format(from_uuid=globals.FROM_UUID, to=globals.LOCAL_IP, msg_id=msg_id, timestamp=sent_at.isoformat(), service="UDP_3702_WSD")
            globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [TOOLS:port_heartbeat_wsd] xml_payload={payload}")

            # ---- UDP 3702 (WSD) ----
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(payload.encode("utf-8"), ("127.0.0.1", 3702))
                globals.logger.debug("[HEARTBEAT:udp_3702] sent")
            except OSError as e:
                globals.logger.debug(f"[HEARTBEAT:udp_3702] send failed: {e}")

            await asyncio.sleep(3)      # give the listeners time to bind

            # ---- TCP 5357 (Notify) ----
            sent_at = datetime.datetime.now().replace(microsecond=0)
            msg_id = uuid.uuid4()
            url = f"http://127.0.0.1:5357/{globals.FROM_UUID}"
            payload = TEMPLATE_HEARTBEAT.format(from_uuid=globals.FROM_UUID, to=globals.LOCAL_IP, msg_id=msg_id, timestamp=sent_at.isoformat(), service="TCP_5357_NOTIFY")
            globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [TOOLS:port_heartbeat_notify] url={url}")
            globals.logger.debug(f"xml_payload={payload}")
            try:
                async with session.post(f"{url}", data=payload,
                                        headers={"Content-Type": "application/xml"},
                                        timeout=aiohttp.ClientTimeout(total=5)) as resp:
                    globals.logger.debug(f"[HEARTBEAT:tcp_5357] sent, status {resp.status}")
            except Exception as e:
                globals.logger.debug(f"[HEARTBEAT:tcp_5357] send failed: {e}")

            await asyncio.sleep(globals.PORTCHECK_INTERVAL)

        globals.logger.warning(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [TOOLS:port_heartbeat] left port_heartbeat loop !! Should never reach this point !")

#
#
# --------------------------------------------------
# ---------------- END OF TOOLS.PY ----------------
