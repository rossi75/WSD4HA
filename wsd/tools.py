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
# def create_heartbeat_xml(port: int):
# ----------------------------------------------------------------------------

import datetime
import json
import logging
import os
import re
import socket
import xml.etree.ElementTree as ET
import globals
from config import FROM_UUID
from urllib.parse import urlparse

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
            globals.logger.info(f"   [{i}] {s.friendly_name or s.uuid} @ {s.ip}, pinned={s.pinned}, state={s.state.value}")
            globals.logger.debug(f"       --->  XADDR={s.xaddr}, online_since={s.online_since}, last_seen={s.last_seen}")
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

    endto_addr = endto_addr.strip().lstrip('/')  # führenden Slash entfernen
    globals.logger.debug(f"   ---> endto_addr: {endto_addr}")

#    for uuid, scanner in SCANNERS.items():
    for uuid, scanner in globals.SCANNERS.items():
        endto_compare = getattr(scanner, "end_to_addr", "")
        endto_compare = endto_compare.split('/')[-1]
        logger.debug(f"   ---> endto_comp: {endto_compare}")
        if endto_compare and endto_addr in endto_compare:    # Teilstring-Suche
            globals.logger.debug(f"[TOOLS:find_scanner] match found for {globals.SCANNERS[uuid].friendly_name or uuid} @ {SCANNERS[uuid].ip}")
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
    globals.logger.info(f"   --->  from_uuid: {FROM_UUID}")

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
    from config import PINNED_FILE
    if not os.path.exists(PINNED_FILE):
        globals.logger.error(f"Could not find file {PINNED_FILE}")
        return []
    try:
        with open(PINNED_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        globals.logger.debug(f"[TOOLS:load_scanners] Found any pinned scanners in {PINNED_FILE}")
        return data.get("scanners", [])
    except Exception as e:
        globals.logger.error(f"[TOOLS:load_scanners] Could not load pinned scanners: {e}")
        return []


# ---------------- create the pinned scanners ----------------
def create_pinned_scanners():
    from scanner import Scanner
    for entry in load_pinned_scanners():
        globals.logger.info(f"[TOOLS:create_pinned] creating pinned scanner: {entry}")
        uuid = entry["uuid"]
        xaddr = entry["xaddr"]
        ip = urlparse(xaddr).hostname
        globals.SCANNERS[uuid] = Scanner(uuid=uuid, ip=ip, xaddr=xaddr)
        globals.SCANNERS[uuid].friendly_name = entry["friendly_name"]
        globals.SCANNERS[uuid].pinned = True
        globals.SCANNERS[uuid].state = globals.STATE.PINNED


# ---------------- build the heartbeat xml ----------------
def create_heartbeat_xml(port: int) -> bytes:
    ts = datetime.datetime.now().replace(microsecond=0).isoformat()
    xml = f"<WSD4HA_Heartbeat><Timestamp>{ts}</Timestamp></WSD4HA_Heartbeat>"
    return xml.encode("utf-8")


#
#
# --------------------------------------------------
# ---------------- END OF TOOLS.PY ----------------
