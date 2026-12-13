import os
import asyncio
from aiohttp import web
from pathlib import Path
import datetime
import globals
import logging
import re
import socket
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from globals import SCANNERS, FROM_UUID, USER_AGENT, LOG_LEVEL, STARTUP_DT, logger, DISPLAY, OFFLINE_TIMEOUT, PINNED_FILE, MAX_FILES, HTTP_PORT, NOTIFY_PORT, SCAN_FOLDER
from tools import list_scanners, check_port, get_local_ip
import json
import os
import urllib.request

STARTUP_DT = datetime.datetime.now().replace(microsecond=0)

logger.info(f" ")
logger.info(f"***************************************************************************************************************")
logger.info(r"*                                                                                                             *")
logger.info(r"*     __        ______  ____    ____                                    ____                  _               *")
logger.info(r"*     \ \      / / ___||  _ \  / ___|  ___ __ _ _ __  _ __   ___ _ __  / ___|  ___ _ ____   _(_) ___ ___      *")
logger.info(r"*      \ \ /\ / /\___ \| | | | \___ \ / __/ _` | '_ \| '_ \ / _ \ '__| \___ \ / _ \ '__\ \ / / |/ __/ _ \     *")
logger.info(r"*       \ V  V /  ___) | |_| |  ___) | (_| (_| | | | | | | |  __/ |     ___) |  __/ |   \ V /| | (_|  __/     *")
logger.info(r"*        \_/\_/  |____/|____/  |____/ \___\__,_|_| |_|_| |_|\___|_|    |____/ \___|_|    \_/ |_|\___\___|     *")
logger.info(r"*             __              _   _                           _            _     _              _             *")
logger.info(r"*            / _| ___  _ __  | | | | ___  _ __ ___   ___     / \   ___ ___(_)___| |_ __ _ _ __ | |_           *")
logger.info(r"*           | |_ / _ \| '__| | |_| |/ _ \| '_ ` _ \ / _ \   / _ \ / __/ __| / __| __/ _` | '_ \| __|          *")
logger.info(r"*           |  _| (_) | |    |  _  | (_) | | | | | |  __/  / ___ \\__ \__ \ \__ \ || (_| | | | | |_           *")
logger.info(r"*           |_|  \___/|_|    |_| |_|\___/|_| |_| |_|\___| /_/   \_\___/___/_|___/\__\__,_|_| |_|\__|          *")
logger.info(r"*                                                                                                             *")
logger.info(f"*                                             {STARTUP_DT:%d.%m.%Y, %H:%M:%S}                                            *")
logger.info(f"***************************************************************************************************************")
logger.info(f"*                                          C O N F I G U R A T I O N                                          *")
logger.info(f"***************************************************************************************************************")

# ---------------- Logging ----------------
#logger.warning(f"Loglevel: {LOG_LEVEL}")

globals.LOG_LEVEL = "INFO"
try:
    with open("/data/options.json", encoding="utf-8") as f:
        value = json.load(f).get("log_level")
    if isinstance(value, str) and value in ("ERROR", "WARNING", "INFO", "DEBUG"):
        globals.LOG_LEVEL = value
        logger.info(f"[CONFIG] read log level from config")
    else:
        logger.warning(f"[CONFIG] ignoring invalid log_level {value!r}, using INFO")   # logger does not exist yet
except Exception as e:
    logger.warning(f"[CONFIG] could not read /data/options.json, using INFO: {e}")
globals.DEBUG = (globals.LOG_LEVEL == "DEBUG")
logger.setLevel(getattr(logging, globals.LOG_LEVEL))
logger.info(f"[CONFIG] set log level to {globals.LOG_LEVEL} with globals.DEBUG={globals.DEBUG}")

globals.VERSION = "unknown"
try:
    req = urllib.request.Request(
        "http://supervisor/addons/self/info",
        headers={"Authorization": f"Bearer {os.environ['SUPERVISOR_TOKEN']}"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        globals.VERSION = json.load(resp)["data"]["version"]
except Exception as e:
    globals.logger.warning(f"[CONFIG] could not determine version from supervisor: {e}")
globals.logger.info(f"[CONFIG] WSD4HA version {globals.VERSION}")

# ---------------- HTTP-Port ----------------
logger.info(f"HTTP-Port for UI: {HTTP_PORT}")

# ---------------- NOTIFY-Port ----------------
logger.info(f"NOTIFY-Port for Scan Events: {NOTIFY_PORT}")

# ---------------- User-Agent ----------------
logger.info(f"User-Agent: {USER_AGENT}")

# ---------------- Local IP ----------------
LOCAL_IP = get_local_ip()
logger.info(f"Local IP: {LOCAL_IP}")

# ---------------- UUID ----------------
FROM_UUID = f"{uuid.uuid4()}"
logger.info(f"FROM_UUID: {FROM_UUID}")

# ---------------- Display Entry ----------------
logger.info(f"Destinations Entry on Scanner: {DISPLAY}")

# ---------------- OFFLINE_TIMEOUT ----------------
logger.info(f"Offline Timeout: {OFFLINE_TIMEOUT}s")

# ---------------- SCAN-Folder Path ----------------
logger.info(f"local Scan-Folder: {SCAN_FOLDER}")
SCAN_PATH = Path(SCAN_FOLDER)

# ---------------- Pinned-File Path ----------------
logger.info(f"local Pinned-File: {PINNED_FILE}")

# ---------------- Max Files to show in GUI ----------------
#raw = int(os.environ.get("MAX_FILES", 50))
#logger.debug(f"MAX-Files from Environment: {raw}")
#try:
#    MAX_FILES = int(raw)
#except ValueError:
#    MAX_FILES = 50 # Fallback vom Fallback
#    logger.warning(f"Reset to fallback value (should never reach this point)")
#logger.info(f"max scanned files to show: {MAX_FILES}")


#
#
# --------------------------------------------------
# ---------------- END OF CONFIG.PY ----------------
