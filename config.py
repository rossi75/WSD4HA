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
from globals import logger
from tools import list_scanners, check_port, get_local_ip, disk_monitor
import json
import os
import urllib.request

globals.STARTUP_DT = datetime.datetime.now().replace(microsecond=0)

globals.logger.info(f" ")
globals.logger.info(f"***************************************************************************************************************")
globals.logger.info(r"*                                                                                                             *")
globals.logger.info(r"*     __        ______  ____    ____                                    ____                  _               *")
globals.logger.info(r"*     \ \      / / ___||  _ \  / ___|  ___ __ _ _ __  _ __   ___ _ __  / ___|  ___ _ ____   _(_) ___ ___      *")
globals.logger.info(r"*      \ \ /\ / /\___ \| | | | \___ \ / __/ _` | '_ \| '_ \ / _ \ '__| \___ \ / _ \ '__\ \ / / |/ __/ _ \     *")
globals.logger.info(r"*       \ V  V /  ___) | |_| |  ___) | (_| (_| | | | | | | |  __/ |     ___) |  __/ |   \ V /| | (_|  __/     *")
globals.logger.info(r"*        \_/\_/  |____/|____/  |____/ \___\__,_|_| |_|_| |_|\___|_|    |____/ \___|_|    \_/ |_|\___\___|     *")
globals.logger.info(r"*             __              _   _                           _            _     _              _             *")
globals.logger.info(r"*            / _| ___  _ __  | | | | ___  _ __ ___   ___     / \   ___ ___(_)___| |_ __ _ _ __ | |_           *")
globals.logger.info(r"*           | |_ / _ \| '__| | |_| |/ _ \| '_ ` _ \ / _ \   / _ \ / __/ __| / __| __/ _` | '_ \| __|          *")
globals.logger.info(r"*           |  _| (_) | |    |  _  | (_) | | | | | |  __/  / ___ \\__ \__ \ \__ \ || (_| | | | | |_           *")
globals.logger.info(r"*           |_|  \___/|_|    |_| |_|\___/|_| |_| |_|\___| /_/   \_\___/___/_|___/\__\__,_|_| |_|\__|          *")
globals.logger.info(r"*                                                                                                             *")
globals.logger.info(f"*                                             {globals.STARTUP_DT:%d.%m.%Y, %H:%M:%S}                                            *")
globals.logger.info(f"***************************************************************************************************************")
globals.logger.info(f"*                                          C O N F I G U R A T I O N                                          *")
globals.logger.info(f"***************************************************************************************************************")

# ---------------- Logging ----------------

globals.LOG_LEVEL = "INFO"
try:
    with open("/data/options.json", encoding="utf-8") as f:
        value = json.load(f).get("log_level")
    if isinstance(value, str) and value in ("ERROR", "WARNING", "INFO", "DEBUG"):
        globals.LOG_LEVEL = value
        globals.logger.info(f"[CONFIG] read log level from config")
    else:
        globals.logger.warning(f"[CONFIG] ignoring invalid log_level {value!r}, using INFO")   # globals.logger does not exist yet
except Exception as e:
    globals.logger.warning(f"[CONFIG] could not read /data/options.json, using INFO: {e}")
globals.DEBUG = (globals.LOG_LEVEL == "DEBUG")
globals.logger.setLevel(getattr(logging, globals.LOG_LEVEL))
globals.logger.info(f"[CONFIG] set log level to {globals.LOG_LEVEL} with globals.DEBUG={globals.DEBUG}")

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
globals.logger.info(f"HTTP-Port for UI: {globals.HTTP_PORT}")

# ---------------- NOTIFY-Port ----------------
globals.logger.info(f"NOTIFY-Port for Scan Events: {globals.NOTIFY_PORT}")

# ---------------- User-Agent ----------------
globals.logger.info(f"User-Agent: {globals.USER_AGENT}")

# ---------------- Local IP ----------------
globals.LOCAL_IP = get_local_ip()
globals.logger.info(f"Local IP: {globals.LOCAL_IP}")

# ---------------- UUID ----------------
globals.FROM_UUID = f"{uuid.uuid4()}"
globals.logger.info(f"globals.FROM_UUID: {globals.FROM_UUID}")

# ---------------- Display Entry ----------------
globals.logger.info(f"Destinations Entry on Scanner: {globals.DISPLAY}")

# ---------------- OFFLINE_TIMEOUT ----------------
globals.logger.info(f"Offline Timeout: {globals.OFFLINE_TIMEOUT}s")

# ---------------- SCAN-Folder Path ----------------
globals.logger.info(f"local Scan-Folder: {globals.SCAN_FOLDER}")
SCAN_PATH = Path(globals.SCAN_FOLDER)

# ---------------- Pinned-File Path ----------------
globals.logger.info(f"local Pinned-File: {globals.PINNED_FILE}")

#
#
# --------------------------------------------------
# ---------------- END OF CONFIG.PY ----------------
