import os
import asyncio
from aiohttp import web
from pathlib import Path
import base64
import datetime
import logging
import globals
import html
import json
import re
import socket
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from config import SCAN_PATH
from parse import parse_notify_msg
from scanner import Scan_Jobs
from tools import find_scanner_by_endto_addr
from scan_job import run_scan_job


# ---------------- Download a scanned file ----------------
# http://homeassistant:8110/download/file.jpg
async def download_file(request):
    filename = os.path.basename(request.match_info["filename"])
    filepath = os.path.join(globals.SCAN_FOLDER, filename)
    globals.logger.info(f"[SERVER:download] received download request for {filename}, which is at {filepath}")

    if not os.path.isfile(filepath):
        raise web.HTTPNotFound(text="File not found")

    return web.FileResponse(path=filepath, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

# ---------------- delete a scanned file ----------------
# http://homeassistant:8110/delete/file.jpg
async def delete_file(request):
    filename = os.path.basename(request.match_info["filename"])
    filepath = os.path.join(globals.SCAN_FOLDER, filename)
    globals.logger.info(f"[SERVER:del] received request for delete {filename}, which is at {filepath}")

    if not os.path.isfile(filepath):
        raise web.HTTPNotFound(text="File not found")

    try:
        os.remove(filepath)
    except Exception as e:
        raise web.HTTPInternalServerError(text=str(e))
    raise web.HTTPFound("/")

# ---------------- pin a Scanner to File ----------------
# http://homeassistant:8110/pin/{uuid}
async def pin_scanner_handler(request):
    uuid = request.match_info["uuid"]
    globals.logger.info(f"[SERVER:pin] received pinning request for {uuid}")
    globals.SCANNERS[uuid].pin_scanner()
    raise web.HTTPFound("/")

# ---------------- unpin a Scanner from File ----------------
# http://homeassistant:8110/unpin/{uuid}
async def unpin_scanner_handler(request):
    uuid = request.match_info["uuid"]
    globals.logger.info(f"[SERVER:unpin] received unpinning request for {uuid}")
    globals.SCANNERS[uuid].unpin_scanner()
    await asyncio.sleep(2)
    raise web.HTTPFound("/")

# ---------------- rename a File ----------------
# http://homeassistant:8110/old_filename/new_filename
async def rename_file(request):
    old_name = os.path.basename(request.match_info["oldname"])
    new_name = os.path.basename(request.match_info["newname"])
    globals.logger.info(f"[SERVER:rename] received renaming request for {old_name} to {new_name}")

    _, old_ext = os.path.splitext(old_name)
    _, new_ext = os.path.splitext(new_name)
    globals.logger.info(f"old-ext={old_ext}, new-ext={new_ext}")
    if new_ext == "":                   # Falls keine neue Endung angegeben wurde,
        new_name += old_ext              # die alte übernehmen.
        globals.logger.info(f"missing file extension for new filename, added old extension: new-name={new_name}")

    if "/" in new_name or "\\" in new_name:
        globals.logger.info("declined renaming request due to invalid characters in filename")
        raise web.HTTPBadRequest(text="Invalid filename")

    old_path = os.path.join(globals.SCAN_FOLDER, old_name)
    new_path = os.path.join(globals.SCAN_FOLDER, new_name)
    globals.logger.info(f"old-path={old_path}, new-path={new_path}")
    if not os.path.isfile(old_path):
        globals.logger.info(f"could not find old-path {old_path}")
        raise web.HTTPNotFound(text=f"could not find old file {old_path}, cannot proceed")
    if os.path.exists(new_path):
        globals.logger.info(f"new-path {new_path} still exists, cannot change name")
        raise web.HTTPConflict(text=f"new file {new_path} already exists")

    try:
        os.rename(old_path, new_path)
    except Exception as e:
        raise web.HTTPInternalServerError(text=str(e))
    raise web.HTTPFound("/")

# ---------------- start a scan from GUI ----------------
# http://homeassistant:8110/uuid
async def scan_from_gui(request):
    scanner_uuid = request.match_info["uuid"]
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SERVER:scan_from_gui] received scan task from gui for uuid {scanner_uuid}")

    if scanner_uuid not in globals.SCANNERS:
        globals.logger.warning(f"[SERVER:scan_from_gui] unknown scanner {scanner_uuid!r}")
        raise web.HTTPNotFound(text="Unknown scanner")

    scanjob_identifier = str(uuid.uuid4())
    globals.logger.info(f"starting GUI scan {scanjob_identifier} on scanner {scanner_uuid}")
    globals.SCAN_JOBS[scanjob_identifier] = Scan_Jobs(scanjob_identifier, scanner_uuid, "Platen", origin="gui")

    globals.logger.info(f"scheduling scan job {scanjob_identifier} for scanner {globals.SCANNERS[scanner_uuid].friendly_name or scanner_uuid}")
    loop = asyncio.get_event_loop()

    if globals.SCANS_BLOCKED:
        globals.logger.warning(f"[SERVER:scan_from_gui] rejected scan request: disk almost full, only {globals.DISK_FREE_PCT:.1f}% / {globals.DISK_FREE_GB:.1f} GB free")
        globals.SCAN_JOBS[scanjob_identifier].state = globals.STATE.SCAN_FAILED   ## das muss fehlschlagen weil die Festplatte ja voll is
        return web.Response(status=400, text="Scanning is blocked: disk almost full")

    loop.call_soon(asyncio.create_task, run_scan_job(scanjob_identifier))

    globals.logger.debug(f"task should start soon...!")
    raise web.HTTPFound("/")
    return web.Response(status=202, text="Alles juut")

# ---------------- release disk manually ----------------
# http://homeassistant:8110/disk_release
async def disk_release(request):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SERVER:disk_release] received the task to unlock the scans for some time")
    globals.DISK_OVERRIDE_UNTIL = datetime.datetime.now() + datetime.timedelta(minutes=globals.DISK_RELEASE_MINUTES)
    globals.SCANS_BLOCKED = False
    globals.logger.warning(f"[TOOLS:disk_release] scanning released manually until {globals.DISK_OVERRIDE_UNTIL:%H:%M:%S}, disk is almost full")
    raise web.HTTPSeeOther("/")

async def scanner_name(request):
    scanner_uuid = request.match_info["uuid"]
    form = await request.post()
    action = form.get("action", "save")
    raw_name = str(form.get("name", ""))
    globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SERVER:scanner_name] called: uuid={scanner_uuid}, action={action!r}, name={raw_name!r}, remote={request.remote}")

    scanner = globals.SCANNERS.get(scanner_uuid)
    if scanner is None:
        globals.logger.warning(f"[SERVER:scanner_name] unknown scanner {scanner_uuid!r}")
        raise web.HTTPNotFound(text="Unknown scanner")

    if action == "reset":
        new_name = scanner.native_name
    elif action == "save":
        new_name = " ".join(raw_name.split())
        if not re.fullmatch(r"[\w .()\-]{1,40}", new_name):
            globals.logger.warning(f"[SERVER:scanner_name] rejected invalid name {raw_name!r} for {scanner_uuid}")
            raise web.HTTPBadRequest(text="Invalid name: 1 to 40 characters, letters, digits, space and . ( ) - _ only")
    else:
        raise web.HTTPBadRequest(text=f"Unknown action {action}")

    scanner.friendly_name = new_name          # before pinning, so the new entry already carries it

    if scanner.pinned:
        try:
            with open(globals.PINNED_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            found = False
            for entry in data.get("scanners", []):
                if entry.get("uuid") == scanner_uuid:
                    entry["friendly_name"] = scanner.friendly_name
                    found = True
                    break
            if found:
                tmp = globals.PINNED_FILE + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                os.replace(tmp, globals.PINNED_FILE)
            else:
                globals.logger.warning(f"[SERVER:scanner_name] {scanner_uuid} is pinned but not found in {globals.PINNED_FILE}")
        except Exception as e:
            globals.logger.error(f"[SERVER:scanner_name] could not save the name to {globals.PINNED_FILE}: {e}")
    else:
        globals.logger.info(f"[SERVER:scanner_name] {scanner_uuid} is not pinned, so pinning the scanner for you")
        globals.SCANNERS[scanner_uuid].pin_scanner()

    raise web.HTTPSeeOther("/")

# ---------------- HTTP Server ----------------
async def start_http_server():
    globals.logger.info(f"[SERVER:start_http] configuring HTTP Server for UI on Port {globals.HTTP_PORT}")
    app = web.Application()
    app.router.add_get("/", status_page)
    globals.logger.debug("   ---> added endpoint /")
    app.router.add_get("/download/{filename}", download_file)
    globals.logger.debug("   ---> added endpoint /download/{filename}")
    app.router.add_get("/delete/{filename}", delete_file)
    globals.logger.debug("   ---> added endpoint /delete/{filename}")
    app.router.add_get("/pin/{uuid}", pin_scanner_handler)
    globals.logger.debug("   ---> added endpoint /pin/{uuid}")
    app.router.add_get("/unpin/{uuid}", unpin_scanner_handler)
    globals.logger.debug("   ---> added endpoint /unpin/{uuid}")
    app.router.add_get("/rename/{oldname}/{newname}", rename_file)
    globals.logger.debug("   ---> added endpoint /rename/{oldname}/{newname}")
    app.router.add_post("/scan/{uuid}", scan_from_gui)
    globals.logger.debug("   ---> added endpoint /scan/{uuid}")
    app.router.add_post("/disk_release", disk_release)
    globals.logger.debug("   ---> added endpoint /disk_release")
    app.router.add_post("/scanner_name/{uuid}", scanner_name)
    globals.logger.debug("   ---> added endpoint /scanner_name")
    runner = web.AppRunner(app)
    await runner.setup()
    globals.logger.debug(f"   ---> runner.setup().web.AppRunner(app)")
    for route in app.router.routes():
        globals.logger.debug(f"routes registered: {route.method} {route.resource.canonical}")    

    # An alle Interfaces binden (0.0.0.0) -> wichtig für Docker / HA
    site = web.TCPSite(runner, "0.0.0.0", globals.HTTP_PORT)
    await site.start()
    globals.logger.info(f"HTTP Server for UI is running on Port {globals.HTTP_PORT}")

# ---------------- WebUI ----------------
async def status_page(request):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SERVER:status_page] received request for status page")

    FAVICON_LINK = ""
    try:
#        with open(os.path.join(os.path.dirname(__file__), "favicon-32x32.png"), "rb") as f:
#            FAVICON_LINK = f'<link rel="icon" type="image/png" href="data:image/png;base64,{base64.b64encode(f.read()).decode("ascii")}">'
        with open(os.path.join(os.path.dirname(__file__), "favicon.svg"), "rb") as f:
            FAVICON_LINK = f'<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,{base64.b64encode(f.read()).decode("ascii")}">'
    except OSError as e:
        globals.logger.warning(f"[SERVER] favicon not found, page is shown without one: {e}")

    # Scanner
    scanner_list = ''
    for s in globals.SCANNERS.values():
        if s.pinned:
            pin_button = (
                f"Pinned<br>"
                f"<button "
                f"title=\"Click to Unpin this Scanner\" "
                f"onclick=\"window.location.href='/unpin/{s.uuid}'\">"
                f"📌"
                f"</button>"
            )
        else:
            pin_button = (
                f"Unpinned<br>"
                f"<button "
                f"title=\"Click to Pin this Scanner\" "
                f"onclick=\"window.location.href='/pin/{s.uuid}'\">"
                f"📍"
                f"</button>"
            )
        scanner_list += "<tr>"
        scanner_list += (f"<td style='text-align:center;'>{pin_button}</td>")
        scanner_list += (
            f"<td style='text-align:center;'>{s.friendly_name} "
            f"<button type='button' class='iconbtn' title='Rename scanner' "
            f"onclick='editScannerName({html.escape(json.dumps(s.uuid), quote=True)}, "
            f"{html.escape(json.dumps(s.friendly_name or ''), quote=True)}, "
            f"{html.escape(json.dumps(s.native_name or ''), quote=True)})'>✏️</button></td>"
        )
        scanner_list += f"<td style='text-align:center;'>{s.ip}<br>{s.mac if s.mac else ''}</td>"
        state_color = {
            globals.STATE.ONLINE:      "#a5d6a7",   # green
            globals.STATE.ONLINE_BUSY: "#a5d6a7",
            globals.STATE.ABSENT:      "#ffcc80",   # orange
            globals.STATE.ERROR:       "#ef9a9a",   # red
        }.get(s.state)
        state_style = f"background-color:{state_color};color:#1a1a1a;" if state_color else ""
        scanner_list += f"<td style='text-align:center;{state_style}' title='Last seen {s.last_seen.strftime('%Y-%m-%d %H:%M:%S') if s.last_seen else 'never'}'>{s.state.value}<br>"
        scanner_list += (
            f"<td style='text-align:center;'>"
            f"<form method='post' action='scan/{s.uuid}' style='margin:0;'>"
            f"<button type='submit' title='Click to start a scan'>🖨️</button>"
            f"</form>"
            f"</td>"
        )
        if globals.DEBUG:
            if s.online_since is not None:
                scanner_list += f"<td style='text-align:center;'>{s.online_since.strftime('%Y-%m-%d %H:%M:%S')}<br>"
            else:
                scanner_list += f"<td style='text-align:center;'>{s.online_since}<br>"
            if s.last_seen is not None:
                scanner_list += f"{s.last_seen.strftime('%Y-%m-%d %H:%M:%S')}<br>"
            else:
                scanner_list += f"{s.last_seen}<br>"
            scanner_list += f"{s.remove_after.strftime('%Y-%m-%d %H:%M:%S') if s.remove_after else ''}</td>"
            scanner_list += f"<td style='text-align:center;'>{s.uuid}<br>"
            scanner_list += f"{s.xaddr if s.xaddr else ''}</td>"
            subscription_id_display = s.subscription_id.removeprefix("urn:").removeprefix("uuid:") if s.subscription_id else ""
            scanner_list += f"<td style='text-align:center;'>{subscription_id_display}<br>"
            subscription_ref_display = s.subscription_ref.removeprefix("urn:").removeprefix("uuid:") if s.subscription_ref else ""
            scanner_list += f"{subscription_ref_display}<br>"
            scanner_list += f"{s.end_to_addr if s.end_to_addr else ''}<br>"
            scanner_list += f"{s.destination_token if s.destination_token else ''}</td>"
            scanner_list += f"<td style='text-align:center;'>{s.manufacturer if s.manufacturer else ''}<br>"
            scanner_list += f"{s.model if s.model else ''}</td>"
            scanner_list += f"<td style='text-align:center;'>{s.firmware if s.firmware else ''}<br>"
            scanner_list += f"{s.serial if s.serial else ''}</td>"
        scanner_list += "</tr>"

    # Jobs
    if globals.DEBUG:                                        # alte Ansicht einfach belassen
        th_recent_scanjobs_header = ("<tr><th>Scanner Name<br>ScanJob ID</th><th>HW Source</th><th>Scanner UUID<br>XADDR<br>Subscr UUID<br>Destination Token</th><th>Job ID<br>Job Token</th><th>Status</th><th>Job created<br>Remove after</th></tr>")
    else:
        th_recent_scanjobs_header = ("<tr><th>Scanner Name</th><th>Source</th><th>Job created</th><th>State</th>")

    job_list = ''
    for j in globals.SCAN_JOBS.values():
        scanner_name = globals.SCANNERS[j.scan_from_uuid].friendly_name if j.scan_from_uuid in globals.SCANNERS else j.scan_from_uuid
        if globals.DEBUG:                                        # alte Ansicht einfach belassen
            job_list += "<tr style='color:{color}'>"
            job_list += f"<td style='text-align:center;' title='Scanjob ID {j.scanjob_identifier}'>{scanner_name}</td>"
            job_list += f"<td style='text-align:center;'>{j.input_source}<br>"
            job_list += f"{j.origin}</td>"
            job_list += f"<td style='text-align:center;'>{j.scan_from_uuid}<br>"
            job_list += f"{j.xaddr}<br>"
            job_list += f"{j.subscription_identifier}<br>"
            job_list += f"{j.destination_token}</td>"
            job_list += f"<td style='text-align:center;'>{j.job_id}<br>"
            job_list += f"{j.job_token}</td>"
            job_list += f"<td style='text-align:center;'>{j.state.value}</td>"
            job_list += f"<td style='text-align:center;'>{j.job_created.strftime('%Y-%m-%d %H:%M:%S')}<br>"
            job_list += f"{j.remove_after.strftime('%Y-%m-%d %H:%M:%S')}</td>"
            job_list += "</tr>"
        else:                                                    # normale Ansicht
            job_list += "<tr style='color:{color}'>"
            job_list += f"<td style='text-align:center;'>{scanner_name}</td>"
            job_list += f"<td style='text-align:center;'>{j.input_source}<br>"
            job_list += f"{j.origin}</td>"
            job_list += f"<td style='text-align:center;'>{j.job_created.strftime('%Y-%m-%d %H:%M:%S')}</td>"
            job_list += f"<td style='text-align:center;'>{j.state.value}</td>"
            job_list += "</tr>"

    # Dateien
    files = sorted(SCAN_PATH.iterdir(), key=lambda f: f.stat().st_mtime, reverse=True)[:globals.MAX_FILES]
    file_list = ''
    globals.logger.debug(f"files from {SCAN_PATH}:")
    for f in files:
        stat = f.stat()
        timestamp = datetime.datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        size_kb = stat.st_size / 1024
        filepath = f"{SCAN_PATH}/{f.name}"
        globals.logger.debug(f"{timestamp}, {size_kb:.1f} kB, {filepath}")
        file_list += (
            f"<tr>"
            f"<td><a href='/download/{f.name}'>{f.name}</a></td>"
            f"<td style='text-align:center;'>{timestamp}</td>"
            f"<td style='text-align:center;'>{size_kb:.1f} kB</td>"
            f"<td style='text-align:center;'>"
            f"<button title=\"Download\"onclick=\"window.location.href='/download/{f.name}'\">⬇</button>"
            f"&nbsp;"
            f"<button title=\"Rename\" onclick=\"renameFile('{f.name}')\">✏️</button>"
            f"&nbsp;"
            f"<button title=\"Delete\" onclick=\"confirmDelete('{f.name}')\">🗑</button>"
            f"</td>"
            f"</tr>"
        )

    # Statuszeile
    heartbeat_udp_3702_wsd = globals.LAST_HEARTBEAT_UDP_3702_WSD.strftime("%H:%M:%S") if globals.LAST_HEARTBEAT_UDP_3702_WSD else "never"
    heartbeat_tcp_5357_notify = globals.LAST_HEARTBEAT_TCP_5357_NOTIFY.strftime("%H:%M:%S") if globals.LAST_HEARTBEAT_TCP_5357_NOTIFY else "never"
    statuscolor_udp_3702_wsd = (
        "limegreen"
        if globals.LISTENING_UDP_3702_WSD
        else "red"
    )
    statuscolor_tcp_5357_notify = (
        "red" if not globals.LISTENING_TCP_5357_NOTIFY
        else "yellow" if globals.SCANS_BLOCKED
        else "limegreen"
    )
    globals.logger.debug(f"udp_3702_wsd={globals.LISTENING_UDP_3702_WSD}, heartbeat_udp_3702_wsd={globals.LAST_HEARTBEAT_UDP_3702_WSD}, tcp_5357_notify={globals.LISTENING_TCP_5357_NOTIFY}, heartbeat_tcp_5357_notify={globals.LAST_HEARTBEAT_TCP_5357_NOTIFY}")


    disk_icon = "💾"
    disk_bg = "transparent"
    if globals.SCANS_BLOCKED:
        disk_bg = "#ef9a9a"          # red
        disk_html = (
            f"<form method='post' action='disk_release' style='margin:0;'>"
            f"<button type='submit' title='Click to allow scanning for {globals.DISK_RELEASE_MINUTES} minutes' "
            f"style='background:none;border:none;padding:0;font:inherit;color:inherit;cursor:pointer;text-decoration:underline;'>"
            f"{disk_icon} {globals.DISK_FREE_GB:.1f} GB ({globals.DISK_FREE_PCT:.0f}%) free: scanning blocked</button></form>"
        )
    elif globals.DISK_FULL:
        disk_bg = "#ffcc80"          # orange
        disk_html = (
            f"<span style='color:inherit;'>{disk_icon} {globals.DISK_FREE_GB:.1f} GB ({globals.DISK_FREE_PCT:.0f}%) free: "
            f"scanning released until {globals.DISK_OVERRIDE_UNTIL:%H:%M}</span>"
        )
    else:
        disk_html = f"{disk_icon} {globals.DISK_FREE_GB:.1f} GB ({globals.DISK_FREE_PCT:.0f}%) free"
    if globals.DEBUG:
        disk_title = f"New scans are blocked if less than {globals.DISK_MIN_FREE_GB:g} GB and less than {globals.DISK_MIN_FREE_PCT:g} % are free"
    else:
        disk_title = ""
    disk_style = ""
    if disk_bg != "transparent":
        disk_style = f"background-color:{disk_bg};color:#1a1a1a;"

    logo_svg = (
        "<svg viewBox='0 0 48 48' width='44' height='44' fill='none' stroke='currentColor' stroke-width='2.5' "
        "stroke-linecap='round' stroke-linejoin='round' style='flex-shrink:0;'>"
        "<rect x='4' y='24' width='40' height='14' rx='3'/>"
        "<path d='M10 24 L14 10 H34 L38 24'/>"
        "<line x1='4' y1='31' x2='44' y2='31' stroke='#4caf50'/>"
        "<circle cx='38' cy='33' r='1.2' fill='currentColor'/>"
        "</svg>"
    )

    globals.logger.debug(f"DISK_FREE_PCT={globals.DISK_FREE_PCT}%, disk_free_gb={globals.DISK_FREE_GB}, scans_blocked={globals.SCANS_BLOCKED}, disk_full={globals.DISK_FULL}, disk_override_until={globals.DISK_OVERRIDE_UNTIL}, disk_release_minutes={globals.DISK_RELEASE_MINUTES}")

    if globals.DEBUG:
        th_scanner_debug_add_details = (
            "<th>Online since<br>Last seen<br>[Remove after]</th><th>UUID<br>XADDR</th><th>Subscr ID<br>Subscr Ref<br>Subscr EndToAddr<br>Destination Token</th><th>Manufacturer<br>Model</th><th>Firmware<br>Serial</th>")
    else:
        th_scanner_debug_add_details = ""

    globals.logger.debug(f"   ---> probably delivering http-response")

    return web.Response(text=f"""
        <html>
        <head>
            <title>WSD4HA</title>
            {FAVICON_LINK}
            <meta http-equiv="refresh" content="60">
            <style>
                :root {{
                    --bg: #ffffff;  --fg: #1a1a1a;  --border: #dddddd;  --th-bg: #dcdcdc;
                    --row-even: #ffffff;  --row-odd: #ececec;  --bar-bg: #f2f2f2;  --link: #0645ad;
                    color-scheme: light;
                }}
                :root[data-theme="dark"] {{
                    --bg: #1e1e1e;  --fg: #e6e6e6;  --border: #444444;  --th-bg: #333333;
                    --row-even: #252526;  --row-odd: #2d2d30;  --bar-bg: #2a2a2a;  --link: #8ab4f8;
                    color-scheme: dark;
                }}
                body {{ background-color: var(--bg); color: var(--fg);
                       font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }}
                button {{ font-family: inherit; }}
                a {{ color: var(--link); }}
                table {{ border-collapse: collapse; width: 100%; }}
                th, td {{ border: 1px solid var(--border); padding: 8px; }}
                th {{ background-color: var(--th-bg); }}
                tr:nth-child(even) td {{ background-color: var(--row-even); }}
                tr:nth-child(odd) td {{ background-color: var(--row-odd); }}
                .header {{ display:flex; align-items:center; gap:14px; margin-bottom:10px; }}
                .header h1 {{ margin:0; font-size:1.6rem; }}
                .statusbar {{ display:flex; flex-wrap:wrap; align-items:center; gap:10px; margin-bottom:16px; }}
                .chip {{ display:inline-flex; align-items:center; gap:8px; padding:5px 12px; background-color:var(--bar-bg);
                        border:1px solid var(--border); border-radius:999px; font-size:0.9rem; }}
                .chip.muted {{ opacity:0.75; }}
                .spacer {{ margin-left:auto; }}
                .led {{ width:12px; height:12px; border-radius:50%; border:1px solid var(--fg); flex-shrink:0; }}
                .iconbtn {{ background:none; border:1px solid var(--border); border-radius:6px; padding:3px 8px; cursor:pointer; color:inherit; }}
                .iconbtn:hover {{ background-color:var(--bar-bg); }}
                dialog {{ background-color: var(--bg); color: var(--fg); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }}
                dialog::backdrop {{ background: rgba(0,0,0,0.45); }}
                .dlgbtns {{ display:flex; gap:8px; margin-top:10px; }}
                .dlgbtns .reset {{ order:1; margin-right:auto; }}
                .dlgbtns .cancel {{ order:2; }}
                .dlgbtns .ok {{ order:3; }}
            </style>

            <script>
            (function() {{
                let t = null;
                try {{ t = localStorage.getItem("theme"); }} catch (e) {{}}
                if (t !== "light" && t !== "dark") {{
                    t = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
                }}
                document.documentElement.setAttribute("data-theme", t);
            }})();

            function toggleTheme() {{
                const t = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
                try {{ localStorage.setItem("theme", t); }} catch (e) {{}}
                document.documentElement.setAttribute("data-theme", t);
            }}
            function confirmDelete(filename) {{
                if (confirm("Delete file '" + filename + "' ?")) {{
                    window.location.href = "/delete/" + filename;
                }}
            }}

            function renameFile(filename) {{
                let newname = prompt("New filename:", filename);
                if (newname === null)
                    return;
                if (newname.trim() === "")
                    return;
                window.location.href = "/rename/" + encodeURIComponent(filename) + "/" + encodeURIComponent(newname);
            }}
            function editScannerName(uuid, current, original) {{
                document.getElementById("nameForm").action = "scanner_name/" + uuid;
                document.getElementById("nameInput").value = current;
                document.getElementById("nameOrig").textContent = original ? "Reported by the scanner: " + original : "";
                document.getElementById("nameDialog").showModal();
                document.getElementById("nameInput").select();
            }}

            setInterval(function() {{
                if (!document.getElementById("nameDialog").open) {{ location.reload(); }}
            }}, 60000);

            </script>
            <dialog id="nameDialog">
                <form method="post" id="nameForm" style="margin:0;">
                    <div>Scanner name</div>
                    <input type="text" name="name" id="nameInput" maxlength="40" autocomplete="off" style="width:22em;max-width:100%;margin-top:6px;">
                    <div id="nameOrig" style="font-size:0.8rem;opacity:0.7;margin-top:6px;"></div>
                    <div class="dlgbtns">
                        <button type="submit" name="action" value="save" class="ok" title="Save">✔</button>
                        <button type="submit" name="action" value="reset" class="reset" title="Back to the name reported by the scanner">↺</button>
                        <button type="button" class="cancel" title="Cancel" onclick="this.closest('dialog').close()">✖</button>
                    </div>
                </form>
            </dialog>
        </head>
        <body>
            <div class="header">
                {logo_svg}
                <h1>WSD4HA, your local scanning suite for HomeAssistant</h1>
            </div>
            <div class="statusbar">
                <div class="chip" title="UDP 3702 Discovery, last heartbeat {heartbeat_udp_3702_wsd}">
                    <span class="led" style="background:{statuscolor_udp_3702_wsd};"></span>WSD
                </div>
                <div class="chip" title="TCP 5357 Notify, last heartbeat {heartbeat_tcp_5357_notify}">
                    <span class="led" style="background:{statuscolor_tcp_5357_notify};"></span>Notify
                </div>
                <div class="chip" style="{disk_style}" title="{disk_title}">{disk_html}</div>
                <div class="chip muted spacer" title="startup {globals.STARTUP_DT}">Version {globals.VERSION}</div>
                <button type="button" class="iconbtn" onclick="toggleTheme()" title="Switch light/dark">🌓</button>
            </div>
            <h2>Active Scanners:</h2>
            <table>
                <tr><th>Pin</th><th>Name</th><th>IP</th><th>State</th><th>Scan</th>{th_scanner_debug_add_details}</tr>
                {scanner_list}
            </table>
            <br>
            <h2>Recent Scans:</h2>
            <table>
                {th_recent_scanjobs_header}
                {job_list}
            </table>
            <br>
            <h2>Last {globals.MAX_FILES} Scans:</h2>
            <table>
                <tr><th>Filename</th><th>Date/Time</th><th>Size (kB)</th><th>File Operation</th></tr>
                {file_list}
            </table>
        </body>
        </html>
    """, content_type="text/html")

# parallel zum UI starten
# ---------------- NOTIFY Server ----------------
async def start_notify_server():
    globals.logger.info(f"[SERVER:start_notify] configuring Notify Server on Port {globals.NOTIFY_PORT}")
    app = web.Application()
    app.add_routes(routes)

    runner = web.AppRunner(app)
    try:
        await runner.setup()
        globals.logger.debug(f"   ---> runner.setup().web.AppRunner(app)")
    
        # An alle Interfaces binden (0.0.0.0) -> wichtig für Docker / HA
        site = web.TCPSite(runner, "0.0.0.0", globals.NOTIFY_PORT)
        await site.start()
        globals.LISTENING_TCP_5357_NOTIFY = True
        globals.logger.info(f"Notify Server is running on Port {globals.NOTIFY_PORT}")
    except OSError as e:
        globals.LISTENING_TCP_5357_NOTIFY = False
        globals.logger.error(f"Could not start Notify Server on TCP/{globals.NOTIFY_PORT}: {e}")
        return
    except Exception as e:
        globals.LISTENING_TCP_5357_NOTIFY = False
        globals.logger.exception(f"Unexpected error while starting Notify Server: {e}")
        return        

    globals.logger.info(f"***************************************************************************************************************")
    globals.logger.info(f"*                                                E V E N T S                                                  *")
    globals.logger.info(f"***************************************************************************************************************")

# ---------------- NOTIFY handler ----------------
# Fängt alles hinter /uuid: ab, z.B. /uuid:6ccf7716-4dc8-47bf-aca4-5a2ae5a959ca
routes = web.RouteTableDef()
@routes.post(r'/{uuid:[0-9a-fA-F\-]+}')
async def notify_handler(request):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SERVER:notify_handler] received {request.method} event on {request.path}")
    xml_payload = await request.text()
    globals.logger.debug(f"   ---> XML payload: \n {xml_payload}")

    if globals.SCANS_BLOCKED:
        globals.logger.warning(f"[SERVER:scan_from_gui] rejected scan request: disk almost full, only {globals.DISK_FREE_PCT:.1f}% / {globals.DISK_FREE_GB:.1f} GB free")
        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED   ## das muss fehlschlagen weil die Festplatte ja voll is
        return web.Response(status=400, text="Scanning is blocked: disk almost full")

    scanner_uuid = None
    try:
        root = ET.fromstring(xml_payload)
    except Exception as e:
        globals.logger.warning(f"[SERVER:notify_handler] invalid xml: {e}")
        return web.Response(status=400, text="bad xml")

    EndTo_id = request.path.strip().lstrip('/')  # führenden Slash entfernen
    globals.logger.debug(f"   --->          EndTo_id: {EndTo_id}")
    if EndTo_id == globals.FROM_UUID:
        if request.remote not in ("127.0.0.1", "::1"):
            globals.logger.warning(f"[NOTIFY:internal] rejected internal message from {request.remote}")
            raise web.HTTPForbidden()
        # extract Action
        action_elem = root.find(".//wsa:Action", globals.NAMESPACES)
        action_text = None
        if action_elem is not None and action_elem.text:
            action_text = action_elem.text.split("/")[-1]  # → "Hello|Bye|Probe|Heartbeat"
            if action_text == "Heartbeat":
                # extract Service
                service_elem = root.find(".//hb:Service", globals.NAMESPACES)
                service_text = None
                if service_elem is not None and service_elem.text:
                    service_text = service_elem.text.split("/")[-1]  # → "Hello|Bye|Probe|Heartbeat"
                    if service_text == "TCP_5357_NOTIFY":
                        globals.LAST_HEARTBEAT_TCP_5357_NOTIFY = datetime.datetime.now()
                        globals.logger.debug(f"[WSD:Heartbeat] own heartbeat received, set new timestamp for Notify Port 5357/TCP to {globals.LAST_HEARTBEAT_TCP_5357_NOTIFY}")
                        return web.Response(status=200, text="Heartbeat processed successfully")
                    elif service_text == "UNBLOCK_SCANS":
                        if globals.DISK_FULL:
                            globals.DISK_OVERRIDE_UNTIL = datetime.datetime.now() + datetime.timedelta(minutes=globals.DISK_RELEASE_MINUTES)
                            globals.SCANS_BLOCKED = False
                            globals.logger.warning(f"[NOTIFY:internal] scanning released manually until {globals.DISK_OVERRIDE_UNTIL:%H:%M:%S}, disk is almost full")
                            return web.Response(status=200, text="released scanning")
                        else:
                            globals.logger.info("[NOTIFY:internal] release requested, but disk is not full, nothing to do")
                            return web.Response(status=200, text="scanning was already released")
                    else:
                        globals.logger.warning(f"[NOTIFY:internal] unknown internal message: service={service_text!r}")
                        raise web.HTTPBadRequest(text="Unknown service")
            else:
                globals.logger.warning(f"[NOTIFY:internal] unknown internal message: action={action_text!r}")
                raise web.HTTPBadRequest(text="Unknown action")

    else:
        scanner_uuid = find_scanner_by_endto_addr(EndTo_id)

    if scanner_uuid is not None:
        globals.logger.info(f"found scanner {globals.SCANNERS[scanner_uuid].friendly_name or scanner_uuid} @ {globals.SCANNERS[scanner_uuid].ip} for {EndTo_id}")
    else:
        globals.logger.info(f"no search result for {EndTo_id}")
        return web.Response(status=400, text="bad notify endpoint")

    scanjob_identifier = None
    scanjob_identifier = parse_notify_msg(scanner_uuid, xml_payload)      # hier werden die Metadaten zum Abholauftrag zusammengetragen

    if not scanjob_identifier:
        return web.Response(status=400, text="could not extract any scanjob identifier from xml")
    
    globals.logger.info(f"scheduling scan job {scanjob_identifier} for scanner {globals.SCANNERS[scanner_uuid].friendly_name or scanner_uuid}")

    loop = asyncio.get_event_loop()
    loop.call_soon(asyncio.create_task, run_scan_job(scanjob_identifier))
    globals.logger.debug(f"task should start soon...!")

    return web.Response(status=202, text="Alles juut")


#
#
# --------------------------------------------------
# ---------------- END OF SERVER.PY ----------------
