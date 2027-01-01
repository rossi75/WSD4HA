import asyncio
import datetime
import os
import socket
import subprocess
import sys
import time
import threading
import uuid
import xml.etree.ElementTree as ET
import globals
from pathlib import Path
from scanner import Scanner
from send import send_probe, send_transfer_get, send_subscription_ScanAvailableEvent, send_subscription_renew
from tools import list_scanners, pick_best_xaddr

# ---------------- Message handler ----------------
async def discovery_processor(data, addr):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:discovery_processor] Processing something from {addr[0]}")
    globals.logger.debug(f"   ---> received addr: {addr}")
    globals.logger.debug(f"   ---> received data:\n{data}")

    ip = addr[0] if addr else "?"

    try:
        root = ET.fromstring(data.decode("utf-8", errors="ignore"))
    except Exception:
        globals.logger.error("[WSD:dp] Exception while reading from ET")
        return

    
    # extract clean UUID (without urn:uuid:)
    uuid_raw = root.find(".//wsa:Address", globals.NAMESPACES)
    uuid = None
    if uuid_raw is not None and uuid_raw.text:
        uuid_text = uuid_raw.text.strip()
        if uuid_text.startswith("urn:uuid:"):
            uuid = uuid_text.replace("urn:uuid:", "")
        else:
            uuid = uuid_text

    # extract Action
    action_elem = root.find(".//wsa:Action", globals.NAMESPACES)
    action_text = None
    if action_elem is not None and action_elem.text:
        action_text = action_elem.text.split("/")[-1]  # → "Hello|Bye|Probe|Heartbeat"

    # extract Device Capability        
    types_elem = root.find(".//wsd:Types", globals.NAMESPACES)
    types_text = ""
    if types_elem is not None and types_elem.text:
        # Zerlegen + Präfixe entfernen
        types_text = " ".join(t.split(":")[-1] for t in types_elem.text.split())

    # exctract XAddrs
    xaddrs_elem = root.find(".//wsd:XAddrs", globals.NAMESPACES)
    xaddr = ""
    if xaddrs_elem is not None and xaddrs_elem.text:
        xaddr = pick_best_xaddr(xaddrs_elem.text.strip())

    globals.logger.debug(f"    --->   UUID: {uuid}")
    globals.logger.info(f"     ---> Action: {action_text}")
    globals.logger.debug(f"    --->  Types: {types_text}")
    globals.logger.debug(f"    --->  XADDR: {xaddr}")

    if action_text == "Hello":
        # Nur Scanner berücksichtigen
        if "ScanDeviceType" not in types_text:
            globals.logger.info(f"[WSD:HELLO] Ignored non-scanner device: IP={ip}, UUID={uuid}, Types={types_text}")
            return

        if uuid not in globals.SCANNERS:
            globals.SCANNERS[uuid] = Scanner(uuid=uuid, ip=ip, xaddr=xaddr)
            globals.logger.info(f"[WSD:HELLO] New Scanner: {globals.SCANNERS[uuid].uuid} ({ip})")
        else:
            # Bereits vorhandenen Scanner aktualisieren
            s = globals.SCANNERS[uuid]
    
            s.ip = ip
            s.xaddr = xaddr
            s.last_seen = datetime.datetime.now().replace(microsecond=0)
    
            # Falls der Scanner neu gestartet wurde (dann isser ja ggf schon bekannt und bringt die Struktur durcheinander)
            if s.state == globals.STATE.ABSENT or s.state == globals.STATE.DISCOVERED:
                s.update()
                s.set_state(globals.STATE.DISCOVERED)
                globals.logger.info(f"[WSD:HELLO] Scanner '{s.friendly_name}' is online again, starting discovery process. Waiting for pick up from WSD:STATE_MONITOR")
            # Falls der Scanner nur aus der Persistenz geladen wurde
            elif s.state == globals.STATE.PINNED:
                s.update()
                s.set_state(globals.STATE.DISCOVERED)
                globals.logger.info(f"[WSD:HELLO] Pinned scanner '{s.friendly_name}' is now online, starting discovery process. Waiting for pick up from WSD:STATE_MONITOR")
            elif s.state == globals.STATE.ERROR:
                globals.logger.info(f"[WSD:HELLO] Errored scanner '{s.friendly_name}' seen again. Doing nothing.")
            else:
                s.update()
                s.set_state(globals.STATE.ONLINE)
                globals.logger.info(f"[WSD:HELLO] Known scanner seen again: {s.friendly_name} ({ip}, state={s.state})")
    
        list_scanners()

    elif action_text == "Bye":
        globals.logger.info(f"[WSD:BYE] Bye for uuid: {uuid}")
        if uuid in globals.SCANNERS:
            if globals.SCANNERS[uuid].pinned is True:
                globals.SCANNERS[uuid].set_state(globals.STATE.ABSENT)
                globals.SCANNERS[uuid].online_since           = None
                globals.SCANNERS[uuid].subscription_last_seen = None
                globals.SCANNERS[uuid].subscription_timeout   = 0
                globals.logger.info(f"[WSD:BYE] Scanner has gone, but needs to stay known because it is pinned: {globals.SCANNERS[uuid].friendly_name} ({ip})")
            else:
                globals.logger.warning(f"[WSD:BYE] Scanner has gone, deleting: {globals.SCANNERS[uuid].friendly_name} ({ip})")
                del globals.SCANNERS[uuid]
        list_scanners()

    # --- own Keep-Alive, no real WSD-Traffic ---
    elif action_text == "Heartbeat":
        globals.logger.info(f"[WSD:Heartbeat] received Heartbeat from uuid: {uuid}")

        globals.LAST_HEARTBEAT_UDP_3702_WSD = datetime.datetime.now()
        globals.logger.debug(f"[WSD:Heartbeat] set new timestamp for WSD Port 3702/UDP to {globals.LAST_HEARTBEAT_UDP_3702_WSD}")
        return
    else:
        globals.logger.warning(f"[WSD:Message] received unrecognized operation {action_text} from {ip}")

    globals.logger.debug(f"[WSD:Message] done")


# ---------------- UDP listener ----------------
async def UDP_listener_3702():
    # WSD (Port 3702/UDP)
    MCAST_GRP = "239.255.255.250"
    MCAST_PORT = 3702

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", MCAST_PORT))
        mreq = socket.inet_aton(MCAST_GRP) + socket.inet_aton("0.0.0.0")
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.setblocking(False)   # WICHTIG für asyncio!
        globals.logger.info("WSD-Listener running on Port 3702/UDP")
        globals.LISTENING_UDP_3702_WSD = True
    except Exception as e:
        globals.LISTENING_UDP_3702_WSD = False
        globals.logger.warning(f"Could not bind UDP/3702: {e}")
        return

    # Daten abholen
    loop = asyncio.get_running_loop()
    async def recv_loop():
        while True:
            globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:recv_loop] waiting for UDP data")
            data, addr = await loop.sock_recvfrom(sock, 8192)
            await discovery_processor(data, addr)   # ausgelagerte Verarbeitung
            await asyncio.sleep(1)

    await recv_loop()

# ---------------- Scanner Probe ----------------
async def state_monitor():
    while True:
        globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:state_mon] wake-up")
        to_remove = []
        now = datetime.datetime.now().replace(microsecond=0)
        subscr_age = 0

        for uuid, scanner in globals.SCANNERS.items():
            globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:state_mon] Checking State and Timer for {scanner.friendly_name} @ {scanner.ip}...")

            status = scanner.state.value
            if scanner.last_seen is not None:
                last_seen_age = (now - scanner.last_seen).total_seconds()
            else:
                last_seen_age = None
            globals.logger.info(f"    --->              state: {status} ({scanner.state})")
            globals.logger.debug(f"   --->       online_since: {scanner.online_since}")
            globals.logger.info(f"    --->          last_seen: {scanner.last_seen}          age: {last_seen_age} seconds old")
            subscr_age = None
            if scanner.subscription_last_seen is not None:
                subscr_age = (now - scanner.subscription_last_seen).total_seconds()
                globals.logger.info(f"      ---> subscr_last_seen: {scanner.subscription_last_seen}          age: {subscr_age} seconds old")

            if scanner.state.value in "online":          # auch die Sub-Stati für renew haben "online" als value
                # 3/4-Check for subscription
                if subscr_age >= (globals.SCANNERS[uuid].subscription_timeout * 0.75):
                    globals.SCANNERS[uuid].set_state(globals.STATE.SUBSCR_RNW_3_4_PENDING)
                    globals.logger.warning(f"[WSD:Heartbeat] ---> proceeding 3/4-Check for Subscription")
                    try:
                        asyncio.create_task(send_subscription_renew(uuid))                # update_subscription() später im parser
                    except Exception as e:
                        globals.SCANNERS[uuid].set_state(globals.STATE.ABSENT)
                        globals.logger.warning(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} Could not reach scanner {scanner.friendly_name} @ {scanner.ip}. Last subscription at {scanner.subscription_last_seen}. Response is {str(e)}")

                # Halbzeit-Check for subscription
                elif subscr_age >= (globals.SCANNERS[uuid].subscription_timeout / 2):
                    globals.SCANNERS[uuid].set_state(globals.STATE.SUBSCR_RNW_1_2_PENDING)
                    globals.logger.info(f"[WSD:Heartbeat] ---> proceeding Halftime-Check for Subscription")
                    try:
                        asyncio.create_task(send_subscription_renew(uuid))                # update_subscription() später im parser
                    except Exception as e:
                        globals.logger.warning(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} Could not reach scanner {scanner.friendly_name} @ {scanner.ip}. Last subscription at {scanner.subscription_last_seen}. Response is {str(e)}")

                # Experimental for debugging, all 5 minutes Check for subscription
                elif globals.DEBUG and subscr_age >= 300:
                    globals.SCANNERS[uuid].set_state(globals.STATE.SUBSCR_RNW_1_2_PENDING)
                    globals.logger.info(f"[WSD:Heartbeat] ---> proceeding Check for Subscription all 300 seconds while debugging")
                    try:
                        asyncio.create_task(send_subscription_renew(uuid))                # update_subscription() später im parser
                    except Exception as e:
                        globals.logger.warning(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} Could not reach scanner {scanner.friendly_name} @ {scanner.ip}. Last subscription at {scanner.subscription_last_seen}. Response is {str(e)}")

                # 3/4-Check Online for probe
                elif last_seen_age is not None and last_seen_age >= (globals.OFFLINE_TIMEOUT * 0.75):
                    globals.logger.warning(f"[WSD:Heartbeat] ---> proceeding 3/4-Check")
                    try:
                        asyncio.create_task(send_probe(uuid))
                    except Exception as e:
                        globals.logger.warning(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} Could not reach scanner {scanner.friendly_name} @ {scanner.ip}. Last seen at {scanner.last_seen}. Response is {str(e)}")

                # Halbzeit-Check Online for probe
                elif last_seen_age is not None and last_seen_age >= (globals.OFFLINE_TIMEOUT / 2):
                    globals.logger.info(f"[WSD:Heartbeat] ---> proceeding Halftime-Check")
                    try:
                        asyncio.create_task(send_probe(uuid))
                    except Exception as e:
                        globals.logger.warning(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} Could not reach scanner with {scanner.friendly_name} @ {scanner.ip}. Last seen at {scanner.last_seen}. Response is {str(e)}")
    
            if scanner.state in globals.STATE.DISCOVERED:
                globals.logger.info(f"[WSD:state_mon] Fresh discovered, now probing...")
                try:
                    asyncio.create_task(send_probe(uuid))
                except Exception as e:
                    globals.SCANNERS[uuid].set_state(globals.STATE.ERROR)
                    globals.logger.warning(f"Anything went wrong while probing {scanner.friendly_name} @ {scanner.ip}, response is {str(e)}")

            if scanner.state in globals.STATE.PINNED:
                globals.logger.info(f"[WSD:state_mon] Fresh loaded from pinning, now probing...")
                try:
                    asyncio.create_task(send_probe(uuid))
                except Exception as e:
                    globals.SCANNERS[uuid].set_state(globals.STATE.ERROR)
                    globals.logger.warning(f"Anything went wrong while probing {scanner.friendly_name} @ {scanner.ip}, response is {str(e)}")

            # if subscription_timeout!=0, we are already subscripted, so a PROBING-State is while normal working and there is no need to do the full subscription process again
            # subscription_last_seen will be stamped as soon as PROBING is set, so if there is no response, we need to go back to absent.
            if scanner.state in globals.STATE.PROBING and subscr_age > 5 and scanner.subscription_timeout == 0:   
                globals.logger.info(f"[WSD:state_mon] probe timeout, setting state to absent...")
                scanner.set_state(globals.STATE.ABSENT)                              # da isser fott
                scanner.subscription_last_seen = None                                # make the entry look normal again

            if scanner.state in globals.STATE.PROBE_PARSED:
                globals.logger.info(f"[WSD:state_mon] probe parsed, get endpoint details...")
                try:
                    asyncio.create_task(send_transfer_get(uuid))
                except Exception as e:
                    globals.SCANNERS[uuid].set_state(globals.STATE.ERROR)
                    globals.logger.warning(f"Anything went wrong while parsing the XML-Probe from {scanner.friendly_name} @ {scanner.ip}, response is {str(e)}")

            if scanner.state in globals.STATE.TF_GET_PARSED:
                globals.logger.info(f"[WSD:state_mon] Transfer/Get parsed, subscribing to EP...")
                try:
                    asyncio.create_task(send_subscription_ScanAvailableEvent(uuid))
                except Exception as e:
                    globals.SCANNERS[uuid].set_state(globals.STATE.ERROR)
                    globals.logger.warning(f"Anything went wrong while parsing the subscribe attempt from {scanner.friendly_name} @ {scanner.ip}, response is {str(e)}")

            # Timeout überschritten → offline markieren, damit werden alle Zwischenstati erschlagen, für den Fall dass was hängen geblieben ist und auch für ERROR
#            if (last_seen_age > globals.OFFLINE_TIMEOUT or (subscr_age > scanner.subscription_timeout) and scanner.state not in {globals.STATE.ABSENT, globals.STATE.TO_REMOVE}):
#                globals.logger.warning(f"[WSD:Heartbeat] --> mark as offline")
#                scanner.mark_absent()
            reason = None
            if last_seen_age is not None and scanner.state not in {globals.STATE.ABSENT, globals.STATE.TO_REMOVE}:
                if last_seen_age > globals.OFFLINE_TIMEOUT:
                    reason = f"[WSD:Heartbeat] no sign of life for {last_seen_age:.0f} seconds, limit are {globals.OFFLINE_TIMEOUT} seconds"
                elif scanner.subscription_last_seen is not None and subscr_age > scanner.subscription_timeout and scanner.state not in (globals.STATE.PINNED, globals.STATE.DISCOVERED, globals.STATE.PROBING, globals.STATE.PROBE_PARSING, globals.STATE.PROBE_PARSED, globals.STATE.TF_GET_PENDING, globals.STATE.TF_GET_PARSING, globals.STATE.TF_GET_PARSED):
                    reason = f"[WSD:Heartbeat] subscription not renewed for {subscr_age:.0f} seconds, limit are {scanner.subscription_timeout} seconds"
                else:
                    globals.logger.debug(f"[WSD:Heartbeat] --> could not find any evidence to mark this device as offline")
            if reason:
                globals.logger.warning(f"[WSD:Heartbeat] --> mark as offline: {reason}")
                scanner.mark_absent()

            # Nach Ablauf von Timeout+Offline → entfernen
            if status == "absent" and scanner.remove_after is not None and now >= scanner.remove_after and scanner.pinned is False:
                globals.logger.info(f"[WSD:Heartbeat] --> Marking {scanner.friendly_name} @ {scanner.ip} to remove")
                globals.logger.info(f"[WSD:Heartbeat] Status={status}, RemoveAfter={scanner.remove_after}, now={now}, Pinned={scanner.pinned}")
                to_remove.append(scanner)

            globals.logger.info(f"    =====> state: {globals.SCANNERS[uuid].state.value}")
    
        # welche Scanner sollen entfernt werden?
        globals.logger.debug(f"[WSD:Heartbeat] checking for Scanners to remove from known list")
        for s in to_remove:
            globals.logger.warning(f"[Heartbeat]     ---> Removing {scanner.friendly_name} @ {scanner.ip} from list")
            del globals.SCANNERS[scanner.uuid]
            list_scanners()

        # Entferne die abgelaufenen Jobs
        if globals.SCAN_JOBS:   # Nur wenn überhaupt Jobs existieren
            globals.logger.debug(f"     ---> checking for Scan Jobs to remove")
            expired_jobs = []
            for job_id, job in list(globals.SCAN_JOBS.items()):
                remove_after = getattr(job, "remove_after", None)
                globals.logger.debug(f"     ---> Job {job_id} expires on {remove_after}")
                if now >= remove_after:
                    globals.logger.info(f"     ---> Removing expired job {job_id} (expired at {remove_after})")
                    expired_jobs.append(job_id)
            for job_id in expired_jobs:
                del globals.SCAN_JOBS[job_id]

        # check for timeouts and stati
        now = datetime.datetime.now()
        globals.logger.debug(f"[WSD:timeouts] checking for timeouts and disk space")

        globals.logger.debug(f"[WSD:timeouts] DISK_FULL={globals.DISK_FULL}, DISK_OVERRIDE_UNTIL={globals.DISK_OVERRIDE_UNTIL}, SCANS_BLOCKED={globals.SCANS_BLOCKED}")
        if globals.DISK_FULL and globals.DISK_OVERRIDE_UNTIL is not None and now > globals.DISK_OVERRIDE_UNTIL:
            globals.SCANS_BLOCKED = True             # disk full AND no manual release active anymore
            globals.DISK_OVERRIDE_UNTIL = None
            globals.logger.debug(f"not enough disk space, blocking further scans. SCANS_BLOCKED={globals.SCANS_BLOCKED}, DISK_OVERRIDE_UNTIL={globals.DISK_OVERRIDE_UNTIL}")

        if globals.LAST_HEARTBEAT_UDP_3702_WSD is not None:
            timeout = globals.LAST_HEARTBEAT_UDP_3702_WSD + datetime.timedelta(seconds=globals.PORTCHECK_INTERVAL) + datetime.timedelta(seconds=10)
            globals.logger.debug(f"[WSD:timeouts] LAST_HEARTBEAT_UDP_3702_WSD={globals.LAST_HEARTBEAT_UDP_3702_WSD}, LISTENING_UDP_3702_WSD={globals.LISTENING_UDP_3702_WSD}, timeout={timeout}")
            if timeout < now:
                globals.LISTENING_UDP_3702_WSD = False
                globals.logger.warning(f"[WSD:timeouts] did not receive an answer within the timeout interval. Marked the WSD port 3702/UDP as down. LISTENING_UDP_3702_WSD={globals.LISTENING_UDP_3702_WSD}")
            else:
                globals.LISTENING_UDP_3702_WSD = True

        if globals.LAST_HEARTBEAT_TCP_5357_NOTIFY is not None:
            timeout = globals.LAST_HEARTBEAT_TCP_5357_NOTIFY + datetime.timedelta(seconds=globals.PORTCHECK_INTERVAL) + datetime.timedelta(seconds=10)
            globals.logger.debug(f"[WSD:timeouts] LAST_HEARTBEAT_TCP_5357_NOTIFY={globals.LAST_HEARTBEAT_TCP_5357_NOTIFY}, LISTENING_TCP_5357_NOTIFY={globals.LISTENING_TCP_5357_NOTIFY}, timeout={timeout}")
            if timeout < now:
                globals.LISTENING_TCP_5357_NOTIFY = False
                globals.logger.warning(f"[WSD:timeouts] did not receive an answer within the timeout interval. Marked the Notify port 5357/TCP as down. LISTENING_TCP_5357_NOTIFY={globals.LISTENING_TCP_5357_NOTIFY}")
            else:
                globals.LISTENING_TCP_5357_NOTIFY = True

        # Schlafenszeit festlegen
        active_states = {
            globals.STATE.ONLINE,
            globals.STATE.ABSENT,
            globals.STATE.TO_REMOVE,
#            STATE.ERROR,
            globals.STATE.PINNED
        }
        if any(scanner.state not in active_states
               for scanner in globals.SCANNERS.values()):                                        # Es läuft gerade etwas → schnell pollen
            globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:sleep] short nap because something is happening")
            await asyncio.sleep(1)
        elif any(scanner.state == globals.STATE.PINNED
                 for scanner in globals.SCANNERS.values()):                                      # Nur angepinnte Scanner überwachen
            globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:sleep] waiting for pinned Scanners")
            await asyncio.sleep(20)
        else:                                                                            # Keine aktiven Scanner
            globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:sleep] goodnight")
            await asyncio.sleep(globals.OFFLINE_TIMEOUT / 7)

        # bei allen Zuständen außer [...] die kurze Pause
#        if any (scanner.state not in {STATE.ONLINE,
#                                      STATE.ABSENT,
##                                      STATE.SCAN_PENDING,
##                                      STATE.SCAN_REQ_TICKET,
##                                      STATE.SCAN_RETRIEVING,
##                                      STATE.SCAN_DONE,
##                                      STATE.SCAN_FAILED,
#                                      STATE.TO_REMOVE,
#                                      STATE.ERROR}
#                for scanner in SCANNERS.values()):
#            logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:sleep] short nap")
#            await asyncio.sleep(1)
#        # sonst die lange Pause
#        else:
#            logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:sleep] goodbye")
#            await asyncio.sleep(OFFLINE_TIMEOUT / 7) # damit wir iwie auf nen krummen Wert kommen

        globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:sleep] back in town")

    globals.logger.error(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [WSD:state_monitor] STATE_MONITOR has left the building, This message should never appear !")

