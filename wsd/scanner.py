import datetime
import os
import json
import globals
from datetime import timedelta
from globals import SCANNERS, NAMESPACES, STATE
from tools import list_scanners, load_pinned_scanners
from urllib.parse import urlparse

# ---------------- Scanner-Datenstruktur ----------------
class Scanner:
    def __init__(self, uuid, ip = "0.0.0.0", xaddr = None):
        globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:__init__] New instance of Scanner")
        self.uuid = uuid
        self.ip = ip

        # WSD Parameters
        self.xaddr                  = xaddr            # Service-Adresse (aus <wsd:XAddrs>)
        self.subscription_timeout   = 0
        self.subscription_last_seen = None
        self.subscription_id        = None             # wird von uns vergeben und nur einmal bei der initialen Subscription benötigt, könnten wir danach verwerfen !
        self.subscription_ref       = None             # erhalten wir nach der initialen Subscription vom Scanner, benötigen wir fürs subscription renewal
        self.destination_token      = None
        self.end_to_addr            = None             # IP:Port/SCANNER_UUID

        # zusätzliche optionale Infos
        self.friendly_name          = None
        self.native_name            = None
        self.mac                    = None
        self.firmware               = None
        self.serial                 = None
        self.model                  = None
        self.manufacturer           = None
        self.pinned                 = False
        self.related_uuids          = set()
        self.ScanTicket_Dialect     = None              # SIMPLE or DETAIL

        # Status
        self.online_since           = datetime.datetime.now().replace(microsecond=0)
        self.last_seen              = datetime.datetime.now().replace(microsecond=0)
        self.state                  = STATE.DISCOVERED
        self.last_change            = datetime.datetime.now().replace(microsecond=0)
        self.offline_since          = None
        self.remove_after           = None  # Zeitpunkt zum Löschen

        globals.logger.debug(f"   --->  UUID: {self.uuid}")
        globals.logger.debug(f"   --->    IP: {self.ip}")
        globals.logger.debug(f"   ---> XADDR: {self.xaddr}")

    # set a scanners state to a specific value
    # call: SCANNERS[uuid].set_state(STATE.ONLINE)   or   SCANNERS[uuid].set_state("online")
    # returns True if the state changed, otherwise False
    def set_state(self, new_state):
        globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:set_state] called for {self.friendly_name} @ {self.ip} with UUID {self.uuid}: current={self.state}, requested={new_state!r}")

        try:
            new_state = STATE(new_state)
        except ValueError:
            globals.logger.error(f"[SCANNER:set_state] invalid state {new_state!r} for {self.friendly_name or self.uuid}, keeping {self.state}")
            return False

        old_state = self.state
        if new_state == old_state:
            globals.logger.debug(f"[SCANNER:set_state] {self.friendly_name or self.uuid} is already {new_state.value}, nothing to do")
            return False

        self.state             = new_state
        self.last_state_change = datetime.datetime.now().replace(microsecond=0)
        globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:set_state] Updated state for {self.friendly_name} @ {self.ip} with UUID {self.uuid} from {old_state.value if old_state else None} to {new_state.value}")
        return True

    # Aufruf mit SCANNER[uuid].update()
    def update(self):
        self.last_seen = datetime.datetime.now().replace(microsecond=0)
#        self.state = STATE.ONLINE
        self.offline_since = None
        self.remove_after = None
        if self.online_since is None:
            self.online_since = datetime.datetime.now().replace(microsecond=0)
        # write new timestamp into file
        if self.pinned and self.last_seen:
            globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:upd] saving last_seen={self.last_seen} for {self.friendly_name} @ {self.ip} with UUID {self.uuid} to {globals.PINNED_FILE}")
            try:
                with open(globals.PINNED_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                found = False
                for entry in data.get("scanners", []):
                    if entry.get("uuid") == self.uuid:
                        entry["last_seen"] = self.last_seen.isoformat()
                        found = True
                        break
                if found:
                    tmp = globals.PINNED_FILE + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(data, f, indent=2, ensure_ascii=False)
                    os.replace(tmp, globals.PINNED_FILE)
                else:
                    globals.logger.warning(f"[SCANNER:upd] {self.uuid} is pinned but not found in {globals.PINNED_FILE}, last_seen timestamp not saved")
            except Exception as e:
                globals.logger.warning(f"[SCANNER:upd] could not save last_seen timestamp for {self.uuid}: {e}")

        globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:upd] Updated timestamps for {self.friendly_name} @ {self.ip} with UUID {self.uuid}")
        globals.logger.debug(f"   --->  online_since: {self.online_since}")
        globals.logger.debug(f"   ---> new last_seen: {self.last_seen}")

    # Scannerservice ist noch online
    # Aufruf mit SCANNER[uuid].update_subscription()
    def update_subscription(self):
        self.subscription_last_seen = datetime.datetime.now().replace(microsecond=0)
        self.last_seen = datetime.datetime.now().replace(microsecond=0)
        self.offline_since = None
        self.remove_after = None
        if self.online_since is None:
            self.online_since = datetime.datetime.now().replace(microsecond=0)
        # write new timestamp into file --> not here, as it is written some minutes later due to the normal probe renewal process

        globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:upd_subscr] Updated timestamps for scanner subscription {self.friendly_name} @ {self.ip} with UUID {self.uuid}")
        globals.logger.debug(f"  --->               online_since: {self.online_since}")
        globals.logger.info(f"   ---> new subscription_last_seen: {self.subscription_last_seen}")

    # wird aufgerufen wenn ein Scanner offline gesetzt wird
    # Aufruf mit SCANNER[uuid].mark_offline()
    def mark_absent(self):
        self.state = STATE.ABSENT
#        globals.SCANNERS[uuid].set_state(globals.STATE.ABSENT)         --> muss ich mir noch durchdiskutieren
        if not self.offline_since:
            self.offline_since = datetime.datetime.now().replace(microsecond=0)
            if self.pinned is True:
                globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:m_offl] marked {self.friendly_name} @ {self.ip} as offline and prevented from being deleted due to pinned status")
                self.remove_after = None
            else:
                self.remove_after = self.offline_since + datetime.timedelta(seconds=globals.OFFLINE_TIMEOUT)
        globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:m_offl] marked {self.friendly_name} @ {self.ip} as offline")
        globals.logger.debug(f"   -->         state: {self.state}")
        globals.logger.debug(f"   --> offline_since: {self.offline_since}")
        globals.logger.debug(f"   -->  remove_after: {self.remove_after}")

    # wird aufgerufen wenn ein Scanner angepinnt wird
    # Aufruf mit SCANNER[uuid].pin_scanner() aus /pin/{uuid}
    def pin_scanner(self):
        uuid = self.uuid
        if uuid is None:
            globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:p_scnr] UUID {uuid} not found, cannot pin")
            return False
        scanners = load_pinned_scanners()
        if any(s["uuid"] == uuid for s in scanners):
            globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:p_scnr] {self.friendly_name} @ {self.ip} is already pinned")
            return True
    
        self.pinned = True
        scanners.append({
            "uuid": uuid,
            "friendly_name": SCANNERS[uuid].friendly_name,
            "xaddr": SCANNERS[uuid].xaddr,
            "last_seen": SCANNERS[uuid].last_seen.isoformat()
        })
    
        os.makedirs(os.path.dirname(globals.PINNED_FILE), exist_ok=True)
        with open(globals.PINNED_FILE, "w", encoding="utf-8") as f:
            json.dump({"scanners": scanners}, f, indent=2)
        globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:p_scnr] pinned {self.friendly_name} @ {self.ip}")
        return True

    # wird aufgerufen wenn ein Scanner nicht mehr angepinnt sein soll
    # Aufruf mit SCANNER[uuid].unpin_scanner() aus /unpin/{uuid}
    def unpin_scanner(self):
        uuid = self.uuid
        if uuid is None:
            globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:p_scnr] UUID {uuid} not found, cannot unpin")
            return False

        self.pinned = False

        scanners = load_pinned_scanners()
        scanners = [
            s
            for s in scanners
            if s["uuid"] != uuid
        ]
        if len(scanners) == 0:
            if os.path.exists(globals.PINNED_FILE):
                os.remove(globals.PINNED_FILE)
            return True

        with open(globals.PINNED_FILE, "w", encoding="utf-8") as f:
            json.dump({"scanners": scanners}, f, indent=2)
        globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCANNER:up_scnr] unpinned {self.friendly_name} @ {self.ip}")
        return True

# ---------------- ScanJob-Datenstruktur ----------------
class Scan_Jobs:
    def __init__(self, scan_job_idendtifier, scan_from_uuid, input_source, origin = None):
        globals.logger.debug(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SCAN_JOBS:__init__] New instance of a Scan Job")

        self.scanjob_identifier        = scan_job_idendtifier
        self.job_id                    = None
        self.job_token                 = None
        self.origin                    = origin
        self.input_source              = input_source
        self.scan_from_uuid            = scan_from_uuid
        self.scanner_friendly_name     = SCANNERS[scan_from_uuid].friendly_name
        self.subscription_identifier   = SCANNERS[scan_from_uuid].subscription_id
        self.xaddr                     = SCANNERS[scan_from_uuid].xaddr
        self.destination_token         = SCANNERS[scan_from_uuid].destination_token

        self.state                     = STATE.SCAN_PENDING
        self.job_created               = datetime.datetime.now().replace(microsecond=0)
        self.job_finished              = None
        self.remove_after              = datetime.datetime.now().replace(microsecond=0) + timedelta(minutes=30) # Zeitpunkt zum Löschen des Auftrages = jetzt + 30 Minuten
#        SCANNERS[scan_from_uuid].update()

        # Document related parameters
        self.DocPar_FileFormat         = 'jfif'
        self.DocPar_ImagesToTransfer   = 1
        self.DocPar_InputSource        = None
        self.DocPar_InputWidth         = None
        self.DocPar_InputHeight        = None
        self.DocPar_ResolutionWidth    = None
        self.DocPar_ResolutionHeight   = None
        self.DocPar_ExposureContrast   = 0
        self.DocPar_ExposureBrightness = 0
        self.DocPar_ScalingWidth       = 100
        self.DocPar_ScalingHeight      = 100
        self.DocPar_Rotation           = 0
        self.DocPar_RegionXOffset      = 0
        self.DocPar_RegionYOffset      = 0
        self.DocPar_RegionWidth        = None
        self.DocPar_RegionHeight       = None
        self.DocPar_ColorProcessing    = 'RGB24'
        self.DocPar_PixelsPerLine      = None
        self.DocPar_NumberOfLines      = None
        self.DocPar_BytesPerLine       = None

        self.document = ""                                                  # hier kommt das eigentliche Dokument hin
        self.filepath = ""                                                  # und hier wird/wurde es auf die Floppy geschrieben

        globals.logger.info(f"   --->    SCAN_JOB_ID: {self.scanjob_identifier}")
        globals.logger.debug(f"   --->          STATE: {self.state.value}")
        globals.logger.debug(f"   --->   INPUT_SOURCE: {self.input_source}")
        globals.logger.debug(f"   --->         ORIGIN: {self.origin}")
        globals.logger.debug(f"   ---> SCAN FROM UUID: {self.scan_from_uuid}")
        globals.logger.debug(f"   --->      SUBSCR_ID: {self.subscription_identifier}")
        globals.logger.debug(f"   --->  FRIENDLY_NAME: {self.scanner_friendly_name}")
        globals.logger.debug(f"   --->          XADDR: {self.xaddr}")
        globals.logger.debug(f"   --->     DEST_TOKEN: {self.destination_token}")
        globals.logger.debug(f"   --->         STATUS: {self.state}")
        globals.logger.debug(f"   --->        CREATED: {self.job_created}")
        globals.logger.debug(f"   --->   REMOVE_AFTER: {self.remove_after}")


#
#
# **************************************************
# *************** END OF SCANNER.PY ****************
