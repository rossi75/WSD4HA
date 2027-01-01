import asyncio
import aiohttp
import datetime
import os
import time
import threading
import uuid
import xml.etree.ElementTree as ET
import globals
from globals import SCANNERS, SCAN_JOBS, NAMESPACES, STATE
from parse import parse_wsd_packet, parse_probe, parse_transfer_get, parse_subscribe, parse_get_scanner_elements_state, parse_get_scanner_elements_configuration, parse_get_scanner_elements_default_ticket, parse_validate_scan_ticket, parse_create_scan_job, parse_retrieve_image
from pathlib import Path
from tools import list_scanners, get_local_ip
from templates import TEMPLATE_PROBE, TEMPLATE_TRANSFER_GET, TEMPLATE_SUBSCRIBE_SAE, TEMPLATE_SUBSCRIBE_RENEW, TEMPLATE_GET_SCANNER_ELEMENTS_STATE, TEMPLATE_GET_SCANNER_ELEMENTS_CONFIGURATION, TEMPLATE_GET_SCANNER_ELEMENTS_DEFAULT_TICKET, TEMPLATE_VALIDATE_SCAN_TICKET, TEMPLATE_CREATE_SCANJOB, TEMPLATE_RETRIEVE_DOCUMENT, TEMPLATE_HEARTBEAT

# ---------------- Send Scanner Probe ----------------
async def send_probe(probe_uuid: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:send_probe] sending probe for {SCANNERS[probe_uuid].friendly_name} @ {SCANNERS[probe_uuid].ip}")

    globals.SCANNERS[probe_uuid].set_state(globals.STATE.PROBING)
    if SCANNERS[probe_uuid].subscription_last_seen is None:                                  # only if not already a subscription available
        SCANNERS[probe_uuid].subscription_timeout = 0                                        # reset timeout to get not in trouble from previous discoverings. while probing, timeout>0 is being checked in probe parser
        SCANNERS[probe_uuid].subscription_last_seen = datetime.datetime.now().replace(microsecond=0)
#    SCANNERS[probe_uuid].subscription_last_seen = datetime.datetime.now().replace(microsecond=0)

    msg_id = uuid.uuid4()
    body = ""
    xml = TEMPLATE_PROBE.format(msg_id=msg_id)
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }
    url = f"http://{SCANNERS[probe_uuid].ip}:80/StableWSDiscoveryEndpoint/schemas-xmlsoap-org_ws_2005_04_discovery"

    globals.logger.debug(f"   ---> URL: {url}")
    globals.logger.debug(f"   ---> XML:\n{xml}")

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                body = await resp.text()
                globals.logger.debug(f"   ---> statuscode from response: {resp.status}")
                if resp.status != 200:
                    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
                    globals.logger.error(f"[SEND:send_probe] Probe failed with status {resp.status}")
                    globals.logger.error(f"   --->  Answer XML:\n{body}")
                    return False
        except asyncio.CancelledError:
            # Wird manchmal intern geworfen, wenn der Request abbricht.
            globals.logger.warning(f"   ---> Probe cancelled for {url}")
            return
        except asyncio.TimeoutError:
            globals.logger.warning(f"   ---> Probe timeout for {url} after 5s")
            return
        except aiohttp.ClientConnectorError as e:
            globals.logger.warning(f"   ---> Connection failed for {url}: {e}")
            return
        except Exception as e:
            globals.logger.exception(f"   ---> Probe failed at {url}: {e}")
#            SCANNERS[probe_uuid].state = STATE.ABSENT
            globals.SCANNERS[probe_uuid].set_state(globals.STATE.ABSENT)

    globals.logger.debug(f"ProbeMatch from {SCANNERS[probe_uuid].ip}:\n{body}")

    parse_probe(body, probe_uuid)


# ---------------- Send Transfer_Get ----------------
async def send_transfer_get(tf_g_uuid: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:transfer_get] sending Transfer/Get to {tf_g_uuid} @ {SCANNERS[tf_g_uuid].ip}")

#    SCANNERS[tf_g_uuid].state = STATE.TF_GET_PENDING
    globals.SCANNERS[tf_g_uuid].set_state(globals.STATE.TF_GET_PENDING)

    body = ""
    msg_id = uuid.uuid4()
    xml = TEMPLATE_TRANSFER_GET.format(
        to_device_uuid=tf_g_uuid,
        msg_id=msg_id,
        from_uuid=globals.FROM_UUID
    )
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }
    url = SCANNERS[tf_g_uuid].xaddr  # z.B. http://192.168.0.3:8018/wsd

    globals.logger.debug(f"   --->    FROM: {globals.FROM_UUID}")
    globals.logger.debug(f"   --->      TO: {tf_g_uuid}")
    globals.logger.debug(f"   --->  MSG_ID: {msg_id}")
    globals.logger.debug(f"   --->     URL: {url}")
    globals.logger.debug(f"   --->     XML:\n{xml}")

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                body = await resp.text()
                globals.logger.debug(f"   ---> statuscode from response: {resp.status}")
                if resp.status != 200:
                    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
                    globals.logger.error(f"[SEND:transfer_get] TransferGet failed with status {resp.status}")
                    globals.logger.error(f"   --->  Answer XML:\n{body}")
                    return False
        except Exception as e:
            globals.logger.exception(f"[WSD:transfer_get] failed for {SCANNERS[tf_g_uuid].uuid}: {e}")
#            SCANNERS[tf_g_uuid].state = STATE.ERROR
            globals.SCANNERS[tf_g_uuid].set_state(globals.STATE.ERROR)
            return None
 
    globals.logger.debug(f"TransferGet von {SCANNERS[tf_g_uuid].ip}:\n{body}")
    parse_transfer_get(body, tf_g_uuid)


###################################################################################
# Subscribe ScanAvailableEvent
# ---------------------------------------------------------------------------------
# Parameters:
# sae_uuis = scanners endpoint UUID
# ---------------------------------------------------------------------------------
async def send_subscription_ScanAvailableEvent(sae_uuid: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:subscr_sae] subscribing ScanAvailableEvent to {SCANNERS[sae_uuid].friendly_name or sae_uuid} @ {SCANNERS[sae_uuid].ip}")

#    SCANNERS[sae_uuid].state = STATE.SUBSCRIBING_SCAN_AVAIL_EVT
    globals.SCANNERS[sae_uuid].set_state(globals.STATE.SUBSCRIBING_SCAN_AVAIL_EVT)

    body = ""
    msg_id = uuid.uuid4()
    ref_id = uuid.uuid4()
    addr_id = uuid.uuid4()
    url = SCANNERS[sae_uuid].xaddr  # z.B. http://192.168.0.3:8018/wsd
    if SCANNERS[sae_uuid].end_to_addr is None:
        SCANNERS[sae_uuid].end_to_addr = f"http://{globals.LOCAL_IP}:{globals.NOTIFY_PORT}/{addr_id}"
        globals.logger.info(f"created new end_to_addr")
    else:
        globals.logger.info(f"using existing end_to_addr")

    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }
    xml = TEMPLATE_SUBSCRIBE_SAE.format(
        to_device_uuid = sae_uuid,
        msg_id = msg_id,
        from_uuid = globals.FROM_UUID,
        xaddr = SCANNERS[sae_uuid].xaddr,
        EndTo_addr = SCANNERS[sae_uuid].end_to_addr,
        scan_to_name = globals.DISPLAY,
        Ref_ID = ref_id
    )

    globals.logger.debug(f"   --->     URL: {url}")
    globals.logger.debug(f"   --->    FROM: {globals.FROM_UUID}")
    globals.logger.debug(f"   --->      TO: {sae_uuid}")
    globals.logger.debug(f"   --->  MSG_ID: {msg_id}")
    globals.logger.debug(f"   --->  REF_ID: {ref_id}")
    globals.logger.debug(f"   --->  NAMEoD: {globals.DISPLAY}")
    globals.logger.debug(f"   --->  End_To: {SCANNERS[sae_uuid].end_to_addr}")
    globals.logger.debug(f"   --->     XML:\n{xml}")

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                body = await resp.text()
                globals.logger.debug(f"   ---> statuscode from response: {resp.status}")
                if resp.status != 200:
                    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
                    globals.logger.error(f"[SEND:sae] ScanAvailableEvents failed with status {resp.status}")
                    globals.logger.error(f"   --->  Answer XML:\n{body}")
                    return False
        except Exception as e:
            globals.logger.exception(f"[SEND:sae] failed for {SCANNERS[tf_g_uuid].uuid}: {e}")
#            SCANNERS[tf_g_uuid].state = STATE.ERROR
            globals.SCANNERS[tf_g_uuid].set_state(globals.STATE.ERROR)
            return None
 
    parse_subscribe(sae_uuid, body)

###################################################################################
# Subscription Renew
# ---------------------------------------------------------------------------------
# Parameters:
# renew_uuid = scanners endpoint UUID
# ---------------------------------------------------------------------------------
async def send_subscription_renew(renew_uuid: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:subscr_rnw] renewing subscription for {SCANNERS[renew_uuid].friendly_name or renew_uuid} @ {SCANNERS[renew_uuid].ip}")

#    SCANNERS[renew_uuid].state = STATE.SUBSCRIBING_SCAN_AVAIL_EVT
    globals.SCANNERS[renew_uuid].set_state(globals.STATE.SUBSCRIBING_SCAN_AVAIL_EVT)

    body = ""
    msg_id = uuid.uuid4()
    ref_id = SCANNERS[renew_uuid].subscription_ref or SCANNERS[renew_uuid].subscription_id                   # first try the subscription reference ID (for Samsung), hence the subscription ID (for HP)
    EndToAddr = SCANNERS[renew_uuid].end_to_addr
    url = SCANNERS[renew_uuid].xaddr  # z.B. http://192.168.0.3:8018/wsd
    xml = TEMPLATE_SUBSCRIBE_RENEW.format(
        to_device_uuid = renew_uuid,
        msg_id = msg_id,
        from_uuid = globals.FROM_UUID,
        xaddr = SCANNERS[renew_uuid].xaddr,
        EndTo_addr = EndToAddr,
        Ref_ID = ref_id
    )
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }

    globals.logger.debug(f"   --->      FROM: {globals.FROM_UUID}")
    globals.logger.debug(f"   --->        TO: {renew_uuid}")
    globals.logger.debug(f"   --->    MSG_ID: {msg_id}")
    globals.logger.debug(f"   --->    Ref_ID: {ref_id}   (1st subscr_ref={SCANNERS[renew_uuid].subscription_ref}, 2nd subscr_id={SCANNERS[renew_uuid].subscription_id})")
    globals.logger.debug(f"   --->    End_To: {EndToAddr}")
    globals.logger.debug(f"   --->       URL: {url}")
    globals.logger.debug(f"   --->       XML:\n{xml}")

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                body = await resp.text()
                globals.logger.debug(f"   ---> statuscode from response: {resp.status}")
                if resp.status != 200:
#                    SCANNERS[renew_uuid].state = STATE.ERROR
                    globals.SCANNERS[renew_uuid].set_state(globals.STATE.ERROR)
                    globals.logger.error(f"[SEND:rnw] Renew to ScanAvailableEvents failed with Statuscode {resp.status}")
                    globals.logger.error(f"   --->  Answer XML:\n{body}")
                    return None
        except Exception as e:
            globals.logger.exception(f"[SEND:rnw] failed for {SCANNERS[renew_uuid].uuid}: {e}")
#            SCANNERS[renew_uuid].state = STATE.ERROR
            globals.SCANNERS[renew_uuid].set_state(globals.STATE.ERROR)
            return None

    parse_subscribe(renew_uuid, body)


###################################################################################
# GetScannerElements[State] before requesting a ticket, do nothing while not in IDLE
# ---------------------------------------------------------------------------------
# Parameters:
# scan_from_uuid = Scanners uuid, but taken from the scan job
# ---------------------------------------------------------------------------------
async def request_scanner_elements_state(scanjob_identifier: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:gse_state] asking scanner about its state for scan job {scanjob_identifier}")

    if scanjob_identifier not in SCAN_JOBS:
        globals.logger.warning(f"could not find any existing job with ID {scanjob_identifier}. Skipping state request")
        return False

    body = ""
    msg_id = uuid.uuid4()
    url = SCAN_JOBS[scanjob_identifier].xaddr  # z.B. http://192.168.0.3:8018/wsd

    xml = TEMPLATE_GET_SCANNER_ELEMENTS_STATE.format(
        xaddr = url,
        msg_id = msg_id,
        from_uuid = globals.FROM_UUID,
    )
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }

    globals.logger.debug(f"   --->        FROM: {globals.FROM_UUID}")
    globals.logger.debug(f"   --->      MSG_ID: {msg_id}")
    globals.logger.debug(f"   --->         URL: {url}")
    globals.logger.debug(f"   ---> Request XML:\n{xml}")

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                body = await resp.text()
                globals.logger.debug(f"   ---> statuscode from response: {resp.status}")
                if resp.status != 200:
                    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
                    globals.logger.error(f"[SEND:def_ticket] Request for scanners state failed with Statuscode {resp.status}")
                    globals.logger.error(f"   --->  Answer XML:\n{body}")
                    return False
        except Exception as e:
            globals.logger.exception(f"[SEND:def_ticket] anything went wrong with scanners state for scan job {SCAN_JOBS[scanjob_identifier]}:\n{e}")
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False

    globals.logger.debug(f"trying to parse the scanners state answer")
    
    result = parse_get_scanner_elements_state(scanjob_identifier, body)

    globals.logger.debug(f" Result from parsing: {result}")

    return result


###################################################################################
# GetScannerElements[ScannerConfiguration]
# ---------------------------------------------------------------------------------
# Parameters:
# scan_from_uuid = Scanners uuid, but taken from the scan job
# ---------------------------------------------------------------------------------
async def request_scanner_elements_configuration(scanjob_identifier: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:gse_config] asking scanner about its configuration (explicit for maxWidth and maxHeight) {scanjob_identifier}")

    if scanjob_identifier not in SCAN_JOBS:
        globals.logger.warning(f"could not find any existing job with ID {scanjob_identifier}. Skipping configuration request")
        return False

    body = ""
    msg_id = uuid.uuid4()
    url = SCAN_JOBS[scanjob_identifier].xaddr  # z.B. http://192.168.0.3:8018/wsd

    xml = TEMPLATE_GET_SCANNER_ELEMENTS_CONFIGURATION.format(
        xaddr = url,
        msg_id = msg_id,
        from_uuid = globals.FROM_UUID,
    )
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }

    globals.logger.debug(f"   --->        FROM: {globals.FROM_UUID}")
    globals.logger.debug(f"   --->      MSG_ID: {msg_id}")
    globals.logger.debug(f"   --->         URL: {url}")
    globals.logger.debug(f"   ---> Request XML:\n{xml}")

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                body = await resp.text()
                globals.logger.debug(f"   ---> statuscode from response: {resp.status}")
                if resp.status != 200:
                    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
                    globals.logger.error(f"[SEND:gse_config] Request for scan config failed with Statuscode {resp.status}")
                    globals.logger.error(f"   --->  Answer XML:\n{body}")
                    return False
        except Exception as e:
            globals.logger.exception(f"[SEND:scan_config] anything went wrong with scanners configuration for scan job {SCAN_JOBS[scanjob_identifier]}:\n{e}")
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False

    globals.logger.debug(f"trying to parse the scanners configuration")
    
    result = parse_get_scanner_elements_configuration(scanjob_identifier, body)

    globals.logger.debug(f" Result from parsing: {result}")

    return result


###################################################################################
# GetScannerElements[DefaultScanTicket]
# ---------------------------------------------------------------------------------
# Parameters:
# scan_from_uuid = Scanners uuid, but taken from the scan job
# ---------------------------------------------------------------------------------
async def request_scanner_elements_def_ticket(scanjob_identifier: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:gse_def_ticket] asking scanner about its default ticket for scan job {scanjob_identifier}")

    if scanjob_identifier not in SCAN_JOBS:
        globals.logger.warning(f"could not find any existing job with ID {scanjob_identifier}. Skipping request")
        return False

    body = ""
    msg_id = uuid.uuid4()
    url = SCAN_JOBS[scanjob_identifier].xaddr  # z.B. http://192.168.0.3:8018/wsd

    xml = TEMPLATE_GET_SCANNER_ELEMENTS_DEFAULT_TICKET.format(
        xaddr = url,
        msg_id = msg_id,
        from_uuid = globals.FROM_UUID,
    )
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }

    globals.logger.debug(f"   --->        FROM: {globals.FROM_UUID}")
    globals.logger.debug(f"   --->      MSG_ID: {msg_id}")
    globals.logger.debug(f"   --->         URL: {url}")
    globals.logger.debug(f"   ---> Request XML:\n{xml}")

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                body = await resp.text()
                globals.logger.debug(f"   ---> statuscode from response: {resp.status}")
                if resp.status != 200:
                    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
                    globals.logger.error(f"[SEND:gse_def_ticket] Request for default ticket failed with Statuscode {resp.status}")
                    globals.logger.error(f"   --->  Answer XML:\n{body}")
                    return False
        except Exception as e:
            globals.logger.exception(f"[SEND:gse_def_ticket] anything went wrong with Scan Job {SCAN_JOBS[scanjob_identifier]}:\n{e}")
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False

    globals.logger.info(f"trying to parse the default ticket answer")
    
    result = parse_get_scanner_elements_default_ticket(scanjob_identifier, body)

    globals.logger.info(f" Result from parsing: {result}")

    return result


###################################################################################
# ValidateScanTicket Detail
# ---------------------------------------------------------------------------------
# Parameters:
# scan_from_uuid = Scanners uuid, but taken from the scan job
# ---------------------------------------------------------------------------------
async def request_validate_scan_ticket(scanjob_identifier: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:validate_scan_ticket] validating scan ticket for scan job {scanjob_identifier}")

    if scanjob_identifier not in SCAN_JOBS:
        globals.logger.warning(f"could not find any existing job with ID {scanjob_identifier}. Skipping state request")
        return False

    job = SCAN_JOBS[scanjob_identifier]
    msg_id = uuid.uuid4()
    url = job.xaddr


    xml = TEMPLATE_VALIDATE_SCAN_TICKET.format(
        xaddr = url,
        msg_id = msg_id,
        from_uuid = globals.FROM_UUID,
        DocPar_FileFormat = job.DocPar_FileFormat,
        DocPar_ImagesToTransfer = job.DocPar_ImagesToTransfer,
        DocPar_InputSource = job.input_source,
        DocPar_InputWidth = job.DocPar_InputWidth,
        DocPar_InputHeight = job.DocPar_InputHeight,
        DocPar_RegionWidth = job.DocPar_RegionWidth,
        DocPar_RegionHeight = job.DocPar_RegionHeight,
        DocPar_ResolutionWidth = job.DocPar_ResolutionWidth,
        DocPar_ResolutionHeight = job.DocPar_ResolutionHeight,
        DocPar_ExposureContrast = job.DocPar_ExposureContrast,
        DocPar_ExposureBrightness = job.DocPar_ExposureBrightness,
        DocPar_ScalingWidth = job.DocPar_ScalingWidth,
        DocPar_ScalingHeight = job.DocPar_ScalingHeight,
        DocPar_Rotation = job.DocPar_Rotation,
        DocPar_RegionXOffset = job.DocPar_RegionXOffset,
        DocPar_RegionYOffset = job.DocPar_RegionYOffset,
        DocPar_ColorProcessing = job.DocPar_ColorProcessing,
    )
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }
    globals.logger.debug(f"   --->         URL: {url}")
    globals.logger.debug(f"   ---> Request XML:\n{xml}")

    body = ""
    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                body = await resp.text()
                if resp.status != 200:
                    # the scanner answered but did not accept the operation: CreateScanJob will decide, so continue
                    globals.logger.warning(f"[SEND:validate_scan_ticket] scanner answered with status {resp.status}, continuing without validation")
                    globals.logger.warning(f"   --->  Answer XML:\n{body}")
                    return True                                      # trotzdem weiter laufen assen, damit der Job nichts blockiert
        except Exception as e:
            globals.logger.error(f"[SEND:validate_scan_ticket] no answer from scanner: {e}")
            job.state = STATE.SCAN_FAILED
            return False

    globals.logger.info(f"trying to parse the validation answer")
    globals.logger.debug(f"   --->  Answer XML:\n{body}")
    
    result = parse_validate_scan_ticket(scanjob_identifier, body)

    globals.logger.info(f" Result from validating: {result}")

    return result


###################################################################################
# Create/Request Scan Job Ticket
# ---------------------------------------------------------------------------------
# Parameters:
# job_id = scan job identifier
# ---------------------------------------------------------------------------------
async def request_scan_job_ticket(scanjob_identifier: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:request_scanjob_ticket] creating/requesting Ticket ID and Token for scan job {scanjob_identifier}")

    if scanjob_identifier not in SCAN_JOBS:
        globals.logger.warning(f"could not find any existing job with ID {scanjob_identifier}. Skipping request")
        return False

    scanner_uuid = SCAN_JOBS[scanjob_identifier].scan_from_uuid

    body = ""
    msg_id = uuid.uuid4()
    url = SCAN_JOBS[scanjob_identifier].xaddr  # z.B. http://192.168.0.3:8018/wsd

    if SCAN_JOBS[scanjob_identifier].origin == "gui":
        identification_block = ""     # application-initiated scan: only the ScanTicket is sent
    else:
        identification_block = (
            f"<sca:ScanIdentifier>{SCAN_JOBS[scanjob_identifier].scanjob_identifier}</sca:ScanIdentifier>"
            f"<sca:DestinationToken>{SCAN_JOBS[scanjob_identifier].destination_token}</sca:DestinationToken>"
        )

    xml = TEMPLATE_CREATE_SCANJOB.format(
        xaddr = url,
        msg_id = msg_id,
        from_uuid = globals.FROM_UUID,
        identification_block = identification_block,
        destination_token = SCAN_JOBS[scanjob_identifier].destination_token,
        DocPar_InputSource = SCAN_JOBS[scanjob_identifier].input_source,
        DocPar_FileFormat = SCAN_JOBS[scanjob_identifier].DocPar_FileFormat,
        DocPar_ImagesToTransfer = SCAN_JOBS[scanjob_identifier].DocPar_ImagesToTransfer,
        DocPar_InputWidth = SCAN_JOBS[scanjob_identifier].DocPar_InputWidth,
        DocPar_InputHeight = SCAN_JOBS[scanjob_identifier].DocPar_InputHeight,
        DocPar_RegionWidth = SCAN_JOBS[scanjob_identifier].DocPar_RegionWidth,
        DocPar_RegionHeight = SCAN_JOBS[scanjob_identifier].DocPar_RegionHeight,
        DocPar_ResolutionWidth = SCAN_JOBS[scanjob_identifier].DocPar_ResolutionWidth,
        DocPar_ResolutionHeight = SCAN_JOBS[scanjob_identifier].DocPar_ResolutionHeight,
        DocPar_ExposureContrast = SCAN_JOBS[scanjob_identifier].DocPar_ExposureContrast,
        DocPar_ExposureBrightness = SCAN_JOBS[scanjob_identifier].DocPar_ExposureBrightness,
        DocPar_ScalingWidth = SCAN_JOBS[scanjob_identifier].DocPar_ScalingWidth,
        DocPar_ScalingHeight = SCAN_JOBS[scanjob_identifier].DocPar_ScalingHeight,
        DocPar_Rotation = SCAN_JOBS[scanjob_identifier].DocPar_Rotation,
        DocPar_RegionXOffset = SCAN_JOBS[scanjob_identifier].DocPar_RegionXOffset,
        DocPar_RegionYOffset = SCAN_JOBS[scanjob_identifier].DocPar_RegionYOffset,
        DocPar_ColorProcessing = SCAN_JOBS[scanjob_identifier].DocPar_ColorProcessing
    )
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }

    globals.logger.debug(f"   --->        FROM: {globals.FROM_UUID}")
    globals.logger.debug(f"   --->      MSG_ID: {msg_id}")
    globals.logger.debug(f"   --->         URL: {url}")
    globals.logger.debug(f"   ---> Request XML:\n{xml}")

    async with aiohttp.ClientSession() as session:
        try:
            async with session.post(url, data=xml, headers=headers, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                body = await resp.text()
                globals.logger.debug(f"   ---> statuscode from response: {resp.status}")
                if resp.status != 200:
                    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
                    globals.logger.error(f"[SEND:request_scanjob_ticket] Request for scanjob ticket state failed with Statuscode {resp.status}")
                    globals.logger.error(f"   --->  Answer XML:\n{body}")
                    return False
        except Exception as e:
            globals.logger.exception(f"[SEND:request_scanjob_ticket] anything went wrong with {SCAN_JOBS[scanjob_identifier]}: {e}")
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False

    globals.logger.info(f"trying to parse the ticket answer")
    globals.logger.debug(f"   --->  Answer XML:\n{body}")
    
    result = parse_create_scan_job(scanjob_identifier, body)
    globals.logger.info(f" Result from parsing: {result}")

    return result


###################################################################################
# retrieve image from scanner
# ---------------------------------------------------------------------------------
# Parameters:
# scanjob_identifier = scan job identifier
# ---------------------------------------------------------------------------------
async def request_retrieve_image(scanjob_identifier: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:rtrv_img] retrieving image for scan job {scanjob_identifier}")

    if scanjob_identifier not in SCAN_JOBS:
        globals.logger.warning(f"could not find any existing job with ID {scanjob_identifier}. Skipping retrieve image")
        return False

    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_RETRIEVE_IMG

    scanner_uuid = SCAN_JOBS[scanjob_identifier].scan_from_uuid

    body = ""
    msg_id = uuid.uuid4()
    url = SCAN_JOBS[scanjob_identifier].xaddr  # z.B. http://192.168.0.3:8018/wsd

    xml = TEMPLATE_RETRIEVE_DOCUMENT.format(
        xaddr = url,
        msg_id = msg_id,
        from_uuid = globals.FROM_UUID,
        JobID = SCAN_JOBS[scanjob_identifier].job_id,
        JobToken = SCAN_JOBS[scanjob_identifier].job_token,
    )
    headers = {
        "Content-Type": "application/soap+xml",
        "User-Agent": globals.USER_AGENT
    }
    timeout = aiohttp.ClientTimeout(
        total=180,            # Gesamtzeitlimit (Request + Lesen)
        connect=10,           # Verbindungsaufbau
        sock_read=160,        # Zeit für Lesen (z. B. Bilddaten)
        sock_connect=10       # Zeit bis Verbindung hergestellt ist
    )

    globals.logger.debug(f"   --->        FROM: {globals.FROM_UUID}")
    globals.logger.debug(f"   --->      MSG_ID: {msg_id}")
    globals.logger.debug(f"   --->         URL: {url}")
    globals.logger.info(f"   --->       JobID: {SCAN_JOBS[scanjob_identifier].job_id}")
    globals.logger.info(f"   --->    JobToken: {SCAN_JOBS[scanjob_identifier].job_token}")
    globals.logger.debug(f"   ---> Request XML:\n{xml}")

    globals.logger.info(f"requesting the image")

    async with aiohttp.ClientSession(timeout=timeout) as session:
        try:
            async with session.post(url, data=xml, headers=headers) as resp:
                globals.logger.info(f"   ---> statuscode from retrieve image: {resp.status}")
                if resp.status != 200:
                    globals.logger.error(f"[SEND:rtrv_img] Retrieving image failed with Statuscode {resp.status}")
                    return False
   
                total_bytes = 0
                data = bytearray()

                globals.logger.info(f" awaiting data... ({datetime.datetime.now():%H:%M:%S})")

                # Stream lesen – chunkweise
                async for chunk in resp.content.iter_chunked(4096):
                    if not chunk:
                        break
                    data.extend(chunk)
                    total_bytes += len(chunk)
                    if total_bytes % (64 * 1024) < 4096:  # alle ~64 KB mal loggen
                        globals.logger.info(f"      ...received {total_bytes/1024:.1f} KB")

                globals.logger.info(f"   Image stream finished, total {total_bytes/1024:.1f} KB ({datetime.datetime.now():%H:%M:%S})")

                # Content-Type holen
                content_type = resp.headers.get("Content-Type", "")
                await parse_retrieve_image(scanjob_identifier, bytes(data), resp.headers.get("Content-Type", ""))
        except asyncio.TimeoutError:
            globals.logger.error(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:rtrv_img] Timeout while retrieving image for {scanjob_identifier}")
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False
        except Exception as e:
            globals.logger.exception(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [SEND:rtrv_img] anything went wrong with {scanjob_identifier}: {e}")
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False

    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_DONE
    return True

#
#
# **************************************************
# *************** END OF SEND.PY ****************
