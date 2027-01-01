import asyncio
import aiohttp
import datetime
import globals
import logging
import math
import os
import re
import socket
import subprocess
import sys
import time
import threading
import uuid
import xml.etree.ElementTree as ET
from datetime import timedelta
#from globals import SCANNERS, SCAN_JOBS, NAMESPACES, STATE, logger, SCANS_BLOCKED
from globals import SCANNERS, SCAN_JOBS, NAMESPACES, STATE 
from scanner import Scanner, Scan_Jobs
from tools import list_scanners, pick_best_xaddr, calc_w3c_duration
from email import message_from_bytes
from email.policy import default

# ---------------- WSD SOAP Parser ----------------
def parse_wsd_packet(data: bytes):
    try:
        xml = ET.fromstring(data.decode("utf-8", errors="ignore"))
        action = xml.find(".//wsa:Action", NAMESPACES)
        uuid = xml.find(".//wsa:Address", NAMESPACES)
        return {
            "action": action.text if action is not None else None,
            "uuid": uuid.text if uuid is not None else None,
        }
    except Exception as e:
        globals.logger.debug(f"[WSD] Error while parsing: {e}")
        return None


# ---------------- Probe Parser ----------------
def parse_probe(xml: str, probed_uuid: str):
    """
    Parse ProbeMatch response and update/create Scanner objects.
    probed_UUID = the UUID we extracted previously in the calling task
    probe_UUID = the UUID we actually extracted from the probe response XML

    Args:
        xml (str): SOAP XML response as string
        scanners (dict): Dictionary {uuid: Scanner}
        
    """
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [PARSE:parse_probe] parsing probe from {SCANNERS[probed_uuid].friendly_name or probed_uuid} @ {SCANNERS[probed_uuid].ip}")
    globals.logger.debug(f"XML:\n{xml}")

#    SCANNERS[probed_uuid].state = STATE.PROBE_PARSING
    globals.SCANNERS[probed_uuid].set_state(globals.STATE.PROBE_PARSING)

    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        globals.logger.error(f"[PARSE:probe_parser] XML ParseError: {e}")
#        SCANNERS[probed_uuid].state = STATE.ERROR
        globals.SCANNERS[probed_uuid].set_state(globals.STATE.ERROR)
        return

    for pm in root.findall(".//wsd:ProbeMatch", NAMESPACES):

        # UUID (without urn:uuid:)
        probe_uuid = None
        uuid_elem  = pm.find(".//wsa:Address", NAMESPACES)
        if uuid_elem is not None and uuid_elem.text:
            probe_uuid = uuid_elem.text.strip()
            if probe_uuid.startswith("urn:uuid:"):
                probe_uuid = probe_uuid.replace("urn:uuid:", "")
#            else:                                       # warum machen wir das? uuid_text jibbet auch gar nicht. Altlast?
#                probe_uuid = uuid_text

        # Nur Scanner akzeptieren
        types      = None
        types_elem = pm.find(".//wsd:Types", NAMESPACES)
        types      = types_elem.text.strip().split()
        if not any("ScanDeviceType" in t for t in types):
            globals.logger.info(f"[WSD:probe_parser] Skipping non-scanner device {probe_uuid}")
            continue

        # die Serviceadresse finden
        xaddr       = None
        xaddrs_elem = pm.find(".//wsd:XAddrs", NAMESPACES)
        xaddr       = pick_best_xaddr(xaddrs_elem.text.strip())
        if probe_uuid is None or types is None or xaddr is None:
            globals.logger.warning(f"[PARSE:parse_probe] Incomplete ProbeMatch, skipping UUID {probe_uuid}")
            globals.logger.warning(f"   --->  UUID: {probe_uuid}")
            globals.logger.warning(f"   ---> TYPES: {types}")
            globals.logger.warning(f"   ---> XADDR: {xaddr}")
#            SCANNERS[probed_uuid].state = STATE.ERROR
            globals.SCANNERS[probed_uuid].set_state(globals.STATE.ERROR)
            continue

        # neuer (new probe_uuid) oder vorhandener (probe_uuid=probed_uuid) Endpoint zurückgegeben?
        if probe_uuid not in SCANNERS:                   # fallback für seltenen Fall dass eine neue UUID zurück kommt. Das Gerät hätte dann jeweils eine UUID für den MFP, den scanner, den Drucker, das Fax...
            SCANNERS[probe_uuid] = Scanner(uuid=probe_uuid, ip=SCANNERS[probed_uuid].ip, xaddr=xaddr)
            SCANNERS[probe_uuid].set_state(globals.STATE.PROBE_PARSED)
            SCANNERS[probed_uuid].update()                                    # das alte Gerät > ist weiterhin online, wird nicht mehr bearbeitet
            globals.logger.info(f"[WSD:probe_parser] Discovered new scanner endpoint with {probe_uuid} @ {SCANNERS[probed_uuid].ip} as child from {probed_uuid}")
        else:
            SCANNERS[probed_uuid].update()                                          # ... so we are updating this value because we received a response and the device proved that it is online...
            globals.logger.debug(f"   ===>  SCANNERS[probed_uuid].subscription_timeout={SCANNERS[probed_uuid].subscription_timeout}")
            if SCANNERS[probed_uuid].subscription_timeout > 0:                         # last_subscription cannot be used as it is misappropiated while probing a pinned scanner
                SCANNERS[probed_uuid].set_state(globals.STATE.ONLINE)                   # ...and resetting the state back to normal operation
                globals.logger.debug(f"   ===>  already found a valid subscription for {SCANNERS[probed_uuid].friendly_name} @ {SCANNERS[probed_uuid].ip}, no need to ask for more details")
            else:
                SCANNERS[probed_uuid].xaddr = xaddr
                SCANNERS[probed_uuid].set_state(globals.STATE.PROBE_PARSED)
                globals.logger.debug(f"[WSD:probe_parser] Updated scanner {SCANNERS[probed_uuid].friendly_name or probed_uuid} @ {SCANNERS[probed_uuid].ip}   --->   xaddr: {xaddr}")

    list_scanners()


# ---------------- Transfer/GET Parser ----------------
def parse_transfer_get(xml_body, tf_g_uuid):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [PARSE:parse_t_g] parsing transfer_get from {SCANNERS[tf_g_uuid].friendly_name} @ {SCANNERS[tf_g_uuid].ip}")
    globals.logger.debug(f"XML:\n{xml_body}")

    globals.SCANNERS[tf_g_uuid].set_state(globals.STATE.TF_GET_PARSING)

    try:
        root = ET.fromstring(xml_body)
    except Exception as e:
        globals.logger.warning(f"[PARSE] Error while parsing transfer_get: {e}")
        globals.SCANNERS[tf_g_uuid].set_state(globals.STATE.ERROR)
        return None

    # FriendlyName
    fn_elem = root.find(".//wsdp:FriendlyName", NAMESPACES)
    if fn_elem is not None:
        SCANNERS[tf_g_uuid].native_name = fn_elem.text.strip()
        if SCANNERS[tf_g_uuid].friendly_name is None:
            globals.logger.debug(f"[PARSE] taking native name as friendly name")
            SCANNERS[tf_g_uuid].friendly_name = SCANNERS[tf_g_uuid].native_name
        else:
            globals.logger.debug(f"[PARSE] friendly name already set")


    # Maunfacturer
    mf_elem = root.find(".//wsdp:Manufacturer", NAMESPACES)
    if mf_elem is not None:
        SCANNERS[tf_g_uuid].manufacturer = mf_elem.text.strip()

    # Model
    md_elem = root.find(".//wsdp:ModelName", NAMESPACES)
    if md_elem is not None:
        SCANNERS[tf_g_uuid].model = md_elem.text.strip()

    # SerialNumber
    sn_elem = root.find(".//wsdp:SerialNumber", NAMESPACES)
    if sn_elem is not None:
        SCANNERS[tf_g_uuid].serial = sn_elem.text.strip()

    # Firmware
    fw_elem = root.find(".//wsdp:FirmwareVersion", NAMESPACES)
    if fw_elem is not None:
        SCANNERS[tf_g_uuid].firmware = fw_elem.text.strip()

    # Hosted Services (Scan, Print, …)
    SCANNERS[tf_g_uuid].services = {}
    for hosted in root.findall(".//wsdp:Hosted", NAMESPACES):
        addr_elem = hosted.find(".//wsa:Address", NAMESPACES)
        type_elem = hosted.find(".//wsdp:Types", NAMESPACES)
        if addr_elem is not None and type_elem is not None:
            addr = addr_elem.text.strip()
            types = type_elem.text.strip()
            globals.logger.info(f" TYPES: {types}")
            if "ScannerServiceType" in types:
                SCANNERS[tf_g_uuid].xaddr = addr
            globals.logger.info(f"  ADDR: {SCANNERS[tf_g_uuid].xaddr}")

    globals.logger.debug(f"   ---> FN: {SCANNERS[tf_g_uuid].friendly_name}")
    globals.logger.debug(f"   ---> SN: {SCANNERS[tf_g_uuid].serial}")
    globals.logger.debug(f"   ---> FW: {SCANNERS[tf_g_uuid].firmware}")
    globals.logger.debug(f"   ---> MF: {SCANNERS[tf_g_uuid].manufacturer}")
    globals.logger.debug(f"   ---> MD: {SCANNERS[tf_g_uuid].model}")

    globals.SCANNERS[tf_g_uuid].set_state(globals.STATE.TF_GET_PARSED)


# ---------------- Subscribe Parser ----------------
def parse_subscribe(subscr_uuid, xml_body):
    """
    Parse SubscribeResponse and extract:
        expires_sec, subscription_id, subscription_ref, destination_token
    """
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [PARSE:parse_subscribe] parsing SubscribeResponse for {SCANNERS[subscr_uuid].friendly_name} at {SCANNERS[subscr_uuid].ip}")
    globals.logger.debug(f"XML:\n{xml_body}")

    match SCANNERS[subscr_uuid].state:
        case STATE.SUBSCRIBING_SCAN_AVAIL_EVT:
            globals.SCANNERS[subscr_uuid].set_state(globals.STATE.CHK_SCAN_AVAIL_EVT)
        case STATE.RNW_1_2_PENDING:
            globals.SCANNERS[subscr_uuid].set_state(globals.STATE.SUBSCR_RNW_1_2_CHK)
        case STATE.RNW_3_4_PENDING:
            globals.SCANNERS[subscr_uuid].set_state(globals.STATE.SUBSCR_RNW_3_4_CHK)
        case _: # Sammelfall
            globals.logger.warning(f"I was called with state {SCANNERS[subscr_uuid].state.value}, but cannot handle this")
            globals.SCANNERS[subscr_uuid].set_state(globals.STATE.ERROR)

    try:
        root = ET.fromstring(xml_body)
    except ET.ParseError as e:
        globals.logger.error(f"[PARSE:subscr] Error while parsing subscribe response: {e}")
        globals.SCANNERS[subscr_uuid].set_state(globals.STATE.ERROR)
        return None

    # Expires (Duration -> Sekunden)
    expires_elem = root.find(".//wse:Expires", NAMESPACES)
    if expires_elem is not None and expires_elem.text:
        globals.logger.debug(f"   ---> expires_elem: {expires_elem.text.strip()}")
        try:
            SCANNERS[subscr_uuid].subscription_timeout = calc_w3c_duration(expires_elem.text.strip())
            SCANNERS[subscr_uuid].update_subscription()
            SCANNERS[subscr_uuid].set_state(globals.STATE.ONLINE)
        except Exception as e:
            globals.logger.warning(f"[PARSE:subscr] Could not parse Expires: {e}")
            SCANNERS[subscr_uuid].set_state(globals.STATE.ERROR)
            return None

    # Subscription ID (Header Identifier)
    subscr_id = ""
    subscr_id_elem = root.find(".//soap:Header/wse:Identifier", NAMESPACES)
    if subscr_id_elem is not None and subscr_id_elem.text:
        globals.logger.debug("reading subscription ID from Header")
        subscr_id = subscr_id_elem.text.strip()
        globals.logger.debug(f"   ---> subscr_id_elem: {subscr_id}")
        SCANNERS[subscr_uuid].subscription_id = subscr_id
        globals.logger.debug(f"   ---> subscription_id: {SCANNERS[subscr_uuid].subscription_id}")
    else:                   # subscription ID steht anscheinend in SubscriptionManager>Identifier
        identifier_elem = root.find(".//wse:SubscriptionManager//wse:Identifier", NAMESPACES)
        if identifier_elem is not None and identifier_elem.text:
            globals.logger.debug("reading subscription ID from SubscriptionManager")
            subscr_id = identifier_elem.text.strip()    # keep exactly as sent by the scanner, including "urn:uuid:"
            globals.logger.debug(f"   ---> subscr_id_elem: {subscr_id}")
            SCANNERS[subscr_uuid].subscription_id = subscr_id
            globals.logger.debug(f"   ---> subscription_id: {SCANNERS[subscr_uuid].subscription_id}")
        else:
            globals.logger.warning("Have not found any subscription ID, please investigate. Seems that there will be some issue with subscription renewal")

    # ReferenceParameters -> Identifier
    ref_id = ""
    ref_id_elem = root.find(".//wsa:ReferenceParameters/wse:Identifier", NAMESPACES)
    if ref_id_elem is not None and ref_id_elem.text:
        ref_id = ref_id_elem.text.strip()
        globals.logger.debug(f"   ---> ref_ui_elem: {ref_id}")
        SCANNERS[subscr_uuid].subscription_ref = ref_id
        globals.logger.debug(f"   ---> subscription_ref: {SCANNERS[subscr_uuid].subscription_ref}")

    # DestinationToken
    dest_token_elem = root.find(".//wscn:DestinationToken", NAMESPACES)
    if dest_token_elem is not None and dest_token_elem.text:
        SCANNERS[subscr_uuid].destination_token = dest_token_elem.text.strip()
        globals.logger.debug(f"   ---> dest_token_elem: {SCANNERS[subscr_uuid].destination_token}")

    globals.logger.debug(f"   --->        UUID: {subscr_uuid}")
    globals.logger.debug(f"   --->     timeout: {SCANNERS[subscr_uuid].subscription_timeout}")
    globals.logger.debug(f"   --->   last_seen: {SCANNERS[subscr_uuid].subscription_last_seen}")
    globals.logger.debug(f"   --->   subscr_id: {SCANNERS[subscr_uuid].subscription_id}")
    globals.logger.debug(f"   --->      ref_id: {SCANNERS[subscr_uuid].subscription_ref}")
    globals.logger.debug(f"   --->  dest_token: {SCANNERS[subscr_uuid].destination_token}")

    # SCANNERS[subscr_uuid].state = STATE.SUBSCRIBED_SCAN_AVAIL_EVT
    match SCANNERS[subscr_uuid].state:
        case STATE.CHK_SCAN_AVAIL_EVT:
            SCANNERS[subscr_uuid].update()
            SCANNERS[subscr_uuid].set_state(STATE.ONLINE)
        case STATE.SUBSCR_RNW_1_2_CHK:
            SCANNERS[subscr_uuid].update()
            SCANNERS[subscr_uuid].set_state(STATE.ONLINE)
        case STATE.SUBSCR_RNW_3_4_CHK:
            SCANNERS[subscr_uuid].update()
            SCANNERS[subscr_uuid].set_state(STATE.ONLINE)
        case STATE.ERROR:
            SCANNERS[subscr_uuid].set_state(STATE.ERROR)
        case _: # Sammelfall
            globals.logger.error(f"finished function [PARSE:subscribe] with state {SCANNERS[subscr_uuid].state}, but don't know what to do with it (should never reach this point !)")
            SCANNERS[subscr_uuid].set_state(STATE.ERROR)


# ---------------- parse Scan available ----------------
def parse_notify_msg(notifier_uuid, xml):
    """
    Parse ScanAvailableEvent and update scanner state. Also parses the heartbeat

    Args:
        notifier_uuid (str): URL path (/uuid) belongs to a scanners uuid, this is the notifier_uuid
        xml (str): SOAP Notify payload (string)
    """
    globals.logger.info(f"[PARSE:notify] parsing an event for {SCANNERS[notifier_uuid].friendly_name or notifier_uuid} @ {SCANNERS[notifier_uuid].ip}")
    globals.logger.debug(f"   XML:\n{xml}")

    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        globals.logger.error(f"[PARSE:notify] XML ParseError:\n{e}")
        return None

    action_elem = root.find(".//wsa:Action", NAMESPACES)
    if action_elem is not None and action_elem.text:
        action = action_elem.text.split("/")[-1]  # → "Hello|Bye|Probe|ScanAvailableEvent|Heartbeat"
    else:
        action = "no action found"
    globals.logger.debug(f" action: {action}")

    subscr_identifier_elem = root.find(".//wse:Identifier", NAMESPACES)
    if subscr_identifier_elem is not None and subscr_identifier_elem.text:
        subscr_identifier = subscr_identifier_elem.text.strip()
        if subscr_identifier.startswith("urn:"):
            subscr_identifier = subscr_identifier.replace("urn:", "")
        if subscr_identifier.startswith("uuid:"):
            subscr_identifier = subscr_identifier.replace("uuid:", "")
    else:
        subscr_identifier = "no subscr_identifier found"

    client_context_elem = root.find(".//wscn:ClientContext", NAMESPACES)
    if client_context_elem is not None and client_context_elem.text:
        client_context = client_context_elem.text.strip()
    else:
        client_context = "no client_context found"

    scanjob_identifer = ""
    scanjob_identifier_elem = root.find(".//wscn:ScanIdentifier", NAMESPACES)
    if scanjob_identifier_elem is not None and scanjob_identifier_elem.text:
        scanjob_identifier = scanjob_identifier_elem.text.strip()
    else:
        scanjob_identifier = "no scanjob_identifier found"
        return None                                                   # Ohne Scanjob Identifier müssen wir zwangsläufig abbrechen
    
    input_source_elem = root.find(".//wscn:InputSource", NAMESPACES)
    if input_source_elem is not None and input_source_elem.text:
        input_source = input_source_elem.text.strip()
    else:
        input_source = "no input_source found"

    origin = "notify"

    globals.logger.debug(f"   --->        Notify UUID: {notifier_uuid}")
    globals.logger.debug(f"   --->   *Subscription ID: {subscr_identifier}")
    globals.logger.debug(f"   --->             Action: {action}")
    globals.logger.debug(f"   --->             Origin: {origin}")
    globals.logger.debug(f"   --->    *Client Context: {client_context}")
    globals.logger.debug(f"   ---> Scanjob Identifier: {scanjob_identifier}")
    globals.logger.debug(f"   --->       Input Source: {input_source}")

    # Neuen Auftrag zum Abholen in SCAN_JOBS[] hinterlegen
    if action == "ScanAvailableEvent":
        if globals.SCANS_BLOCKED:
            globals.logger.warning(f"[PARSE:notify] ignoring ScanAvailableEvent {scanjob_identifier} from {SCANNERS[notifier_uuid].friendly_name or notifier_uuid}: disk almost full, only ({globals.DISK_FREE_GB:.1f} GB left free)")
            return None
        if scanjob_identifier not in SCAN_JOBS:
            globals.logger.info(f"+++   surprising News, it seems Scanner {SCANNERS[notifier_uuid].friendly_name or notifier_uuid} @ {SCANNERS[notifier_uuid].ip} has a document for us to scan. Let's go and grab it !   +++")
            SCAN_JOBS[scanjob_identifier] = Scan_Jobs(scanjob_identifier, notifier_uuid, input_source, origin)         # ==> hier wird der Task erstellt für um das Ticket und das Bild abzuholen
#            SCANNERS[notifier_uuid].update()
        else:
            globals.logger.info(f"the job [{scanjob_identifier}] should be added, but is still in the scanjob list")
            return scanjob_identifer    # or return NONE?
    else:
        globals.logger.warning(f"Scanner {SCANNERS[notifier_uuid].friendly_name or notifier_uuid} @ {SCANNERS[notifier_uuid].ip} notified the unrecognized action {action}")
        return None

    return scanjob_identifier

    
# ---------------- Status Parser ----------------
def parse_get_scanner_elements_state(scanjob_identifier, xml):
    globals.logger.info(f"[PARSE:gse_state] parsing scanners state for {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].friendly_name or SCAN_JOBS[scanjob_identifier].scan_from_uuid} @ {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].ip}")
    globals.logger.debug(f"   XML:\n{xml}")

    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        globals.logger.error(f"[PARSE:def_ticket] XML ParseError:\n{e}")
        return False

    #check for ElementData true !!
    data_valid_elem = root.find(".//wscn:ElementData", NAMESPACES)
    if data_valid_elem is not None:
        data_valid = data_valid_elem.attrib.get("Valid", "").strip().lower()
        globals.logger.debug(f" data_valid: {data_valid}")
        if data_valid != "true":
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False
    
    state_elem = root.find(".//wscn:ScannerState", NAMESPACES)
    if state_elem is not None and state_elem.text:
        state = state_elem.text.strip().lower()
        globals.logger.info(f"   ---> state: {state}")
        if state != "idle":
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False

    return True


# ---------------- Scanner Configuration Parser ----------------
def parse_get_scanner_elements_configuration(scanjob_identifier, xml):
    globals.logger.info(f"[PARSE:scan_config] parsing scanners configuration, explicit for maxWidth and maxHeight for {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].friendly_name or SCAN_JOBS[scanjob_identifier].scan_from_uuid} @ {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].ip}")
    globals.logger.debug(f"   XML:\n{xml}")

    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        globals.logger.error(f"[PARSE:scan_config] XML ParseError:\n{e}")
        return False

    #check for ElementData true !!
    data_valid_elem = root.find(".//wscn:ElementData", NAMESPACES)
    if data_valid_elem is not None:
        data_valid = data_valid_elem.attrib.get("Valid", "").strip().lower()
        globals.logger.debug(f" data_valid: {data_valid}")
        if data_valid != "true":
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False

    width_elem = root.find(".//wscn:PlatenMaximumSize/wscn:Width", NAMESPACES)
    if width_elem is not None and width_elem.text:
        width = str(math.floor(int(width_elem.text.strip()) / 10) * 10)
        SCAN_JOBS[scanjob_identifier].DocPar_InputWidth = width
        SCAN_JOBS[scanjob_identifier].DocPar_RegionWidth = width
        globals.logger.debug(f" input_width_elem: {SCAN_JOBS[scanjob_identifier].DocPar_InputWidth}")
        globals.logger.debug(f" region_width_elem: {SCAN_JOBS[scanjob_identifier].DocPar_RegionWidth}")

    height_elem = root.find(".//wscn:PlatenMaximumSize/wscn:Height", NAMESPACES)
    if height_elem is not None and height_elem.text:
        height = str(math.floor(int(height_elem.text.strip()) / 10) * 10)
        SCAN_JOBS[scanjob_identifier].DocPar_InputHeight = height
        SCAN_JOBS[scanjob_identifier].DocPar_RegionHeight = height
        globals.logger.debug(f" input_height_elem: {SCAN_JOBS[scanjob_identifier].DocPar_InputHeight}")
        globals.logger.debug(f" region_height_elem: {SCAN_JOBS[scanjob_identifier].DocPar_RegionHeight}")

    return True


# ---------------- Default Ticket Parser ----------------
def parse_get_scanner_elements_default_ticket(scanjob_identifier, xml):
    globals.logger.info(f"[PARSE:def_ticket] parsing default Ticket for {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].friendly_name or SCAN_JOBS[scanjob_identifier].scan_from_uuid} @ {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].ip}")
    globals.logger.debug(f"   XML:\n{xml}")

    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        globals.logger.error(f"[PARSE:def_ticket] XML ParseError:\n{e}")
        return False

    #check for ElementData true !!
    data_valid_elem = root.find(".//wscn:ElementData", NAMESPACES)
    if data_valid_elem is not None:
        data_valid = data_valid_elem.attrib.get("Valid", "").strip().lower()
        globals.logger.debug(f" data_valid: {data_valid}")
        if data_valid != "true":
            SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
            return False
    
    format_elem = root.find(".//wscn:Format", NAMESPACES)
    if format_elem is not None and format_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_FileFormat =  format_elem.text.strip()
        globals.logger.debug(f" format: {SCAN_JOBS[scanjob_identifier].DocPar_FileFormat}")

    images_to_transfer_elem = root.find(".//wscn:ImagesToTransfer", NAMESPACES)
    if images_to_transfer_elem is not None and images_to_transfer_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_ImagesToTransfer = images_to_transfer_elem.text.strip()
        globals.logger.debug(f" images_to_transfer: {SCAN_JOBS[scanjob_identifier].DocPar_ImagesToTransfer}")

    input_source_elem = root.find(".//wscn:InputSource", NAMESPACES)
    if input_source_elem is not None and input_source_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_InputSource = input_source_elem.text.strip()
        globals.logger.debug(f" InputSource: {SCAN_JOBS[scanjob_identifier].DocPar_InputSource}")

#    diese zwei sind an dieser Stelle leer, wie sieht das mit anderen Scannern aus? Deswegen hole ich mir das aus GetScannerElements/Configuration und runde ab, dafür die XML-Ausgabe wieder auf INFO stellen...
#
#    input_width_elem = root.find(".//wscn:InputMediaSize/wscn:Width", NAMESPACES)
#    if input_width_elem is not None and input_width_elem.text:
#        SCAN_JOBS[scanjob_identifier].DocPar_InputWidth = input_width_elem.text.strip()
#        globals.logger.info(f" InputWidth: {SCAN_JOBS[scanjob_identifier].DocPar_InputWidth}")
#
#    input_height_elem = root.find(".//wscn:InputMediaSize/wscn:Height", NAMESPACES)
#    if input_height_elem is not None and input_height_elem.text:
#        SCAN_JOBS[scanjob_identifier].DocPar_InputHeight = input_height_elem.text.strip()
#        globals.logger.info(f" InputHeight: {SCAN_JOBS[scanjob_identifier].DocPar_InputHeight}")

    contrast_elem = root.find(".//wscn:Contrast", NAMESPACES)
    if contrast_elem is not None and contrast_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_ExposureContrast = contrast_elem.text.strip()
        globals.logger.debug(f" contrast: {SCAN_JOBS[scanjob_identifier].DocPar_ExposureContrast}")

    brightness_elem = root.find(".//wscn:Brightness", NAMESPACES)
    if brightness_elem is not None and brightness_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_ExposureBrightness = brightness_elem.text.strip()
        globals.logger.debug(f" brightness: {SCAN_JOBS[scanjob_identifier].DocPar_ExposureBrightness}")

    scaling_width_elem = root.find(".//wscn:ScalingWidth", NAMESPACES)
    if scaling_width_elem is not None and scaling_width_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_ScalingWidth = scaling_width_elem.text.strip()
        globals.logger.debug(f" scaling_width: {SCAN_JOBS[scanjob_identifier].DocPar_ScalingWidth}")

    scaling_height_elem = root.find(".//wscn:ScalingHeight", NAMESPACES)
    if scaling_height_elem is not None and scaling_height_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_ScalingHeight = scaling_height_elem.text.strip()
        globals.logger.debug(f" scaling_height: {SCAN_JOBS[scanjob_identifier].DocPar_ScalingHeight}")

    rotation_elem = root.find(".//wscn:Rotation", NAMESPACES)
    if rotation_elem is not None and rotation_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_Rotation = rotation_elem.text.strip()
        globals.logger.debug(f" rotation: {SCAN_JOBS[scanjob_identifier].DocPar_Rotation}")

    pixels_per_line_elem = root.find(".//wscn:PixelsPerLine", NAMESPACES)
    if pixels_per_line_elem is not None and pixels_per_line_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_PixelsPerLine = pixels_per_line_elem.text.strip()
        globals.logger.debug(f" *PixelsPerLine: {SCAN_JOBS[scanjob_identifier].DocPar_PixelsPerLine}")

    number_of_lines_elem = root.find(".//wscn:NumberOfLines", NAMESPACES)
    if number_of_lines_elem is not None and number_of_lines_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_NumberOfLines = number_of_lines_elem.text.strip()
        globals.logger.debug(f" *number_of_lines: {SCAN_JOBS[scanjob_identifier].DocPar_NumberOfLines}")

    bytes_per_line_elem = root.find(".//wscn:BytesPerLine", NAMESPACES)
    if bytes_per_line_elem is not None and bytes_per_line_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_BytesPerLine = bytes_per_line_elem.text.strip()
        globals.logger.debug(f" *bytes_per_line: {SCAN_JOBS[scanjob_identifier].DocPar_BytesPerLine}")

    x_offset_elem = root.find(".//wscn:ScanRegionXOffset", NAMESPACES)
    if x_offset_elem is not None and x_offset_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_RegionXOffset = x_offset_elem.text.strip()
        globals.logger.debug(f" x_offset: {SCAN_JOBS[scanjob_identifier].DocPar_RegionXOffset}")

    y_offset_elem = root.find(".//wscn:ScanRegionYOffset", NAMESPACES)
    if y_offset_elem is not None and y_offset_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_RegionYOffset = y_offset_elem.text.strip()
        globals.logger.debug(f" y_offset: {SCAN_JOBS[scanjob_identifier].DocPar_RegionYOffset}")

#    diese zwei sind an dieser Stelle leer, wie sieht das mit anderen Scannern aus? Deswegen hole ich mir das aus GetScannerElements/Configuration und runde ab, dafür die XML-Ausgabe wieder auf INFO stellen...
#
#    region_width_elem = root.find(".//wscn:ScanRegionWidth", NAMESPACES)
#    if region_width_elem is not None and region_width_elem.text:
#        region_width = region_width_elem.text.strip()
#        SCAN_JOBS[scanjob_identifier].DocPar_RegionWidth = region_width
#        globals.logger.info(f" region_width: {SCAN_JOBS[scanjob_identifier].DocPar_RegionWidth}")
#
#    region_height_elem = root.find(".//wscn:ScanRegionHeight", NAMESPACES)
#    if region_height_elem is not None and region_height_elem.text:
#        region_height = region_height_elem.text.strip()
#        SCAN_JOBS[scanjob_identifier].DocPar_RegionHeight = region_height
#        globals.logger.info(f" region_height: {SCAN_JOBS[scanjob_identifier].DocPar_RegionHeight}")

    color_processing_elem = root.find(".//wscn:ColorProcessing", NAMESPACES)
    if color_processing_elem is not None and color_processing_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_ColorProcessing = color_processing_elem.text.strip()
        globals.logger.debug(f" color_processing: {SCAN_JOBS[scanjob_identifier].DocPar_ColorProcessing}")

    resolution_width_elem = root.find(".//wscn:Resolution/wscn:Width", NAMESPACES)
    if resolution_width_elem is not None and resolution_width_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_ResolutionWidth = resolution_width_elem.text.strip()
        globals.logger.debug(f" resolution_width: {SCAN_JOBS[scanjob_identifier].DocPar_ResolutionWidth}")

    resolution_height_elem = root.find(".//wscn:Resolution/wscn:Height", NAMESPACES)
    if resolution_height_elem is not None and resolution_height_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_ResolutionHeight =  resolution_height_elem.text.strip()
        globals.logger.debug(f" resolution_height: {SCAN_JOBS[scanjob_identifier].DocPar_ResolutionHeight}")

    return True


# ---------------- parse validate Scan ticket Response ----------------
def parse_validate_scan_ticket(scanjob_identifier, xml: str):
    globals.logger.info(f"[PARSE:validate_scan_ticket] validating scan Ticket for {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].friendly_name or SCAN_JOBS[scanjob_identifier].scan_from_uuid} @ {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].ip}")
    globals.logger.debug(f"   XML:\n{xml}")

    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        globals.logger.warning(f"[PARSE:validate_scan_ticket] could not parse the answer ({e}), continuing without validation")
        return True

    valid_elem = root.find(".//wscn:ValidTicket", NAMESPACES)
    if valid_elem is None or not valid_elem.text:
        globals.logger.warning("[PARSE:validate_scan_ticket] answer contains no ValidTicket element, continuing without validation")
        return True

    if valid_elem.text.strip().lower() == "true":
        globals.logger.info(" scanner accepted the scan ticket unchanged")
        return True

    # ticket not valid as sent: the scanner should tell us which values it would accept
    valid_ticket = root.find(".//wscn:ValidScanTicket", NAMESPACES)
    if valid_ticket is None:
        globals.logger.error("[PARSE:validate_scan_ticket] ticket is invalid and the scanner did not state what to change")
        job.state = STATE.SCAN_FAILED
        return False

    globals.logger.warning("[PARSE:validate_scan_ticket] scanner does not accept the ticket unchanged, adopting its corrections")
    dp = "wscn:DocumentParameters/"
    front = dp + "wscn:MediaSides/wscn:MediaFront/"
    corrections = {
        "DocPar_FileFormat":         dp + "wscn:Format",
        "DocPar_ImagesToTransfer":   dp + "wscn:ImagesToTransfer",
        "input_source":              dp + "wscn:InputSource",
        "DocPar_InputWidth":         dp + "wscn:InputSize/wscn:InputMediaSize/wscn:Width",
        "DocPar_InputHeight":        dp + "wscn:InputSize/wscn:InputMediaSize/wscn:Height",
        "DocPar_ExposureContrast":   dp + "wscn:Exposure/wscn:ExposureSettings/wscn:Contrast",
        "DocPar_ExposureBrightness": dp + "wscn:Exposure/wscn:ExposureSettings/wscn:Brightness",
        "DocPar_ScalingWidth":       dp + "wscn:Scaling/wscn:ScalingWidth",
        "DocPar_ScalingHeight":      dp + "wscn:Scaling/wscn:ScalingHeight",
        "DocPar_Rotation":           dp + "wscn:Rotation",
        "DocPar_RegionXOffset":      front + "wscn:ScanRegion/wscn:ScanRegionXOffset",
        "DocPar_RegionYOffset":      front + "wscn:ScanRegion/wscn:ScanRegionYOffset",
        "DocPar_RegionWidth":        front + "wscn:ScanRegion/wscn:ScanRegionWidth",
        "DocPar_RegionHeight":       front + "wscn:ScanRegion/wscn:ScanRegionHeight",
        "DocPar_ColorProcessing":    front + "wscn:ColorProcessing",
        "DocPar_ResolutionWidth":    front + "wscn:Resolution/wscn:Width",
        "DocPar_ResolutionHeight":   front + "wscn:Resolution/wscn:Height",
    }
    for attr, path in corrections.items():
        elem = valid_ticket.find(path, NAMESPACES)
        if elem is not None and elem.text and elem.text.strip():
            new_value = elem.text.strip()
            if str(getattr(job, attr)) != new_value:
                globals.logger.info(f"   ---> scanner corrected {attr}: {getattr(job, attr)!r} -> {new_value!r}")
                setattr(job, attr, new_value)

    return True


# ---------------- parse create Scan Job Response ----------------
def parse_create_scan_job(scanjob_identifier, xml: str):
    """Parst die Antwort vom Scanner und speichert Werte in SCAN_JOBS."""
    globals.logger.info(f"[PARSE:sj_ticket] parsing ticket request for {scanjob_identifier} from {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].friendly_name or SCAN_JOBS[scanjob_identifier].scan_from_uuid} @ {SCANNERS[SCAN_JOBS[scanjob_identifier].scan_from_uuid].ip}")
    globals.logger.debug(f"   XML:\n{xml}")

    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        globals.logger.error(f"[PARSE:sj_ticket] failed to parse CreateScanJobResponse:\n{e}")
        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
        return False

    # JobID
    job_id = ""
    job_id_elem = root.find(".//wscn:JobId", NAMESPACES)
    if job_id_elem is not None and job_id_elem.text:
        job_id = job_id_elem.text.strip()
        SCAN_JOBS[scanjob_identifier].job_id = job_id
    else:
        globals.logger.warning(f" cannot extract JobId from Response")
        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
        return False

    # JobToken
    job_token = ""
    job_token_elem = root.find(".//wscn:JobToken", NAMESPACES)
    if job_token_elem is not None and job_token_elem.text:
        SCAN_JOBS[scanjob_identifier].job_token = job_token_elem.text.strip()
    else:
        globals.logger.warning(f" cannot extract JobToken from Response")
        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
        return False

    # FileFormat
    format = ""
    format_elem = root.find(".//wscn:Format", NAMESPACES)
    if format_elem is not None and format_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_FileFormat = format_elem.text.strip()
    else:
        globals.logger.warning(f" cannot extract Format from Response")
        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
        return False

    # PixelsPerLine
    pixels_per_line = ""
    pixels_per_line_elem = root.find(".//wscn:PixelsPerLine", NAMESPACES)
    if pixels_per_line_elem is not None and pixels_per_line_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_PixelsPerLine = pixels_per_line_elem.text.strip()
    else:
        globals.logger.warning(f" cannot extract Pixels per Line from Response")
#        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
#        return False

    # NumberOfLines
    number_of_lines = ""
    number_of_lines_elem = root.find(".//wscn:NumberOfLines", NAMESPACES)
    if number_of_lines_elem is not None and number_of_lines_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_NumberOfLines = number_of_lines_elem.text.strip()
    else:
        globals.logger.warning(f" cannot extract Number of Lines from Response")
#        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
#        return False

    # BytesPerLine
    bytes_per_line = ""
    bytes_per_line_elem = root.find(".//wscn:BytesPerLine", NAMESPACES)
    if bytes_per_line_elem is not None and bytes_per_line_elem.text:
        SCAN_JOBS[scanjob_identifier].DocPar_BytesPerLine = bytes_per_line_elem.text.strip()
    else:
        globals.logger.warning(f" cannot extract Bytes per Line from Response")
#        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
#        return False

    globals.logger.debug(f"   --->     JobId: {SCAN_JOBS[scanjob_identifier].job_id}")
    globals.logger.debug(f"   --->  JobToken: {SCAN_JOBS[scanjob_identifier].job_token}")
    globals.logger.debug(f"   --->    Format: {SCAN_JOBS[scanjob_identifier].DocPar_FileFormat}")
    globals.logger.debug(f"   --->   PxPLine: {SCAN_JOBS[scanjob_identifier].DocPar_PixelsPerLine}")
    globals.logger.debug(f"   --->  NbrLines: {SCAN_JOBS[scanjob_identifier].DocPar_NumberOfLines}")
    globals.logger.debug(f"   --->Bytes/Line: {SCAN_JOBS[scanjob_identifier].DocPar_BytesPerLine}")

    return True


#    Parse multipart/related RetrieveImageResponse from scanner.
#    Returns: (soap_xml: str, image_bytes: bytes or None)
# ------------------------------- extract image from retrieved content ----------------------------------------------------
async def parse_retrieve_image(scanjob_identifier, data, content_type: str):
    globals.logger.info(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [PARSE:rtrv_img] parsing {len(data)} bytes for scan job {scanjob_identifier}")
    preview_bytes = 800
    globals.logger.debug(f" content-type:\n{content_type}")
    globals.logger.debug(f"      content:\n{data[:preview_bytes]} [...]")


    globals.logger.info(f" waiting for scanner to finish its stream")
    await asyncio.sleep(2)
    globals.logger.debug(f" short nap is done")

    SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_EXTRACT_IMG

    # boundary extrahieren aus dem Content-Type
    mime = re.search(r'boundary=([^;]+)', content_type)
    if not mime:
        globals.logger.error(f" No boundary found in Content-Type: {content_type}")
        return False

    boundary = mime.group(1).strip().strip('"')
    globals.logger.info(f" boundary: {boundary[:preview_bytes]} [...]")

    # Daten in einzelne Parts splitten
    parts = data.split(b"--" + boundary.encode())

    found_document = False
    for i, part in enumerate(parts):
        part = part.strip()
        if not part or part == b'--':
            globals.logger.warning(f"[PARSE:rtrv_img] analyzed data is no multipart response")
            globals.logger.debug(f"  see yourself:\n{part[:preview_bytes]!r} [...]")
            continue

        globals.logger.info(f" analyzing part #{i} ({len(part)} bytes)")

        # Header und Body trennen
        try:
            header_raw, body = part.split(b"\r\n\r\n", 1)
        except ValueError:
            globals.logger.warning(" could not split headers/body")
            continue

        header_text = header_raw.decode("utf-8", errors="ignore")
        globals.logger.debug(f" headers:\n{header_text[:preview_bytes]} [...]")

        # MIME-Typ erkennen
        if "xml" in header_text:
            globals.logger.info(" recognized as XML metadata part, skipping")
            globals.logger.debug(f" metadata part:\n{header_text[:preview_bytes]!r} [...]")
            continue

        elif "image" in header_text or "application/binary" in header_text:
            # Bilddaten gefunden
            SCAN_JOBS[scanjob_identifier].document = body.strip(b"\r\n")
            found_document = True
            globals.logger.info(f" found document data with {len(SCAN_JOBS[scanjob_identifier].document)} bytes")
            globals.logger.debug(f" document data:\n{SCAN_JOBS[scanjob_identifier].document[:preview_bytes]!r} [...]")
            break

    if not found_document:
        globals.logger.error(f"[PARSE:rtrv_img] No image part found in multipart response")
        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
        return False

    if len(SCAN_JOBS[scanjob_identifier].document) == 0:
        SCAN_JOBS[scanjob_identifier].state = STATE.SCAN_FAILED
        return False
    else:
        globals.logger.info(f"[PARSE:rtrv_img] successfully extracted document data with {len(SCAN_JOBS[scanjob_identifier].document)} bytes")
        return True


#
#
# **************************************************
# **************** END OF PARSE.PY  ****************
