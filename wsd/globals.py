# to be imported by all files
import logging
import sys
from enum import Enum
import uuid

# -----------------  Logging  -----------------
#LOG_LEVEL="ERROR"
#LOG_LEVEL="WARNING"
LOG_LEVEL="INFO"
#LOG_LEVEL="DEBUG"
logging.basicConfig(level=LOG_LEVEL, format='[%(levelname)s] %(message)s')
logger = logging.getLogger("wsd-addon")
DEBUG = False                                    # wird für die GUI benötigt

# -----------------  global configuration  -----------------
MAX_FILES                         = 100
VERSION                           = "init"
DISPLAY                           = "HomeAssistant"
OFFLINE_TIMEOUT                   = 300
SCAN_FOLDER                       = "/share/wsd4ha/scans"
PINNED_FILE                       = "/share/wsd4ha/pinned_scanners.json"
HTTP_PORT                         = 8110
NOTIFY_PORT                       = 5357

# -----------------  define listening states -----------------
PORTCHECK_INTERVAL                = 160    # seconds between two heartbeats. Why 160? 5357 - 3072 = 2285. 2 x 2 x 8 x 5 = 160
LISTENING_UDP_3702_WSD            = False
LISTENING_TCP_5357_NOTIFY         = False
LAST_HEARTBEAT_UDP_3702_WSD       = None
LAST_HEARTBEAT_TCP_5357_NOTIFY    = None

# -----------------  define Startup Date and Time  -----------------
STARTUP_DT = ""

# -----------------  define SCANNERS dict  -----------------
SCANNERS = {}

# -----------------  define SCAN_JOBS dict  -----------------
SCAN_JOBS = {}

# -----------------  define User-Agent  -----------------
USER_AGENT = "WSD4HA"

# -----------------  define FROM_UUID  -----------------
FROM_UUID = None

# -----------------  Disk Overload protection  -----------------
DISK_CHECK_INTERVAL_SECONDS = 600                # seconds
DISK_RELEASE_MINUTES        = 30                 # set to 30 in normal operation, to 5 for debugging
DISK_MIN_FREE_PCT           = 10                 # set to 10 in normal operation, to 80 for debugging
DISK_MIN_FREE_GB            = 0.5                # set to 0.5 in normal operation, to 85.0 for debugging
DISK_FREE_PCT               = None
DISK_FREE_GB                = None
DISK_FULL                   = False              # disk limit is reached
SCANS_BLOCKED               = False              # disk full AND no manual release active
DISK_OVERRIDE_UNTIL         = None

# -----------------  define NAMESPACE  -----------------
NAMESPACES = {
    "df"  : "http://schemas.microsoft.com/windows/2008/09/devicefoundation",
    "pnpx": "http://schemas.microsoft.com/windows/pnpx/2005/10",
    "sca" : "http://schemas.microsoft.com/windows/2006/08/wdp/scan",
    "soap": "http://www.w3.org/2003/05/soap-envelope",
    "ss"  : "http://www.samsung.com/wsd",
    "wprt": "http://schemas.microsoft.com/windows/2006/08/wdp/print",
    "wsa" : "http://schemas.xmlsoap.org/ws/2004/08/addressing",
    "wsd" : "http://schemas.xmlsoap.org/ws/2005/04/discovery",
    "wsdp": "http://schemas.xmlsoap.org/ws/2006/02/devprof",
    "wse" : "http://schemas.xmlsoap.org/ws/2004/08/eventing",
    "wscn": "http://schemas.microsoft.com/windows/2006/08/wdp/scan",
    "xop" : "http://www.w3.org/2004/08/xop/include",
    "hb"  : "https://github.com/rossi75/WSD4HA"
}

# -----------------  define ScannerStati  -----------------
class STATE(str, Enum):
    PINNED = "pinned"                                        # fresh loaded from file
    DISCOVERED = "discovered"
    PROBING = "probing"
    PROBE_PARSING = "Probe matched, parsing Probe"
    PROBE_PARSED = "Probe/Match parsed"
    TF_GET_PENDING = "Transfer/Get in progress"
    TF_GET_PARSING = "parsing Transfer/Get"
    TF_GET_PARSED = "Transfer/Get parsed"
    SUBSCRIBING_SCAN_AVAIL_EVT = "Subscribing ScanAvailableEvent"                           # 16
    CHK_SCAN_AVAIL_EVT = "Checking ScanAvailableEvent"
    SUBSCRIBED_SCAN_AVAIL_EVT = "Subscribed ScanAvailableEvent"                             # 18
#    SUBSCRIBING_SCAN_STAT_COND_EVT = "Subscribing ScannerStatusConditionEvent"             # 23
#    CHK_SCAN_STAT_COND_EVT = "Checking ScannerStatusConditionEvent"
#    SUBSCRIBED_SCAN_STAT_COND_EVT = "Subscribed ScannerStatusConditionEvent"               # 24
#    SUBSCRIBING_SCAN_STAT_COND_CLR_EVT = "Subscribing ScannerStatusConditionClearEvent"    # 26
#    CHK_SCAN_STAT_COND_CLR_EVT = "Checking ScannerStatusConditionClearEvent"
#    SUBSCRIBED_SCAN_STAT_COND_CLR_EVT = "Subscribed ScannerStatusConditionClearEvent"      # 27
#    SUBSCRIBING_SCAN_ELEM_CHG_EVT = "Subscribing ScannerElementChangeEvent"                # 29
#    CHK_SCAN_ELEM_CHG_EVT = "Checking ScannerElementChangeEvent"
#    SUBSCRIBED_SCAN_ELEM_CHG_EVT = "Subscribed ScannerElementChangeEvent"                  # 30
#    GET_SCAN_DESCR = "Requesting ScannerDescription"                                       # 31
#    CHK_SCAN_DESCR = "Checking ScannerDescription"
#    DONE_SCAN_DESCR = "Done ScannerDescription"                                            # 33
    REQ_DEF_TICKET = "Requesting DefaultScannerTicket"                                 # 35
    CHK_DEF_TICKET = "Checking DefaultScannerTicket"
    DONE_DEF_TICKET = "Done DefaultScannerTicket"                                      # 36
#    GET_SCAN_CONF = "Requesting ScannerConfiguration"                                     # 40
#    CHK_SCAN_CONF = "Checking ScannerConfiguration"
#    DONE_SCAN_CONF = "Done ScannerConfiguration"                                          # 41
    REQ_SCAN_STATE = "Requesting ScannerState"                                             # 45
    CHK_SCAN_STATE = "Checking ScannerState"
    DONE_SCAN_STATE = "Done ScannerState"                                                  # 46
    REQ_VAL_TICKET = "Requesting Validate Scan Ticket"                                             # 45
    CHK_VAL_TICKET = "Checking Validate Scan Ticket"
    DONE_VAL_TICKET = "Done Validate Scan Ticket"                                                  # 46
    ONLINE = "online"
    ONLINE_CHK_1_2 = "online"                                                              # Hälfte der Zeit is rum
    ONLINE_CHK_3_4 = "online"                                                              # 3/4 der Zeit is rum
    SUBSCR_RNW_1_2_PENDING = "online"                                                      # Hälfte der Zeit is rum
    SUBSCR_RNW_1_2_CHK = "online"                                                          # Hälfte der Zeit is rum
    SUBSCR_RNW_3_4_PENDING = "online"                                                      # 3/4 der Zeit is rum
    SUBSCR_RNW_3_4_CHK = "online"                                                          # 3/4 der Zeit is rum
    ONLINE_BUSY = "busy with scanning"                                                                 # beim Scannen
    SCAN_PENDING = "Document available"
    SCAN_REQ_TICKET = "Requesting Job Ticket"
    SCAN_RETRIEVE_IMG = "receiving/downloading a Document"
    SCAN_EXTRACT_IMG = "extracting Document"
    SCAN_SAVING_DOCUMENT = "saving Document"
    SCAN_DONE = "Document scan done successfully"
    SCAN_FAILED = "Document scan failed"
    ABSENT = "absent"
    TO_REMOVE = "to remove"
    ERROR = "error"

# -----------------  define DialogVariant  -----------------
class DIALOG_VARIANT(str, Enum):
    SIMPLE = "simple Dialog"
    DETAIL = "detailed Dialog"
