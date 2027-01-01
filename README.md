# WSD4HA

provides a simple WSD (Web Services for Devices) protocol for scanning documents into homeassistants file system

The initial idea was to create a WSD service in Home Assistant for my Samsung C480W. Actually, more and more scanners are supported  
So any documents can always be scanned from your multi-functional device to the anyways and always running server. The files are saved into /share/wsd4ha/scans/. Afterwards those documents can be downloaded or processed from any OCR software like paperless or so. Other ~printers~ scanners are working too, see the list below  

If WSD4HA (or HomeAssistant) is being restarted, it looses its knowledge about any available scanners that are online. This is due to the fact that the (my!) scanner (C480W) sends out its discovery message only once (technically twice) directly after booting. With version 0.75 I introduced a pinned_scanners.json, which will be read at startup. Any scanner added to this list will be contacted after the applications restart. You can rename any scanner since v0.83, it will be pinned automatically  
WSD4HA only supports IPv4  
<br>
<br>
<br>
<p align="center">
<img width="1916" height="407" alt="v0.82.120" src="https://github.com/user-attachments/assets/620bc599-437e-4c5e-816f-9d97b957c5f3" />
</p>
<br>

## Tested/confirmed scanners
|  Brand  |       Type      | minimum WSD4HA Version  | WSD auto-enabled? | WSD-register | scan from device  | scan from GUI | Remarks |
|:-------:|:---------------:|:---------:|:-----------------:|:------------:|:-----------------:|:-------------:|---------|
| Samsung | C480W           | 0.75    | yes               | yes          | yes               | yes           |         |
| Samsung | C430FW          | 0.75    | yes               | yes          | yes               | not tested    |         |
| HP      | DJ2800          | 0.83    | no                | yes          | no                | yes           | WSD needs to be enabled in the printers GUI before usage                        |
| HP      | DJ3057A         | ------    | no WSD possible   | ---          | ---               | ---           | no wscn:ScanDeviceType in HELLO message                                         |
| HP      | Photosmart 7520 | 0.83    | yes               | yes          | yes               | yes           | from time to time, the device sends unexpected BYE, followed by a HELLO message |
| Canon   | TS8150          | 0.82    | no                | yes          | no                | yes           | WSD needs to be enabled in the printers settings before usage                   |

If WSD is not enabled by default in the scanners config, you need to enable this in the scanners configuration. Either via the menu, its app or the scanners Web-GUI

## How the GUI works
see the upcoming userguide.md

## Where is YOUR scanner?
Actually with the improvements for 0.83, WSD4HA _SHOULD_ work with a wide range of scanners. If your scanner is not being recognized by WSD4HA, enable the debug option and restart your scanner. As soon as it is connected to the network, the logs will give me a hint what goes wrong.  
If this does not help at all, we have to take our best weapon, a wireshark trace from your windows (!) 7/8/10/11. It may be filtered for your scanners IP and must contain
- the scanners booting process (for registration)
- half an hour later (for subscription renewal)
- scanning a document (for retrieval processing)

## Installation
Go to Settings/Apps, click on "Install App", you will see the App Store. In the three dots menu (upper right) choose "Repositories". Hence you click on "Add" once again and enter "https://github.com/rossi75/WSD4HA".
Go back to the App Store and search for "WSD4HA". Open it and you will see an "Install" button which you may click.

## Issue with parallel SAMBA App
If you have installed the SAMBA App parallel to WSD4HA, there will be some issue. Since version 12.7.0 there is a WSDD service for Windows that shows up the HA instance as a network drive. This WSDD service occupies the WSD port 5357, which WSD4HA also uses.
Already pinned Scanners will ~work fine~, new scanners will only be detected if at their boot-up the Samba App was not running. No they will not work fine. Because the scanner only sends its service availability to WSD-Port UDP/3702, which still can be occupied by another instance/App. Only if WSD4HA is being restartet, any pinned scanner will be contacted from WSD4HA side  

If you experience any issues with this, you need to disable SAMBA, restart WSD4HA, enable SAMBA again. Hence both indicators should show green:  
<img width="163" height="45" alt="Port indicators" src="https://github.com/user-attachments/assets/05af0df8-4322-4c89-ad0f-b0eb7b14ab37" />  
To make the scanner permanent available even after restart of the App, you have to pin the scanner in the WSD4HAs GUI

Update: Since some versions, you can disable the WSDD service within the SAMBA server settings  
Update2: Since v0.83 I added a heartbeat in the background to check and show the occupancy of both needed ports.

## Issue with non-fixed IP-Adresses and pinned scanners
As the entry for a pinned scanner contains a fixed scanner-specific UUID and a reachable address (XADDR), we are running in trouble if your network does not assign the same IPs again and again for the same device. Or like for me after changing the router. So a scanner sends its Hello and is being recognized by its UUID, but the following request is being sent to the saved IP address
Solution is to either unpin and restart the scanner or let the network assign the same IP for the same device every time. I will fix it anytime 2027...

## open topics / todo
- implement simple variant of ValidateScanTicket
- decide automatically between simple and detailled variant of ValidateScanTicket
- implement GetScannerElements[ScannerDescription]
- merge globals.py + config.py to globalconfig.py
- add WSD secure (Port 5358)
... 


