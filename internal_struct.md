
## __Global variables__
| Tupel                          | Data Type   | Default       | Description                                                                      |
|--------------------------------|:-----------:|---------------|----------------------------------------------------------------------------------|
| LOG_LEVEL                      | String      | INFO          |                                                                                  |
| STARTUP_DT                     | DateTime    |               |                                                                                  |
| SCANNERS[]                     | Dictionary  |               | See description below                                                            |
| SCAN_JOBS[]                    | Dictionary  |               | See description below                                                            |
| NAMESPACES[]                   | Dictionary  |               | all allowed namespaces for xml                                                   |
| STATE[]                        | Enum-Class  |               | all allowed states                                                               |
| USER_AGENT                     | String      | WSD4HA        |                                                                                  |
| FROM_UUID                      | UUID-String |               |                                                                                  |
| SCAN_FOLDER                    | String      |               |                                                                                  |
| HTTP_PORT                      | String      | 8110          |                                                                                  |
| NOTIFY_PORT                    | URL-String  | 5357          |                                                                                  |
| LOCAL_IP                       | IP          |               |                                                                                  |
| DISPLAY                        | String      | HomeAssistant |                                                                                  |
| VERSION                        | String      | init          |                                                                                  |
| OFFLINE_TIMEOUT                | Integer     | 300           |                                                                                  |
| PORTCHECK_INTERVAL             | Integer     | 160           | seconds between two heartbeats. Why 160? 5357 - 3072 = 2285. 2 x 2 x 8 x 5 = 160 |
| LISTENING_UDP_3702_WSD         | Boolean     | False         |                                                                                  |
| LISTENING_TCP_5357_NOTIFY      | Boolean     | False         |                                                                                  |
| LAST_HEARTBEAT_UDP_3702_WSD    | DateTime    | None          |                                                                                  |
| LAST_HEARTBEAT_TCP_5357_NOTIFY | DateTime    | None          |                                                                                  |
| DISK_MIN_FREE_PCT              | Integer     | 95            | minimum percent available until blocking new scans                               |
| DISK_MIN_FREE_GB               | Float       | 80.0          | minimum GB available until blocking new scans                                    |
| DISK_FREE_PCT                  | Integer     | None          | percent available on disk                                                        |
| DISK_FREE_GB                   | Float       | None          | GB available on disk                                                             |
| DISK_CHECK_INTERVAL_SECONDS    | Integer     | 600           |                                                                                  |
| DISK_RELEASE_MINUTES           | Integer     | 30            | allow scanning for some minutes despite disk space available                     |
| DISK_FULL                      | Boolean     | False         | disk limits exceeded                                                             |
| SCANS_BLOCKED                  | Boolean     | False         | disk full AND no manual release active                                           |
| DISK_OVERRIDE_UNTIL            | DateTime    | None          |                                                                                  |


## __SCANNERS[uuid].__
| Tupel                           | Data Type   | Description      |
|---------------------------------|:-----------:|------------------|
| uuid                            | UUID-String |                  |
| ip                              | String      | IP Address       |
| __WSD Parameters__              |             |                  |
| xaddr                           | String      |                  |
| subscription_timeout            | Integer     |                  |
| subscription_last_seen          | DateTime    | also used for timeout while probing |
| subscription_id                 | UUID-String |                  |
| subscription_ref                | UUID-String |                  |
| destination_token               | UUID-String |                  |
| end_to_addr                     | URL-String  |                  |
| __additional optional Details__ |             |                  |
| friendly_name                   | String      | initial taken from native_name, can later be overwritten through GUI |
| native_name                     | String      |                  |
| mac                             | String      |                  |
| firmware                        | String      |                  |
| serial                          | String      |                  |
| model                           | String      |                  |
| manufacturer                    | String      |                  |
| related_uuids                   | UUIDs       |                  |
| _ScanTicket_Dialect             | String      | [SIMPLE\|DETAIL] |
| __State__                       |             |                  |
| pinned                          | Boolean     |                  |
| online_since                    | DateTime    |                  |
| last_seen                       | DateTime    |                  |
| state                           | switch      |                  |
| last_state_change               | DateTime    | for timeout checking while not online |
| offline_since                   | DateTime    |                  |
| remove_after                    | DateTime    |                  |

| SCANNER.function      | parameter  | purpose                       |
|-----------------------|------------|-------------------------------|
| set_status()          | from self. | set a specific state          |
| update()              | from self. | update last-seen timestamp    |
| update_subscription() | from self. | update subscription timestamp |
| mark_as_offline()     | from self. | remove from list              |
| pin_scanner()         | from self. | pin scanner to list           |
| unpin_scanner()       | from self. | unpin scanner from list       |


## __SCAN_JOBS[scanjob_identifier].__
| Tupel                           | Data Type   | Description          |
|---------------------------------|:-----------:|----------------------|
| scanjob_identifier              | String      |                      |
| job_id                          | String      |                      |
| job_token                       | String      |                      |
| input_source                    | String      |                      |
| scan_from_uuid                  | UUID-String |                      |
| subscription_identifier         | String      |                      |
| scanner_friendly_name           | String      |                      |
| xaddr                           | URL-String  |                      |
| destination_token               | String      |                      |
| state                           | String      |                      |
| job_created                     | DateTime    |                      |
| job_finished                    | DateTime    |                      |
| remove_after                    | DateTime    |                      |
| __Document related parameters__ |             |                      |
| DocPar_FileFormat               | String      | default-value 'jfif' |
| DocPar_ImagesToTransfer         | Integer     | always 1             |
| DocPar_InputSource              | String      | from job-description |
| DocPar_InputWidth               | Integer     | from job-description |
| DocPar_InputHeight              | Integer     | from job-description |
| DocPar_ResolutionWidth          | Integer     | from job-description |
| DocPar_ResolutionHeight         | Integer     | from job-description |
| DocPar_ExposureContrast         | Integer     | always 0             |
| DocPar_ExposureBrightness       | Integer     | always 0             |
| DocPar_ScalingWidth             | Integer     | always 100           |
| DocPar_ScalingHeight            | Integer     | always 100           |
| DocPar_Rotation                 | Integer     | always 0             |
| DocPar_RegionXOffset            | Integer     | always 0             |
| DocPar_RegionYOffset            | Integer     | always 0             |
| DocPar_RegionWidth              | Integer     | from job-description |
| DocPar_RegionHeight             | Integer     | from job-description |
| DocPar_ColorProcessing          | Integer     | always 'RGB24'       |
| DocPar_PixelsPerLine            | Integer     |                      |
| DocPar_NumberOfLines            | Integer     |                      |
| DocPar_BytesPerLine             | Integer     | always ""            |
| __Finalized__                   |             |                      |
| document                        | Byte[]      | the document itself  |
| filepath                        | String      | file location        |


working hints:
while probing, subscription_last_seen is set to the actual D/T. In WSD, i check subscription_last_seen to find a timeout after 5 seconds
