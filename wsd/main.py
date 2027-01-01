import asyncio
from webserver import start_http_server, start_notify_server
from wsd import UDP_listener_3702, state_monitor
from tools import create_pinned_scanners, disk_monitor, port_heartbeat

async def main():
    create_pinned_scanners()
    await asyncio.gather(
        start_http_server(),
        start_notify_server(),
        UDP_listener_3702(),
        state_monitor(),
        disk_monitor(),
        port_heartbeat()
    )

if __name__ == "__main__":
    asyncio.run(main())
