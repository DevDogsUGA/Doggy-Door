#!/bin/sh
# Follow the watchdog's log (Ctrl+C to stop following).
exec sudo docker logs --tail 40 -f uga-vpn
