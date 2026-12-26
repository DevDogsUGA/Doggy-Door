#!/bin/sh
# Follow the logs of the tunnel and the sign-in process (Ctrl+C to stop following).
exec sudo docker compose logs --tail 40 -f vpn signin
