#!/bin/sh
# Load edited src/*.ts files (briefly restarts the tunnel and stops a running sign-in).
sudo docker kill -s HUP uga-vpn
exec sudo docker restart uga-signin
