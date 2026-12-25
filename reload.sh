#!/bin/sh
# Reload the watchdog after editing src/*.ts (briefly restarts the tunnel).
exec sudo docker kill -s HUP uga-vpn
