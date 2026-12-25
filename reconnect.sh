#!/bin/sh
# Ask the watchdog to check the tunnel and reuse an existing session if valid.
exec sudo docker kill -s USR1 uga-vpn
