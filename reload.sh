#!/bin/sh
# Load edited src/*.ts files (briefly restarts the tunnel and stops a running sign-in).
# Stop at the first error, so that a failed first step is not hidden by the second one.
set -e
sudo docker kill -s HUP uga-vpn
exec sudo docker restart uga-signin
