FROM node:24-bookworm-slim
ENV TZ=America/New_York
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openconnect vpnc-scripts iproute2 iptables ca-certificates procps curl tzdata \
      python3 python3-pip python3-dnspython python3-setproctitle \
 && pip3 install --no-cache-dir --no-deps --break-system-packages vpn-slice==0.16.1 \
 && apt-get purge -y python3-pip && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*
# src/signin.ts runs as user 2100. A new named volume takes the owner and mode of these folders.
RUN install -d -o 2100 -g 2100 -m 0700 /state \
 && install -d -o 2100 -g 2100 -m 0750 /run/doggy-door
WORKDIR /app
# src/ and package.json are mounted from the host (see docker-compose.yml)
CMD ["node", "/app/src/watchdog.ts"]
