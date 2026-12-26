# Doggy Door

Share a Cisco AnyConnect VPN over Tailscale as a split-tunnel subnet router with a mobile autofill sign-in portal, encrypted saved credentials, an HTTP port 80 captive portal, and a three-tier authentication fallback.

## How it works

Three containers share one Docker network namespace owned by `vpn`:

- `vpn`: Node 24, `openconnect`, and `vpn-slice`. Runs [watchdog.ts](src/watchdog.ts), serves the sign-in portal on `127.0.0.1:8080`, runs the internal HTTP port 80 captive portal redirector on port `8081`, manages the VPN tunnel, and sends idle keepalive packets.
- `tailscale`: advertises the configured split-tunnel subnets with the VPN server IP excluded to prevent routing loops. Exposes the sign-in portal over Tailscale HTTPS on port `443` and the remote browser fallback on port `8443`, with `AllowFunnel` disabled.
- `browser`: Chromium with Chrome DevTools Protocol on `127.0.0.1:9222` inside the shared namespace and a Selkies web desktop on port `3000`.

### Three-tier sign-in flow

1. Tier 1 direct non-SAML AnyConnect: attempts standard AnyConnect aggregate-auth (`DefaultWEBVPNGroup`) with a 75-second timeout for RADIUS Duo push. The portal displays the account name and exact request timestamp so you can verify the push source before tapping Approve on your phone.
2. Tier 2 automated Chrome over CDP: when Tier 1 fails or you choose the "Enter a code" Duo method, drives Chromium over CDP with built-in Duo SSO heuristics and reads the Verified Push code (three to six digits).
3. Tier 3 remote browser: when Tier 2 stalls or you switch manually, keeps the same tab open on port `8443`. The portal cannot tell people apart, so it no longer records or replays sign-in steps.

The browser automation enters a username or a password only on `https` pages of the sites in `SIGN_IN_HOSTS` and their subdomains. On any other site it stops and leaves the remote browser to you. The default, `uga.edu,duosecurity.com`, is not confirmed. If the automation stops at a real UGA page, add the host that the log names.

### Duo methods

Pick the Duo method on the portal:

- **Approve a push** (`duoMode: "push"`, the default) starts with Tier 1. You tap Approve in Duo Mobile.
- **Enter a code** (`duoMode: "verified_push"`) skips Tier 1, because the RADIUS sign-in cannot show a code. The portal reads the code from the Duo page and shows it, and you enter it in Duo Mobile.

Saved credentials remember the method from the last successful sign-in.

### Encrypted saved credentials

On startup, Doggy Door loads the 32-byte key at `CREDENTIAL_KEY_FILE` (default `/run/secrets/cred.key`), or creates it once with mode `0600` when the path is writable and absent. Standalone Docker Compose mounts a dedicated `cred-key` volume at `/run/secrets` so the key stays separate from `./data`. After a successful sign-in with "Save my password on this gateway" checked, Doggy Door encrypts the credentials with AES-256-GCM and a fresh random IV into `/data/credentials.enc` at mode `0600`. Anyone with portal access can start a sign-in with that account. Duo approval is still required. To remove the password, open More and select "Remove saved password".

### Captive portal and HTTPS sign-in handling when disconnected

While the VPN tunnel is down and `CAPTIVE_PORTAL_ENABLED=true`, `vpn` installs dedicated `iptables` chains inside the container namespace on `tailscale0`:

- **Plain HTTP on port `80`:** redirects with `302 Found` to `LOGIN_PAGE_URL?next=<original-url>`, and the portal returns you to `next` after sign-in completes. Return targets are validated against `VPN_USER_DOMAIN` and `VPN_ROUTES`.
- **HTTPS on port `443` (SNI peek plus self-hosted Web Push PWA):** reads only the plaintext TLS `ClientHello` SNI hostname, resets the socket before any TLS handshake (zero decryption, zero certificate warnings), records the pending hostname for your Tailscale peer IP, and sends an AES-128-GCM encrypted VAPID Web Push alert directly to your browser or installed Home Screen PWA. The alert carries only the hostname. The service worker writes the text, drops any hostname outside `VPN_USER_DOMAIN`, and always opens Doggy Door's own page, so a leaked push key cannot send an alert that links to another site. Each device turns alerts on from the portal page. On an iPhone or iPad, add the page to the Home Screen first, because iOS allows alerts only there.
- **Companion browser extension (`extension/`):** optional Manifest V3 extension for Chrome, Edge, Firefox desktop, and Firefox Android that catches the fast TCP reset on your configured campus domain and redirects the active tab directly to `LOGIN_PAGE_URL?next=<full-url>` with the full path and query preserved.
- **Other ports:** fail fast with `tcp-reset` or `REJECT` while disconnected and never fire an unsolicited background Duo push. Traffic to the VPN server IP is always exempted, and unsolicited new inbound packets on `eth0` and `tun0` are dropped.

## Setup

1. Copy `.env.example` to `.env`, set `chmod 600 .env`, and fill in your VPN server, routes, and tailnet URLs.
2. Build and start the stack:
   ```bash
   sudo docker compose up -d --build
   ```
3. Approve the advertised subnet routes in the Tailscale admin console and keep node key expiry enabled.
4. Open `https://<your-node>.<your-tailnet>.ts.net/` on your phone or laptop and sign in.

### Day-to-day commands

- `./status.sh`: follow the watchdog logs.
- `./reload.sh`: send `SIGHUP` to reload edited `src/*.ts` files inside the container without restarting `vpn` or breaking the shared network namespace.
- `./reconnect.sh`: send `SIGUSR1` to ask the watchdog to check the tunnel and reuse a valid session cookie.

## Development

Requires Node.js 24 or newer with zero runtime dependencies:

```bash
npm install
npm run typecheck
npm test
```

## Security notes

- Never commit `.env`, `cred.key`, `data/`, or log files.
- The sign-in portal, captive portal redirector, and remote browser publish zero host ports and are reachable only over Tailscale (`AllowFunnel: false`).
- Saved credentials are encrypted at rest with AES-256-GCM and never returned by `/api/status` or written to logs.

## License

[BSD 3-Clause](LICENSE)
