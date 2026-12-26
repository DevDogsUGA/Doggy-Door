# Doggy Door

Share a Cisco AnyConnect VPN over Tailscale as a split-tunnel subnet router. Doggy Door has a mobile sign-in portal, passwords encrypted per device, automatic sign-in from a push alert, an HTTP captive portal and a three-tier authentication fallback.

## How it works

Four containers share one Docker network namespace owned by `vpn`:

- `vpn`: Node 24, `openconnect`, and `vpn-slice`. Runs [watchdog.ts](src/watchdog.ts), serves the portal on `127.0.0.1:8080`, runs the internal HTTP port 80 captive portal redirector on port `8081`, manages the VPN tunnel, and sends idle keepalive packets. It never receives a password.
- `signin`: runs [signin.ts](src/signin.ts) on `127.0.0.1:8082` as user `2100` without capabilities. It holds the device keys and the push key, signs in, and gives the session token to `vpn` over a Unix socket.
- `tailscale`: advertises the configured split-tunnel subnets with the VPN server IP excluded to prevent routing loops. Exposes the portal over Tailscale HTTPS on port `443`, sends `/reauth` on that port to `signin`, and exposes the remote browser fallback on port `8443`, with `AllowFunnel` disabled.
- `browser`: Chromium with Chrome DevTools Protocol on `127.0.0.1:9222` inside the shared namespace and a Selkies web desktop on port `3000`.

### Three-tier sign-in flow

1. Tier 1 direct non-SAML AnyConnect: attempts standard AnyConnect aggregate-auth (`DefaultWEBVPNGroup`) with a 75-second timeout for RADIUS Duo push. The portal displays the account name and exact request timestamp so you can verify the push source before tapping Approve on your phone.
2. Tier 2 automated Chrome over CDP: when Tier 1 fails or you choose the "Enter a code" Duo method, drives Chromium over CDP to replay your own recorded steps first and fall back to built-in Duo SSO heuristics with Verified Push code extraction (three to six digits).
3. Tier 3 remote browser with recorder: when Tier 2 stalls or you switch manually, keeps the same tab open on port `8443` and injects a CDP DOM recorder. Recorded steps are sanitized into credential placeholders (`$EMAIL`, `$MYID`, `$USERNAME`, `$PASSWORD`) and written to `playbooks/` in the `signin-state` volume, in one file per Tailscale login.

### Recorded steps belong to one person

`signin` identifies a person by the `Tailscale-User-Login` header, which Tailscale Serve sets. Each login has its own file of recorded steps, and "Delete recorded steps" deletes only yours. The steps of one person never replay with the password of another. A tagged device has no login. It can sign in, but it records and replays nothing.

A saved password also belongs to the login that saved it. When the device changes to another login, `signin` refuses the cookie and the portal says that the device was reset.

### Known sign-in sites

The automation enters a username or a password only on an `https` page whose host is in `SIGN_IN_HOSTS`. An entry matches itself and its subdomains, on any port. Recorded steps on other sites are neither saved nor replayed. When another site asks for a sign-in, an automatic attempt stops and names the site. A manual attempt moves to the remote browser, and the log names the site. The stopped attempt counts as an ignored Duo request, so a missing site pauses automatic sign-in after two attempts.

**The default, `uga.edu,duosecurity.com`, is not confirmed.** Nothing in this repository records the real sign-in addresses. The list has no Microsoft host, so add one if UGA sends you to a Microsoft sign-in page. Confirm the list before you rely on automatic sign-in. If you have recorded steps from an earlier version, this command prints only their hosts. The file exists only if someone recorded steps:

```bash
sudo grep -o '"urlMatch": "https\?://[^/"]*' data/saml_playbook.json | sort -u
```

Exact hosts are safer than whole domains. Other Duo customers also have pages under `duosecurity.com`, and many people can publish pages under `uga.edu`.

### Duo methods

Pick the Duo method on the portal:

- **Approve a push** (`duoMode: "push"`, the default) starts with Tier 1. You tap Approve in Duo Mobile.
- **Enter a code** (`duoMode: "verified_push"`) skips Tier 1, because the RADIUS sign-in cannot show a code. The portal reads the code from the Duo page and shows it, and you enter it in Duo Mobile.

Each device remembers its last method. Automatic sign-in always starts with Tier 2, because the alert has to show the code.

### Passwords saved on a device

When you check "Save my password on this device", `signin` creates a random AES-256-GCM key for that device. It encrypts the password and sends the result back as a cookie. The gateway keeps only the key, and the device keeps only the encrypted copy. The key becomes valid when UGA accepts the password. The cookie is `HttpOnly`, `Secure`, `SameSite=Strict` and limited to `/reauth`, so no script on the portal page can read it.

"Forget this device" under More deletes the key, the cookie and the alert subscription. A copy of the cookie is useless after that. When UGA rejects a saved password, `signin` forgets that password and the portal asks for the current one. The gateway keeps at most 32 devices. When it is full, it deletes the oldest one of the Tailscale login that has the most devices.

To reset every device, stop `signin`, delete its file and start it again. A running `signin` would write the file again from memory. `rm` runs in a temporary container that has the same volume:

```bash
sudo docker compose stop signin
sudo docker compose run --rm --no-deps signin rm -f /state/devices.json
sudo docker compose start signin
```

`signin` keeps its push key in `/state/vapid.json`. When that file is damaged, `signin` stops with an error that names the file. Restore the file, or delete it with the same three commands to get a new key. With a new key, every device must turn on alerts again.

### Automatic sign-in

A device with a saved password and alerts turned on signs in without a tap:

1. The device opens a blocked site. `vpn` tells `signin` its Tailscale address and the hostname.
2. `signin` sends a push with a one-time token. The service worker shows an alert and posts the token to `/reauth/start`. The browser adds the cookie. A device that another Tailscale login registered at the same address gets a plain alert without a token.
3. `signin` decrypts the password and signs in. When Duo shows a code, a second push arrives and the service worker fetches the code from `/reauth/code`. The push itself never contains the code.
4. Enter the code in Duo Mobile, only if you opened the named site at the named time.

If the background request fails, the alert asks for a tap. A token works once, for five minutes, and only with the cookie of its own device. `/reauth` accepts only JSON from the exact origin of `LOGIN_PAGE_URL`.

After one ignored Duo request, automatic sign-in waits 10 minutes. After two it pauses until someone signs in by hand. The portal shows the times. The pause survives a restart. `signin` counts every unclear failure as an ignored request. It reports a rejected password only when the UGA page asks for the password again or shows a new error next to the field.

### Captive portal and HTTPS sign-in handling when disconnected

While the VPN tunnel is down and `CAPTIVE_PORTAL_ENABLED=true`, `vpn` installs dedicated `iptables` chains inside the container namespace on `tailscale0`:

- **Plain HTTP on port `80`:** redirects with `302 Found` to `LOGIN_PAGE_URL?next=<original-url>`, and the portal returns you to `next` after sign-in completes. Return targets are validated against `VPN_USER_DOMAIN` and `VPN_ROUTES`.
- **HTTPS on port `443` (SNI peek plus self-hosted Web Push PWA):** reads only the plaintext TLS `ClientHello` SNI hostname, resets the socket before any TLS handshake (zero decryption, zero certificate warnings), and records the pending hostname for your Tailscale peer IP. `signin` then sends an encrypted Web Push alert to that device. The alert carries the hostname, the time and, for automatic sign-in, a one-time token. The service worker writes the text, drops any hostname outside `VPN_USER_DOMAIN`, and always opens Doggy Door's own page, so a leaked push key cannot send an alert that links to another site. Each device turns alerts on from the portal page. On an iPhone or iPad, add the page to the Home Screen first, because iOS allows alerts only there.
- **Companion browser extension (`extension/`):** optional Manifest V3 extension for Chrome, Edge, Firefox desktop, and Firefox Android that catches the fast TCP reset on your configured campus domain and redirects the active tab directly to `LOGIN_PAGE_URL?next=<full-url>` with the full path and query preserved.
- **Other ports:** fail fast with `tcp-reset` or `REJECT` while disconnected and never start a sign-in. Traffic to the VPN server IP is always exempted, and unsolicited new inbound packets on `eth0` and `tun0` are dropped.

## Setup

1. Copy `.env.example` to `.env`, set `chmod 600 .env`, and fill in your VPN server, routes, and tailnet URLs. Nobody can sign in while `LOGIN_PAGE_URL` is missing or not `https`.
2. Build and start the stack:
   ```bash
   sudo docker compose up -d --build
   ```
3. Approve the advertised subnet routes in the Tailscale admin console and keep node key expiry enabled.
4. Open `https://<your-node>.<your-tailnet>.ts.net/` on your phone or laptop and sign in.

### Day-to-day commands

- `./status.sh`: follow the logs of `vpn` and `signin`.
- `./reload.sh`: load edited `src/*.ts` files. It sends `SIGHUP` to `vpn`, which keeps the shared network namespace, and restarts `signin`.
- `./reconnect.sh`: send `SIGUSR1` to ask the watchdog to check the tunnel and reuse a valid session cookie.

## Upgrade from the shared password

Earlier versions kept one password for everyone in `data/credentials.enc` and its key in the `cred-key` volume. They also kept everyone's recorded sign-in steps in `data/saml_playbook.json`. The new version does not read, move or delete these files. It also creates a new push key. **Every user must save the password and turn on alerts again, once per device.**

1. Check `SIGN_IN_HOSTS` in `.env` before the first start. The command under [Known sign-in sites](#known-sign-in-sites) prints the hosts of the old recorded steps. `data/saml_playbook.json` does not exist if nobody recorded steps. In that case, read the hosts from the address bar during a sign-in.
2. Start the new version with `sudo docker compose up -d --build` and sign in. Each person records new steps in the remote browser when the automation needs them.
3. Delete the old password, the old alert subscriptions, the old recorded steps and the volume with the old password key and push key. This cannot be undone. Some of these files may not exist.
   ```bash
   sudo rm -f data/credentials.enc data/push_subscriptions.json data/saml_playbook.json
   sudo docker volume ls --filter name=cred-key
   sudo docker volume rm <the name from the line above>
   ```
4. Old backups may contain both `cred.key` and `credentials.enc`. Together they reveal the password, so delete those backups or change the password.

## Development

Requires Node.js 24 or newer with zero runtime dependencies:

```bash
npm install
npm run typecheck
npm test
```

The browser test runs the whole flow in Chromium with a simulated UGA, Duo and push service. It needs `openssl` and reaches nothing outside your computer:

```bash
CHROME_PATH=/path/to/chrome npm run test:browser
```

## Security notes

- Never commit `.env`, keys, `data/`, or log files.
- The sign-in portal, captive portal redirector, and remote browser publish zero host ports and are reachable only over Tailscale (`AllowFunnel: false`).
- Recorded playbooks drop any typed input that does not match a credential placeholder and omit text or selectors containing credentials.
- Passwords, cookies, one-time tokens, Duo codes and keys are never written to logs. No socket message contains a password, a cookie or a key.

### Known limits

- The portal's process receives the VPN session token, because it starts the tunnel. Someone who controls that process can use the VPN session until it ends.
- That person can also show a false password form, or use a visiting device's saved password to start a sign-in. `vpn` shares a network with the remote browser and can read the password there through its DevTools port. A saved password stays safe only while its device does not open the portal and its cookie does not reach `vpn`.
- `signin` sees the password during each sign-in, and so does the remote browser.
- Everyone shares one Chromium profile. Someone who uses the remote browser can change it, for example with an extension that reads the passwords that other people enter later. Separate recorded steps and the list of sign-in sites do not prevent that.
- `signin` trusts the login header because only the shared network can reach port `8082`. Programs in that network, such as `vpn` and an extension in the remote browser, can send any login. They could delete that person's recorded steps or record new ones on a known sign-in site. They still need the device cookie to use a saved password.
- The status page shows the current Duo code and MyID to every device that can open the portal.
- Any app or web page that contacts a UGA site can start an automatic sign-in on a device that has a saved password. Deny a Duo request that you did not expect.
- Tailscale Serve cleans an escaped path such as `/reauth/..%2fx` and sends it to the portal, or to the remote desktop on port `8443`. The browser adds the device cookie to that request. The receiver gets the encrypted copy but not the key. Someone who controls `vpn` can still send that copy to `signin` and start a sign-in with it.

## License

[BSD 3-Clause](LICENSE)
