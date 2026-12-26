# Architecture

Doggy Door shares one UGA VPN session with a tailnet. Four containers share the network namespace of `vpn`.

| Container | Code | Holds |
| --- | --- | --- |
| `vpn` | `src/watchdog.ts`, `src/web.ts`, `src/captive-portal.ts`, `src/sni-listener.ts` | The tunnel and its session token |
| `signin` | `src/signin.ts` and the other `src/signin-*.ts` files, `src/browser-auth.ts`, `src/anyconnect.ts` | Device keys, push key, limits, recorded steps per Tailscale login |
| `tailscale` | `tailscale/serve.json` | The tailnet identity |
| `browser` | Chromium | The remote desktop and its browser profile |

## Requests

- Port 443 `/` goes to `vpn` on 8080. It serves the page, the service worker and `/api/*`.
- Port 443 `/reauth` goes to `signin` on 8082. The portal answers 404 on that path.
- Port 8443 goes to the remote desktop, except `/reauth`, which Serve answers itself.

## The socket between vpn and signin

`src/signin-protocol.ts` defines every message on `/run/doggy-door/signin.sock`. Both sides check each message.

- `intercept`: a device opened a blocked site.
- `status`: the current attempt and the pause. It can include the MyID and the Duo code.
- `session`: takes the VPN session token once.
- `remote_browser` and `cancel`: change the running attempt.

## Rules that must stay true

1. The process in `vpn` never holds a password, a device cookie or a device key. It does hold the VPN session token.
   It shares a network with `signin` and the browser's DevTools port. Taking over `vpn` therefore exposes the saved password of each device that opens the portal afterwards.
2. No socket reply contains a password, a cookie or a key.
3. Only `signin` mounts `/state`. It runs as user 2100 without capabilities.
4. The socket has mode 0660 and group 2100. `vpn` is in that group, so it needs no `DAC_OVERRIDE`.
5. A saved password needs both halves: the cookie on the device and the key in `signin`.
6. `/reauth` accepts only JSON from the origin of `LOGIN_PAGE_URL`. Automatic steps also need the cookie and a one-time token.
7. An unclear failure counts as an ignored Duo request. Two of them pause automatic sign-in.
8. Logs contain no password, cookie, token, code or key.
9. Recorded steps and device records belong to one Tailscale login, taken from the header that Serve sets. Without a login, nothing is recorded or replayed.
10. The browser automation enters a username or a password only on `https` pages of `SIGN_IN_HOSTS`. The page script checks this in the same step as the fill.
11. Page scripts run synchronously, and no call waits for a promise of the page. A page could otherwise forge the result or never answer. Every browser call has a time limit.
12. Time limits in memory use a clock that does not change with the system time.

The browser profile is still shared. Someone who uses the remote browser can change it and read what other people enter later.

`test/deployment.test.ts` checks rules 1 and 3 in the container files and imports. `test/signin-protocol.test.ts`, `test/signin.test.ts` and `test/browser-auth.test.ts` check the others. `test/browser/flow.ts` runs the whole flow in Chromium.
