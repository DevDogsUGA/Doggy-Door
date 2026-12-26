# Privacy policy for the Doggy Door browser extension

Last changed: December 25, 2026

This policy covers the extension "Doggy Door Captive Redirect" for Microsoft Edge, Google Chrome and Firefox. DevDogsUGA publishes it.

## What the extension sends

The extension contacts only the Doggy Door portal whose address you enter in its settings. The person or group that runs that portal controls it. DevDogsUGA receives nothing, unless DevDogsUGA runs your portal.

- **A status check.** When a page on your chosen domain fails to load, and when you save the settings, the extension asks the portal if the VPN tunnel is connected. This request holds no page address and no cookies. As with any request, the portal sees your network address.
- **The address of the failed page.** If the portal answers that the tunnel is down, the extension opens the portal in the same tab. It adds the full address of the failed page, with its path and query, so that the portal can return you there. The portal address must use HTTPS, so this data is encrypted on the way.

## What the extension reads and does not send

The browser tells the extension about each page that fails to load. The extension compares the host name with your chosen domain and ignores pages on other domains. It does not save page addresses. It does not read page content, passwords, form data or cookies.

## What the extension saves

It saves the portal address, the domain and the on or off switch in the browser's synced storage. If you use browser sync, the company behind your browser copies these settings to your other devices under its own privacy policy.

## How the data is used

The page address is used only to return you to the page after you sign in. It is not sold, not used for advertising or credit decisions, and not given to anyone else by the extension. The use of information follows the Chrome Web Store User Data Policy, including the Limited Use requirements.

The portal can keep the address for a time, for example in a log. Ask the person who runs your portal what it keeps.

## Your control

- Clear "Enable automatic redirect when disconnected" and save to stop all requests while you browse.
- Withdraw the access to the portal on the browser's extension page.
- Remove the extension.

## Questions

Open an issue at https://github.com/DevDogsUGA/Doggy-Door/issues. Do not put private data in an issue, because everyone can read it.
