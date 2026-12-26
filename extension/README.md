# Doggy Door companion browser extension

Redirects failed HTTPS navigations on your configured VPN domain directly to your Doggy Door portal with the full `?next=<url>` path preserved when the tunnel is disconnected.

## Supported browsers

- Chrome, Edge, Brave, and other Chromium desktop browsers
- Firefox desktop and Firefox for Android

## Distribution

Publish this folder as a zip archive to the Chrome Web Store, Edge Add-ons, and Firefox Add-ons under `DevDogsUGA` so users get one-click installation and automatic updates without developer-mode warnings.

## Local testing

- **Chrome or Edge:** open `chrome://extensions`, enable Developer mode, click Load unpacked, and select `extension/`.
- **Firefox:** open `about:debugging#/runtime/this-firefox`, click Load Temporary Add-on, and select `extension/manifest.json`.
- Open the extension options page, enter your Doggy Door HTTPS URL and target domain, and click Save.
