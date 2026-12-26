# Store listing

Use the same texts in all three stores. The name and the short description come from `extension/manifest.json`.

## Name

Doggy Door Captive Redirect

## Description

When your Doggy Door VPN tunnel is down, pages on your campus domain fail to load. This extension notices the failed page and opens your Doggy Door sign-in portal in the same tab. After you sign in, the portal returns you to the page you wanted.

You need a Doggy Door gateway that you or your group runs. The extension does nothing until you enter the address of its portal.

How it works:

- You enter the portal address and one domain, for example uga.edu.
- When a page on that domain or a subdomain fails to load, the extension asks your portal if the tunnel is down.
- If the tunnel is down, the tab goes to the portal. The full address of the failed page goes with it.

The extension sends page addresses only to the portal that you enter. It does not read page content, passwords or cookies. It has no ads and no analytics.

Source code: https://github.com/DevDogsUGA/Doggy-Door

## Images

| Store | File |
| --- | --- |
| Chrome, Edge and Firefox screenshot, 1280 by 800 | `screenshot-options.png` |
| Edge logo, 300 by 300 | `logo-300.png` |
| Chrome and Firefox icon, 128 by 128 | `../icons/icon-128.png` |

## Notes for reviewers

Paste this text into each store form and replace `TEST_PORTAL` there with the address of the public test portal. Do not change this file. `extension/README.md` explains how to make the portal.

> Real Doggy Door portals are in private networks. This public page answers like one with its tunnel down: TEST_PORTAL
> 1. Click the toolbar button.
> 2. Enter that address as the portal URL, keep uga.edu, save, and allow access.
> 3. Open https://doggy-door-test.uga.edu/page?a=1. It fails, because the host does not exist.
> 4. The tab goes to the portal with the failed address in "next".
> No account is needed. The scripts are the unminified source.
