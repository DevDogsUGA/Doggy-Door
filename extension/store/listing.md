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

Replace `TEST_PORTAL` with the address of the public test portal. `extension/README.md` explains how to make it.

> A real Doggy Door portal is reachable only inside a private network. TEST_PORTAL is a public page that answers like a portal with a tunnel that is down.
>
> 1. Click the extension's toolbar button. The settings page opens.
> 2. Enter TEST_PORTAL as the portal URL, keep the domain uga.edu, and click "Save and Grant Portal Permission". Allow the request for access to that one site.
> 3. Open https://doggy-door-test.uga.edu/page?a=1. This host does not exist, so the page fails.
> 4. The tab goes to TEST_PORTAL with the failed address in the parameter "next".
>
> No account is needed. The package holds the source files without minification or a build step.
