# Doggy Door companion browser extension

When the VPN tunnel is down, the extension sends a failed page on your VPN domain to your Doggy Door portal. The full address goes along as `?next=<url>`, so the portal can return you there.

## Supported browsers

- Chrome, Edge, Brave and other Chromium desktop browsers
- Firefox 140 or newer on a desktop, and Firefox 142 or newer on Android

Older Firefox versions cannot show the data notice that the store demands.

## Local testing

- **Chrome or Edge:** open `chrome://extensions`, enable Developer mode, click Load unpacked, and select `extension/`.
- **Firefox:** open `about:debugging#/runtime/this-firefox`, click Load Temporary Add-on, and select `extension/manifest.json`.
- Open the extension options page, enter your Doggy Door HTTPS URL and target domain, and click Save.

## Packages

`node scripts/extension-package.ts dist/extension` writes one zip for Chrome and Edge and one for Firefox. Each zip has the manifest with only the keys for its browsers. The same commit gives the same bytes. A new file in `extension/` must be added to `FILES` in the script, or the tests fail.

## Release a new version

1. Raise `version` in `extension/manifest.json` in a pull request and merge it. Each store refuses a version that is not higher than its last one.
2. On GitHub, open Actions, extension-release, and click Run workflow on `main`.
3. The first job tests and builds. Its summary shows the SHA-256 of each zip.
4. Approve the second job. It uploads to each store and writes one line per store in the summary.

| Result | Meaning |
| --- | --- |
| submitted | The store has the version and reviews it. The store emails the result to the account owner. |
| nothing to do | The store already has this version. |
| check by hand | Edge is reviewing a submission and does not say which version. If it is an older one, run the workflow again after the review. |
| skipped | A setting is missing. The line names it. |
| FAILED | The line has the reason. If it says that the submission may have reached the store, look there first. The other stores still run, and the job ends as failed. |

You can start a failed run again. Stores that already have the version answer "nothing to do".

Chrome says that most reviews take a few days and some take a few weeks. Edge says that certification takes up to seven business days. Firefox publishes after its automatic checks and may review later.

## Set up once

The APIs of Chrome and Edge cannot create a listing, and this workflow does not create one on Firefox. So the first version goes to each store by hand. Merge this folder to `main` first, because the privacy policy address points there.

### 1. Prepare

1. Get the packages: run `node scripts/extension-package.ts dist/extension`.
2. Make a public test portal, because the reviewers cannot reach a real one. It is a static HTTPS site that needs its own host name, with two files: any `index.html`, and `api/status` with the content `{"connected":false}`.
3. Keep the portal up until the first review of every store has ended. Later versions are reviewed with the same steps, so it is best to leave it up.
4. When you paste the notes for reviewers into a store form, replace `TEST_PORTAL` there with this address. Do not change the file.

The texts for the forms are in [store/listing.md](store/listing.md), [store/review-answers.md](store/review-answers.md) and [store/privacy.md](store/privacy.md).

### 2. Chrome Web Store

1. Turn on 2-Step Verification for the Google account. Chrome requires it.
2. Register in the [developer dashboard](https://chrome.google.com/webstore/devconsole). There is a one-time registration fee. Google's documentation does not state the amount.
3. On the Account page, enter a publisher name and a contact email. Click the link in the email that Chrome sends. Both are required.
4. Upload the chromium zip and fill in the tabs Store Listing, Privacy and Distribution. Paste the notes for reviewers into the tab Test instructions. Then submit.
5. In the Google Cloud console, create a project, enable the Chrome Web Store API and create a service account. It needs no roles.
6. Create a JSON key for the service account.
7. In the developer dashboard, add the email of the service account in the Account section. A publisher can have only one.
8. Copy the publisher ID from Publisher, Settings, and the item ID from the item's Package tab.

### 3. Microsoft Edge Add-ons

1. Register for the Microsoft Edge program in [Partner Center](https://partner.microsoft.com/dashboard/microsoftedge). There is no fee.
2. Create an extension, upload the same chromium zip, fill in the pages, paste the notes for reviewers into Notes for certification, and publish.
3. Under Microsoft Edge, open Publish API, enable the new experience with API keys, and click Create API credentials. Copy the client ID and the API key. Microsoft says that a key expires after 72 days and that you get emails before. Then create a new key and replace `EDGE_API_KEY` on GitHub.
4. Copy the product ID from the Extension overview page.
5. When the extension is in the store, copy the 32 letters at the end of its store address. The workflow uses them to see which version is published. The address exists only after the certification, so add the Edge values later. Until then the workflow skips Edge.

### 4. Firefox Add-ons

1. Create an account on [addons.mozilla.org](https://addons.mozilla.org/developers/) and turn on two-factor authentication. Mozilla requires it for developers. Uploads with the API credentials do not ask for it.
2. Submit the firefox zip with the choice "On this site". Answer No to the question about source code. The scripts in the zip are the source, and the packager only removes manifest keys for other browsers.
3. Fill in the listing, the privacy policy and the notes for reviewers. Choose a category for Firefox and one for Firefox for Android.
4. The license is BSD 3-Clause, as in the file `LICENSE` of the repository. Mozilla's list of ready-made licenses has only BSD 2-Clause, so enter it as a custom license and paste the text of `LICENSE`. Later versions keep this license.
5. Create the issuer and secret on the [API credentials page](https://addons.mozilla.org/developers/addon/api/key/).

The add-on ID `doggy-door@devdogsuga.org` is permanent. The first account that submits it owns it.

### 5. GitHub environment

1. In the repository settings, create the environment `extension-release`.
2. Add yourself as a required reviewer. Leave "Prevent self-review" off if you release alone.
3. Under deployment branches, choose selected branches and add only `main`. Without this rule, a changed copy of the workflow on another branch could ask for the credentials.
4. Add the environment secrets and variables:

| Secret | Value |
| --- | --- |
| `CHROME_SERVICE_ACCOUNT_EMAIL` | `client_email` from the JSON key |
| `CHROME_PRIVATE_KEY` | `private_key` from the JSON key, with or without real line breaks |
| `EDGE_CLIENT_ID` | client ID from Publish API |
| `EDGE_API_KEY` | API key from Publish API |
| `AMO_JWT_ISSUER` | JWT issuer, for example `user:123:456` |
| `AMO_JWT_SECRET` | JWT secret |

| Variable | Value |
| --- | --- |
| `CHROME_PUBLISHER_ID` | publisher ID |
| `CHROME_EXTENSION_ID` | item ID, 32 letters |
| `EDGE_PRODUCT_ID` | product ID, a GUID |
| `EDGE_EXTENSION_ID` | 32 letters from the store address |

Do not save the whole JSON key as one secret, because GitHub may then fail to hide its parts in logs. Delete the downloaded key file afterwards.

You can set up one store at a time. The workflow skips a store until all its values are set.
