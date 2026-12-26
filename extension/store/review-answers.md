# Answers for the store privacy forms

Chrome and Edge ask for these texts on their Privacy page. Firefox reads the data declaration from the manifest and needs only the privacy policy.

## Single purpose

Open the user's own Doggy Door sign-in portal when a page on one chosen domain fails to load because the VPN tunnel is down.

## Permission justifications

**`webNavigation`.** The extension must know that a page failed to load, and its address. It uses only the event `onErrorOccurred` and acts only on the main page of a tab whose host is in the domain that the user entered.

**`storage`.** It saves three settings: the portal address, the domain and the on or off switch.

**Optional host permission `https://*/*`.** Each group runs its portal at its own address, so the address is not known in advance. The extension has no host access after installation. When the user saves the settings, it asks for access to that one portal and nothing else. It needs this access to read `/api/status` on the portal, which says if the tunnel is down.

**Remote code.** None. All scripts are in the package. The answer from `/api/status` is read as JSON data.

## Data use

Declare web browsing activity. Chrome and Edge may call it web history. The extension sends the full address of a failed page to the portal that the user entered. Leave the other data types empty.

You can confirm all three certifications, because they match the code:

- The data is not sold to third parties.
- The data is not used or transferred for a purpose unrelated to the single purpose.
- The data is not used or transferred to decide on credit or lending.

Firefox shows the same declaration at installation. It is `browsingActivity` under `data_collection_permissions` in `extension/manifest.json`.

## Privacy policy address

https://github.com/DevDogsUGA/Doggy-Door/blob/main/extension/store/privacy.md

The address works after this file is on `main`.
