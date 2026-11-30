# Digital Honor Authenticator

საქართველოს სამეფო სახლი · Royal House of Georgia

If you have a diploma from the Royal House of Georgia, look for the QR code beside the signature and seal. It opens the signed record of the award. You can see who received the honor, which rank or distinction the House conferred and on what date. Anyone with the diploma or its verification link can check it online, free of charge.

## Checking a diploma

1. Point your phone's camera at the QR code and tap the link. If someone has sent you the full verification link, open it in your browser. There is no app to install or account to create.
2. Read the site name in your browser's address bar. Another website can copy the Royal House's name and arms. Trust the result only if the site name is exactly [verify.royalhouseofgeorgia.ge](https://verify.royalhouseofgeorgia.ge/).
3. If the page says **Verified**, compare the recipient's name, the honor, the rank or distinction (listed under **Detail**) and the date with the diploma. All four should match exactly. Under **Authority**, look for the name of the person you would expect to have issued the honor.

Suppose the diploma reads *Knight Commander* and the page reads *Knight*. The signed award is for *Knight*. If the particulars differ, you are unsure about the signer or the code takes you to another website, contact the Office of the Secretary of the Royal House of Georgia through the [Royal House contact form](https://royalhouseofgeorgia.ge/contact/).

## What the result means

The verification page calls the signed record of an award a *credential*.

| Message on the page | What it means for you |
|---|---|
| **Verified** | The signature is genuine and the signer was authorized for this honor on the date shown. If the page also says it could not check whether the House has withdrawn the credential, check again later before relying on it. |
| **Credential Revoked** | The signature is genuine. The House has withdrawn the credential, and the page no longer displays the award details. |
| **Not Verified** | The page could not verify the award and shows no details. The record or signature may be invalid, or the signer may have lacked authority for that honor on the date in the record. A copying error can give the same result. If you followed a copied link, try scanning the diploma itself. |
| **Verification Error** | The page could not finish the check. It may have been unable to load the House's list of signing keys or to read part of the link. Try scanning the code again. |
| **Digital Credential Verification** | This is the welcome page. You will see it if you visit the website directly or open a link that is missing the record or its signature. Scan the diploma or open its full verification link. |

The examples below use a test credential. On an issued diploma, the signer's name appears in place of "Test Authority."

![The verification page showing the green "Verified" result for a sample credential: recipient John Quicy Doe, honor Order of the Eagle of Georgia and the Seamless Tunic of Our Lord Jesus Christ, detail Knight Commander, date 2026-03-15, authority Test Authority](docs/overview/verify-verified.png)

*Figure 1. Verified. Sample credential signed with a test key.*

![The verification page showing the red "Credential Revoked" result: the credential has been revoked by the issuing authority and is no longer valid, with the Office of the Secretary contact line](docs/overview/verify-revoked.png)

*Figure 2. Credential Revoked.*

![The verification page showing the red "Not Verified" result: the credential could not be verified and may be invalid, tampered with, or not issued by the Royal House of Georgia, with the Office of the Secretary contact line](docs/overview/verify-not-verified.png)

*Figure 3. Not Verified.*

## Why the House signs the award details

The Head of the Royal House sometimes signs a paper diploma in advance so that a representative can complete it for presentation abroad. When the honor is issued, he signs the recipient's name, the honor, the rank or distinction and the date electronically in his capacity as Sovereign Grand Master of the Royal Orders. Some honors, such as appointments, may instead be signed by another authority listed in the key registry. The QR code carries those four particulars and the digital signature.

Changing even one letter of the signed name in the code causes the signature check to fail. If someone changes only the name on the paper, the original name will still appear on the verification page.

The Grand Master signs with a YubiKey, a device about the size of a USB stick. It creates a private signing key that stays inside the device. To use it, the Grand Master enters a PIN. Each private key has a matching public key that anyone can use to check a signature. The House publishes these public keys and names their holders in its [key registry](https://verify.royalhouseofgeorgia.ge/keys/registry.json).

When the House replaces a device or signing authority passes to a successor, it keeps the old public key in the registry. A diploma issued years earlier can still be checked against the key authorized for the honor and date it bears.

## Privacy

Anyone with the QR code or its full link can read the recipient's name and the details of the award. The credential contains no home address, contact details or nationality. The signer's name comes from the public key registry.

The verification page uses no cookies or analytics and keeps no record of who checked a diploma or when. The service that hosts the page may keep ordinary access logs. Because the link contains the award details, those details may appear in the host's logs.

The signing computer keeps its own record of the credentials it issues. The public list of withdrawn credentials identifies each one by a digital fingerprint. The fingerprint alone reveals no name or award details. Someone who already knows the exact particulars can check for a match.

## For the issuing office

### Preparing a diploma

The Grand Master uses the **RHG Authenticator** desktop app to sign an award. Before asking for the PIN, the app checks the device against the House's key registry. It can sign only if it can load the registry and confirm that the key is authorized for the honor and date entered.

1. On the **Sign** tab, enter the recipient's name, choose the honor and enter the rank or distinction under **Detail**. Check the **Date** field, which starts with today's date.
2. Insert the YubiKey, select **Sign Credential** and enter the device's PIN. Touch the device if prompted.
3. Save the QR code as an SVG file for the diploma designer or as a high-resolution PNG image. Print it beside the signature and seal, at least 3 cm wide and 3 cm high. You can also copy the verification link.

If all four details match a credential already in this computer's history, the app returns the original code without asking for the PIN or adding a second entry.

For a group of awards, save the spreadsheet as a CSV file and choose **Bulk Sign from File…**. Enter the PIN once for the batch. If you sign several diplomas individually, the app can remember the PIN for a few minutes. A YubiKey can also be set to require a touch for each signature.

### Finding or withdrawing a credential

The **History** tab lists the credentials issued on that computer and lets you search by recipient. To withdraw one, select its entry and choose **Revoke**. The verification page will show **Credential Revoked** once the system maintainer approves the request. The app recognizes duplicate requests, including those still awaiting approval.

**Delete Entry…** removes the entry from the computer's history. A valid QR code will still verify after deletion, and you lose the entry you would need to request withdrawal through the app. Use **Export Issuance Log…** to save a backup of the local record. **Remove Duplicates…** clears duplicate entries from that record.

### Managing the signing keys

The **YubiKey** tab shows whether the inserted device is registered and which honors it may sign. You can check this without entering the PIN. In **Registry**, you can add or edit an entry or import a public key from a device or certificate file. **Submit for Review** sends the proposed changes to the system maintainer for approval. The **Audit** tab shows the public history of registry changes.

Report a lost device promptly so the House can set an end date for its key and register a replacement. A credential dated after the old key's end date will fail verification. If someone also obtained the PIN, a credential bearing an earlier date could still pass. The House can withdraw affected credentials individually.

Registry changes and withdrawal requests require a GitHub login. Sign in once through the browser. The computer keeps the login in the Mac Keychain or Windows Credential Manager.

### Software and equipment

The signing app runs on Macs with Apple silicon and macOS 14 or later, and on 64-bit computers running Windows 10 or 11. It uses a YubiKey 5 series device with firmware version 5.7 or later. The Mac app updates automatically. The Windows app provides a download link for each update and includes a **Help** tab.

## Technical notes and references

The QR code contains everything that was signed. Verification uses the public keys and the list of withdrawn credentials, without consulting a database of recipients. If the website is unavailable, the code can still be checked with standard open-source tools, a copy of the key registry and the current withdrawal list. Both lists are available in the public project repository. The House renews its own domain and operates the service without a blockchain or a verification subscription.

The Mac and Windows apps share code written in Go. The verification page uses TypeScript. Each software release includes a SHA-256 checksum to check the download and a build record that traces it to the published source. The project documentation covers the credential format, signing keys, software and tests. [Project documentation](https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/blob/main/README.md) · [System design](https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/blob/main/ARCHITECTURE.md)

- The Ed25519 signature used for the award record is described in [RFC 8032, *Edwards-Curve Digital Signature Algorithm* (January 2017)](https://www.rfc-editor.org/rfc/rfc8032).
- The YubiKey uses the Personal Identity Verification technology described in [NIST, *FIPS 201-3* (January 2022)](https://doi.org/10.6028/NIST.FIPS.201-3).
- The House's credential format draws on the principles in [W3C, *Verifiable Credentials Data Model v1.1* (March 2022)](https://www.w3.org/TR/2022/REC-vc-data-model-20220303/).
- For the original account of how separate signing and verification keys can be used, see Whitfield Diffie and Martin Hellman, ["New Directions in Cryptography" (1976)](https://doi.org/10.1109/TIT.1976.1055638).
