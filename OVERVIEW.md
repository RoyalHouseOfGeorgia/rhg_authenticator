# Digital Honor Authenticator

საქართველოს სამეფო სახლი · Royal House of Georgia

This document explains how the Royal House of Georgia issues digitally signed honors, and how anyone can check that a diploma is genuine. It is written for recipients, institutions and members of the Royal House, and needs no technical background. Technical documentation is listed in [Further technical detail](#11-further-technical-detail).

## 1. What is this system?

The Royal House of Georgia confers honors on individuals: admission to its orders, titles and other distinctions. Each honor is recorded on a paper diploma, signed and sealed by the Head of the Royal House.

This system adds a digital signature to the diploma, in the form of a QR code. Anyone can scan the code with a phone to check that the honor was issued by the Royal House and that its details have not been changed.

The signature is made by the Grand Master: the Head of the Royal House, acting as Sovereign Grand Master of the Royal Orders. The Grand Master uses a small hardware device called a YubiKey, which stays in the Grand Master's possession. A credential can only be issued with a YubiKey whose key is listed in the Royal House key registry (§6).

A traditional seal can be copied with the right tools. The digital signature cannot: without the key held in the YubiKey, producing a valid signature is computationally infeasible, even with very powerful computers.

## 2. The problem it solves

The Royal House works in several countries. The Head of the Royal House may sign diplomas in advance, to be completed and presented later by a representative abroad.

A pre-signed diploma could be filled in with any name and any honor, and a genuine diploma could be altered after signing. Until now, a recipient or an institution had no reliable way to tell.

With this system, each honor is signed digitally at the moment it is issued. The signature fixes the recipient's name, the honor, the specific distinction and the date. Any later change to these details breaks the signature, and anyone can compare the signed details with what is printed on the diploma.

## 3. How it works

1. Issue. The Grand Master enters four details in the signing app: the recipient's name, the honor (chosen from the list of recognized honors), the specific distinction or rank (labelled Detail), and the date. The app signs them with the YubiKey, which asks for its PIN. The signed details are called the credential. The app then produces a QR code, either as a vector file (SVG) for the diploma designer or as a high-resolution image (PNG).
2. Print. The QR code is printed on the diploma next to the traditional seal and signature, at least 3 × 3 cm. The QR code contains the whole credential and its signature. No database of issued honors is needed to check it, only the public key registry (§6).
3. Verify. Anyone scans the QR code with a phone camera. The code holds a web link that contains the credential. The link opens a page that says whether the credential is authentic and shows the details that were signed. Those details must match the diploma.

Verification needs no app, no account and no fee, only an internet connection.

## 4. Verifying a diploma

Scanning the QR code opens the Royal House's verification page at https://verify.royalhouseofgeorgia.ge. The page checks the credential and shows one of five results.

Trust a result only if the browser's address bar shows exactly `verify.royalhouseofgeorgia.ge`. A forged QR code can point to a lookalike website that imitates this page. If the address is anything else, ignore the result and contact the Office of the Secretary (see below).

| Result | What it means |
|---|---|
| Verified | The credential is genuine. The page shows the signed details: Recipient, Honor, Detail, Date, and the Authority whose key signed it. Check that they match the diploma exactly, and that the Authority is the one you would expect for that honor. If anything differs, the diploma is not what the Royal House issued. If the page could not check the list of revoked credentials at that moment, it says so. In that case the credential may have been withdrawn, so check again later before relying on it. |
| Credential Revoked | The credential has a genuine signature, but the Royal House has since withdrawn it. No credential details are shown. |
| Not Verified | The credential failed the check. Its details or signature were altered or made up, it was not issued by the Royal House, its key was not allowed to sign it on that date or for that honor, or the link was cut short or changed in copying. No credential details are shown. |
| Verification Error | The check could not be completed. Either the page could not load the list of Royal House keys (for example, because of a temporary network problem), or the link contains characters that cannot be read. |
| Digital Credential Verification | The page was opened without a credential (for example, by typing the address into a browser), or with a link that is missing the credential or its signature. The page explains what it is for and links to the Royal House website. |

The Not Verified, Credential Revoked and Verification Error results also give a contact for questions: the Office of the Secretary of the Royal House of Georgia, at secretary@royalhouseofgeorgia.ge.

The public list of revoked credentials holds only a fingerprint of each credential. No name or other detail can be read from it. Someone who already knows a credential's exact details can, however, check whether it is on the list.

The screenshots below show a sample credential signed with a test key. A real credential shows the name of the issuing authority instead of "Test Authority".

![The verification page showing the green "Verified" result for a sample credential: recipient John Quicy Doe, honor Order of the Eagle of Georgia and the Seamless Tunic of Our Lord Jesus Christ, detail Knight Commander, date 2026-03-15, authority Test Authority](docs/overview/verify-verified.png)

*Figure 1. Verified. Sample credential signed with a test key.*

![The verification page showing the red "Credential Revoked" result: the credential has been revoked by the issuing authority and is no longer valid, with the Office of the Secretary contact line](docs/overview/verify-revoked.png)

*Figure 2. Credential Revoked.*

![The verification page showing the red "Not Verified" result: the credential could not be verified and may be invalid, tampered with, or not issued by the Royal House of Georgia, with the Office of the Secretary contact line](docs/overview/verify-not-verified.png)

*Figure 3. Not Verified.*

## 5. The YubiKey

The YubiKey is a small hardware device, about the size of a USB drive, that holds the Grand Master's private signing key. The system uses a YubiKey 5 series device with firmware 5.7 or later.

The private key is created inside the device and never leaves it. No software can copy, export or read it.

Signing needs the device's PIN. Someone who has the device but not the PIN cannot sign, and neither can someone who knows the PIN but does not have the device. The signing app can remember the PIN for a few minutes, so that several diplomas can be signed in one sitting, and signing a batch from a file asks for it once. A YubiKey can also be set up to need a physical touch for every signature.

In practice, no one can issue a credential in the name of the Royal House without a registered YubiKey in hand and its PIN.

## 6. The key registry

Each private key in a YubiKey has a matching public key. The public keys are published in the Royal House key registry:

https://verify.royalhouseofgeorgia.ge/keys/registry.json

A public key can only check signatures. It cannot be used to sign anything, and the private key cannot be worked out from it. This is how public-key cryptography works: a private key signs, and the matching public key verifies.

Because the public keys are published, anyone can confirm that a signature is genuine without contacting the Royal House. A government ministry, a university admissions office or a private individual can check a diploma without asking anyone's permission.

Each registry entry also names its authority, the person whose key it is. The verification page shows that name under Authority. It comes from the registry, not from the credential.

The registry is permanent. Entries are never deleted, so credentials signed today can still be verified in twenty years. When a YubiKey is replaced, its key is given an end date and the new key is added. Credentials dated up to the end date keep verifying, and anything dated later fails.

A key can also be limited to certain honors, for example to appointments only. The verification page rejects a credential for an honor its key was not allowed to sign.

When signing authority passes to a successor, the successor's key is added and all previous keys stay in the registry.

## 7. Issuing an honor

Credentials are issued with RHG Authenticator, a desktop app installed on the signing computer. There is a Mac version (macOS 14 or later, on a Mac with Apple silicon) and a Windows version (Windows 10 or 11, 64-bit). The Mac version updates itself. The Windows version shows a link to download each new version.

When the app starts, it downloads the key registry. If it cannot, it refuses to sign, so that it never produces a credential that would fail verification. Before asking for the PIN, it also checks that the inserted YubiKey's key is in the registry, is valid on the credential's date, and is allowed to sign that honor.

To sign a credential:

1. Fill in Recipient, Honor, Detail and Date (today by default).
2. Insert the YubiKey and click **Sign Credential**.
3. Enter the YubiKey's PIN, and touch the YubiKey if it was set up to need that.
4. The QR code appears. Save it as an SVG for the diploma designer or as a high-resolution PNG, or copy its verification link.

If this computer's record of issued credentials already holds the same credential (identical recipient, honor, detail and date), the app shows the original QR code again. It does not ask for the PIN and does not add a new record.

The app has five tabs. The Windows version adds a sixth, Help.

| Tab | What it does |
|---|---|
| Sign | The credential form above. **Bulk Sign from File…** signs many credentials from a spreadsheet (CSV) with one PIN entry. |
| History | Every credential issued on this computer, searchable by recipient. **Revoke** withdraws a credential by proposing it for the public list of revoked credentials, and the system's maintainer approves the change. If the credential is already revoked, or its revocation is already waiting for approval, no second request is made. **Delete Entry…**, **Export Issuance Log…** and **Remove Duplicates…** manage the record itself. |
| Registry | Shows the key registry. A new key can be imported from a YubiKey or from a certificate file, and entries can be added or edited. **Submit for Review** sends the changes to the system's maintainer, and they take effect only once approved. |
| Audit | The change history of the registry, so that every change can be checked. |
| YubiKey | Checks the inserted YubiKey without a PIN: whether its key is in the registry, and which honors it may sign. |

Deleting an entry removes it from this computer only. The credential's QR code keeps verifying, but the credential can no longer be revoked from the app.

Revoking a credential and submitting registry changes need a login to GitHub, the service where the registry and the list of revoked credentials are maintained. The login is done once through the browser and is kept in the computer's password store (the Mac Keychain or the Windows Credential Manager).

## 8. What cannot be faked

The table lists the threats the system was designed against, and how each is handled.

| Concern | How it is handled |
|---|---|
| Someone issues a diploma without the knowledge of the Head of the Royal House | Every credential needs a YubiKey whose key is in the public registry, and its PIN. Each key is listed with the name of its authority and can be limited to certain honors. |
| A genuine diploma is altered after signing | The signature covers every detail of the credential: recipient name, honor, specific distinction and date. Changing a single character of the credential breaks the signature, and verification fails. If only the printed diploma is changed, it no longer matches the details on the verification page. |
| Someone creates a fake QR code | The QR code carries a digital signature. Without the private key, no valid signature can be made for invented details. This protection holds only when the result is shown at verify.royalhouseofgeorgia.ge, because a forged QR code can point to a lookalike website (§4). |
| A key is used outside its validity | A credential verifies only if it is dated on or before its key's end date, and only for honors the key is allowed to sign. The verification page enforces this. The app checks the same rules before signing, so that it does not waste a signature. |
| The verification website goes offline | The QR code's link contains the whole credential and its signature. Technical users can check it with standard open-source tools against the key registry and the list of revoked credentials. Copies of both are kept in the public repository (§11). |
| The Grand Master loses the YubiKey | The lost key is given an end date in the registry, a new YubiKey is set up, and its key is added. Credentials dated after the end date fail verification. Credentials dated before it still verify. That includes the genuine ones, and also any that someone holding the lost key and its PIN signs with an earlier date. Such credentials look identical to genuine ones, and any that come to light can be revoked one by one. This is why the PIN must be kept secret and a lost key reported at once. |
| Someone tries to add their own key to the registry | Registry changes are proposed through the app and take effect only after the system's maintainer approves them. Every change is public in the registry's change history (the Audit tab). |
| Signing authority passes to a successor | The successor's key is added to the registry. All previous keys are kept. |
| A credential must be withdrawn after issuance | The Grand Master uses **Revoke** in the History tab. Once the revocation is approved, the verification page shows Credential Revoked. Only a fingerprint of the credential is published, and no personal details can be read from it (see §4). |

## 9. What this system does not require

Some technologies that might seem relevant were considered and left out, to keep the system simple and long-lived.

- No blockchain. The digital signature is enough to prove authenticity. A blockchain would add cost, complexity and an ongoing dependency, with no gain in security.
- No third-party verification service. There is no vendor that could shut down, change its prices or end support.
- No app for verifiers. A phone camera is enough.
- No account or registration. Anyone can verify any diploma at any time.
- No ongoing fees, apart from keeping the Royal House's domain.

## 10. Privacy and data

A credential contains only what is entered when it is issued: the recipient's name, the honor, the specific distinction and the date. This is the same information that appears on the diploma. The signing authority is not stored in the credential. The verification page looks it up in the public key registry.

No contact details, address, nationality or other personal data is collected.

The verification page uses no cookies, collects no analytics and keeps no record of who verified a diploma or when. The services that host the page may keep ordinary access logs, as any website host does. Because the credential is part of the link, those logs can include its details.

The signing computer keeps a record of every credential it has issued, including each recipient's details, so that credentials can be found and revoked later. The record stays on that computer, and it can be exported to a file for safekeeping.

## 11. Further technical detail

The technical documentation is in the public repository at https://github.com/RoyalHouseOfGeorgia/rhg_authenticator. It covers the credential format, the cryptographic design and security model, the key registry format, and the developer guides.

The system consists of the signing apps for Mac and Windows, built on a shared core written in Go, the verification page and its TypeScript library, and a few maintenance tools. The repository's [README](https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/blob/main/README.md) lists the documentation and the current number of automated tests, and [ARCHITECTURE.md](https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/blob/main/ARCHITECTURE.md) describes the system design and security model. Every release is published with SHA-256 checksums and build provenance attestations, so anyone can confirm that a download was built from the published source code.

## 12. References

- Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, Internet Engineering Task Force (IETF), January 2017. [rfc-editor.org/rfc/rfc8032](https://www.rfc-editor.org/rfc/rfc8032)\
  Defines Ed25519, the signature scheme used to sign and verify every credential. Ed25519 was chosen for its security, its short signatures, and because it is hard to implement incorrectly.
- Personal Identity Verification (PIV). FIPS 201-3, National Institute of Standards and Technology (NIST), January 2022. [doi.org/10.6028/NIST.FIPS.201-3](https://doi.org/10.6028/NIST.FIPS.201-3)\
  Sets out how cryptographic keys are stored and used on hardware security devices. The YubiKey 5 series (firmware 5.7 or later) implements it. The Grand Master's private key is created on the device, cannot be exported, and can only be used with the PIN (and a touch, if the key is set up to need one).
- Verifiable Credentials Data Model. W3C Recommendation, World Wide Web Consortium, March 2022. [w3.org/TR/vc-data-model](https://www.w3.org/TR/vc-data-model/)\
  An international standard for digital credentials that can be checked cryptographically. The credential format used here follows its principles, adapted to the needs of the Royal House.
- Diffie, W. and Hellman, M. "New Directions in Cryptography." IEEE Transactions on Information Theory, Vol. 22, No. 6, November 1976. [doi.org/10.1109/TIT.1976.1055638](https://doi.org/10.1109/TIT.1976.1055638)\
  The founding paper of public-key cryptography. It showed that the key used to verify a signature need not be kept secret, which is why the verification keys can be published.
