# Changelog

All notable changes to the RHG Authenticator are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and release tags are `vMAJOR.MINOR.PATCH` (`v1.5.0`). Older releases used
two-part tags (`v1.0`, `v1.1`, …) with a patch component only for fix-only
releases (`v1.3.1`); CI and the app's update check now accept only three-part
tags.

## [Unreleased]

### Changed
- **Overview.** The non-technical overview is now [OVERVIEW.md](OVERVIEW.md),
  updated for the native apps. The March 2026 PDF it replaces is removed (it
  remains in the repository's history).

## [v2.0.0] — 2026-11-10

Requires macOS 14 or later (Apple silicon) or Windows 10/11 (x64).

### Added
- **Delete Entry…** on the History tab removes the selected record from the
  issuance log. For a credential that is still valid, the question warns that
  its QR code keeps verifying and that it can no longer be revoked from the
  app, and offers **Revoke Instead**. A backup of the log is saved first.
- **Keyboard shortcuts.** Windows: F5 refreshes the History, Registry or Audit
  tab, Ctrl+F (on the History tab) jumps to its search, Del deletes the
  selected History record. Mac: ⌘1–⌘5 switch tabs, ⌘R refreshes, ⌘F finds in
  History, Delete deletes the selected History record, ⌘C copies the selected
  Registry row.
- **One Windows app at a time.** Opening the app again brings the running
  window (or its open dialog) to the front, restoring it if minimized.
- **Export Error Log…** works while the app is still starting (Windows: on the
  Help tab).
- **`rhg_qr.py --log` writes QR codes from the issuance log.** It lists the
  log's credentials (optionally only those matching a search term) and writes a
  QR code for each one you pick, named by date, recipient and payload hash.

### Changed
- **Native apps.** The app is rebuilt as a native Mac app (SwiftUI) and a
  native Windows app (WPF, a single `.exe`), both running the same signing core
  as before. Signing, the issuance log, the registry and revocation work as in
  v1.5.
- **New layout.** On Windows, the tabs sit in one Office-style row with a
  **Help** tab, and each tab has a row of command buttons; on a Mac, the tabs
  are in the toolbar and the commands are also in the menu bar. Sign and
  History show two panes side by side (History shows the selected record's
  details on the right). The Registry is a native table.
- **One login button.** History and Registry share a **Login to GitHub** (Mac:
  **Log In to GitHub…**) / **Offline — Reconnect** button, replacing **Connect
  to GitHub**. On a Mac it becomes a menu with **Log Out…** when logged in.
- **Signing is refused when the credential would not verify.** If the key
  registry couldn't be downloaded at startup, nothing new is signed (restart
  the app to retry; an already-issued credential is still shown). Before the
  PIN prompt, the app refuses a YubiKey whose key isn't in the registry, isn't
  valid on the credential date, or may not sign the chosen honor. A wrong or
  blocked PIN no longer offers **Report Issue**.
- **YubiKey check.** Offline, **Check YubiKey** says the registry is
  unavailable instead of reporting the key as not found; it also shows the
  key's restrictions.
- **Audit tab.** A commit opens on GitHub only from **Open on GitHub**, a
  double-click or Enter/Return — selecting a row no longer opens it.
- **Safer confirmations.** Destructive questions default to **Cancel** on
  Windows; on a Mac they have no default button (Return does nothing, Escape
  cancels).
- **Bulk Sign summary** lists the rows that failed, with their line numbers.
- **Mac updates.** v1.5.x installed in Applications updates itself to this
  version; releases are signed with the same certificate as before.
- **New app icon** with the new arms.
- Dependency updates via Dependabot (`golang.org/x/sys` 0.50.0; .NET SDK
  10.0.403; CodeQL action 4.39.3, release action 3.0.4, setup-dotnet 6.1.0; dev
  tooling: vitest 5.1.0, happy-dom 21.0.4, xunit.v3 4.0.2).

### Removed
- **The Fyne app** and about 30 dependencies that came with it.

### Fixed
- **Log backups never overwrite each other.** Remove Duplicates (and the new
  Delete Entry) always save a new `issuances.json.bak-<UTC timestamp>` file,
  adding `-2`, `-3`, … if one with that name already exists.
- **`rhg_qr.py` refuses a truncated or edited URL** instead of printing a QR
  code that won't verify: a URL now gets the same checks as `--payload` and
  `--signature`. An output path it can't write gives a one-line error, not a
  traceback.

### Security
- **Windows loads `Winscard.dll` only from System32**, so a planted DLL beside
  the app (e.g. in Downloads) can't be loaded in its place.
- Built with Go 1.27.3 for the `crypto/x509` fix GO-2026-6809.

## [v1.5.2] — 2026-10-16

### Changed
- **Version in the status bar.** The bar at the bottom of the window now shows
  the app version (e.g. "Version 1.5.2") instead of the registry's last-update
  date, online and offline. The Audit tab still lists registry changes with
  dates.
- **Save dialogs reopen the last folder.** Save SVG, Save PNG, Export Issuance
  Log, Export Error Log and Export Results CSV — and the Bulk Sign file picker —
  now open in the folder you last used in a file dialog, and on the Desktop the
  first time (or if that folder is gone).
- Dependency updates via Dependabot (Fyne 2.8.2, golang.org/x/sys 0.49,
  golang.org/x/text 0.43; dev tooling: vitest 5.0.4, happy-dom 21).

## [v1.5.1] — 2026-10-13

### Added
- **Weekly vulnerability scan.** `govulncheck` now also runs every Monday on
  the macOS and Windows runners, so a newly published Go or module advisory is
  caught between releases instead of when the next release is built.

### Fixed
- **Save dialogs open on the Desktop on Windows when OneDrive backs up the
  Desktop.** The save dialogs for QR codes, Export Issuance Log and Export
  Error Log now open on the OneDrive Desktop.

## [v1.5.0] — 2026-10-12

### Added
- **Automatic updates on Mac.** When the app is in your Applications folder, it
  downloads new versions in the background and checks that each one was built
  and signed by this project's release workflow. A banner says "Version … is
  ready to install." — click **Restart now**, or the update installs the next
  time you close the app. After updating, the app shows
  "Updated to version …" with a **What's new** link. If the app isn't in
  Applications, or an update can't be installed, the banner offers a
  **Download** link as before. Because releases are now signed with the same
  certificate every time, macOS should no longer ask again for Desktop access
  after an update. This is the last version that has to be installed by hand.
- **Restrictions column.** The Registry tab shows each key's `allowed_honors`
  restriction, "(none)" when the key is unrestricted, or "(invalid)" when the
  verification page would reject the value.
- **Error log in every build.** The app keeps an error log in release builds
  too, not just in debug builds. Entries older than 30 days are removed at
  startup.
- **Export Error Log.** **Help → Export Error Log…** saves the log through a
  save dialog that opens on the Desktop, so it can be emailed. The Revocation Failed, Remove Duplicates
  Failed and Submission Failed dialogs have the same button.
- **No duplicate issuances.** Signing a credential that is already in the
  issuance log no longer asks for the PIN or adds a second log entry. The app
  says "Credential previously generated, no new record created." and shows the
  same QR code as when the credential was first issued. If the issuance log
  can't be read, signing is blocked with an explanation until it is readable,
  since duplicates can't be ruled out.
- **No duplicate revocations.** Revoke no longer opens a pull request when the
  credential is already on the revocation list ("Already Revoked") or when a
  revocation pull request for it is already open from either operator
  ("Revocation Pending").
- **Remove Duplicates.** The History tab's **Remove Duplicates…** button removes duplicate
  entries from the issuance log, keeping the earliest valid entry for each credential.
  A backup of the log is saved next to it first.

### Changed
- **Sharp app icon.** The Mac app icon is built from a 1024-pixel image of the
  arms (it was a blurry 120-pixel upscale), and the Windows `.exe` now shows the
  arms in Explorer and the taskbar instead of a generic icon. The in-app window
  icon uses the same image.
- **No more personal forks.** Revocation and registry pull requests are opened
  from a branch in the main repository. Operators need Write (collaborator)
  access; without it the app says to ask the maintainer. Previously the app
  used a personal fork that could silently fall behind and was never updated.
  Old forks are no longer used and can be deleted — merge or close any
  revocation PRs still open from them first (the app doesn't see those).
- **Keys count as active whatever their start date.** The YubiKey tab and the
  status bar's active-key count now ignore a key's `from` date, as the
  verification page always has: a key is active until its `to` date.
- **Report Issue sends less.** The issue contains the message shown, the
  signing step and the hardware error category, but no longer the raw error
  text (which could include local file paths and card-reader names). Input
  problems (too long, invalid) no longer offer Report Issue.
- **Releases publish only the build artifacts.** The release job downloads only
  the `rhg-authenticator-*` artifacts, so no other job's uploads can end up as
  release assets.
- **Blank `allowed_honors` means unrestricted.** `null`, `[]` or a list of only
  blank titles no longer rejects the whole registry on the verification page;
  blank titles are skipped.
- **Reconnect after starting offline.** If GitHub couldn't be reached at
  startup, the Registry tab's button reads **Offline — Reconnect** and retries
  when clicked. Previously it only offered to log out. Submit for Review does
  the same while offline. The History tab's button now reads
  **Connect to GitHub**.
- **A key's `from` date may be later than its `to` date.** `from` is
  informational, so the verification page, the app and the Registry form no
  longer reject such an entry — for example when revoking a key that was
  registered with a future start date. Previously one such entry made the
  verification page reject the whole registry ("Unable to verify" for every
  credential). App v1.4 and earlier still reject it, so don't add one until
  every operator runs this version.
- **QR script matches the app.** `scripts/rhg_qr.py` uses error-correction level
  Q (it used H, giving denser codes) and refuses URLs over 625 characters.
- **Release versions are always vX.Y.Z** (e.g. `v1.5.0`). The build refuses
  any other tag before building, and the app's update notice ignores
  releases on any other tag.
- **Build provenance check documented.** The README gives the
  `gh attestation verify` command pinned to the release workflow and tag —
  stronger than the checksums file, which sits on the same release page.

### Fixed
- **Update notice can't be spoofed by a collaborator.** Only releases on a
  maintainer-only `vX.Y.Z` tag, published by the release workflow
  (github-actions[bot]), can show "Version … available". Before, a
  collaborator's account could publish a release on a tag like `9.9` that the
  app would have offered as an update.
- **Background errors no longer close the app.** An unexpected error in any
  background task is written to the error log and shown as "an internal error
  occurred — please restart", instead of the app quitting with nothing logged.
- **Too-long credentials are refused before signing.** A credential whose
  verification URL wouldn't fit a printable QR code used to be signed and
  logged, then fail at the QR step — and every retry failed the same way. It is
  now refused before the PIN prompt with how much to shorten ("Too long to fit
  in a QR code by about N letters (about M in Georgian script)"). Recipient and
  detail together fit roughly 220–290 Latin or 75–95 Georgian letters. Bulk Sign
  marks such rows invalid. Other invalid input now says what is wrong instead
  of "Signing failed".
- **Revoking a credential no longer un-revokes an earlier one.** Each
  revocation pull request is now built from the current list on GitHub, not
  from the copy loaded when the History tab opened. Before, a second revocation
  in the same session could drop the first one when merged.
- **Registry edits can't silently undo another change.** When you're logged
  in, Fetch from Server reads the registry from GitHub directly (no site
  delay). Submit for Review refuses if the registry on GitHub changed since you
  fetched it (for example a just-merged expiry date), and asks you to Fetch
  from Server and re-apply your edits.
- **Names pasted with a hidden character now verify.** A stray U+FEFF
  (zero-width no-break space, common when pasting from Word or Excel) at the
  start or end of a field is removed before signing. Previously the credential
  was signed but always failed verification.
- **Report Issue no longer freezes the window.** Filing the report runs in
  the background (up to 30 seconds); the button reads "Reporting…" meanwhile
  and "Issue Reported" afterwards, so the same issue isn't filed twice.
- **Report Issue only opens GitHub links.** A link returned by the GitHub API is
  opened only if it is an `https://github.com` URL.
- **Maintainer tooling.** `go.mod` now requires Go 1.27.2 or newer, and CI
  reads its Go version from `go.mod`. The revocation hash script strips terminal
  control characters from what it prints.
- **Revocation errors are explained.** A failed revocation now shows why (for
  example a rate limit or a permission problem) instead of "failed to submit
  revocation". An expired GitHub session asks you to log in again.
- **Readable buttons.** Ordinary buttons showed dark grey text on dark blue
  (about 1.7:1 contrast). They now use a light background with dark text; primary
  actions stay blue with white text.
- **Issue reports no longer include the log.** Report Issue (signing-failure)
  reports don't attach it, because they are posted to the public
  tracker without a preview. Use **Help → Export Error Log…** to send it.

### Security
- **Go 1.27.2 and golang.org/x/net 0.60.0.** Picks up the Go standard-library
  fixes for HTTP/2 and HTTP/1 handling in `net/http`, MIME header parsing in
  `net/textproto` and `crypto/tls` (GO-2026-6603, -6605, -6607, -6608, -6610,
  -6611, -6613, -6617), which `govulncheck` reported as reachable from the
  app's GitHub requests.
- **Test tooling.** `source-map-js` (a test-runner dependency, not shipped)
  updated to 1.2.2 for GHSA-68fv-2mgg-jv7q.

## [v1.4] — 2026-09-30

### Added
- **Honor-restricted keys.** A registry key can carry `allowed_honors`, a list
  of honor titles it may sign. The verification page rejects a credential
  signed by that key whose honor is not in the list. Keys without the field
  are unrestricted.

### Changed
- **Backdated honors verify.** A key's `from` date no longer limits
  verification — only its `to` date does.
- **New registry fields no longer break the app.** The app ignores registry
  fields it doesn't recognise and keeps them when the Registry tab saves.
  Earlier versions show the registry as offline once a new field appears
  (signing still works) — update to this version.
- The verification site is served uncached, and registry changes are now
  checked by CI.

### Fixed
- **QR codes save to the Desktop again.** Save SVG / Save PNG now open on the
  Desktop, like Export Issuance Log. On a Mac, the first save asks for access to
  the Desktop folder — click **Allow**. If a save fails, the error points to
  System Settings → Privacy & Security → Files and Folders, where the app needs
  Desktop access (the Mac app is a new app to macOS since v1.3.1).

### Registry
- New key for H.H. Tavadi Kimon Andreou, PhD (Chief Administrator and Vice
  Chancellor), restricted to Appointment.

## [v1.3.1] — 2026-09-29

### Changed
- **Mac download is now a double-clickable app.** Releases ship
  `rhg-authenticator-darwin-arm64.zip` containing **RHG Authenticator.app**
  (with name, icon and version) instead of a bare command-line binary, which
  is no longer published. Apple Silicon only. The app is not signed with an
  Apple Developer ID, so the first launch of each downloaded version needs
  **Open Anyway** in System Settings → Privacy & Security — see
  [Download & install](README.md#download--install).

### Fixed
- **Update notifications never appeared.** The update check only understood
  three-part versions (`v1.2.3`), but releases are tagged `v1.2`, `v1.3`, so
  it silently reported "no update" for every release. It now accepts `v1.3`
  and `v1.3.1`. Copies of v1.3 or earlier still carry the old check and won't
  be told about this release — install it manually.

## [v1.3] — 2026-09-25

### Added
- **Bulk Sign from File…** on the Sign tab: sign every row of a CSV
  (`name,honor,detail,date`) in one session with a single PIN entry. Invalid
  rows are skipped and listed before signing, each with the reason (an
  unrecognized honor lists the allowed titles); rows already in the issuance log
  are not signed again, so a stopped batch can be resumed by re-opening the
  same file. The summary reports rows processed and successful, and a results
  CSV (`name,honor,detail,date,url,status,error`) can be exported with each
  row's verification URL.
- **`scripts/rebuild_urls.py`**: rebuild verification URLs without a YubiKey
  from a payload + signature, a signer's issuance log (`issuances.json`), or a
  CSV of payloads and signatures. File input produces a
  `name,honor,detail,date,url` CSV. Standard-library Python only; entries are
  checked structurally (log entries against their stored hash), signatures are
  not verified.
- **Python CI workflow** (`python.yml`): runs the script's tests and gitleaks.
  Changes that touch only `scripts/*.py` no longer run the Go/TypeScript build
  pipeline. CodeQL for Python (`codeql-python.yml`) runs on every PR so the
  CodeQL PR check can compare alerts against `main`.
- **Export Issuance Log…** on the History tab: saves a copy of the issuance
  log (`rhg-issuances-YYYY-MM-DD.json`) through a save dialog that opens on the
  Desktop, then confirms where the file went — no need to find the app's data
  folder. The exported file is the input for `scripts/rebuild_urls.py`.

### Fixed
- **Save failures were silent.** When the save dialog couldn't write to the
  chosen location (for example, macOS denied access to the Desktop), Save SVG,
  Save PNG and Export Results CSV did nothing. They now show an error.

### Security
- **Secret scanning was detecting nothing.** `.gitleaks.toml` had an
  `[extend]` table without `useDefault = true`, which loads zero rules, so
  both the CI gitleaks job and local runs passed regardless of content. The
  default rules are now enabled, with allowlist entries for the verified
  false positives (public keys, test vectors, the public OAuth client ID, a
  fake test token). The `.githooks/pre-commit` hook now runs gitleaks on
  staged changes when it is installed, blocking a secret before it is
  committed rather than after it is pushed.
- **Go toolchain bumped to 1.27.1.** Go 1.25 left the two-release support
  window when 1.27 shipped, so `go1.25.14` is its final patch and no further
  stdlib security fixes will land for it. The build now uses a supported
  toolchain, and the documented minimum for building from source is Go 1.26.
  (Before the move, Go 1.25.14 picked up the GO-2026-5026 and GO-2026-5972
  stdlib fixes.)

### Changed
- **Verify page crypto library** — `@noble/curves` upgraded from 1.9.7 to
  2.4.0 (major version); the verification bundle and its SRI hash were rebuilt.
- The SRI update script now fails loudly instead of silently writing nothing,
  and CI uses it as the SRI check.
- Numerous dependency updates via Dependabot (Fyne 2.8.1, golang.org/x/text
  0.42, vitest 5, GitHub Actions, and dev-tooling bumps).

## [v1.2] — 2026-07-22

### Added
- Two new honor titles, **"Appointment"** and **"Other"**, in the Sign
  dropdown. The required Detail field records the specifics.
- **"Login to GitHub" button on the History tab** — sign in to GitHub without
  switching tabs; the button reflects live login state.

### Fixed
- **Card resets on repeat signs** — the PIN is now resolved before the YubiKey
  connection is opened, so signing a second (uncached) credential no longer
  forces a hardware reset mid-flow.
- **YubiKey error handling** — improved PIN handling and smart-card "card
  reset" error classification, so transient card errors are reported
  accurately instead of as generic failures.

### Security
- Closed a **PIN-cache lockout vector** and removed a stale test-vector
  generator.
- **Verify page**: revoked credentials now render with the correct red / ✗
  styling; registry and revocation fetches use `no-store` to bypass the browser
  HTTP cache; the "revocation status unknown" note is now styled.
- **Canonical key-sort parity lock** — verify-side JSON key ordering now sorts
  by Unicode code point (matching the Go signer's UTF-8 byte order), with
  regression tests covering astral-plane characters.
- Hardened CI and edge/security headers following a security audit.
- **Go toolchain security bumps** — Go 1.25.9 and 1.25.12 to pick up stdlib
  CVE fixes, including the crypto/tls ECH vulnerability (GO-2026-5856).

### Registry
- Revoked credentials `6090e8939ac35967` and `934f77b628613c35`.
- Updated the registry at the request of HRH Prince Davit.

### Changed
- Build-check contexts pinned to the matrix suffix for stable ruleset gating
  (fixes the merge-gate mismatch on macOS runner bumps).
- Added a 30-minute build-job timeout so a stalled runner fails fast.
- Added a CI `gofmt` gate; migrated CI to Node 22 LTS / Node 24.
- Numerous dependency updates via Dependabot (Fyne 2.8.0, golang.org/x/text,
  golang.org/x/image, and dev-tooling bumps).

## [v1.1] — 2026-04-03

### Registry
- Revoked credentials `cbbf6180437e4061` and `ed398a747a7237c3`.
- Registry update.

### Changed
- Dependency bumps (esbuild, actions/setup-go).

## [v1.0] — 2026-03-30

First production release of the cryptographic credential system for issuing and
verifying Royal honors.

### Signing App (Desktop)
- Self-contained Go binary with a five-tab Fyne GUI — Sign, History, Registry,
  Audit, YubiKey. Ed25519 signatures via YubiKey PIV (slot 9c, firmware 5.7+).
  Runs on macOS and Windows with no external dependencies.
- Issue credentials by filling four fields and touching the YubiKey.
- QR code output in SVG (print) and PNG (preview).
- Searchable history with per-credential revocation via GitHub PR.
- Key registry management with YubiKey/certificate import.
- Registry audit log sourced from GitHub commit history.

### Verification (Web)
- Public GitHub Pages site at verify.royalhouseofgeorgia.ge — anyone scans a
  diploma QR code and gets an instant cryptographic verification result, no app,
  account, or fee.
- Four outcomes: Verified, Invalid, Revoked, No Credential.
- Privacy-preserving revocation (only opaque SHA-256 hashes published).
- No cookies, no analytics, no tracking.
- Full proof embedded in the QR URL — works even if the site is offline.

### Verification Library (TypeScript)
- Core crypto and credential validation as a standalone TypeScript library.

### Security
- Hardware-bound private keys (YubiKey PIV, non-exportable).
- Ed25519 signatures via the audited `@noble/curves` implementation.
- Public key registry with permanent history and a tamper-visible Git audit
  trail.
- SLSA build provenance attestations and `SHA256SUMS.txt` on all release
  binaries.

[Unreleased]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v2.0.0...HEAD
[v2.0.0]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.5.2...v2.0.0
[v1.5.2]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.5.1...v1.5.2
[v1.5.1]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.5.0...v1.5.1
[v1.5.0]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.4...v1.5.0
[v1.4]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.3.1...v1.4
[v1.3.1]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.3...v1.3.1
[v1.3]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.2...v1.3
[v1.2]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.1...v1.2
[v1.1]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/compare/v1.0...v1.1
[v1.0]: https://github.com/RoyalHouseOfGeorgia/rhg_authenticator/releases/tag/v1.0
