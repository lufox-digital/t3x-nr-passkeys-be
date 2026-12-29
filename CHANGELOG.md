<!-- Copyright (c) 2025-2026 Netresearch DTT GmbH -->
<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Changelog

All notable changes to this extension are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries are written as fragments in [`changelog.d/`](changelog.d/README.md).
[`Documentation/Changelog/Index.rst`](Documentation/Changelog/Index.rst) alone
describes the versions up to 1.1.0.

## [Unreleased]

## [1.4.2] - 2026-12-29

### Upgrading from 1.4

- No database or configuration change is needed. Clear all caches after the update.

### Changed

- CI runs the unit and functional tests of a PHP/TYPO3 combination in one job. The functional tests use SQLite, and MySQL in one combination per TYPO3 version.

### Fixed

- A login without a user name no longer asks the browser to remove a valid passkey. The extension did so for every passkey it did not find: one of another backend or of the frontend on the same host name, and any passkey while the database did not answer. It now asks only for a passkey that was removed or revoked in this installation.

- The auto-detected `rpId` no longer contains the port of the host. A backend on another port than the default one, for example `https://localhost:8443`, had an `rpId` that browsers refuse, so no passkey could be registered there without the setting. The auto-detected `origin` keeps the port. On the default port the `rpId` is the same as before, and registered passkeys keep working.

## [1.4.1] - 2026-12-24

### Upgrading from 1.4

- No database or configuration change is needed. Clear all caches after the update.

### Fixed

- On TYPO3 13.4 and 14.3 the site is resolved before an eID request is handled again. Since 1.2.0 the frontend middleware for `/.well-known/webauthn` moved the eID handler in front of the site resolver, so eID endpoints of any extension got a request without a site. In nr_passkeys_fe this broke signing in with a passkey and managing passkeys.

- The page that asks a user to set up a passkey, the page of the emailed confirmation code and the answers of TYPO3's Sudo Mode carry the `Content-Security-Policy` header of the backend. The two pages also carry `X-Frame-Options`, `X-Content-Type-Options` and `Referrer-Policy`. Before, the middlewares of this extension moved them out of the core middlewares that add these headers.

- User Settings name the default second factor, the one TYPO3 asks for first after
  a password login.
- The passkey card of the MFA overview tells that "Edit / Change" is the place to
  add, rename or remove passkeys, and that a star marks the default provider.
- The edit page of the MFA provider "Passkey" tells that passkey changes take
  effect immediately and that "Save" only stores the default provider setting.

## [1.4.0] - 2026-12-23

### Upgrading from 1.3

- No database or configuration change is needed.

### Added

- The edit page of the MFA provider "Passkey" (Multi-factor authentication,
  "Edit / Change") shows the passkey list of the user settings: add a passkey
  with a name, rename and remove passkeys without leaving the page. An
  administrator who switched to the user sees the list without these controls,
  there and in the user settings.

### Fixed

- Passkey list: "Rename", "Remove" and Enter in the name field no longer submit
  the form of the page around the list, Escape discards a new name instead of
  saving it, and the dialog that confirms a removal shows special characters in
  the name correctly. The buttons name their passkey for screen readers, the
  outcome of each change is announced, the focus stays in the list, and the
  table scrolls inside its frame on narrow screens.
- Registering a passkey on TYPO3 12.4 no longer fails with an error 503 when
  version 6.4 of `symfony/uid` is installed.

## [1.3.0] - 2026-12-22

### Upgrading from 1.2

- No database or configuration change is needed.
- The code of the authenticator app alone confirms the Sudo Mode dialog, also
  for a user who has a password.

### Added

- Confirm TYPO3's Sudo Mode dialog with the code of an authenticator app: a user
  who has set up TOTP gets a code field above the password field. A user who
  signs in through an identity provider (for example with OAuth) often has no
  password they know, and could not open the MFA settings or register a first
  passkey. The TOTP provider of the core checks the code and locks itself after
  three wrong codes in a row, as at the login. Needs TYPO3 12.4.32, 13.4.13,
  14.3.0 or later, like the confirmation with a passkey.

## [1.2.0] - 2026-12-22

### Upgrading from 1.1

- Apply the database schema before the first request reaches the new version: `vendor/bin/typo3 extension:setup`. The table `tx_nrpasskeysbe_credential` gets the nullable column `user_verified`.

### Added

- MFA view in the Passkey Management module: shows the TYPO3 MFA settings (`requireMfa`, `recommendedMfaProvider`), the MFA providers and TSconfig of each backend group, the extension settings `skipMfaOnPasskeyAuth`, `disablePasswordLogin` and `userVerification`, and where each value is set, including values overridden at runtime. It reports the combinations that conflict with passkeys, each with the affected users and where the value is set, linked to the group or user record when a record sets it: the passkey not allowed while MFA is required or while the MFA step asks for the passkey first (an error when the user then cannot complete the MFA step), another provider recommended while passkeys are enforced, a locked MFA provider, a passkey login that does not count as second factor, and an overridden setting. Users whose MFA data cannot be read and users whose group holds an invalid passkey enforcement value are listed apart. The view only reads.

- Fix with preview in the MFA view of the Passkey Management module: a "Preview the fix" link at each conflict the fix resolves, and a form to choose a goal. The goal "The passkey counts as second factor" sets `recommendedMfaProvider` to `passkey`, turns on `skipMfaOnPasskeyAuth` and adds `passkey` to the MFA providers of the backend groups that list providers; groups that list none are left unchanged, and TSconfig that disables or does not recommend the passkey is shown as a snippet, never edited. The goal "Passkey enforcement for a group" sets the enforcement level and, for "Required", the grace period of one group. The preview lists each change with its target, value now and value after the fix; a second confirmation in sudo mode writes exactly that set, and writes nothing and shows the new preview when a value changed in between. Settings are written into `settings.php` for system maintainers only, with the line for `additional.php` instead when a value is overridden at runtime or `settings.php` is not writable; groups are saved through the DataHandler by administrators. The result page lists what was written and what was not, and why.

- Option `mfaSetupEmailConfirmation` (off by default): a code sent to the email address of the backend user must be entered before a second factor is set up, in the MFA setup after login, in the MFA module for every provider (regenerating and unlocking recovery codes included) and when a passkey is registered in the user settings. A user without a valid address cannot set up a factor. The MFA diagnosis shows the option and lists the users who cannot finish the setup for want of an address: an error where MFA is required for them, a warning otherwise. Whoever knows the password can still change the address in the user settings first; see the [security notes](https://github.com/lufox-digital/t3x-nr-passkeys-be/blob/main/Documentation/Security/Index.rst).

- MFA provider "Passkey": the TYPO3 MFA setup page offers the passkey beside TOTP, so a user who must set up a second factor can choose the passkey. A user who has a passkey confirms it there, a user without one registers the first passkey. The provider uses the passkeys of the passkey management and keeps no list of its own. It counts only after the user chose it: having a passkey alone asks for no second factor after a password login. Setup and verification always require user verification (PIN or biometric), and the provider locks after three failed attempts. Once chosen, the provider stays active until it is deactivated, also when the user's last passkey is revoked, and the user settings refuse to remove the last passkey while it is active, whatever other MFA providers are active, and tell the user to deactivate the provider first or to add a replacement passkey. See [ADR-0004](docs/adr/0004-passkey-as-chosen-mfa-provider.md).

- Passkeys store whether the authenticator did user verification (PIN or biometric): at the registration, and at every assertion that carried the user verification bit. While the MFA provider "Passkey" is active, the user settings refuse to remove a passkey that can pass its challenge when no other passkey of the user is known to do so, which always requires user verification, and name what the user can do. A passkey stored before this change has an unknown flag and counts as able to pass. Apply the database schema update: the table `tx_nrpasskeysbe_credential` gets the nullable column `user_verified`. See [ADR-0004](docs/adr/0004-passkey-as-chosen-mfa-provider.md).

- Setting `relatedOrigins`: further origins that may use the passkeys of the configured `rpId` (WebAuthn related origin requests). Registration and login accept them in addition to `origin`, and the extension serves `/.well-known/webauthn` with the list, so one backend can be used under several domains, or move to a new host name, with the same passkeys. Entries that are not a valid origin are ignored and listed in the Passkey Management module ([#213](https://github.com/lufox-digital/t3x-nr-passkeys-be/issues/213)).

- Confirm TYPO3's Sudo Mode dialog with a passkey instead of the password: before changing a password, creating an administrator or editing MFA settings, users with a registered passkey get a "Confirm with passkey" button above the password field. The button always requires user verification, the token it produces is single-use and bound to the user, the backend session and the Sudo Mode claim, and the password field stays as a fallback. Install tool password mode is not affected. The button needs TYPO3 12.4.32, 13.4.13 or 14.3; older patch levels keep the password only. Continues [#212](https://github.com/lufox-digital/t3x-nr-passkeys-be/pull/212) by @ohartwig.

- The MFA view reports users whose MFA step asks for a provider that the Core does not offer them (missing from the `mfa_providers` of their groups, or disabled by TSconfig `auth.mfa.disableProviders`) as an error: the Core refuses that provider before it shows any other, so these users cannot complete the MFA step after a password login. It names the provider with its reason and what resolves it.

### Fixed

- A verified passkey login counts as second factor only for the MFA providers the Core offers the user: a provider missing from the group field `mfa_providers` of a non-admin user, or disabled by TSconfig `auth.mfa.disableProviders`, no longer counts as the user's active provider, and a locked provider of that kind no longer blocks the credit. A user whose only active provider is not offered no longer skips the MFA challenge with a passkey login. The MFA view applies the same rule to the locked provider conflict and to the sign-in note for users whose MFA step asks first for a disallowed passkey.

### Security

- Usernames in log entries and lockout keys are hashed with a keyed HMAC-SHA256 instead of a plain SHA-256, which a list of candidate usernames reverses. The key is derived from the TYPO3 encryption key for this purpose only; the log context key stays `username_hash`. The Security chapter explains how to compute the hash of a username. The lockout counters are keyed by the new hash, so they start from zero once after the upgrade; this ends an active lockout and the failure counts per username and per username and IP address. The request limits per endpoint keep their keys and counts. Log entries written before the upgrade carry the old plain hash. IP addresses and user uids in rate-limit log entries, and the rate-limit key in the lock-failure entry, are keyed too.

- The extension's log entries no longer contain plaintext usernames. The passkey login attempt, success and failure entries carry the keyed hash of the submitted username under `username_hash`; the password-blocked enforcement entries, the admin unlock, reminder and nudge entries and the passkey registration entry name the user by `be_user_uid` only.

- The Sudo Mode password confirmation no longer accepts a passkey credential, and neither does any other check that runs the backend authentication chain outside a login. Before, the Sudo Mode confirmation accepted one without the user verification that the confirmation requires; a password still confirms Sudo Mode as before.

## [1.1.1] - 2026-12-09

### Changed

- References to reusable workflows, container images, Renovate presets and the GitHub API name the renamed organisation `lufox-digital`.

- The backend icons use the Lufox blue `#2563EB` instead of the Netresearch teal `#2F99A4`. 4 of the 6 icons read the accent colour from `--lx-icon-accent` instead of `--nr-icon-accent`; the other icons have fixed blue fills.

- The DDEV landing page (`.ddev/index.html.lufox.template`, generated by `ddev generate-index`) uses the Lufox Digital GmbH design: Lufox logo, palette, Manrope and IBM Plex fonts, Material Symbols icons, and a footer with Impressum and Datenschutz links. It replaces `.ddev/index.html.netresearch.template`.
- The passkey setup interstitial fills its button with the Lufox brand blue `#2563EB` instead of teal `#257880`.

- The copyright lines in the file headers of test fixtures name Lufox Digital GmbH.
- The OpenSSF Scorecard badge and viewer link point to `lufox-digital`, where the current Scorecard results are published.
- GitHub team handles name the `lufox-digital` teams that CODEOWNERS already uses.

- `Build/Scripts/verify-harness.sh` is re-synced with `verify-harness.sh` from agent-harness-skill v1.11.2. The CaptainHook check reads `composer.json` as JSON and counts a permitted `captainhook/hook-installer` unless `composer.lock` or the installed-package list lacks it, the platform comes from `PLATFORM`, then from the CI variables (`GITHUB_ACTIONS`, `GITLAB_CI`), then from the origin remote's host, then from the CI configuration in the repository, and is GitHub when none of these names one, and the shipped-checkpoint check finds the runner in GitLab `include: local` files and `.gitea/workflows` but not in comments.

- `Build/Scripts/verify-harness.sh` is re-synced with the agent-harness skill's current `verify-harness.sh`. Level 3 now also reports a missing `.harness/checkpoints.yml` (a warning, or a failure when a CI job runs `run-shipped-checkpoints`) and counts an enabled `captainhook/hook-installer` plugin as git-hook auto-setup.

- `ext_emconf.php` names Lufox Digital GmbH as author and author company, and `composer.json` names it as author with the homepage `https://www.lufox.de/`, both instead of Netresearch DTT GmbH. The `composer.json` homepage and support links point to `lufox-digital/t3x-nr-passkeys-be`.

### Fixed

- The DDEV landing page draws all its icons (section eyebrows, tool tiles, credentials, branch, commit and pull request) as inline SVG and no longer loads the Material Symbols font, so a blocked `fonts.googleapis.com` no longer turns them into words such as `menu_book` that overflow their tiles.

## [1.1.0] - 2026-11-24

See [`Documentation/Changelog/Index.rst`](Documentation/Changelog/Index.rst).

[Unreleased]: https://github.com/lufox-digital/t3x-nr-passkeys-be/compare/v1.4.2...HEAD
[1.4.2]: https://github.com/lufox-digital/t3x-nr-passkeys-be/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/lufox-digital/t3x-nr-passkeys-be/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/lufox-digital/t3x-nr-passkeys-be/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/lufox-digital/t3x-nr-passkeys-be/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/lufox-digital/t3x-nr-passkeys-be/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/lufox-digital/t3x-nr-passkeys-be/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/netresearch/t3x-nr-passkeys-be/compare/v1.0.3...v1.1.0
