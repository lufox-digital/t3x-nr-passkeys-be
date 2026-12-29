..  Copyright (c) 2025-2026 Netresearch DTT GmbH
..  SPDX-License-Identifier: GPL-2.0-or-later

..  include:: ../Includes.rst.txt

..  _changelog:

=========
Changelog
=========

1.4.2
=====

Upgrading from 1.4
------------------

- No database or configuration change is needed. Clear all caches after the
  update.

Changed
-------

- CI runs the unit and functional tests of a PHP/TYPO3 combination in one job.
  The functional tests use SQLite, and MySQL in one combination per TYPO3
  version.

Fixed
-----

- A login without a user name no longer asks the browser to remove a valid
  passkey. The extension did so for every passkey it did not find: one of
  another backend or of the frontend on the same host name, and any passkey
  while the database did not answer. It now asks only for a passkey that was
  removed or revoked in this installation.
- The auto-detected ``rpId`` no longer contains the port of the host. A backend
  on another port than the default one, for example ``https://localhost:8443``,
  had an ``rpId`` that browsers refuse, so no passkey could be registered there
  without the setting. The auto-detected ``origin`` keeps the port. On the
  default port the ``rpId`` is the same as before, and registered passkeys keep
  working.

1.4.1
=====

Upgrading from 1.4
------------------

- No database or configuration change is needed. Clear all caches after the
  update.

Fixed
-----

- TYPO3 13.4 and 14.3 resolve the site before they answer an ``eID`` request
  again. Since 1.2.0 the middleware for ``/.well-known/webauthn`` moved the
  ``eID`` handler in front of the site resolver, so ``eID`` endpoints of other
  extensions got a request without a site. With ``nr_passkeys_fe``, signing in
  with a passkey in the frontend answered 500 and managing passkeys answered
  403.
- The page that asks a user to set up a passkey, the page of the emailed
  confirmation code and the answers of TYPO3's Sudo Mode carry the
  ``Content-Security-Policy`` header of the backend. The two pages also carry
  ``X-Frame-Options``, ``X-Content-Type-Options`` and ``Referrer-Policy``.
- The pages for multi-factor authentication tell more: the user settings name the
  default second factor, the passkey card of the overview says where passkeys are
  managed and that a star marks the default provider, and the edit page of the
  provider says that passkey changes take effect immediately while "Save" only
  stores the default provider setting.

1.4.0
=====

Upgrading from 1.3
------------------

- No database or configuration change is needed.

Added
-----

- The edit page of the MFA provider "Passkey" (Multi-factor authentication,
  "Edit / Change") shows the passkey list of the user settings: add a
  passkey with a name, rename and remove passkeys without leaving the page.
  An administrator who switched to the user sees the list without these
  controls, there and in the user settings.

Fixed
-----

- Passkey list: "Rename", "Remove" and Enter in the name field no longer
  submit the form of the page around the list, Escape discards a new name
  instead of saving it, and the dialog that confirms a removal shows special
  characters in the name correctly. The buttons name their passkey for
  screen readers, the outcome of each change is announced, the focus stays
  in the list, and the table scrolls inside its frame on narrow screens.
- Registering a passkey on TYPO3 12.4 no longer fails with an error 503 when
  version 6.4 of ``symfony/uid`` is installed.

1.3.0
=====

Upgrading from 1.2
------------------

- No database or configuration change is needed.
- The code of the authenticator app alone confirms the Sudo Mode dialog,
  also for a user who has a password.

Added
-----

- Confirm TYPO3's Sudo Mode dialog with the code of an authenticator app: a
  user who has set up TOTP gets a code field above the password field. A
  user who signs in through an identity provider (for example with OAuth)
  often has no password they know, and could not open the MFA settings or
  register a first passkey. The TOTP provider of the core checks the code
  and locks itself after three wrong codes in a row, as at the login. Needs
  TYPO3 12.4.32, 13.4.13, 14.3.0 or later, like the confirmation with a
  passkey.

1.2.0
=====

Upgrading from 1.1
------------------

- Apply the database schema before the first request reaches the new
  version: ``vendor/bin/typo3 extension:setup``. The table
  ``tx_nrpasskeysbe_credential`` gets the nullable column ``user_verified``.

Added
-----

- MFA view in the Passkey Management module: shows the TYPO3 MFA settings
  (``requireMfa``, ``recommendedMfaProvider``), the MFA providers and
  TSconfig of each backend group, the extension settings
  ``skipMfaOnPasskeyAuth``, ``disablePasswordLogin`` and
  ``userVerification``, and where each value is set, including values
  overridden at runtime. It reports the combinations that conflict with
  passkeys, each with the affected users and where the value is set, linked
  to the group or user record when a record sets it: the passkey not allowed
  while MFA is required or while the MFA step asks for the passkey first (an
  error when the user then cannot complete the MFA step), another provider
  recommended while passkeys are enforced, a locked MFA provider, a passkey
  login that does not count as second factor, and an overridden setting.
  Users whose MFA data cannot be read and users whose group holds an invalid
  passkey enforcement value are listed apart. The view only reads.
- Fix with preview in the MFA view of the Passkey Management module: a
  "Preview the fix" link at each conflict the fix resolves, and a form to
  choose a goal. The goal "The passkey counts as second factor" sets
  ``recommendedMfaProvider`` to ``passkey``, turns on
  ``skipMfaOnPasskeyAuth`` and adds ``passkey`` to the MFA providers of the
  backend groups that list providers; groups that list none are left
  unchanged, and TSconfig that disables or does not recommend the passkey is
  shown as a snippet, never edited. The goal "Passkey enforcement for a
  group" sets the enforcement level and, for "Required", the grace period of
  one group. The preview lists each change with its target, value now and
  value after the fix; a second confirmation in sudo mode writes exactly
  that set, and writes nothing and shows the new preview when a value
  changed in between. Settings are written into ``settings.php`` for system
  maintainers only, with the line for ``additional.php`` instead when a
  value is overridden at runtime or ``settings.php`` is not writable; groups
  are saved through the DataHandler by administrators. The result page lists
  what was written and what was not, and why.
- Option ``mfaSetupEmailConfirmation`` (off by default): a code sent to the
  email address of the backend user must be entered before a second factor
  is set up, in the MFA setup after login, in the MFA module for every
  provider (regenerating and unlocking recovery codes included) and when a
  passkey is registered in the user settings. A user without a valid address
  cannot set up a factor. The MFA diagnosis shows the option and lists the
  users who cannot finish the setup for want of an address: an error where
  MFA is required for them, a warning otherwise. Whoever knows the password
  can still change the address in the user settings first; see the `security
  notes
  <https://github.com/lufox-digital/t3x-nr-passkeys-be/blob/main/Documentation/Security/Index.rst>`__.
- MFA provider "Passkey": the TYPO3 MFA setup page offers the passkey beside
  TOTP, so a user who must set up a second factor can choose the passkey. A
  user who has a passkey confirms it there, a user without one registers the
  first passkey. The provider uses the passkeys of the passkey management
  and keeps no list of its own. It counts only after the user chose it:
  having a passkey alone asks for no second factor after a password login.
  Setup and verification always require user verification (PIN or
  biometric), and the provider locks after three failed attempts. Once
  chosen, the provider stays active until it is deactivated, also when the
  user's last passkey is revoked, and the user settings refuse to remove the
  last passkey while it is active, whatever other MFA providers are active,
  and tell the user to deactivate the provider first or to add a replacement
  passkey. See `ADR-0004
  <https://github.com/lufox-digital/t3x-nr-passkeys-be/blob/main/docs/adr/0004-passkey-as-chosen-mfa-provider.md>`__.
- Passkeys store whether the authenticator did user verification (PIN or
  biometric): at the registration, and at every assertion that carried the
  user verification bit. While the MFA provider "Passkey" is active, the
  user settings refuse to remove a passkey that can pass its challenge when
  no other passkey of the user is known to do so, which always requires user
  verification, and name what the user can do. A passkey stored before this
  change has an unknown flag and counts as able to pass. Apply the database
  schema update: the table ``tx_nrpasskeysbe_credential`` gets the nullable
  column ``user_verified``. See `ADR-0004
  <https://github.com/lufox-digital/t3x-nr-passkeys-be/blob/main/docs/adr/0004-passkey-as-chosen-mfa-provider.md>`__.
- Setting ``relatedOrigins``: further origins that may use the passkeys of
  the configured ``rpId`` (WebAuthn related origin requests). Registration
  and login accept them in addition to ``origin``, and the extension serves
  ``/.well-known/webauthn`` with the list, so one backend can be used under
  several domains, or move to a new host name, with the same passkeys.
  Entries that are not a valid origin are ignored and listed in the Passkey
  Management module (`#213
  <https://github.com/lufox-digital/t3x-nr-passkeys-be/issues/213>`__).
- Confirm TYPO3's Sudo Mode dialog with a passkey instead of the password:
  before changing a password, creating an administrator or editing MFA
  settings, users with a registered passkey get a "Confirm with passkey"
  button above the password field. The button always requires user
  verification, the token it produces is single-use and bound to the user,
  the backend session and the Sudo Mode claim, and the password field stays
  as a fallback. Install tool password mode is not affected. The button
  needs TYPO3 12.4.32, 13.4.13 or 14.3; older patch levels keep the password
  only. Continues `#212
  <https://github.com/lufox-digital/t3x-nr-passkeys-be/pull/212>`__ by
  @ohartwig.
- The MFA view reports users whose MFA step asks for a provider that the
  Core does not offer them (missing from the ``mfa_providers`` of their
  groups, or disabled by TSconfig ``auth.mfa.disableProviders``) as an
  error: the Core refuses that provider before it shows any other, so these
  users cannot complete the MFA step after a password login. It names the
  provider with its reason and what resolves it.

Fixed
-----

- A verified passkey login counts as second factor only for the MFA
  providers the Core offers the user: a provider missing from the group
  field ``mfa_providers`` of a non-admin user, or disabled by TSconfig
  ``auth.mfa.disableProviders``, no longer counts as the user's active
  provider, and a locked provider of that kind no longer blocks the credit.
  A user whose only active provider is not offered no longer skips the MFA
  challenge with a passkey login. The MFA view applies the same rule to the
  locked provider conflict and to the sign-in note for users whose MFA step
  asks first for a disallowed passkey.

Security
--------

- Usernames in log entries and lockout keys are hashed with a keyed
  HMAC-SHA256 instead of a plain SHA-256, which a list of candidate
  usernames reverses. The key is derived from the TYPO3 encryption key for
  this purpose only; the log context key stays ``username_hash``. The
  Security chapter explains how to compute the hash of a username. The
  lockout counters are keyed by the new hash, so they start from zero once
  after the upgrade; this ends an active lockout and the failure counts per
  username and per username and IP address. The request limits per endpoint
  keep their keys and counts. Log entries written before the upgrade carry
  the old plain hash. IP addresses and user uids in rate-limit log entries,
  and the rate-limit key in the lock-failure entry, are keyed too.
- The extension's log entries no longer contain plaintext usernames. The
  passkey login attempt, success and failure entries carry the keyed hash
  of the submitted username under ``username_hash``; the password-blocked
  enforcement entries, the admin unlock, reminder and nudge entries and the
  passkey registration entry name the user by ``be_user_uid`` only.
- The Sudo Mode password confirmation no longer accepts a passkey
  credential, and neither does any other check that runs the backend
  authentication chain outside a login. Before, the Sudo Mode confirmation
  accepted one without the user verification that the confirmation requires;
  a password still confirms Sudo Mode as before.

1.1.1
=====

Changed
-------

- References to reusable workflows, container images, Renovate presets and
  the GitHub API name the renamed organisation ``lufox-digital``.
- The backend icons use the Lufox blue ``#2563EB`` instead of the
  Netresearch teal ``#2F99A4``. 4 of the 6 icons read the accent colour
  from ``--lx-icon-accent`` instead of ``--nr-icon-accent``; the other
  icons have fixed blue fills.
- The DDEV landing page (``.ddev/index.html.lufox.template``, generated by
  ``ddev generate-index``) uses the Lufox Digital GmbH design: Lufox logo,
  palette, Manrope and IBM Plex fonts, Material Symbols icons, and a
  footer with Impressum and Datenschutz links. It replaces
  ``.ddev/index.html.netresearch.template``.
- The passkey setup interstitial fills its button with the Lufox brand
  blue ``#2563EB`` instead of teal ``#257880``.
- The copyright lines in the file headers of test fixtures name Lufox
  Digital GmbH.
- The OpenSSF Scorecard badge and viewer link point to ``lufox-digital``,
  where the current Scorecard results are published.
- GitHub team handles name the ``lufox-digital`` teams that CODEOWNERS
  already uses.
- ``Build/Scripts/verify-harness.sh`` is re-synced with
  ``verify-harness.sh`` from agent-harness-skill v1.11.2. The CaptainHook
  check reads ``composer.json`` as JSON and counts a permitted
  ``captainhook/hook-installer`` unless ``composer.lock`` or the
  installed-package list lacks it, the platform comes from ``PLATFORM``,
  then from the CI variables (``GITHUB_ACTIONS``, ``GITLAB_CI``), then
  from the origin remote's host, then from the CI configuration in the
  repository, and is GitHub when none of these names one, and the
  shipped-checkpoint check finds the runner in GitLab ``include: local``
  files and ``.gitea/workflows`` but not in comments.
- ``Build/Scripts/verify-harness.sh`` is re-synced with the agent-harness
  skill's current ``verify-harness.sh``. Level 3 now also reports a
  missing ``.harness/checkpoints.yml`` (a warning, or a failure when a CI
  job runs ``run-shipped-checkpoints``) and counts an enabled
  ``captainhook/hook-installer`` plugin as git-hook auto-setup.
- ``ext_emconf.php`` names Lufox Digital GmbH as author and author
  company, and ``composer.json`` names it as author with the homepage
  ``https://www.lufox.de/``, both instead of Netresearch DTT GmbH. The
  ``composer.json`` homepage and support links point to
  ``lufox-digital/t3x-nr-passkeys-be``.

Fixed
-----

- The DDEV landing page draws all its icons (section eyebrows, tool tiles,
  credentials, branch, commit and pull request) as inline SVG and no
  longer loads the Material Symbols font, so a blocked
  ``fonts.googleapis.com`` no longer turns them into words such as
  ``menu_book`` that overflow their tiles.

1.1.0
=====

Apply the database schema before the first request reaches the new version:
``vendor/bin/typo3 extension:setup``. Without the new tables and columns,
passkey logins fail and password logins can be refused.

Upgrade notes
-------------

- New tables ``tx_nrpasskeysbe_consumed_token`` and
  ``tx_nrpasskeysbe_rate_limit``, new columns ``backup_eligible`` and
  ``passkey_suspended_until``. In a cluster, drain the old workers before
  the new version takes traffic; see :ref:`security-deployment`.
- Rate-limit and lockout counters move from the cache to the database. All
  counters start at zero after the upgrade.
- Password login is refused if the enforcement policy cannot be evaluated,
  for example during a database error. Before, it was allowed.
- ``passkeys:recovery --disable-group`` and ``--disable-all`` suspend
  enforcement for 15 minutes; they no longer switch it off.
  ``--disable-all`` also needs ``--confirm-all``.
- With ``requireMfa``, a passkey user without an MFA provider is sent to the
  MFA setup once.
- A locked MFA provider keeps blocking the account after a passkey login
  until an administrator unlocks it.
- A passkey counts towards MFA only if the authenticator confirmed user
  verification (PIN or biometric).

Features
--------

- The account owner receives an email after a passkey was registered.
- Administrators see whether a credential is backup eligible, device-bound
  or of unknown eligibility. Credentials registered before the upgrade stay
  unknown.
- PHP 8.6 is part of the tested matrix (TYPO3 13.4 and 14.3).

Bugfixes
--------

- With ``skipMfaOnPasskeyAuth``, a verified passkey login of a user with an
  active, unlocked MFA provider skips the MFA challenge on a fresh browser
  session too. The credit is written to the log.
- A passkey login on a fresh browser session no longer ends in an HTTP 500
  with Redis sessions.
- Challenges and login tickets are claimed once in the database, also when
  several workers redeem them at the same time.
- The last passkey cannot be removed while a group requires passkeys. Before,
  only the global password login setting protected it.
- The login endpoints answer 503 with ``Retry-After`` if the rate-limit
  counters are unavailable.
- Registering a credential that exists already answers 409, unavailable
  storage 503.
- The enforcement grace period also starts for passkey logins.
- Non-positive values for ``rateLimitMaxAttempts``,
  ``rateLimitWindowSeconds`` and ``lockoutDurationSeconds`` fall back to
  the defaults.
- ``symfony/serializer`` 8.0 is excluded, its advisories have no fixed 8.0
  release.

1.0.3
=====

Bugfixes
--------

- The backend login page no longer ends in an unhandled promise rejection
  when the options endpoint answers the conditional-login prefetch with a
  200 whose body is not JSON or carries no usable options. The error is
  logged to the browser console, the passkey button stays the way in, and
  the prefetch is not repeated.

Other
-----

- ``PasskeyDashboard.js`` and ``PasskeyManagement.js`` discard the promises
  of calls that handle their own failures with ``void``. Neither changes
  behaviour.

1.0.2
=====

Bugfixes
--------

- The ``composer.json`` description now reads ``<title> - <description>``
  with the title and description of ``ext_emconf.php``. This removes the
  "Composer Manifest" warning in the TYPO3 14.3 Reports module and gives
  TER, Packagist and docs.typo3.org the same extension name.
- The TYPO3 constraint in ``ext_emconf.php`` ends at 14.3.99, the last
  TYPO3 v14 release line, as the ``^14.3`` in ``composer.json`` does.

Other
-----

- Source files carry SPDX licence and copyright notices, and the PHP code
  follows the shared PHP-CS-Fixer configuration. Neither changes behaviour.
- The release archive no longer contains ``package-lock.json``,
  ``renovate.json``, ``.bestpractices.json``, ``.sonarcloud.properties``
  and ``.php-ast-edit.json``.

1.0.1
=====

Bugfixes
--------

- The admin module, the passkey panel in the user settings, the login help
  box, the passkey setup interstitial and the adoption widget use only classes
  and tokens that the TYPO3 backend defines in 12.4, 13.4 and 14.3, so they
  follow the backend's light and dark scheme. Bootstrap alerts in the module
  body are replaced by core callouts, and outline buttons, secondary text and
  badges by their core counterparts.
- The setup interstitial resolves its colour scheme the way core does: from
  the user setting, then from ``setup.fields.colorScheme`` in TSconfig, forced
  when that field is disabled. Its button text meets 4.5:1 contrast.
- The adoption bar in the admin module is a native ``<progress>`` element with
  an accessible name, drawn with core tokens. On TYPO3 14.3 it previously
  showed no track at all.
- The adoption widget uses colours with at least 3:1 contrast in both schemes,
  a legend that names every segment of both rings, and a title that fits the
  widget. Its segment labels are read from the dashboard language file, and
  its description names the rings in the order Chart.js draws them.
- Links inside callouts and inside the Help text are underlined.
- The Help table and the passkey table declare their column headers, the
  passkey panel heading follows the tab's heading level, and the inline
  rename input and the admin module's menu have accessible names.

Tests
-----

- Continuous integration runs the JavaScript unit tests on every pull request
  and every push to the main branch, and reports their coverage under its own
  Codecov flag.

1.0.0
=====

Important
---------

- The extension state changes from ``beta`` to ``stable``. From this release
  on the public API follows semantic versioning: a removal or an incompatible
  change to a public class, method or configuration setting needs a new major
  version.
- Run the database schema update after upgrading from 0.12.x. The
  ``tx_nrpasskeysbe_credential`` table gained the ``discoverable`` column (see
  Features below). Use :guilabel:`Admin Tools > Maintenance > Analyze Database
  Structure`, or ``vendor/bin/typo3 extension:setup``.
- Removed the deprecated ``RateLimiterService::checkRateLimit()`` and
  ``RateLimiterService::recordAttempt()``. Callers use
  ``RateLimiterService::consumeRateLimit()``, which performs the limit check
  and the increment in one critical section. The removed pair left a
  check-then-record window in which concurrent requests could all pass the
  check before any of them incremented, overshooting the limit by the number
  of requests in flight. No code inside this extension called either method.

Features
--------

- Registration records whether the browser stored the passkey as a
  discoverable (resident) credential. The value is kept in the new
  ``CredentialDiscoverability`` enum, so a later release can tell a
  discoverable-login-capable credential from one that needs a username.

Bugfixes
--------

- The conditional-UI ceremony on the login screen no longer retries without
  bound when the browser cannot serve it. A browser that declines with
  ``NotSupportedError`` is treated as declining rather than as an error, a
  ceremony that lost its turn while awaiting is dropped, a pending retry is
  cancelled when the button ceremony takes over, and the challenge refresh
  stops instead of looping.

Tests
-----

- The test suite runs on PHPUnit 12 and 13 in addition to 11.
- The end-to-end suite runs in continuous integration, against TYPO3 13 and
  TYPO3 14, on every pull request and every push to the main branch. It ran
  only on developer machines before, so a regression in the browser-side
  ceremonies reached the main branch with every other check green.
- All 69 end-to-end tests run. Seven were disabled, among them both full
  WebAuthn ceremonies and the check that a passkey login never passes through
  the multi-factor challenge, so the suite reported success without ever
  performing a passkey login.

0.12.1
======

Important
---------

- This section documents the 0.12.1 release, which shipped without a
  changelog entry.

Bugfixes
--------

- Closed nine findings of a security scan: a switch-user escalation, missing
  Sudo Mode declarations, a login token whose expiry was not enforced in the
  token value, and user-enumeration oracles. Passkey write routes now declare
  Sudo Mode, and passkey writes are refused while an administrator is in
  switch-user mode.
- Decoy credentials for unknown users are indistinguishable from real ones:
  the decoy credential IDs no longer encode their own shape, and both
  login-options branches are padded to one timing budget.
- A non-UTF-8 request body returns HTTP 400 instead of crashing the
  controller.
- Assertion verification catches every failure, not only ``RuntimeException``.
- The nonce cache defaults to a backend that honours the TTL, so a challenge
  nonce expires as intended.
- The passkey autofill ceremony stays usable and no longer reports a false
  failure.
- Local DDEV tooling treats git ref names as untrusted input.

0.12.0
======

Features
--------

- Consolidated the passkey dashboard widgets into a single, unified Core
  widget set owned by this extension. The two widgets (adoption doughnut,
  active-credentials count) now gather their data from an extensible,
  cross-extension provider collection instead of querying the backend
  tables directly. When ``nr_passkeys_fe`` is installed the same two
  widgets additionally show the frontend audience, replacing the previous
  duplicate frontend widget pair — the dashboard shows two passkey widgets
  instead of four.
- Added a public extension point: the
  ``PasskeyAdoptionStatsProviderInterface`` and the immutable
  ``PasskeyAudienceStats`` DTO. Any service implementing the interface is
  collected under the DI tag ``nr_passkeys_be.adoption_stats_provider`` and
  contributes one audience segment. This extension registers the backend
  (``be_users``) provider; ``nr_passkeys_fe`` registers the frontend
  (``fe_users``) provider without this extension depending on it.
- The adoption doughnut now renders one ring per audience with a distinct
  colour family (backend green/orange, frontend teal/magenta) and localised
  segment labels, so the two populations are unmistakable and never summed
  into a single ratio. The credentials tile sums the homogeneous
  credential counts across audiences.
- Added two purpose-specific dashboard icons (``passkeys-adoption``,
  ``passkeys-credentials``) so the widgets no longer borrow the module icon.

Important
---------

- The dashboard widget identifiers were renamed from ``nrpasskeysbe-adoption``
  / ``nrpasskeysbe-credentials`` to ``nrpasskeys-adoption`` /
  ``nrpasskeys-credentials`` (the ``be`` infix was dropped now that this is
  the single Core widget set). Backend users who had manually placed the old
  widgets on a dashboard will need to add the renamed widgets again; the
  placement of the old identifiers no longer resolves. Acceptable for a
  pre-1.0 minor.

0.9.4
=====

Features
--------

- Replaced the generic Netresearch logo with the official FIDO passkey
  mark for the backend module and login icons. The icon is
  version-aware: TYPO3 v12/v13 use a colored tile, while v14 uses a flat
  two-tone mark (a Netresearch turquoise key on a ``currentColor`` body)
  that adapts to the light and dark backend. Authored with SVG
  presentation attributes so it stays clean under a hardened backend
  Content Security Policy.

Tests
-----

- The end-to-end suite now targets the backend module iframe by id for a
  more robust selector.

0.9.3
=====

Tests
-----

- Added regression coverage for the TYPO3 14 User Settings passkey
  panel. A functional test asserts that the FormEngine ``NodeFactory``
  resolves the ``nrPasskeySettingsPanel`` render type to
  ``PasskeySettingsPanelElement`` and that the ``passkeys`` user-setting
  column declares the render type on v14 (and uses the legacy
  ``userFunc`` path on v12/v13). The end-to-end test now pierces the
  backend module iframe and asserts the management panel actually
  renders, instead of suppressing the console errors a broken panel
  would emit.

..  note::

    0.9.1 and 0.9.2 were tagged but never published as complete
    releases (their release pipelines failed before producing
    artifacts). The fixes they introduced are listed below for
    completeness and ship in 0.9.3.

0.9.2
=====

Bugfixes
--------

- TYPO3 14 logged a warning when opening *User Settings*: the
  ``passkeys`` panel column was registered as ``type="user"`` without a
  specific render type, which also triggered a ``SingleFieldContainer``
  ``TypeError``. Introduced ``PasskeySettingsPanelElement`` (a FormEngine
  ``AbstractFormElement``) registered as render type
  ``nrPasskeySettingsPanel`` and registered it as a public service so the
  ``NodeFactory`` can resolve its dependencies via DI. TYPO3 12/13
  continue to use the existing ``userFunc`` path unchanged.

0.9.1
=====

Bugfixes
--------

- Registered the *User Settings* passkey panel via the TCA-based user
  settings API on TYPO3 14+, where the column requires a ``config`` key.
  TYPO3 12/13 keep the legacy ``$GLOBALS['TYPO3_USER_SETTINGS']``
  registration.

0.9.0
=====

Features
--------

- TYPO3 14.3 LTS support. The composer constraints, CI matrix and DDEV
  environment for v14 are now pinned to ``^14.3``. The previous blocker
  (``phpdocumentor/reflection-docblock`` requirement conflict between
  v14.3 and ``web-auth/webauthn-lib 5.2``) was resolved upstream in
  webauthn-lib 5.3, see
  `web-auth/webauthn-framework#830
  <https://github.com/web-auth/webauthn-framework/issues/830>`__.

Internal
--------

- Migrated to ``web-auth/webauthn-lib`` ^5.3 and the new
  ``CredentialRecord`` base class. ``PublicKeyCredentialSource`` is
  deprecated in 5.3 and removed in 6.0; the WebAuthn assertion
  validator's ``$publicKeyCredentialSource`` keyword argument has been
  renamed to ``$credentialRecord``. No behaviour change for stored
  credentials -- the wire format is unchanged.
- Replaced the deprecated ``GeneralUtility::getIndpEnv()`` (deprecated
  in TYPO3 v14.3, removed in v15.0) with ``NormalizedParams`` from the
  PSR-7 request across six call sites (``PasskeyAuthenticationService``,
  ``LoginController``, ``ExtensionConfigurationService``).
  ``NormalizedParams`` has been part of TYPO3 since v9.4, so this works
  across the whole supported range without compatibility shims.

CI / build
----------

- Reusable workflow callers now forward ``actions: read`` so the
  upstream ``netresearch/typo3-ci-workflows`` preflight gate (which
  skips duplicate post-merge runs) can call the GitHub Actions API.
  Without this the CI workflow fails immediately with
  ``startup_failure``.

0.8.2
=====

Fixes
-----

- ``Documentation/CLAUDE.md`` converted from a symlink to a real file.
  The TYPO3 render-guides pipeline aborts on symlinks with
  ``League\Flysystem\SymbolicLinkEncountered``, so the v0.8.1 docs
  render failed and no ``/0.8/en-us/`` tree was published. Other
  symlinks in the repository are outside the render scope and are
  untouched.

Internal
--------

- Release orchestrator now verifies the docs build by polling the
  upstream ``TYPO3-Documentation/t3docs-ci-deploy`` workflow run
  instead of the rendered URL. Failures are reported immediately
  (previously we would time out after 45 minutes without being able
  to distinguish "still rendering" from "render failed").
- Release evidence block in the GitHub release body now uses the
  correct ``/major.minor/en-us/`` docs URL (Intercept maps tags to
  major.minor branches).

0.8.1
=====

Internal
--------

- Release pipeline consolidated into a single orchestrator workflow
  (``netresearch/typo3-ci-workflows/.github/workflows/release-typo3-extension.yml``).
  Tag push now runs build + TER publish + Packagist verification +
  docs.typo3.org verification + atomic GitHub release creation in one
  workflow run, replacing the previous split that relied on a
  ``release: published`` chain-trigger (which broke silently under
  workflow-created releases). New ``republish`` manual workflow allows
  re-running any subset of {TER, docs, Packagist} verification against
  an existing tag without mutating the release. No runtime behaviour
  change; the extension code shipped in 0.8.1 is identical to 0.8.0.
- E2E test triage: six pre-existing broken Playwright specs marked
  ``.fixme()`` with root-cause TODOs. Unblocks the CI matrix after the
  shared reusable workflow was repaired to actually execute specs
  (netresearch/typo3-ci-workflows#60, netresearch/typo3-ci-workflows#61,
  netresearch/typo3-ci-workflows#62).

0.8.0
=====

Features
--------

- New ``skipMfaOnPasskeyAuth`` extension setting (default enabled): when
  a user authenticates with a passkey, the TYPO3 MFA challenge is
  skipped for that session. A passkey is already multi-factor, so
  requiring TOTP on top is redundant. Password-based logins are
  unaffected and still go through MFA as configured. This resolves the
  MFA-policy dilemma where forcing MFA for password users also forced
  passkey users through a second factor they had already provided.
- Help tab "Passkeys & MFA" section rewritten to name the password-only
  loophole (disabling ``requireMfa`` lets password-only logins through
  without any second factor) and document the recommended production
  combination of ``requireMfa`` + ``skipMfaOnPasskeyAuth`` +
  ``disablePasswordLogin``.

0.7.0
=====

Features
--------

- Help icon button in DocHeader (question-mark icon via TYPO3 ButtonBar
  API) so the Help tab is discoverable without the dropdown menu
- Adoption rate gamification badges on Dashboard: Getting started,
  Bronze (25%), Silver (50%), Gold (75%), Platinum (100%) with icons
- Quick Start guide on Dashboard for new installations with step-by-step
  setup instructions and auto-detected rpId display
- MFA hint on Dashboard informing admins that passkeys are inherently
  multi-factor and TOTP may be redundant
- Configuration status hints when rpId and origin are both auto-detected
- Enhanced Help page MFA section: renamed to "Passkeys & MFA", added
  prominent infobox answering "Are passkeys secure enough without MFA?"
- README: Quick Start section, Passkeys & MFA guidance, TER docs link,
  rpId/rpName/origin in configuration table

Fixes
-----

- Use ``InfoboxViewHelper::STATE_*`` integer constants for cross-version
  ``f:be.infobox`` compatibility (v12/v13/v14)
- Use ``enum_exists(IconSize::class)`` runtime check for ``getIcon()``
  v12 compatibility (v12 uses string, v13+ uses ``IconSize`` enum)
- Badge labels are translatable via ``TranslationTrait``

0.6.0
=====

Features
--------

- Per-group passkey enforcement with 4 levels: Off, Encourage, Required,
  Enforced
- Configurable grace periods for Required enforcement (1--365 days)
- PSR-15 interstitial middleware prompting users to register passkeys
  (skippable during grace period, mandatory after expiry)
- Encourage-stage dismissible banner with passkey explanation, docs link,
  and administrator contact guidance (supports TYPO3 v12/v13/v14)
- Admin dashboard backend module (Admin Tools > Passkey Management) with
  adoption statistics, per-group enforcement controls, and user list
- Admin actions: Send Reminder (nudge), Clear Nudge, Revoke All
- ``EnforcementLevel`` enum, ``EnforcementStatus`` DTO,
  ``EnforcementService``, ``AdoptionStatsService``
- ``PasskeyBanner.js``, ``PasskeyDashboard.js`` JavaScript modules
- TCA fields ``passkey_enforcement`` and ``passkey_grace_period_days``
  on ``be_groups``
- 5 new admin AJAX endpoints for enforcement and nudge management
- 153 i18n translation units across 4 XLF files
- Context-sensitive help tab in admin module with rollout guide, recovery
  procedures, MFA coexistence, and FAQ

0.5.0
=====

Features
--------

- Per-user password login enforcement: ``disablePasswordLogin`` now blocks
  passwords only for users who have registered passkeys, enabling gradual
  onboarding without locking out new users
- Deployment Scenarios documentation chapter covering multi-environment
  setup, database sync, user onboarding, and local DDEV development

0.4.0
=====

Features
--------

- TYPO3 12.4 LTS support (PHP 8.2+ required)
- Event listener registered via Services.yaml tag for v12 compatibility
  (``#[AsEventListener]`` attribute retained for v13+)
- ``PasskeyInfoElement`` DI-aware FormEngine node with ``setData()``
  for v12 ``NodeFactory`` compatibility
- CI matrix expanded with TYPO3 v12.4 test jobs
- DDEV development environment includes v12 installation

0.3.0
=====

Features
--------

- Inline name input for passkey registration -- users can name their
  passkey before registering (defaults to "Passkey")
- Accessible ``aria-label`` on the name input field
- Input is disabled during registration and reset after success

Refactoring
-----------

- Rewrote ``PasskeyManagement.js`` from IIFE to ES module using TYPO3
  native APIs: ``AjaxRequest``, ``Notification``, ``Modal``,
  ``SeverityEnum``, ``sudoModeInterceptor``, ``DocumentService``
- Replaced ``PageRenderer::addJsFile()`` with
  ``loadJavaScriptModule()``
- Replaced inline style with CSS class

Fixes
-----

- Escape label in removal confirmation modal (XSS prevention)
- Defer DOM initialization with ``DocumentService.ready()``
- Resolve ``AjaxRequest`` responses and check status before showing
  success notifications

0.2.0
=====

Features
--------

- Warn about short or missing TYPO3 encryption key in the passkey
  settings panel (minimum 32 characters required)
- Include exception details in management API error responses for
  authenticated users

Documentation
-------------

- Added Troubleshooting section covering encryption key issues, HTTPS
  requirements, log location, and debug mode

0.1.0
=====

Initial release.

Features
--------

- Passwordless backend authentication via WebAuthn/FIDO2 Passkeys
- Passkey button injected into the standard TYPO3 login form via
  PSR-14 event listener (no login provider switching)
- Support for TouchID, FaceID, YubiKey, Windows Hello, and other
  FIDO2-compliant authenticators
- Authentication service at priority 80 (above standard password
  service)
- Authentication data packed into ``userident`` field as JSON
  (``$GLOBALS['TYPO3_REQUEST']`` is null during auth chain)
- Credential registration, listing, renaming, and removal for users
- Admin API for listing, revoking credentials and unlocking accounts
- HMAC-SHA256 signed challenge tokens with nonce replay protection
- Per-endpoint rate limiting by IP address
- Account lockout after configurable failed attempt threshold
- Discoverable login (usernameless, Conditional UI) behind feature
  flag
- Option to disable password login entirely (passkey-only mode)
- Configurable signing algorithms (ES256, ES384, ES512, RS256)
- Configurable user verification requirement
- User enumeration prevention with randomized timing
- Soft delete and admin revocation with audit trails
- Signature counter tracking for clone detection
- Passkey-specific error message on failed login attempts via
  sessionStorage detection
- Default audit log writer (WARNING+ to
  :file:`typo3temp/var/log/passkey_auth.log`)
- TYPO3 13.4 LTS and TYPO3 14.x compatibility
- PHP 8.2, 8.3, 8.4, and 8.5 support
- Comprehensive test suite (unit, fuzz, functional, JavaScript)
- PSR-3 logging for all significant events
