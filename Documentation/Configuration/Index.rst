..  Copyright (c) 2025-2026 Lufox Digital GmbH
..  SPDX-License-Identifier: GPL-2.0-or-later

..  include:: ../Includes.rst.txt

..  _configuration:

=============
Configuration
=============

All settings are managed through the TYPO3 Extension
Configuration module:

:guilabel:`Admin Tools > Settings > Extension Configuration > nr_passkeys_be`

..  figure:: /Images/Configuration/ExtensionSettings.png
    :alt: TYPO3 Extension Configuration screen for
        nr_passkeys_be showing all available settings
    :class: with-border with-shadow
    :zoom: lightbox

    The extension configuration screen with all available
    settings grouped by category.

Relying Party settings
======================

..  confval:: rpId

   :type: string
   :Default: *(auto-detected from HTTP_HOST)*

   The Relying Party identifier. This is typically the domain name of your
   TYPO3 installation (e.g. ``example.com``). If left empty, it is
   auto-detected from the ``HTTP_HOST`` server variable, without the port.

   ..  important::

      Once passkeys are registered against a specific ``rpId``, changing it
      will invalidate all existing registrations. Users would need to register
      new passkeys.

..  confval:: rpName

   :type: string
   :Default: ``TYPO3 Backend``

   A human-readable name for the Relying Party. This is displayed to users
   during passkey registration (e.g. in the browser's passkey creation dialog).

..  confval:: origin

   :type: string
   :Default: *(auto-detected)*

   The expected origin for WebAuthn operations (e.g.
   ``https://example.com``). If left empty, it is auto-detected from the
   current request scheme, host and port.

..  confval:: relatedOrigins

   :type: string
   :Default: *(empty)*

   ..  versionadded:: 1.2.0

   Further origins that may use the passkeys of the ``rpId``, separated by
   commas (e.g. ``https://example.org,https://cms.example.net``). Each entry
   is a bare origin: ``https``, the host and optionally a port, no path.
   Entries that are not are ignored and listed in a warning in the
   :guilabel:`Passkey Management` admin module. Hosts with non-ASCII
   characters are converted to their ASCII (punycode) form, as browsers
   send them.

   With at least one entry, registration and login accept these origins in
   addition to :confval:`origin`, and the extension answers
   ``/.well-known/webauthn`` with ``{"origins": [...]}``. See
   :ref:`configuration-related-origins`.

..  _configuration-related-origins:

Related origins
===============

..  versionadded:: 1.2.0

A passkey belongs to its ``rpId``. Browsers that support WebAuthn related
origin requests (Chrome and Edge from 128, Safari from 18) also let another
origin use it, when the ``rpId`` host lists that origin in
``https://<rpId>/.well-known/webauthn``. This allows one set of passkeys for

*   one TYPO3 backend that is reached under several domains, for example the
    domains of the sites of a multi-site installation, and
*   a move of the backend to a new host name, while the users keep their
    passkeys.

Setup:

1.  Set :confval:`rpId` to the domain the passkeys belong to, for example
    ``example.com``, and keep it.
2.  Leave :confval:`origin` empty (auto-detection from the trusted host
    header) or set it to the origin of the ``rpId`` host.
3.  List the other origins in :confval:`relatedOrigins`, for example
    ``https://example.org``.
4.  Make sure ``https://example.com/.well-known/webauthn`` reaches TYPO3,
    i.e. the web server does not answer it from a file or block the
    ``.well-known`` directory. The TYPO3 default :file:`.htaccess` passes it
    on. The document is served by the frontend middleware stack, before any
    site handling, on every host of the installation. This needs
    ``typo3/cms-frontend``, which this extension does not require: in an
    installation without it, serve the document from the web server
    instead (``{"origins": [...]}`` with ``Content-Type:
    application/json``).
5.  Check the document:
    ``curl https://example.com/.well-known/webauthn`` returns
    ``{"origins":["https://example.org"]}``.

..  important::

    For a host move, the ``rpId`` stays the old host name, and the old host
    must keep answering ``/.well-known/webauthn`` for as long as the
    passkeys are in use.

Browsers without related origin requests (and browsers that limit the
number of distinct domains in the document, currently five) offer no
passkey on the other origins; password login stays available there unless
:confval:`disablePasswordLogin` is set.

Challenge settings
==================

..  confval:: challengeTtlSeconds

   :type: int
   :Default: ``120``

   The time-to-live for challenge tokens in seconds. After this period, the
   challenge expires and the user must request a new one. The default of 120
   seconds provides enough time for users to interact with their authenticator.

Discoverable login
==================

..  confval:: discoverableLoginEnabled

   :type: bool
   :Default: ``true``

   Enable discoverable (identifierless) login. When enabled (default), the
   browser can suggest available passkeys without the user entering a username
   first (Conditional UI / Variant B). The user simply clicks a suggested
   passkey from the browser's autofill dropdown.

   When disabled, users must enter their username first, then authenticate
   with their passkey (Variant A: username-first flow).

Password login control
======================

..  confval:: disablePasswordLogin

   :type: bool
   :Default: ``false``

   Enforce passkey-only authentication on a per-user basis. When enabled,
   password login is blocked **only for users who have registered at least
   one passkey**. Users without passkeys can still log in with a password,
   allowing gradual migration without lockouts.

   This enables a smooth onboarding workflow:

   1. Admin creates a new backend user with a password (as usual).
   2. User logs in with password, registers a passkey in User Settings.
   3. From that point on, the user must use their passkey -- password login
      is no longer accepted for that account.

   When this setting is active, users cannot remove their last passkey to
   prevent locking themselves out.

   ..  seealso::

      For more granular per-group enforcement with grace periods, see
      :ref:`enforcement`.

..  confval:: mfaSetupEmailConfirmation

   :type: bool
   :Default: ``false``

   When enabled, a user must enter a six-digit code before a second factor
   is set up. The code goes to the email address in the field
   :guilabel:`Email` of the backend user, read when the code is sent. The
   option applies to:

   -  the MFA setup that TYPO3 forces after login (``requireMfa``),
   -  the setup of every MFA provider in the MFA module, including the
      provider "Passkey" and the recovery codes, whose regeneration and
      unlocking are covered too, and
   -  the registration of a passkey in the user settings, where a dialog
      asks for the code.

   Once the code is confirmed, the backend session may set up factors for
   15 minutes. A code is valid for 10 minutes and can be entered five times.
   Per user, one code can be requested per minute and five per hour, and ten
   entries are allowed per hour. The counters are kept in
   :sql:`tx_nrpasskeysbe_rate_limit`, so a new session does not reset them.

   The setup fails closed. A user without a valid email address, or a mail
   transport that cannot send the mail, gets a message and cannot set up a
   factor. The option does not affect users who are switched to by an
   administrator, because the passkey and the MFA setup refuse them anyway.

   ..  warning::

      Someone who knows the password of an account can sign in, change the email
      address of the account in the user settings and receive the code at the new
      address. The option therefore protects against a borrowed session only as far
      as the address of the account is trusted. TYPO3 core has a change in review
      that makes an address change in the user settings take effect only after the
      user confirms it with a code sent to the old address. A companion extension
      for TYPO3 13.4 and 14.3 is planned that provides the same confirmation and an
      option that forbids users to change their own address. Until one of them is in
      place, disable the field in the user settings with the user TSconfig for the
      users the option protects, and let only administrators change the field
      :guilabel:`Email` in the record form:

      ..  code-block:: typoscript
          :caption: User TSconfig

          setup.fields.email.disabled = 1

   ..  seealso::

      :ref:`The security notes <security-email-confirmation>`.

..  confval:: skipMfaOnPasskeyAuth

   :type: bool
   :Default: ``true``

   ..  versionadded:: 0.8.0
      Added to resolve the MFA-policy dilemma: TYPO3's ``requireMfa`` flag
      applies to every authentication path, so requiring MFA for password
      users forced passkey users through a redundant TOTP step as well.

   When enabled, TYPO3 credits a successful passkey assertion towards MFA
   only when its signed authenticator data confirms user verification
   (PIN or biometric). For presence-only assertions and for password
   logins, TYPO3 continues to apply its configured MFA policy.

   The passkey stands in for an MFA provider the user has already set up.
   That provider can be TOTP or the MFA provider "Passkey", which uses the
   same passkeys as second factor once the user chose it on an MFA page.
   The credit therefore applies only to users with an active MFA provider:

   -  A user with an active MFA provider who logs in with a verified
      passkey is not asked for the second factor, also on a fresh browser
      session. A provider locked after failed attempts keeps blocking the
      account until an administrator unlocks it. Only the providers the
      Core offers the user count: a provider that is missing from the
      group field :guilabel:`Allowed MFA providers` of a non-admin user,
      or that TSconfig ``auth.mfa.disableProviders`` disables, is neither
      an active nor, when locked, a blocking provider.
   -  A user without an active MFA provider is still sent to the MFA setup
      when ``requireMfa`` is enabled, even after a passkey login. There the
      user can choose "Passkey" and confirm the passkey. Once the setup is
      done, passkey logins skip the second factor. This way the password
      login of every account keeps a second factor, and enabling
      ``requireMfa`` later applies to passkey users as well.

   TYPO3 creates the session of a new login only after the passkey has been
   verified and checks MFA right away. The
   ``netresearch/nr-passkeys-be/passkey-login-completion`` backend
   middleware therefore writes the result into the session once the Core
   has created it. Logins through AJAX routes, such as the re-login dialog
   for an expired backend session (``/ajax/login``), get no MFA credit and
   keep the Core MFA behaviour.

   Recommended production combination (see :ref:`enforcement` for details):

   1. Keep TYPO3's ``$GLOBALS['TYPO3_CONF_VARS']['BE']['requireMfa']``
      enabled so password-based logins still require a second factor.
   2. Enable ``skipMfaOnPasskeyAuth`` so a verified passkey login of a user
      with an active MFA provider skips the second factor.
   3. Use per-group enforcement to move users onto passkeys.
   4. Once adoption is high enough, enable :confval:`disablePasswordLogin`
      to close the password fallback.

   Disable this setting only if your security policy explicitly mandates
   defence-in-depth with independent factors regardless of the primary
   factor's strength, or if a compliance standard you are bound to
   prescribes a separate MFA step.

Rate limiting
=============

..  confval:: rateLimitMaxAttempts

   :type: int
   :Default: ``10``

   Maximum number of requests allowed per IP address per endpoint within the
   rate limit window. Exceeding this limit returns HTTP 429 (Too Many
   Requests).

..  confval:: rateLimitWindowSeconds

   :type: int
   :Default: ``300``

   Duration of the rate limiting window in seconds. The attempt counter resets
   after this period.

Account lockout
===============

..  confval:: lockoutThreshold

   :type: int
   :Default: ``5``

   Number of consecutive failed authentication attempts before the account is
   temporarily locked. Applies per username/IP combination.

..  confval:: lockoutUserThreshold

   :type: int
   :Default: ``15``

   Total number of failed authentication attempts across all
   IP addresses before the account is locked. This threshold
   should be higher than :confval:`lockoutThreshold` to catch
   distributed brute force attacks where requests come from
   many different IP addresses.

..  confval:: lockoutDurationSeconds

   :type: int
   :Default: ``900``

   Duration of the account lockout in seconds (default: 15 minutes). After
   this period the lockout expires automatically. Administrators can also
   manually unlock accounts via the admin API.

Cryptographic algorithms
========================

..  confval:: allowedAlgorithms

   :type: string
   :Default: ``ES256``

   Comma-separated list of allowed signing algorithms for passkey
   registration. Supported values:

   - ``ES256`` -- ECDSA with SHA-256 (recommended, widely supported)
   - ``ES384`` -- ECDSA with SHA-384
   - ``ES512`` -- ECDSA with SHA-512
   - ``RS256`` -- RSA with SHA-256

   Example for multiple algorithms: ``ES256,RS256``

User verification
=================

..  confval:: userVerification

   :type: string
   :Default: ``required``

   The user verification requirement for WebAuthn ceremonies. Valid values:

   - ``required`` -- The authenticator must verify the user (e.g. biometric or
     PIN). This is the most secure option.
   - ``preferred`` -- The authenticator should verify the user if possible, but
     authentication proceeds even without verification.
   - ``discouraged`` -- The authenticator should not verify the user. Use this
     only if you want the fastest possible authentication.

   Invalid values fall back to ``required``.

Authentication policy failures
------------------------------

If an error prevents loading the password policy or credential data, backend
password authentication stops. Check the TYPO3 authentication log, verify the
extension database schema and restore database access before retrying. Changing
a group's enforcement level cannot restore a missing table. Test the recovery
procedure with operator console access before enabling enforcement.
