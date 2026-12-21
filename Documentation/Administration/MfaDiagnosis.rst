..  Copyright (c) 2025-2026 Lufox Digital GmbH
..  SPDX-License-Identifier: GPL-2.0-or-later

..  include:: ../Includes.rst.txt

..  _mfa-diagnosis:

=============
MFA diagnosis
=============

..  versionadded:: 1.2.0

The :guilabel:`MFA` view of the Passkey Management module shows how the TYPO3
multi-factor authentication (MFA) settings and the passkey enforcement work
together. It lists where each value is set and reports the combinations that
keep users from the passkey or ask them for a second factor they would not
expect. The view itself changes no setting; :ref:`mfa-fix` previews and applies
the changes that resolve a conflict.

..  figure:: /Images/Administration/MfaDiagnosis.png
    :alt: MFA diagnosis with conflicts, system settings, extension settings
        and the MFA fields of the backend groups
    :class: with-border with-shadow
    :zoom: lightbox

    The MFA view of the Passkey Management module.

Open the Passkey Management module and choose :guilabel:`MFA` in the menu of
the module header.

What the view shows
===================

System settings
    :php:`$GLOBALS['TYPO3_CONF_VARS']['BE']['requireMfa']` and
    :php:`$GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider']`: the
    value in effect, the value in :file:`config/system/settings.php` and the
    source. A value that a file loaded later, such as
    :file:`config/system/additional.php`, sets to something else is marked
    :guilabel:`Overridden at runtime`.

Extension settings
    ``skipMfaOnPasskeyAuth``, ``disablePasswordLogin``, ``userVerification`` and
    ``mfaSetupEmailConfirmation``, shown the same way.

Backend groups
    Per group: the allowed MFA providers (field :guilabel:`MFA providers`),
    the TSconfig options :typoscript:`auth.mfa.required`,
    :typoscript:`auth.mfa.disableProviders` and
    :typoscript:`auth.mfa.recommendedProvider` of the group record, and the
    passkey enforcement level with its grace period. Each group links to its
    record. The TSconfig columns show the value set outside condition blocks;
    an option that a condition block of the field (``[...]`` or ``[ELSE]``)
    sets or changes is marked :guilabel:`set or changed in a condition`. On TYPO3 v14, a group whose field :guilabel:`Include static TSconfig`
    (``tsconfig_includes``) names files shows them under its title. The view
    does not read these files.

Conflicts
=========

Each conflict names the affected users and where the causing value is set,
with a link to the group or user record. A TSconfig value that no group or
user record sets in its :guilabel:`TSconfig` field is listed as not set in a
record's TSconfig field, with the possible sources: user TSconfig of an
extension, ``BE.defaultUserTSconfig`` (TYPO3 v12 and v13) and, on TYPO3 v14,
a file included by the user or a group record. A record that sets the value
only inside a condition block is named as well, marked
:guilabel:`inside a condition`: it is the source only where that condition
matches. The included files of an
affected user are shown with the user, those of a group in the table of
backend groups.

The passkey is not allowed where MFA needs it
    The provider "Passkey" is disabled by
    :typoscript:`auth.mfa.disableProviders` or, for a non-admin, missing from
    the :guilabel:`MFA providers` of all the user's groups, and either MFA is
    required for the user (TSconfig :typoscript:`auth.mfa.required` or
    ``requireMfa``) or the MFA step asks the user first for the passkey.
    The MFA pages do not offer the passkey. The MFA step asks for the user's
    default provider if it is active, otherwise for the first active provider
    in the order the providers are registered (TOTP, then Passkey, then the
    recovery codes, unless other extensions add providers); it does so whenever the user
    has an active provider, whether MFA is required or not. When that provider
    is the passkey, TYPO3 refuses it and the user cannot complete the MFA
    step; the view shows this conflict as an error then. Such a user can sign
    in only with a passkey login that counts as second factor
    (``skipMfaOnPasskeyAuth`` on, ``userVerification`` set to ``required``, a
    registered passkey, another active provider that the Core offers the
    user, and no offered provider that is locked). A user whose only active
    provider is the passkey cannot sign in. With ``userVerification`` set
    to ``preferred`` or ``discouraged``, a passkey login counts only when
    the authenticator verified the user, so the view does not count on it
    and says the user cannot sign in.
    Only the passkey is checked here: when the MFA step asks first for
    another provider that the user may not use, :ref:`Users whose MFA step
    asks for a provider that is not offered <mfa-diagnosis-not-offered>`
    lists the user.
    Administrators are not limited by the :guilabel:`MFA providers` field,
    only by TSconfig.

Passkeys are enforced, but another MFA provider is recommended
    A group enforces passkeys (level :guilabel:`Required` or
    :guilabel:`Enforced`), MFA is required, the passkey is allowed, the user
    has no active MFA provider yet, and the recommended provider, from TSconfig
    or from ``recommendedMfaProvider``, is another one. The MFA setup that
    recommends it opens only for users without an active provider. These users
    set up that provider first and register a passkey afterwards. The enforcement level comes from the groups assigned in the
    user record, without subgroups, hidden groups and suspended groups, as at
    login; the conflict names only these groups as where the enforcement is
    set.

..  _mfa-diagnosis-not-offered:

Users whose MFA step asks for a provider that is not offered
    The MFA step asks for the user's default provider if it is active,
    otherwise for the first active provider, and the core does not offer the
    user that provider. A provider is offered when the :guilabel:`MFA providers`
    of one of the user's groups allow it (administrators pass) and
    :typoscript:`auth.mfa.disableProviders` does not list it, for
    administrators too. TYPO3 refuses a provider it does not offer before it
    shows any other provider, so the user cannot complete the MFA step after a
    password login. A passkey login skips the MFA step only where it counts as
    the second factor, which needs another active provider that is offered.
    The view reports an error. The note of each
    user names the provider the MFA step asks for first with the reason it is
    not offered: not in the :guilabel:`MFA providers` of the user's groups,
    disabled in :typoscript:`auth.mfa.disableProviders`, or both. It names
    the user's other active providers that are not offered as well. A user
    whose MFA step asks first for the passkey while the passkey is not allowed
    is listed under "The passkey is not allowed where MFA needs it" instead.
    The :ref:`MFA fix <mfa-fix>` does not resolve this conflict. Allow the
    provider in the :guilabel:`MFA providers` of one of the user's groups,
    remove it from :typoscript:`auth.mfa.disableProviders` in the TSconfig
    that sets it, or deactivate it for the user in the backend user record.
    A user can also choose another default provider in the MFA module, but
    only while signed in; for a user who cannot sign in, an administrator has
    to deactivate the provider in the backend user record.

Users with a locked MFA provider
    A provider that the Core offers the user is locked, for example after
    three failed attempts. A locked provider that the Core does not offer the
    user is not listed. A passkey login of such a user does not count as the
    second factor; the
    user answers the challenge of an unlocked provider until the user unlocks
    the locked one in their own MFA settings or an administrator deactivates
    it in the user record, which offers deactivation only.

A passkey login does not count as second factor
    ``skipMfaOnPasskeyAuth`` is off while MFA is required for users who have a
    passkey. They answer the MFA challenge after each passkey login.

A passkey login counts as second factor only with user verification
    ``skipMfaOnPasskeyAuth`` is on, but ``userVerification`` is
    ``preferred`` or ``discouraged``, while MFA is required for users who
    have a passkey. A passkey login counts as second factor only when the
    authenticator verified the user, for example by fingerprint or PIN; after
    a passkey login without user verification, these users answer the MFA
    challenge.

Users without an email address cannot confirm the MFA setup
    The extension setting ``mfaSetupEmailConfirmation`` is on, and the user
    has no active MFA provider and no valid address in the field
    :guilabel:`Email` of the user record. The code of the confirmation goes to
    that address, so the user cannot set up a second factor. The view reports
    an error when MFA is required for the user, because the user then cannot
    sign in, and a warning otherwise. An administrator enters an address in the
    user record; the :ref:`MFA fix <mfa-fix>` does not change it. Users who
    already have an active provider are not listed.

A setting is overridden at runtime
    ``recommendedMfaProvider`` or one of the four extension settings has a
    runtime value other than the stored one. A change in
    :file:`settings.php` or in the extension configuration has no effect until
    the overriding file is changed.

Users the view cannot evaluate
==============================

Users whose MFA data cannot be read
    The field ``mfa`` of the user record holds JSON that is not an object
    of MFA providers, for example ``0`` or ``{"totp":1}``. TYPO3 cannot
    read it either. The view lists these users with a link to the record and
    leaves them out of the conflicts.

Users whose passkey enforcement is unknown
    A group of the user has a passkey enforcement value that is not one of
    the known levels. The table of backend groups marks the value as invalid.
    The view lists these users and does not check the conflict about enforced
    passkeys for them.

Limits
======

The view evaluates active backend users: not deleted, not disabled, start
time reached and end time not passed, as at login. The TYPO3
core builds each user's TSconfig as at login: from
:file:`Configuration/user.tsconfig` of extensions and
``BE.defaultUserTSconfig`` (TYPO3 v12 and v13 only), from the user's
groups, subgroups included, from the user record, and on TYPO3 v14 from the
files that the field ``tsconfig_includes`` of the groups and the user record
names. TSconfig conditions are evaluated for the signed-in administrator, not
for the listed user.
