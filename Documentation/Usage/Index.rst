..  Copyright (c) 2025-2026 Lufox Digital GmbH
..  SPDX-License-Identifier: GPL-2.0-or-later

..  include:: ../Includes.rst.txt

..  _usage:

=====
Usage
=====

Registering a passkey
=====================

Before you can use passwordless login, you need to register at least
one passkey:

1. Log in to the TYPO3 backend with your regular password.
2. Go to :guilabel:`User Settings` (click your avatar in the
   top-right corner).
3. Find the **Passkeys** section.
4. Enter a descriptive name in the text field (e.g. "MacBook TouchID"
   or "Office YubiKey"). The default is "Passkey".
5. Click :guilabel:`Add Passkey`.
6. Your browser will prompt you to create a passkey using your
   preferred authenticator (TouchID, Windows Hello, YubiKey, etc.).
7. After successful registration the passkey appears in the list and
   the name input resets for the next registration.

..  figure:: /Images/UserSettings/PasskeyManagement.png
    :alt: User Settings page with Passkeys management section
    :class: with-border with-shadow
    :zoom: lightbox

    Manage your passkeys in the User Settings module.

You can register multiple passkeys for the same account -- for
example, one on your laptop and one on a hardware security key.

Logging in with a passkey
=========================

Discoverable login (default)
----------------------------

With :confval:`discoverableLoginEnabled` enabled (the default):

1. Navigate to the TYPO3 backend login page.
2. The browser may automatically show available passkeys in an
   autofill dropdown (Conditional UI).
3. Select your passkey.
4. Verify with your authenticator.
5. You are logged in without typing a username.

..  note::

    Discoverable login requires that the passkey was registered as a
    *resident credential* (stored on the authenticator). Most modern
    authenticators do this by default.

Username-first flow
-------------------

When :confval:`discoverableLoginEnabled` is set to ``false``:

1. Navigate to the TYPO3 backend login page.
2. Enter your **username**.
3. Click :guilabel:`Sign in with a passkey`.
4. Your browser will prompt you to verify with your authenticator.
5. Upon successful verification, you are logged in.

..  figure:: /Images/Login/LoginPageUsernameFirst.png
    :alt: Login form with username filled and passkey button
        ready
    :class: with-border with-shadow
    :width: 200px
    :zoom: lightbox

    Enter your username, then click Sign in with a passkey.

Error handling
--------------

If a passkey login fails (for example, the server cannot verify the
assertion), a passkey-specific error message is shown on the login
page:

..  figure:: /Images/Login/LoginPagePasskeyError.png
    :alt: Login form showing passkey authentication failed
        error
    :class: with-border with-shadow
    :width: 200px
    :zoom: lightbox

    A clear error message tells you the passkey was not accepted.

..  note::

    A passkey is itself multi-factor (device possession plus a biometric or
    PIN), so by default the extension **skips** TYPO3's additional MFA challenge
    after a successful passkey login, provided you have already set up an MFA
    method such as TOTP or the passkey itself. If your administrator requires
    MFA and you have not set one up yet, TYPO3 asks you to do so once, also
    after a passkey login. Choose :guilabel:`Passkey` there, see
    :ref:`usage-passkey-mfa`. This is controlled by the
    ``skipMfaOnPasskeyAuth`` setting, which is enabled by default. If an
    administrator disables it, you will also complete TYPO3's MFA verification
    after passkey authentication. Password logins follow TYPO3's MFA
    configuration.

..  _usage-passkey-mfa:

Using a passkey as second factor
================================

TYPO3 can require a second factor (MFA) for backend users. The MFA setup
page then offers :guilabel:`Passkey` beside the authenticator app (TOTP).

..  figure:: /Images/Mfa/MfaSelectionWithPasskey.png
    :alt: MFA setup page offering the time-based one-time password and
        Passkey
    :class: with-border with-shadow
    :zoom: lightbox

    The MFA setup page offers the passkey beside TOTP.

1.  Select :guilabel:`Passkey` on the MFA setup page, or in
    :guilabel:`User Settings > Multi-factor authentication`.
2.  Select the setup button.

    -   If you already have a passkey, your browser asks you to confirm one
        of your passkeys with your fingerprint, face or PIN.
    -   If you have no passkey yet, your browser asks you to create one. It
        appears in :guilabel:`User Settings > Passkeys` like every other
        passkey.

To add another passkey later, select :guilabel:`Edit / Change` on the card
:guilabel:`Passkey`, see :ref:`usage-manage-passkeys`.

..  figure:: /Images/Mfa/MfaSetupPasskey.png
    :alt: Passkey setup page with a field for the name of the new passkey
    :class: with-border with-shadow
    :zoom: lightbox

    Without a passkey, the setup creates your first one.

From then on, a password login asks for your passkey as second factor. A
passkey login usually needs no second step, because the passkey already
confirmed you with your fingerprint, face or PIN. The MFA challenge still
follows a passkey login when :confval:`skipMfaOnPasskeyAuth` is disabled,
when the authenticator did not confirm user verification, or when one of
your MFA providers is locked.

Registering a passkey in :guilabel:`User Settings > Passkeys` alone does not
make it your second factor. Only choosing it on the MFA page does, so a
password login without your device keeps working until you choose it,
unless the configuration blocks password login for users with a passkey:
:confval:`disablePasswordLogin`, or a group enforcement of
:guilabel:`Enforced` (or :guilabel:`Required` after the grace period).

The second factor always needs user verification (PIN or biometric). A
security key that only confirms presence by touch cannot be used for it,
and the setup refuses to create one. A passkey added later, in the user
settings or on the edit page of the provider, can be such a key. The
extension stores for each passkey whether the authenticator did user
verification: at the registration, and at every use that carried it. A use without it changes nothing. While the passkey is
your second factor, you cannot remove a passkey that can confirm you with
PIN or biometric when no other passkey of yours is known to do so. The
refusal tells you to register a passkey that does so first, or to
deactivate the passkey as your second factor. This rule does not apply to
a passkey known to confirm presence only; the protection of your last
passkey, described below, still does. A passkey stored before the extension recorded this has
an unknown flag and counts as able to pass. The flag becomes known at the
first use with PIN or biometric, so the rule cannot recognise a touch-only
key among these.
After three failed attempts, the passkey second factor is locked until it
is unlocked in the MFA module.

The passkey stays your second factor until you deactivate it in the MFA
module. While it is active, you cannot remove your last passkey, even if
other MFA providers are active: deactivate the passkey as your second
factor in the MFA module first, or add a replacement passkey. If an
administrator revokes your last passkey, a password login asks for a
passkey you no longer have. The challenge page says so and stays open, as
it does in a browser without passkey support. Sign in with another method,
such as recovery codes, or ask an administrator to deactivate the passkey as
your second factor.

..  _usage-manage-passkeys:

Managing your passkeys
======================

Your passkeys are one list, shown in two places:

- :guilabel:`User Settings > Passkeys`
- the edit page of the MFA provider: open
  :guilabel:`User Settings > Multi-factor authentication` and select
  :guilabel:`Edit / Change` on the card :guilabel:`Passkey`. The button is
  there while the passkey is your second factor.

..  versionadded:: 1.4.0

    The passkey list on the edit page of the MFA provider.

..  figure:: /Images/Mfa/MfaEditPasskeys.png
    :alt: Edit page of the MFA provider Passkey with two passkeys, a field for
        the name of a new passkey and the button Add Passkey
    :class: with-border with-shadow
    :zoom: lightbox

    Add another passkey on the edit page of the MFA provider.

In both places you can:

- **Add** a passkey: enter a name and select :guilabel:`Add Passkey`.
- **View** all your registered passkeys with their labels, creation
  dates, and last-used timestamps.
- **Rename** a passkey: select :guilabel:`Rename`, enter a new name (max 128
  characters) and press Enter. Escape keeps the old name.
- **Remove** a passkey you no longer need.

Each change is saved at once, after TYPO3 asked you to confirm your identity.
The button :guilabel:`Save` of the page does not change your passkeys. On the edit page
of the MFA provider it only stores :guilabel:`Use as default provider`, and its
success message is about that setting.

TYPO3 asks for your default provider first after a password login.
:guilabel:`User Settings` names it above the passkeys, and a star marks it on the MFA
overview.

An administrator who switched to your user sees the list, but cannot add,
rename or remove a passkey.

..  important::

    If :confval:`disablePasswordLogin` is enabled, or your passkey is your
    second factor, you cannot remove your last remaining passkey. This
    prevents you from locking yourself out of the system.

Fallback to password login
==========================

By default, password login remains available. If a user does not have
a passkey registered or their authenticator is unavailable, they can
still log in with their regular TYPO3 password.

This fallback can be disabled with the
:confval:`disablePasswordLogin` setting.

When passkey setup is required
==============================

Your administrator may configure passkey enforcement for your user group.
When this happens, you will see an interstitial page after logging in that
prompts you to register a passkey.

The interstitial page explains the benefits of passkeys and offers two options:

- :guilabel:`Set up now` -- Takes you directly to
  :guilabel:`User Settings > Passkeys` where you can register a passkey
  (see :ref:`usage` above).
- :guilabel:`Skip for now` -- Dismisses the prompt for the current session.
  This option is only available during the grace period.

..  note::

    The grace period is a window (e.g. 14 days) set by your administrator.
    During this time, you can skip the setup prompt and continue working.
    A countdown shows how many days remain: *"You have N days remaining to
    set up your passkey."*

Once the grace period expires, the :guilabel:`Skip for now` option disappears
and you must register a passkey before you can access the TYPO3 backend.

..  tip::

    Register your passkey early, even during the grace period. Passkeys
    provide stronger security than passwords and make logging in faster --
    a single touch or glance replaces typing a password.

If your group's enforcement level is set to **Enforced**, there is no grace
period at all. The setup prompt appears immediately after login and cannot be
skipped.

..  _usage-sudo-mode:

Confirming sensitive operations with a second factor
====================================================

Before a sensitive operation -- changing a password, creating an
administrator, editing group permissions, setting up MFA -- TYPO3 asks you to
confirm your identity again. If you have a passkey, the dialog shows
:guilabel:`Confirm with passkey` above the password field. One touch or glance
confirms the operation; you do not need to type your password.

If you have set up an authenticator app (TOTP) as second factor, the dialog
also shows the field :guilabel:`Code from your authenticator app`, provided
that your groups and the TSconfig allow this provider. Enter the six digits and
select :guilabel:`Confirm with code`. This is the way for an account without a
password you know, for example when you sign in through an identity provider:
confirm with the code once and register a passkey.

..  versionadded:: 1.3.0

    The confirmation with the code of an authenticator app.

The password field stays available, for example when your second factor is not
at hand. The install tool password mode for system maintainers is not affected.

..  important::

    Both need TYPO3 12.4.32, 13.4.13, 14.3.0 or later. Older patch
    levels of TYPO3 12 and 13 have no way for an extension to confirm the
    dialog, so the dialog shows the password field only.

..  note::

    The passkey button always requires user verification (PIN,
    fingerprint or face), whatever the ``userVerification`` setting for
    login is. It is bound to your current session and to the one
    operation the dialog asked for; it cannot be reused.

..  warning::

    Wrong codes count as they do at the login. After three wrong codes in a
    row TYPO3 locks the authenticator app, also for your next login. Another
    second factor or an administrator then has to help you in.

Confirming your email address when you set up a second factor
=============================================================

When the administrator turned on the confirmation by email, TYPO3 asks for a
code before you set up a second factor: in the setup after login, in the MFA
module and when you add a passkey to your list.

1. Select :guilabel:`Send code`. The code arrives at the email address of
   your account and is valid for 10 minutes.
2. Enter the six digits and select :guilabel:`Confirm`.
3. Continue with the setup. After the confirmation you may set up factors for
   15 minutes without a new code.

If your account has no email address, the page says so and no factor can be
set up. Ask an administrator to add the address to your account. After five
wrong entries the code is void and you request a new one.
