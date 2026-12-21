..  Copyright (c) 2025-2026 Lufox Digital GmbH
..  SPDX-License-Identifier: GPL-2.0-or-later

..  include:: ../Includes.rst.txt

..  _mfa-fix:

================
Fix MFA settings
================

..  versionadded:: 1.2.0

The :guilabel:`Fix MFA settings` view changes the MFA settings toward a goal
the administrator chooses. It first shows every change with the value now and
the value after the fix, and writes only after a second confirmation.

..  figure:: /Images/Administration/MfaFix.png
    :alt: Preview of the fix "The passkey counts as second factor" with the
        changes to the system settings and the backend groups and the button
        that applies them
    :class: with-border with-shadow
    :zoom: lightbox

    The preview of a fix, opened from a conflict of the MFA view.

Open it from the :ref:`MFA view <mfa-diagnosis>`: :guilabel:`Preview the fix`
at a conflict opens the preview with the goal that resolves it, and
:guilabel:`Fix MFA settings` at the top of the view opens the form to choose a
goal.

Goals
=====

The passkey counts as second factor
    *   Sets :php:`$GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider']`
        to ``passkey``.
    *   Turns on the extension setting ``skipMfaOnPasskeyAuth``, so that a
        passkey login with user verification counts as the second factor.
    *   Adds ``passkey`` to the field :guilabel:`MFA providers` of each
        backend group that lists providers and does not list the passkey.
    *   Shows the TSconfig change for each group, user or global TSconfig that
        disables the passkey (:typoscript:`auth.mfa.disableProviders`) or
        recommends another provider (:typoscript:`auth.mfa.recommendedProvider`).
        The module does not edit TSconfig; change it where it is set.

Passkey enforcement for a group
    Sets the passkey enforcement level of one backend group and, for the level
    :guilabel:`Required`, the grace period of 1 to 365 days. The other levels
    have no grace period: the form checks the field only while
    :guilabel:`Required` is selected, and the module leaves the stored grace
    period as it is.

Groups without MFA providers
----------------------------

TYPO3 allows a user the providers that the user record and all of its groups
list together. A group whose field :guilabel:`MFA providers` is empty adds
none. A user whose groups all list none can set up no MFA provider, unless the
user is an administrator.

The fix leaves such groups as they are, because adding the passkey there would
allow a provider that the group does not allow today. The preview lists these
groups as :guilabel:`Left unchanged`, and lists the users who stay without the
passkey under :guilabel:`Users for whom the passkey stays not allowed`. To include them, add
the passkey to their group record.

Preview and confirmation
========================

The preview lists each change with:

*   the target: a system setting (path in :file:`config/system/settings.php`),
    an extension setting, a backend group (title and uid, linked to the record)
    or TSconfig,
*   the value now and the value after the fix,
*   what happens on confirmation: :guilabel:`Will be written`,
    :guilabel:`Apply by hand` (with the code), :guilabel:`Not allowed for you`
    or :guilabel:`Left unchanged`.

:guilabel:`Apply` writes exactly the changes of the preview. Before it writes,
the module computes the changes again. If any value differs from the preview,
because someone else changed it in the meantime, it writes nothing and shows
the new preview with a notice.

Applying asks for the password in the TYPO3 sudo mode dialog (or a passkey,
see :ref:`usage-sudo-mode`). The confirmation counts for the user management of
TYPO3, so the group records are saved without a second dialog.

After applying, the module lists each change as written or not written, with
the reason. It reads every value back and reports a value as written only when
the stored value equals the new value.

The result page then compares each written system or extension setting with
the value in effect, which TYPO3 loads again for that page. A file loaded after
:file:`config/system/settings.php`, such as
:file:`config/system/additional.php`, can set the old value again; the preview
cannot see this when that file sets the same value that :file:`settings.php`
held. Such a setting is marked :guilabel:`Written, not in effect`, with the
value that applies and the line for :file:`config/system/additional.php`.

Who can change what
===================

System settings and extension settings
    System maintainers only. The module writes them into
    :file:`config/system/settings.php`. A value that a file loaded later, such
    as :file:`config/system/additional.php`, overrides at runtime is not
    written, because the stored value would have no effect. A
    :file:`settings.php` that the web server cannot write is not written
    either. In both cases the preview shows the line for
    :file:`config/system/additional.php`:

    ..  code-block:: php
        :caption: config/system/additional.php

        $GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider'] = 'passkey';

Backend groups
    Administrators. The module saves group records through the TYPO3
    DataHandler, so the record history and the reference index stay correct.

TSconfig
    Never written. The preview shows the line to add, for example:

    ..  code-block:: typoscript
        :caption: TSconfig of the group or user

        auth.mfa.disableProviders := removeFromList(passkey)

Limits
======

*   The module compares the values of the preview with the values at the time
    of the confirmation. A change by someone else between that comparison and
    the write, a fraction of a second later, is not detected.
*   The values are compared as they are stored. A group that the DataHandler
    refuses to save (for example because of missing permissions) is reported
    as not written with the message of the DataHandler.
