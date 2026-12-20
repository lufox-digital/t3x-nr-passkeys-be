<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

/**
 * Why a change is not written, or why a write failed.
 */
enum MfaFixReason: string
{
    case None = '';

    /** The value is set while TYPO3 boots, for example in additional.php, so a value in settings.php would not apply. */
    case RuntimeOverride = 'runtimeOverride';

    /** config/system/settings.php cannot be written by the web server. */
    case SettingsNotWritable = 'settingsNotWritable';

    /** Only system maintainers may change settings.php and the extension configuration. */
    case NeedsSystemMaintainer = 'needsSystemMaintainer';

    /** Only administrators may change backend group records. */
    case NeedsAdministrator = 'needsAdministrator';

    /**
     * The group lists no MFA provider. The core allows a user the union of the
     * lists of the user's groups, so an empty list adds nothing; adding the
     * passkey would turn it into a list and allow the passkey alone.
     */
    case EmptyProviderList = 'emptyProviderList';

    /** TSconfig is not edited by the module. */
    case TsConfigNotEdited = 'tsConfigNotEdited';

    /** The write was attempted and the value read back differs from the new value. */
    case WriteFailed = 'writeFailed';
}
