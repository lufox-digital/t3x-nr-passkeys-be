<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

/**
 * Where an MFA-related value is set.
 */
enum MfaSettingSource: string
{
    /** Not set anywhere: the default of the TYPO3 core or the extension applies. */
    case Default = 'default';

    /** Stored in config/system/settings.php. */
    case SettingsFile = 'settingsFile';

    /**
     * Set while TYPO3 boots, for example in config/system/additional.php, to a
     * value other than the stored one.
     */
    case Runtime = 'runtime';

    /** A field of a backend group record (mfa_providers, passkey_enforcement). */
    case GroupRecord = 'groupRecord';

    /** The TSconfig field of a backend group record. */
    case GroupTsConfig = 'groupTsConfig';

    /** The TSconfig field of a backend user record. */
    case UserTsConfig = 'userTsConfig';

    /**
     * Not set in the TSconfig field of a group or the user record. The value
     * comes from user TSconfig of an extension (Configuration/user.tsconfig),
     * from BE.defaultUserTSconfig (read by TYPO3 v12 and v13) or from a file
     * the field tsconfig_includes of the user or a group record names (TYPO3
     * v14). Included files are not parsed, so the source stays open among
     * these.
     */
    case GlobalTsConfig = 'globalTsConfig';

    /** The extension configuration of nr_passkeys_be, stored in settings.php. */
    case ExtensionConfiguration = 'extensionConfiguration';

    public function labelKey(): string
    {
        return 'mfaDiagnosis.source.' . $this->value;
    }
}
