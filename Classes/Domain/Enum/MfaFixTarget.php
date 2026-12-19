<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

/**
 * Where a change of the MFA fix is stored.
 */
enum MfaFixTarget: string
{
    /** A value of config/system/settings.php below SYS, BE or similar. */
    case SystemSetting = 'systemSetting';

    /** A setting of the extension configuration of nr_passkeys_be. */
    case ExtensionSetting = 'extensionSetting';

    /** A field of a backend group record. */
    case GroupRecord = 'groupRecord';

    /** User TSconfig. The module never edits it and shows the change as a snippet. */
    case TsConfig = 'tsConfig';
}
