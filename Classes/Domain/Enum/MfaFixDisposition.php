<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

/**
 * What the MFA fix does with one change.
 */
enum MfaFixDisposition: string
{
    /** The module writes the change after the confirmation. */
    case Write = 'write';

    /** The module writes nothing and shows the code to apply the change by hand. */
    case Snippet = 'snippet';

    /** The module writes nothing because the signed-in user may not make the change. */
    case Denied = 'denied';

    /** The module leaves the value as it is, for the reason given. */
    case Skipped = 'skipped';
}
