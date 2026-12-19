<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

/**
 * What the administrator wants the MFA fix to reach.
 */
enum MfaFixGoal: string
{
    /**
     * The passkey counts as second factor: the MFA setup recommends it, the
     * groups that list MFA providers allow it, and a passkey login is credited
     * as MFA (skipMfaOnPasskeyAuth).
     */
    case SecondFactor = 'secondFactor';

    /** The passkey enforcement level and grace period of one group. */
    case Enforcement = 'enforcement';
}
