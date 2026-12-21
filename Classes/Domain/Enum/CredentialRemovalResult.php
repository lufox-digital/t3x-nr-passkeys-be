<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

enum CredentialRemovalResult
{
    case Removed;
    case NotFound;
    case LastKey;

    /** No other passkey of the user is known to pass a challenge that requires user verification. */
    case NoUserVerifyingKeyLeft;
}
