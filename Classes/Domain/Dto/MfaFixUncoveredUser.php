<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;

/**
 * A user for whom the passkey stays not allowed after the planned writes.
 */
final readonly class MfaFixUncoveredUser
{
    public function __construct(public int $uid, public string $username, public MfaFixReason $reason) {}
}
