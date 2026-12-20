<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

/**
 * An active backend user whose field be_users.mfa holds JSON that the core
 * MfaProviderPropertyManager cannot read (not an object, or a provider entry
 * that is not an object). The MFA view lists the user instead of evaluating it.
 */
final readonly class MfaUnreadableUser
{
    public function __construct(public int $uid, public string $username) {}
}
