<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;

/**
 * One conflict found, with where the causing values are set and the users it
 * applies to.
 */
final readonly class MfaConflictFinding
{
    /**
     * @param list<MfaSettingOrigin> $origins
     * @param list<MfaAffectedUser>  $users
     */
    public function __construct(public MfaConflict $conflict, public array $origins, public array $users) {}
}
