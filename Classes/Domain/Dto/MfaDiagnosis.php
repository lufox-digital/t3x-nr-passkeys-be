<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

/**
 * Result of the MFA diagnosis: settings, groups and the conflicts between
 * them and the passkey enforcement.
 */
final readonly class MfaDiagnosis
{
    /**
     * @param list<MfaGroupSettings>   $groups
     * @param list<MfaConflictFinding> $conflicts
     * @param list<MfaUserFacts>       $users           The evaluated users
     * @param list<MfaUnreadableUser>  $unreadableUsers Active users left out because their MFA data cannot be read
     */
    public function __construct(
        public MfaSystemPolicy $policy,
        public array $groups,
        public array $conflicts,
        public int $evaluatedUsers,
        public array $users = [],
        public array $unreadableUsers = [],
    ) {}
}
