<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * The MFA-related settings of one backend group record.
 */
final readonly class MfaGroupSettings
{
    public function __construct(
        public int $uid,
        public string $title,
        public bool $hidden,
        /** Comma-separated provider identifiers of the field mfa_providers, as stored. */
        public string $mfaProviders,
        /** auth.mfa.* of the group's own TSconfig field. */
        public MfaTsConfig $tsConfig,
        public string $enforcement,
        public int $gracePeriodDays,
        /** Field passkey_suspended_until: while in the future, the group's enforcement does not count. */
        public int $suspendedUntil = 0,
        /** Comma-separated TSconfig files of the field tsconfig_includes (TYPO3 v14), as stored. */
        public string $tsConfigIncludes = '',
    ) {}

    /**
     * @return list<string>
     */
    public function mfaProviderList(): array
    {
        return GeneralUtility::trimExplode(',', $this->mfaProviders, true);
    }

    /**
     * @return list<string>
     */
    public function tsConfigIncludeList(): array
    {
        return GeneralUtility::trimExplode(',', $this->tsConfigIncludes, true);
    }
}
