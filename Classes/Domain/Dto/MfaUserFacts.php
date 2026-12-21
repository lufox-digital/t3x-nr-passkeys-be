<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * What the MFA view knows about one active backend user.
 */
final readonly class MfaUserFacts
{
    /** Passkey enforcement level; null when it is unknown (an invalid value in a group of the user). */
    public ?EnforcementLevel $enforcement;

    /**
     * @param list<int>        $groupUids            Groups of the user including subgroups, in the order the core resolves them
     * @param string           $groupMfaProviders    Union of mfa_providers of those groups, as the core builds it in fetchGroupData()
     * @param list<string>     $activeProviders      Identifiers of active MFA providers (each provider's own isActive())
     * @param list<string>     $lockedProviders      Identifiers of locked MFA providers (each provider's own isLocked())
     * @param EnforcementLevel $enforcement          Passkey enforcement level as EnforcementService::getStatus() resolves it
     * @param string           $firstProvider        Provider the core MFA step asks for first (MfaProviderRegistry::getFirstAuthenticationAwareProvider()); empty without an active provider
     * @param string           $tsConfigIncludes     Comma-separated TSconfig files of the user record's field tsconfig_includes (TYPO3 v14), as stored
     * @param bool             $enforcementKnown     False when a group of the user holds an invalid enforcement value: then the level is unknown and $this->enforcement is null
     * @param list<int>        $enforcementGroupUids Groups that decide the enforcement level, by the rule of EnforcementService::getStatus(): the groups of the user record itself, without subgroups, hidden and suspended groups
     * @param bool             $hasValidEmail        Whether the email field of the record holds an address the code mail accepts (GeneralUtility::validEmail(), as EmailConfirmationService checks it)
     */
    public function __construct(
        public int $uid,
        public string $username,
        public bool $isAdmin,
        public bool $isSystemMaintainer,
        public array $groupUids,
        public string $groupMfaProviders,
        public MfaTsConfig $mergedTsConfig,
        public MfaTsConfig $ownTsConfig,
        public array $activeProviders,
        public array $lockedProviders,
        EnforcementLevel $enforcement,
        public bool $hasPasskeys,
        public string $firstProvider = '',
        public string $tsConfigIncludes = '',
        bool $enforcementKnown = true,
        public array $enforcementGroupUids = [],
        public bool $hasValidEmail = true,
    ) {
        $this->enforcement = $enforcementKnown ? $enforcement : null;
    }

    /**
     * @return list<string>
     */
    public function tsConfigIncludeList(): array
    {
        return GeneralUtility::trimExplode(',', $this->tsConfigIncludes, true);
    }
}
