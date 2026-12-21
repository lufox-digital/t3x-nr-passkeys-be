<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_diff;
use function array_intersect;
use function array_values;
use function in_array;

/**
 * A user a conflict applies to, with the providers the core allows the user.
 */
final readonly class MfaAffectedUser
{
    /**
     * @param list<string> $allowedProviders
     * @param string       $recommendedProvider The provider the core recommends to the user; empty when it recommends none
     * @param bool         $mfaRequired         Whether MFA is required for the user (BackendUserAuthentication::isMfaSetupRequired())
     */
    public function __construct(
        public MfaUserFacts $user,
        public array $allowedProviders,
        public string $recommendedProvider,
        public bool $mfaRequired = false,
    ) {}

    /**
     * The core MFA step asks first for the passkey, and the passkey is not
     * allowed for the user. The core then refuses the MFA request
     * (MfaController, exception 1611879242), so the MFA step cannot be
     * completed. Only the passkey is checked here, not other providers.
     */
    public function isPasskeyChallengedButNotAllowed(): bool
    {
        return $this->user->firstProvider === MfaConflict::PASSKEY_PROVIDER && !in_array(MfaConflict::PASSKEY_PROVIDER, $this->allowedProviders, true);
    }

    /**
     * Whether the user has an active provider the core allows the user. A
     * passkey login counts as second factor only then
     * (PasskeyLoginCompletion::mayCreditMfa()).
     */
    public function hasOfferedActiveProvider(): bool
    {
        return array_intersect($this->user->activeProviders, $this->allowedProviders) !== [];
    }

    /**
     * The provider the core MFA step asks for is not offered to the user. The
     * core then refuses the MFA request before it renders any alternative
     * (MfaController, exception 1611879242), so the MFA step cannot be
     * completed whichever other providers are active.
     */
    public function isFirstProviderNotOffered(): bool
    {
        return $this->user->firstProvider !== '' && !in_array($this->user->firstProvider, $this->allowedProviders, true);
    }

    /**
     * The active providers of the user that the core does not offer the user.
     *
     * @return list<string>
     */
    public function unofferedActiveProviders(): array
    {
        return array_values(array_diff($this->user->activeProviders, $this->allowedProviders));
    }

    /**
     * Whether the groups of the user do not allow the provider
     * (AbstractMfaController: check('mfa_providers') passes for administrators).
     */
    public function isMissingFromGroups(string $identifier): bool
    {
        return !$this->user->isAdmin && !GeneralUtility::inList($this->user->groupMfaProviders, $identifier);
    }

    /**
     * Whether the TSconfig of the user disables the provider (auth.mfa.disableProviders).
     */
    public function isDisabledByTsConfig(string $identifier): bool
    {
        return $this->user->mergedTsConfig->disables($identifier);
    }

    /**
     * The locked providers of the user that the core allows the user. Only
     * these keep a passkey login from counting as second factor.
     *
     * @return list<string>
     */
    public function offeredLockedProviders(): array
    {
        return array_values(array_intersect($this->user->lockedProviders, $this->allowedProviders));
    }
}
