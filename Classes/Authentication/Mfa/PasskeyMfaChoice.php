<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Authentication\Mfa;

use JsonException;
use TYPO3\CMS\Core\Authentication\AbstractUserAuthentication;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderPropertyManager;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderRegistry;

use function is_array;
use function is_string;
use function json_decode;

use const JSON_THROW_ON_ERROR;

/**
 * Reads from a be_users record whether the user chose the MFA provider "Passkey".
 *
 * The core stores the MFA providers of a user as JSON in the column "mfa". The
 * entry of the provider "Passkey" exists from its activation until its
 * deactivation and then holds "active": true.
 *
 * isOnlySecondFactor() asks the registered MFA providers whether another one
 * is active and unlocked, because only the providers know that: recovery
 * codes, for example, are locked once no code is left.
 */
final readonly class PasskeyMfaChoice
{
    public function __construct(private MfaProviderRegistry $mfaProviderRegistry) {}

    /**
     * @param array<array-key, mixed> $userRecord
     */
    public function isChosen(array $userRecord): bool
    {
        $mfa = $userRecord['mfa'] ?? null;

        if (!is_string($mfa) || $mfa === '') {
            return false;
        }

        try {
            $providers = json_decode($mfa, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return false;
        }

        if (!is_array($providers)) {
            return false;
        }

        $entry = $providers[PasskeyMfaProvider::IDENTIFIER] ?? null;

        return is_array($entry) && ($entry['active'] ?? false) === true;
    }

    /**
     * Whether the passkey is the only way through the MFA challenge of the user:
     * the user chose it, and no other MFA provider is active and unlocked.
     */
    public function isOnlySecondFactor(AbstractUserAuthentication $user): bool
    {
        if (!is_array($user->user) || !$this->isChosen($user->user)) {
            return false;
        }

        foreach ($this->mfaProviderRegistry->getActiveProviders($user) as $identifier => $provider) {
            if ($identifier !== PasskeyMfaProvider::IDENTIFIER && !$provider->isLocked(MfaProviderPropertyManager::create($provider, $user))) {
                return false;
            }
        }

        return true;
    }
}
