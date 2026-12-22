<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderPropertyManager;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderRegistry;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function is_array;
use function is_string;

/**
 * Checks the code of the user's authenticator app for the sudo-mode dialog.
 *
 * The TOTP provider of the core does the work, so a code counts here exactly
 * as it does at the login: the provider must be active and allowed for the
 * user, a wrong code counts as an attempt, and the core locks the provider after
 * three of them.
 */
final readonly class SudoModeTotpService
{
    private const PROVIDER = 'totp';

    public function __construct(private MfaProviderRegistry $mfaProviderRegistry) {}

    /**
     * Whether the user has set up an authenticator app, may use it, and it is
     * not locked.
     */
    public function isAvailable(BackendUserAuthentication $backendUser): bool
    {
        if (!$this->mfaProviderRegistry->hasProvider(self::PROVIDER) || !$this->isAllowed($backendUser)) {
            return false;
        }

        $provider        = $this->mfaProviderRegistry->getProvider(self::PROVIDER);
        $propertyManager = MfaProviderPropertyManager::create($provider, $backendUser);

        return $provider->isActive($propertyManager) && !$provider->isLocked($propertyManager);
    }

    /**
     * The conditions under which the MFA pages of the core offer a provider
     * (AbstractMfaController): the group field and the user TSconfig.
     */
    private function isAllowed(BackendUserAuthentication $backendUser): bool
    {
        if (!$backendUser->check('mfa_providers', self::PROVIDER)) {
            return false;
        }

        $auth     = $backendUser->getTSConfig()['auth.'] ?? null;
        $mfa      = is_array($auth) ? $auth['mfa.'] ?? null : null;
        $disabled = is_array($mfa) ? $mfa['disableProviders'] ?? null : null;

        return !is_string($disabled) || !GeneralUtility::inList($disabled, self::PROVIDER);
    }

    /**
     * Whether the code is one the app shows now. Call isAvailable() first.
     */
    public function verify(ServerRequestInterface $request, BackendUserAuthentication $backendUser, string $code): bool
    {
        $provider = $this->mfaProviderRegistry->getProvider(self::PROVIDER);

        // The provider reads the code from the query before the body.
        return $provider->verify(
            $request->withQueryParams([self::PROVIDER => $code]),
            MfaProviderPropertyManager::create($provider, $backendUser),
        );
    }
}
