<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Dto;

/**
 * The installation-wide MFA settings and the registered MFA providers.
 */
final readonly class MfaSystemPolicy
{
    /**
     * @param list<MfaSetting>               $extensionSettings skipMfaOnPasskeyAuth, disablePasswordLogin, userVerification, mfaSetupEmailConfirmation
     * @param array<string, MfaProviderInfo> $providers         Registered providers in the core's order, keyed by identifier
     */
    public function __construct(
        public MfaSetting $requireMfa,
        public MfaSetting $recommendedMfaProvider,
        public array $extensionSettings,
        public bool $skipMfaOnPasskeyAuth,
        public array $providers,
    ) {}

    public function requireMfaLevel(): int
    {
        return (int) $this->requireMfa->effectiveValue;
    }

    public function isMfaSetupEmailConfirmation(): bool
    {
        return $this->extensionSetting('EXTENSIONS/nr_passkeys_be/mfaSetupEmailConfirmation')?->effectiveValue === '1';
    }

    public function extensionSetting(string $path): ?MfaSetting
    {
        foreach ($this->extensionSettings as $setting) {
            if ($setting->path === $path) {
                return $setting;
            }
        }

        return null;
    }
}
