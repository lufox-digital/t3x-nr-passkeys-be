<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Configuration;

use Netresearch\NrPasskeysBe\Utility\OriginNormalizer;

use function array_map;
use function array_unique;
use function array_values;
use function explode;
use function in_array;

/**
 * Typed, immutable value object for the extension's configuration settings.
 */
final readonly class ExtensionConfiguration
{
    private const VALID_USER_VERIFICATION = ['required', 'preferred', 'discouraged'];

    private string $userVerification;

    public function __construct(
        private string $rpId = '',
        private string $rpName = 'TYPO3 Backend',
        private string $origin = '',
        private int $challengeTtlSeconds = 120,
        string $userVerification = 'required',
        private bool $discoverableLoginEnabled = true,
        private bool $disablePasswordLogin = false,
        private bool $skipMfaOnPasskeyAuth = true,
        private int $rateLimitMaxAttempts = 10,
        private int $rateLimitWindowSeconds = 300,
        private int $lockoutThreshold = 5,
        private int $lockoutUserThreshold = 15,
        private int $lockoutDurationSeconds = 900,
        private string $allowedAlgorithms = 'ES256',
        private string $relatedOrigins = '',
        private bool $mfaSetupEmailConfirmation = false,
    ) {
        $this->userVerification = in_array($userVerification, self::VALID_USER_VERIFICATION, true) ? $userVerification : 'required';
    }

    public function getRpId(): string
    {
        return $this->rpId;
    }

    public function getRpName(): string
    {
        return $this->rpName;
    }

    public function getOrigin(): string
    {
        return $this->origin;
    }

    public function getChallengeTtlSeconds(): int
    {
        return $this->challengeTtlSeconds;
    }

    public function getUserVerification(): string
    {
        return $this->userVerification;
    }

    public function isDiscoverableLoginEnabled(): bool
    {
        return $this->discoverableLoginEnabled;
    }

    public function isDisablePasswordLogin(): bool
    {
        return $this->disablePasswordLogin;
    }

    /**
     * Whether a user-verified passkey assertion satisfies the TYPO3 MFA step.
     */
    public function isSkipMfaOnPasskeyAuth(): bool
    {
        return $this->skipMfaOnPasskeyAuth;
    }

    /**
     * Whether a code sent by email must confirm the setup of a second factor.
     */
    public function isMfaSetupEmailConfirmation(): bool
    {
        return $this->mfaSetupEmailConfirmation;
    }

    public function getRateLimitMaxAttempts(): int
    {
        return $this->rateLimitMaxAttempts;
    }

    public function getRateLimitWindowSeconds(): int
    {
        return $this->rateLimitWindowSeconds;
    }

    public function getLockoutThreshold(): int
    {
        return $this->lockoutThreshold;
    }

    /**
     * Per-username lockout threshold (without IP). Higher than per-IP threshold
     * to catch distributed attacks across multiple IPs targeting the same account.
     */
    public function getLockoutUserThreshold(): int
    {
        return $this->lockoutUserThreshold;
    }

    public function getLockoutDurationSeconds(): int
    {
        return $this->lockoutDurationSeconds;
    }

    public function getAllowedAlgorithms(): string
    {
        return $this->allowedAlgorithms;
    }

    /**
     * @return list<string>
     */
    public function getAllowedAlgorithmsList(): array
    {
        return array_map(trim(...), explode(',', $this->allowedAlgorithms));
    }

    /**
     * The related origins setting as configured (comma-separated).
     */
    public function getRelatedOrigins(): string
    {
        return $this->relatedOrigins;
    }

    /**
     * The valid related origins, normalised to scheme://host[:port] and
     * without duplicates. Entries that are not a bare origin are left out;
     * see getInvalidRelatedOrigins().
     *
     * @return list<string>
     */
    public function getRelatedOriginsList(): array
    {
        $origins = [];

        foreach ($this->splitRelatedOrigins() as $entry) {
            $origin = OriginNormalizer::normalize($entry);

            if ($origin !== null) {
                $origins[] = $origin;
            }
        }

        return array_values(array_unique($origins));
    }

    /**
     * The related origin entries that are not a bare origin and are therefore ignored.
     *
     * @return list<string>
     */
    public function getInvalidRelatedOrigins(): array
    {
        $invalid = [];

        foreach ($this->splitRelatedOrigins() as $entry) {
            if (OriginNormalizer::normalize($entry) === null) {
                $invalid[] = $entry;
            }
        }

        return $invalid;
    }

    /**
     * @return list<string>
     */
    private function splitRelatedOrigins(): array
    {
        $entries = [];

        foreach (explode(',', $this->relatedOrigins) as $entry) {
            $entry = trim($entry);

            if ($entry !== '') {
                $entries[] = $entry;
            }
        }

        return $entries;
    }
}
