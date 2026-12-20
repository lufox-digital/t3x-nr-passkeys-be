<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Authentication\Mfa;

use JsonException;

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
 */
final readonly class PasskeyMfaChoice
{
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

        // The same reading as PasskeyMfaProvider::isActive(), which the core calls.
        return is_array($entry) && (bool) ($entry['active'] ?? false);
    }
}
