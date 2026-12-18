<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Domain\Enum;

use Webauthn\PublicKeyCredentialRequestOptions;

/**
 * What a passkey assertion is asked for.
 *
 * The value goes into the signing context of the challenge token, so a
 * challenge issued for one purpose is refused for the other: an assertion made
 * to log in cannot confirm a sudo mode claim, and the reverse.
 */
enum AssertionPurpose: string
{
    case Login    = 'be-login';
    case SudoMode = 'be-sudo-mode';

    /**
     * Sudo mode asks for the person in front of the device, so it always
     * requires user verification. Login follows the extension configuration.
     */
    public function userVerification(string $configured): string
    {
        return match ($this) {
            self::Login    => $configured,
            self::SudoMode => PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
        };
    }

    public function successMessage(): string
    {
        return match ($this) {
            self::Login    => 'Passkey login successful',
            self::SudoMode => 'Passkey assertion for sudo mode verified',
        };
    }
}
