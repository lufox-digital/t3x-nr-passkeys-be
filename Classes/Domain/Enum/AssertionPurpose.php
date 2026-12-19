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
 * challenge issued for one purpose is refused for the others: an assertion
 * made to log in cannot confirm a sudo mode claim or answer the MFA challenge,
 * and the reverse.
 */
enum AssertionPurpose: string
{
    case Login    = 'be-login';
    case SudoMode = 'be-sudo-mode';
    case Mfa      = 'be-mfa';

    /**
     * Sudo mode and the MFA challenge ask for the person in front of the
     * device, so they always require user verification. A passkey answered
     * without it is the same single factor as a passkey login without it.
     * Login follows the extension configuration.
     */
    public function userVerification(string $configured): string
    {
        return match ($this) {
            self::Login               => $configured,
            self::SudoMode, self::Mfa => PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
        };
    }

    public function successMessage(): string
    {
        return match ($this) {
            self::Login    => 'Passkey login successful',
            self::SudoMode => 'Passkey assertion for sudo mode verified',
            self::Mfa      => 'Passkey assertion for MFA verified',
        };
    }
}
