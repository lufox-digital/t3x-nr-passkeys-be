<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Domain\Enum;

use Netresearch\NrPasskeysBe\Authentication\Mfa\PasskeyMfaProvider;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(MfaConflict::class)]
final class MfaConflictTest extends TestCase
{
    #[Test]
    public function passkeyProviderMatchesTheIdentifierOfTheMfaProvider(): void
    {
        self::assertSame(PasskeyMfaProvider::IDENTIFIER, MfaConflict::PASSKEY_PROVIDER);
    }

    #[Test]
    public function labelKeysFollowTheValue(): void
    {
        self::assertSame('mfaDiagnosis.conflict.lockedProvider.title', MfaConflict::LockedProvider->titleLabelKey());
        self::assertSame('mfaDiagnosis.conflict.lockedProvider.effect', MfaConflict::LockedProvider->effectLabelKey());
        self::assertSame(
            'mfaDiagnosis.conflict.activeProviderNotOffered.title',
            MfaConflict::ActiveProviderNotOffered->titleLabelKey(),
        );
    }
}
