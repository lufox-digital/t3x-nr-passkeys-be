<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(MfaTsConfig::class)]
final class MfaTsConfigTest extends TestCase
{
    #[Test]
    public function fromTsConfigArrayReadsTheAuthMfaOptions(): void
    {
        $tsConfig = MfaTsConfig::fromTsConfigArray(
            [
                'auth.' => [
                    'mfa.' => ['required' => '1', 'disableProviders' => 'totp,passkey', 'recommendedProvider' => 'passkey'],
                ],
            ],
        );

        self::assertSame('1', $tsConfig->required);
        self::assertTrue($tsConfig->requiredFlag());
        self::assertTrue($tsConfig->disables('passkey'));
        self::assertFalse($tsConfig->disables('recovery-codes'));
        self::assertSame('passkey', $tsConfig->recommendedProvider);
        self::assertFalse($tsConfig->isEmpty());
    }

    #[Test]
    public function missingOptionsAreNullAndDisableNothing(): void
    {
        $tsConfig = MfaTsConfig::fromTsConfigArray(['options.' => ['foo' => '1']]);

        self::assertTrue($tsConfig->isEmpty());
        self::assertNull($tsConfig->requiredFlag());
        self::assertFalse($tsConfig->disables('passkey'));
    }

    #[Test]
    public function requiredZeroIsAnExplicitFalse(): void
    {
        self::assertFalse(MfaTsConfig::fromTsConfigArray(['auth.' => ['mfa.' => ['required' => '0']]])->requiredFlag());
    }

    #[Test]
    public function fromTsConfigArraysKeepsTheValuesOutsideConditionsAndMarksWhatAConditionChanges(): void
    {
        $tsConfig = MfaTsConfig::fromTsConfigArrays(
            ['auth.' => ['mfa.' => ['required' => '1', 'recommendedProvider' => 'totp']]],
            [
                'auth.' => ['mfa.' => ['required' => '1', 'recommendedProvider' => 'passkey', 'disableProviders' => 'passkey']],
            ],
        );

        self::assertSame('1', $tsConfig->required);
        self::assertFalse($tsConfig->isConditional('required'));
        self::assertSame('totp', $tsConfig->recommendedProvider);
        self::assertTrue($tsConfig->isConditional('recommendedProvider'));
        self::assertNull($tsConfig->disableProviders);
        self::assertFalse($tsConfig->disables('passkey'));
        self::assertTrue($tsConfig->isConditional('disableProviders'));
    }

    #[Test]
    public function disablesComparesLikeTheCoreWithoutTrimming(): void
    {
        // GeneralUtility::inList() does not trim, so " passkey" does not disable "passkey".
        self::assertFalse((new MfaTsConfig(['disableProviders' => 'totp, passkey']))->disables('passkey'));
    }
}
