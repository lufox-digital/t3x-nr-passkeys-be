<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Domain\Dto;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

use function array_filter;

#[CoversClass(MfaSetting::class)]
final class MfaSettingTest extends TestCase
{
    /**
     * @return iterable<string, array{?string, ?string, string, bool, MfaSettingSource}>
     */
    public static function valuesProvider(): iterable
    {
        yield 'stored and equal at runtime' => ['1', '1', '0', false, MfaSettingSource::SettingsFile];

        yield 'stored, other value at runtime' => ['2', '1', '0', true, MfaSettingSource::Runtime];

        yield 'not stored, default at runtime' => ['0', null, '0', false, MfaSettingSource::Default];

        yield 'not stored, other value at runtime' => ['1', null, '0', true, MfaSettingSource::Runtime];

        yield 'absent at runtime' => [null, '1', '0', false, MfaSettingSource::SettingsFile];
    }

    #[Test]
    #[DataProvider('valuesProvider')]
    public function fromValuesMarksARuntimeValueThatDiffersFromTheStoredOrDefaultValue(
        ?string $runtime,
        ?string $stored,
        string $default,
        bool $overridden,
        MfaSettingSource $source,
    ): void {
        $values  = array_filter(['runtime' => $runtime, 'stored' => $stored], static fn (?string $value): bool => $value !== null);
        $setting = MfaSetting::fromValues('BE/requireMfa', $runtime ?? $stored ?? $default, $default, $values);

        self::assertSame($overridden, $setting->overriddenAtRuntime);
        self::assertSame($source, $setting->source());
    }

    #[Test]
    public function sourceOfAStoredExtensionSettingIsTheExtensionConfiguration(): void
    {
        $setting = MfaSetting::fromValues(
            'EXTENSIONS/nr_passkeys_be/userVerification',
            'required',
            'required',
            ['runtime' => 'required', 'stored' => 'required'],
            MfaSettingSource::ExtensionConfiguration,
        );

        self::assertSame(MfaSettingSource::ExtensionConfiguration, $setting->source());
    }
}
