<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

use function dirname;
use function file_get_contents;
use function preg_match;
use function preg_quote;

#[CoversClass(MfaDiagnosisService::class)]
final class MfaDiagnosisServiceDefaultsTest extends TestCase
{
    #[Test]
    public function extensionSettingDefaultsMatchExtConfTemplate(): void
    {
        $template = file_get_contents(dirname(__DIR__, 3) . '/ext_conf_template.txt');
        self::assertIsString($template);

        foreach (MfaDiagnosisService::EXTENSION_SETTING_DEFAULTS as $key => $default) {
            self::assertSame(
                1,
                preg_match('/^' . preg_quote($key, '/') . ' = (.*)$/m', $template, $matches),
                'ext_conf_template.txt defines ' . $key,
            );
            self::assertSame($default, $matches[1], 'Default of ' . $key);
        }
    }
}
