<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Utility;

use Netresearch\NrPasskeysBe\Utility\OriginNormalizer;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(OriginNormalizer::class)]
final class OriginNormalizerTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string}>
     */
    public static function validOrigins(): iterable
    {
        yield 'plain https' => ['https://example.org', 'https://example.org'];

        yield 'trailing slash' => ['https://example.org/', 'https://example.org'];

        yield 'upper case' => ['HTTPS://CMS.Example.ORG', 'https://cms.example.org'];

        yield 'default port dropped' => ['https://example.org:443', 'https://example.org'];

        yield 'custom port kept' => ['https://example.org:8443', 'https://example.org:8443'];

        yield 'http on localhost' => ['http://localhost:8080', 'http://localhost:8080'];

        yield 'http on localhost default' => ['http://localhost:80', 'http://localhost'];

        yield 'idn in punycode' => ['https://xn--mnchen-3ya.de', 'https://xn--mnchen-3ya.de'];

        yield 'idn in unicode' => ['https://münchen.de', 'https://xn--mnchen-3ya.de'];

        yield 'idn in upper case' => ['https://MÜNCHEN.de', 'https://xn--mnchen-3ya.de'];

        yield 'ipv6 localhost over http' => ['http://[::1]:8080', 'http://[::1]:8080'];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidOrigins(): iterable
    {
        yield 'empty' => [''];

        yield 'host only' => ['example.org'];

        yield 'http' => ['http://example.org'];

        yield 'path' => ['https://example.org/typo3'];

        yield 'query' => ['https://example.org?x=1'];

        yield 'fragment' => ['https://example.org#x'];

        yield 'user info' => ['https://user@example.org'];

        yield 'wildcard' => ['https://*.example.org'];

        yield 'whitespace' => ['https://exa mple.org'];

        yield 'other scheme' => ['ftp://example.org'];

        yield 'android facet id' => ['android:apk-key-hash:abc'];

        yield 'trailing dot' => ['https://example.org.'];

        yield 'port zero' => ['https://example.org:0'];

        yield 'empty label' => ['https://example..org'];

        yield 'underscore' => ['https://ex_ample.org'];

        yield 'invalid idn' => ['https://xn--.org'];
    }

    #[Test]
    #[DataProvider('validOrigins')]
    public function normalizeReturnsTheCanonicalOrigin(string $value, string $expected): void
    {
        self::assertSame($expected, OriginNormalizer::normalize($value));
    }

    #[Test]
    #[DataProvider('invalidOrigins')]
    public function normalizeRejectsAnythingButABareOrigin(string $value): void
    {
        self::assertNull(OriginNormalizer::normalize($value));
    }
}
