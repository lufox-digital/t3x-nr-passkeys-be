<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Utility;

use function idn_to_ascii;
use function in_array;
use function is_array;
use function is_string;
use function parse_url;
use function preg_match;
use function strtolower;

use const IDNA_DEFAULT;
use const IDNA_NONTRANSITIONAL_TO_ASCII;
use const INTL_IDNA_VARIANT_UTS46;

/**
 * Validates and normalises a WebAuthn origin (scheme://host[:port]).
 */
final class OriginNormalizer
{
    private const DEFAULT_PORTS = ['https' => 443, 'http' => 80];

    private const LOCALHOSTS = ['localhost', '127.0.0.1', '[::1]'];

    /**
     * One to 63 characters per label, letters, digits and inner hyphens; no
     * empty label, so no trailing dot.
     */
    private const HOST_PATTERN = '/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/';

    /**
     * Return the origin as scheme://host[:port] in lower case, the host in
     * its ASCII (punycode) form as browsers send it, without the default
     * port, or null when the value is not a bare origin.
     *
     * Accepted: https with any host, http only for localhost (development).
     * Refused: a path other than "/", a query, a fragment, user info, a
     * wildcard, a trailing dot, port 0, a host that cannot be converted to ASCII.
     */
    public static function normalize(string $value): ?string
    {
        if ($value === '' || preg_match('/[\s*]/u', $value) === 1) {
            return null;
        }

        $parts = parse_url($value);

        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            return null;
        }

        if (isset($parts['path']) && $parts['path'] !== '/') {
            return null;
        }

        $scheme = strtolower($parts['scheme']);
        $host   = self::asciiHost($parts['host']);

        if ($host === null) {
            return null;
        }

        if ($scheme !== 'https' && ($scheme !== 'http' || !in_array($host, self::LOCALHOSTS, true))) {
            return null;
        }

        $port = $parts['port'] ?? null;

        if ($port === 0) {
            return null;
        }

        if ($port === null || $port === self::DEFAULT_PORTS[$scheme]) {
            return $scheme . '://' . $host;
        }

        return $scheme . '://' . $host . ':' . $port;
    }

    private static function asciiHost(string $host): ?string
    {
        if ($host === '[::1]') {
            return $host;
        }

        if (preg_match('/[^\x00-\x7F]/', $host) === 1) {
            $converted = idn_to_ascii($host, IDNA_DEFAULT | IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46);

            if (!is_string($converted)) {
                return null;
            }

            $host = $converted;
        }

        $host = strtolower($host);

        return preg_match(self::HOST_PATTERN, $host) === 1 ? $host : null;
    }
}
