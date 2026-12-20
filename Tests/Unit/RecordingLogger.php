<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit;

use PHPUnit\Framework\Assert;
use Psr\Log\AbstractLogger;
use Stringable;

use function array_filter;
use function array_values;
use function is_string;

/**
 * PSR-3 logger that keeps every record, so a test can read the context a log call received.
 */
final class RecordingLogger extends AbstractLogger
{
    /** @var list<array{level: mixed, message: string, context: array<mixed>}> */
    public array $records = [];

    /**
     * Assert that a log context names the user without the plaintext username.
     *
     * @param array<mixed> $context
     */
    public static function assertNoPlaintextUsername(array $context, string $username): void
    {
        Assert::assertArrayNotHasKey('username', $context);

        foreach ($context as $key => $value) {
            if (is_string($value)) {
                Assert::assertStringNotContainsString(
                    $username,
                    $value,
                    'Log context key "' . $key . '" carries the plaintext username.',
                );
            }
        }
    }

    public function log($level, string|Stringable $message, array $context = []): void
    {
        $this->records[] = ['level' => $level, 'message' => (string) $message, 'context' => $context];
    }

    /**
     * The context of the one record with this message.
     *
     * @return array<mixed>
     */
    public function contextOf(string $message): array
    {
        $matches = array_values(array_filter($this->records, static fn (array $record): bool => $record['message'] === $message));
        Assert::assertCount(1, $matches, 'Expected exactly one log record "' . $message . '".');

        return $matches[0]['context'];
    }
}
