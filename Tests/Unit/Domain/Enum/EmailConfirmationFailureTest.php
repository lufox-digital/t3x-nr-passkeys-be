<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Domain\Enum;

use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

use function array_map;
use function array_unique;
use function count;
use function file_get_contents;
use function str_contains;

#[CoversClass(EmailConfirmationFailure::class)]
final class EmailConfirmationFailureTest extends TestCase
{
    /**
     * @return iterable<string, array{EmailConfirmationFailure, string, bool}>
     */
    public static function failures(): iterable
    {
        yield 'noAddress' => [
            EmailConfirmationFailure::NoAddress,
            'Your account has no valid email address, so no code can be sent. Ask an administrator to add one. Until then, no second factor can be set up.',
            false,
        ];

        yield 'mailNotSent' => [
            EmailConfirmationFailure::MailNotSent,
            'The email with the code could not be sent. Try again later or ask an administrator.',
            false,
        ];

        yield 'tooManyMails' => [
            EmailConfirmationFailure::TooManyMails,
            'Too many codes were requested. Wait %s before requesting another one.',
            true,
        ];

        yield 'tooManyAttempts' => [EmailConfirmationFailure::TooManyAttempts, 'Too many wrong entries. Wait %s before trying again.', true];

        yield 'codeVoided' => [EmailConfirmationFailure::CodeVoided, 'Too many wrong entries. This code is void. Request a new one.', false];

        yield 'wrongCode' => [EmailConfirmationFailure::WrongCode, 'The code is not correct.', false];

        yield 'codeExpired' => [EmailConfirmationFailure::CodeExpired, 'The code has expired. Request a new one.', false];

        yield 'noCode' => [EmailConfirmationFailure::NoCode, 'Request a code first.', false];
    }

    #[Test]
    #[DataProvider('failures')]
    public function eachFailureHasItsEnglishTextAndSaysWhetherItCarriesAWait(
        EmailConfirmationFailure $failure,
        string $text,
        bool $hasWait,
    ): void {
        self::assertSame($text, $failure->fallback());
        self::assertSame($hasWait, $failure->hasWait());
        self::assertSame($hasWait, str_contains($failure->fallback(), '%s'));
    }

    /**
     * @return iterable<string, array{EmailConfirmationFailure}>
     */
    public static function cases(): iterable
    {
        foreach (EmailConfirmationFailure::cases() as $case) {
            yield $case->value => [$case];
        }
    }

    #[Test]
    #[DataProvider('cases')]
    public function theLabelKeyNamesATranslationOfTheLanguageFile(EmailConfirmationFailure $failure): void
    {
        self::assertSame('emailConfirmation.error.' . $failure->value, $failure->labelKey());

        $file = file_get_contents(__DIR__ . '/../../../../Resources/Private/Language/locallang.xlf');
        self::assertIsString($file);
        self::assertStringContainsString('<trans-unit id="' . $failure->labelKey() . '"', $file);
    }

    #[Test]
    public function everyCaseIsCoveredByTheTableAndHasItsOwnText(): void
    {
        $cases = array_map(static fn (EmailConfirmationFailure $case): string => $case->value, EmailConfirmationFailure::cases());

        self::assertCount(count($cases), [...self::failures()]);
        self::assertCount(
            count($cases),
            array_unique(
                array_map(
                    static fn (EmailConfirmationFailure $case): string => $case->fallback(),
                    EmailConfirmationFailure::cases(),
                ),
            ),
        );
    }
}
