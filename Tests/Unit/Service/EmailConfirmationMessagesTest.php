<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationMessages;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use TYPO3\CMS\Core\Localization\LanguageService;

#[CoversClass(EmailConfirmationMessages::class)]
final class EmailConfirmationMessagesTest extends TestCase
{
    private const LABELS = 'LLL:EXT:nr_passkeys_be/Resources/Private/Language/locallang.xlf:';

    #[Test]
    public function withoutALanguageServiceTheEnglishTextIsUsed(): void
    {
        unset($GLOBALS['LANG']);

        self::assertSame(
            'The code is not correct.',
            (new EmailConfirmationMessages())->forFailure(EmailConfirmationFailure::WrongCode),
        );
    }

    #[Test]
    public function aFailureWithoutAWaitIgnoresTheWaitGiven(): void
    {
        unset($GLOBALS['LANG']);

        self::assertSame(
            'The code has expired. Request a new one.',
            (new EmailConfirmationMessages())->forFailure(EmailConfirmationFailure::CodeExpired, 300),
        );
    }

    /**
     * @return iterable<string, array{EmailConfirmationFailure, int, string}>
     */
    public static function waits(): iterable
    {
        yield 'under the limit in seconds' => [
            EmailConfirmationFailure::TooManyMails,
            45,
            'Too many codes were requested. Wait 45 seconds before requesting another one.',
        ];

        yield 'a wait of zero is shown as one second' => [
            EmailConfirmationFailure::TooManyMails,
            0,
            'Too many codes were requested. Wait 1 seconds before requesting another one.',
        ];

        yield 'the limit itself is still seconds' => [EmailConfirmationFailure::TooManyAttempts, 90, 'Too many wrong entries. Wait 90 seconds before trying again.'];

        yield 'one second over the limit is minutes, rounded up' => [EmailConfirmationFailure::TooManyAttempts, 91, 'Too many wrong entries. Wait 2 minutes before trying again.'];

        yield 'an exact number of minutes' => [EmailConfirmationFailure::TooManyAttempts, 600, 'Too many wrong entries. Wait 10 minutes before trying again.'];

        yield 'a full hour' => [
            EmailConfirmationFailure::TooManyAttempts,
            3600,
            'Too many wrong entries. Wait 60 minutes before trying again.',
        ];
    }

    #[Test]
    #[DataProvider('waits')]
    public function aWaitIsShownInSecondsOrMinutes(
        EmailConfirmationFailure $failure,
        int $wait,
        string $expected,
    ): void {
        unset($GLOBALS['LANG']);

        self::assertSame($expected, (new EmailConfirmationMessages())->forFailure($failure, $wait));
    }

    #[Test]
    public function theTextAndTheWaitComeFromTheLanguageOfTheUser(): void
    {
        $translations = [
            self::LABELS . 'emailConfirmation.error.tooManyMails' => 'Warte %s.',
            self::LABELS . 'emailConfirmation.wait.seconds'       => '%d Sekunden',
            self::LABELS . 'emailConfirmation.wait.minutes'       => '%d Minuten',
            self::LABELS . 'emailConfirmation.error.wrongCode'    => 'Falscher Code.',
        ];
        $language = $this->createStub(LanguageService::class);
        $language
            ->method('sL')
            ->willReturnCallback(static fn (string $key): string => $translations[$key] ?? '');
        $GLOBALS['LANG'] = $language;
        $messages        = new EmailConfirmationMessages();

        self::assertSame('Warte 30 Sekunden.', $messages->forFailure(EmailConfirmationFailure::TooManyMails, 30));
        self::assertSame('Warte 5 Minuten.', $messages->forFailure(EmailConfirmationFailure::TooManyMails, 300));
        self::assertSame('Falscher Code.', $messages->forFailure(EmailConfirmationFailure::WrongCode));

        // A key the language file lacks falls back to the English text.
        self::assertSame('Request a code first.', $messages->forFailure(EmailConfirmationFailure::NoCode));
    }
}
