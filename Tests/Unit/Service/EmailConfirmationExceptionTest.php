<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Domain\Enum\EmailConfirmationFailure;
use Netresearch\NrPasskeysBe\Service\EmailConfirmationException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(EmailConfirmationException::class)]
final class EmailConfirmationExceptionTest extends TestCase
{
    #[Test]
    public function itCarriesTheFailureAndTheWait(): void
    {
        $error = new EmailConfirmationException(EmailConfirmationFailure::TooManyMails, 42);

        self::assertSame(EmailConfirmationFailure::TooManyMails, $error->failure);
        self::assertSame(42, $error->waitSeconds);
        self::assertSame('Email confirmation failed: tooManyMails', $error->getMessage());
        self::assertSame(1700000070, $error->getCode());
    }

    #[Test]
    public function theWaitDefaultsToZero(): void
    {
        self::assertSame(0, (new EmailConfirmationException(EmailConfirmationFailure::WrongCode))->waitSeconds);
    }
}
