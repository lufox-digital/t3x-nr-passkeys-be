<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Authentication\Mfa;

use Netresearch\NrPasskeysBe\Authentication\Mfa\PasskeyMfaChoice;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[CoversClass(PasskeyMfaChoice::class)]
final class PasskeyMfaChoiceTest extends TestCase
{
    /**
     * The core reads the flag with PasskeyMfaProvider::isActive(), which casts
     * it to bool, so a truthy non-boolean flag is a choice too.
     */
    #[Test]
    #[TestWith(['{"passkey":{"active":true,"attempts":0}}'])]
    #[TestWith(['{"passkey":{"active":"1"}}'])]
    #[TestWith(['{"passkey":{"active":1}}'])]
    public function anActivePasskeyEntryIsAChoice(string $mfa): void
    {
        self::assertTrue((new PasskeyMfaChoice())->isChosen(['mfa' => $mfa]));
    }

    /**
     * @param array<string, mixed> $record
     */
    #[Test]
    #[TestWith([[]])]
    #[TestWith([['mfa' => null]])]
    #[TestWith([['mfa' => '']])]
    #[TestWith([['mfa' => '{not json']])]
    #[TestWith([['mfa' => '"passkey"']])]
    #[TestWith([['mfa' => '{"totp":{"active":true,"secret":"x"}}']])]
    #[TestWith([['mfa' => '{"passkey":{"active":false}}']])]
    #[TestWith([['mfa' => '{"passkey":{"active":"0"}}']])]
    #[TestWith([['mfa' => '{"passkey":true}']])]
    public function anythingElseIsNoChoice(array $record): void
    {
        self::assertFalse((new PasskeyMfaChoice())->isChosen($record));
    }
}
