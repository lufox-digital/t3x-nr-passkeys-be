<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Authentication;

use Netresearch\NrPasskeysBe\Authentication\Mfa\PasskeyMfaChoice;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderRegistry;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

/**
 * PasskeyMfaChoice::isOnlySecondFactor() against the MFA providers the core
 * registers: TOTP, recovery codes and the provider "Passkey".
 */
#[CoversClass(PasskeyMfaChoice::class)]
final class PasskeyMfaChoiceTest extends FunctionalTestCase
{
    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    #[Test]
    #[TestWith(['{"passkey":{"active":true}}', true])]
    #[TestWith(['{"passkey":{"active":true},"totp":{"active":true,"secret":"JBSWY3DPEHPK3PXP"}}', false])]
    #[TestWith(['{"passkey":{"active":true},"totp":{"active":true,"secret":"JBSWY3DPEHPK3PXP","attempts":3}}', true])]
    #[TestWith(['{"passkey":{"active":true},"recovery-codes":{"active":true,"codes":["hash"]}}', false])]
    #[TestWith(['{"passkey":{"active":true},"recovery-codes":{"active":true,"codes":[]}}', true])]
    #[TestWith(['{"totp":{"active":true,"secret":"JBSWY3DPEHPK3PXP"}}', false])]
    public function thePasskeyIsTheOnlySecondFactorWithoutAnotherActiveUnlockedProvider(
        string $mfa,
        bool $expected,
    ): void {
        $user       = new BackendUserAuthentication();
        $user->user = ['uid' => 1, 'username' => 'editor', 'mfa' => $mfa];

        $registry = $this->get(MfaProviderRegistry::class);
        self::assertTrue($registry->hasProvider('passkey'));
        self::assertTrue($registry->hasProvider('totp'));
        self::assertTrue($registry->hasProvider('recovery-codes'));

        self::assertSame($expected, (new PasskeyMfaChoice($registry))->isOnlySecondFactor($user));
    }
}
