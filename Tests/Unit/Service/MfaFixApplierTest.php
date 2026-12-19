<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixChange;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixRequest;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixResult;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixGoal;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;
use Netresearch\NrPasskeysBe\Service\MfaFixApplier;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Configuration\ConfigurationManager;
use TYPO3\CMS\Core\Database\ConnectionPool;

/**
 * The refusal paths of the applier, which must not touch settings.php or the
 * database. The write paths run against a real instance in
 * Tests/Functional/Service/MfaFixApplierTest.
 */
#[CoversClass(MfaFixApplier::class)]
#[CoversClass(MfaFixResult::class)]
final class MfaFixApplierTest extends TestCase
{
    #[Test]
    public function aPlanThatDiffersFromThePreviewWritesNothing(): void
    {
        $configurationManager = $this->createMock(ConfigurationManager::class);
        $configurationManager
            ->expects(self::never())
            ->method('setLocalConfigurationValuesByPathValuePairs');
        $configurationManager
            ->expects(self::never())
            ->method('setLocalConfigurationValueByPath');
        $connectionPool = $this->createMock(ConnectionPool::class);
        $connectionPool
            ->expects(self::never())
            ->method(self::anything());
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::once())
            ->method('warning');
        $plan = self::plan();

        $result = (new MfaFixApplier($configurationManager, $connectionPool, $logger))->apply(
            $plan,
            'fingerprint-of-another-preview',
            $this->createStub(BackendUserAuthentication::class),
        );

        self::assertTrue($result->stale);
        self::assertSame([], $result->outcomes);
        self::assertSame($plan, $result->plan);
    }

    #[Test]
    public function aPlanWithoutWritableChangesWritesNothingEvenWithTheRightFingerprint(): void
    {
        $configurationManager = $this->createMock(ConfigurationManager::class);
        $configurationManager
            ->expects(self::never())
            ->method('setLocalConfigurationValuesByPathValuePairs');
        $connectionPool = $this->createMock(ConnectionPool::class);
        $connectionPool
            ->expects(self::never())
            ->method(self::anything());
        $plan = new MfaFixPlan(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            [
                new MfaFixChange(
                    MfaFixTarget::SystemSetting,
                    'BE/recommendedMfaProvider',
                    'totp',
                    'passkey',
                    MfaFixDisposition::Snippet,
                    MfaFixReason::RuntimeOverride,
                ),
            ],
        );

        $result = (new MfaFixApplier($configurationManager, $connectionPool, $this->createStub(LoggerInterface::class)))->apply(
            $plan,
            $plan->fingerprint(),
            $this->createStub(BackendUserAuthentication::class),
        );

        self::assertTrue($result->stale);
    }

    private static function plan(): MfaFixPlan
    {
        return new MfaFixPlan(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            [
                new MfaFixChange(
                    MfaFixTarget::SystemSetting,
                    'BE/recommendedMfaProvider',
                    'totp',
                    'passkey',
                    MfaFixDisposition::Write,
                ),
                new MfaFixChange(
                    MfaFixTarget::GroupRecord,
                    'mfa_providers',
                    'totp',
                    'totp,passkey',
                    MfaFixDisposition::Write,
                    recordUid: 10,
                    recordTitle: 'Editors',
                    recordTable: 'be_groups',
                ),
            ],
        );
    }
}
