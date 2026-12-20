<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixChange;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixOutcome;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixRequest;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixResult;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixGoal;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;
use Netresearch\NrPasskeysBe\Service\MfaFixApplier;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use RuntimeException;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Configuration\ConfigurationManager;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Utility\Exception\MissingArrayPathException;

use function array_map;
use function file_put_contents;
use function is_dir;
use function mkdir;
use function rmdir;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

/**
 * The refusal paths of the applier, which must not touch settings.php or the
 * database. The write paths run against a real instance in
 * Tests/Functional/Service/MfaFixApplierTest.
 */
#[CoversClass(MfaFixApplier::class)]
#[CoversClass(MfaFixResult::class)]
#[CoversClass(MfaFixOutcome::class)]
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

    #[Test]
    public function aSettingsWriteThatFailsIsReportedAsNotWrittenWithTheCoreMessage(): void
    {
        $configurationManager = $this->createMock(ConfigurationManager::class);
        $configurationManager
            ->expects(self::once())
            ->method('setLocalConfigurationValuesByPathValuePairs')
            ->with(
                ['BE/recommendedMfaProvider' => 'passkey'],
            )
            ->willThrowException(new RuntimeException('settings.php is not writable', 1766180201));

        // The read-back sees the old value, because the write did not land.
        $configurationManager
            ->method('getLocalConfigurationValueByPath')
            ->with('BE/recommendedMfaProvider')
            ->willReturn(
                'totp',
            );
        $connectionPool = $this->createMock(ConnectionPool::class);
        $connectionPool
            ->expects(self::never())
            ->method(self::anything());
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::once())
            ->method('warning')
            ->with('MFA fix could not write a value');
        $plan = new MfaFixPlan(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            [
                new MfaFixChange(
                    MfaFixTarget::SystemSetting,
                    'BE/recommendedMfaProvider',
                    'totp',
                    'passkey',
                    MfaFixDisposition::Write,
                ),
            ],
        );

        $result = (new MfaFixApplier($configurationManager, $connectionPool, $logger))->apply(
            $plan,
            $plan->fingerprint(),
            $this->createStub(BackendUserAuthentication::class),
        );

        self::assertFalse($result->stale);
        self::assertCount(1, $result->outcomes);
        self::assertFalse($result->outcomes[0]->written);
        self::assertSame(MfaFixReason::WriteFailed, $result->outcomes[0]->reason);
        self::assertSame('settings.php is not writable', $result->outcomes[0]->message);
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function settingsFileLocationProvider(): iterable
    {
        yield 'existing file in a writable directory' => ['existing', true];

        yield 'missing file in a writable directory' => ['missingFile', true];

        yield 'missing file in a missing directory' => ['missingDirectory', false];
    }

    #[Test]
    #[DataProvider('settingsFileLocationProvider')]
    public function theSettingsFileIsWritableWhenTheFileOrItsDirectoryIs(string $case, bool $expected): void
    {
        $directory = sys_get_temp_dir() . '/' . uniqid('mfafix', true);
        mkdir($directory);
        $file = match ($case) {
            'missingDirectory' => $directory . '/missing/settings.php',
            'missingFile'      => $directory . '/settings.php',
            default            => $directory . '/settings.php',
        };

        if ($case === 'existing') {
            file_put_contents($file, '<?php return [];');
        }

        $configurationManager = $this->createStub(ConfigurationManager::class);
        $configurationManager
            ->method('getSystemConfigurationFileLocation')
            ->willReturn($file);

        try {
            $writable = (new MfaFixApplier(
                $configurationManager,
                $this->createStub(ConnectionPool::class),
                $this->createStub(LoggerInterface::class),
            ))->isSettingsWritable();
        } finally {
            if ($case === 'existing') {
                // nosemgrep: php.lang.security.unlink-use.unlink-use -- the test deletes the temporary file it created
                unlink($file);
            }

            if (is_dir($directory)) {
                rmdir($directory);
            }
        }

        self::assertSame($expected, $writable);
    }

    #[Test]
    public function aSettingsWriteThatLandsIsReadBackAndLoggedAsWritten(): void
    {
        $configurationManager = $this->createMock(ConfigurationManager::class);
        $configurationManager
            ->expects(self::once())
            ->method('setLocalConfigurationValuesByPathValuePairs')
            ->with(
                ['BE/recommendedMfaProvider' => 'passkey', 'EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth' => '1'],
            );

        // The core hands a boolean back for a boolean setting, a string for the provider.
        $configurationManager
            ->method('getLocalConfigurationValueByPath')
            ->willReturnMap(
                [['BE/recommendedMfaProvider', 'passkey'], ['EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth', true]],
            );
        $connectionPool = $this->createMock(ConnectionPool::class);
        $connectionPool
            ->expects(self::never())
            ->method(self::anything());
        $contexts = [];
        $logger   = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::never())
            ->method('warning');
        $logger
            ->expects(self::exactly(2))
            ->method('info')
            ->willReturnCallback(
                static function (string $message, array $context) use (&$contexts): void {
                    self::assertSame('MFA fix wrote a value', $message);
                    $contexts[] = $context;
                },
            );
        $backendUser       = $this->createStub(BackendUserAuthentication::class);
        $backendUser->user = ['uid' => 5];
        $snippet           = new MfaFixChange(
            MfaFixTarget::TsConfig,
            'auth.mfa.disableProviders',
            'passkey',
            '',
            MfaFixDisposition::Snippet,
            MfaFixReason::TsConfigNotEdited,
        );
        $plan = new MfaFixPlan(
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
                    MfaFixTarget::ExtensionSetting,
                    'EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth',
                    '0',
                    '1',
                    MfaFixDisposition::Write,
                ),
                $snippet,
            ],
        );

        $result = (new MfaFixApplier($configurationManager, $connectionPool, $logger))->apply(
            $plan,
            $plan->fingerprint(),
            $backendUser,
        );

        self::assertFalse($result->stale);
        self::assertSame(
            [true, true, false],
            array_map(static fn (MfaFixOutcome $outcome): bool => $outcome->written, $result->outcomes),
        );
        self::assertSame(MfaFixReason::TsConfigNotEdited, $result->outcomes[2]->reason);
        self::assertSame($snippet, $result->outcomes[2]->change);
        self::assertSame(
            [
                ['be_user' => 5, 'target' => 'systemSetting', 'record' => 0, 'path' => 'BE/recommendedMfaProvider'],
                [
                    'be_user' => 5,
                    'target'  => 'extensionSetting',
                    'record'  => 0,
                    'path'    => 'EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth',
                ],
            ],
            $contexts,
        );
    }

    #[Test]
    public function aValueThatCannotBeReadBackCountsAsNotWritten(): void
    {
        $configurationManager = $this->createMock(ConfigurationManager::class);
        $configurationManager
            ->expects(self::once())
            ->method('setLocalConfigurationValuesByPathValuePairs');
        $configurationManager
            ->method('getLocalConfigurationValueByPath')
            ->willThrowException(
                new MissingArrayPathException('Path does not exist', 1766180301),
            );
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::never())
            ->method('info');
        $logger
            ->expects(self::once())
            ->method('warning')
            ->with('MFA fix could not write a value');
        $plan = new MfaFixPlan(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            [new MfaFixChange(MfaFixTarget::SystemSetting, 'BE/noSuchSetting', '0', '1', MfaFixDisposition::Write)],
        );

        $result = (new MfaFixApplier($configurationManager, $this->createStub(ConnectionPool::class), $logger))->apply(
            $plan,
            $plan->fingerprint(),
            $this->createStub(BackendUserAuthentication::class),
        );

        self::assertFalse($result->outcomes[0]->written);
        self::assertSame(MfaFixReason::WriteFailed, $result->outcomes[0]->reason);
        self::assertSame('', $result->outcomes[0]->message);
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
