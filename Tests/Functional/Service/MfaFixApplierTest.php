<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixContext;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixOutcome;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixRequest;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixGoal;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use Netresearch\NrPasskeysBe\Service\MfaFixApplier;
use Netresearch\NrPasskeysBe\Service\MfaFixPlanner;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use TYPO3\CMS\Backend\Routing\Router;
use TYPO3\CMS\Backend\Security\SudoMode\Access\AccessLifetime;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\CMS\Core\Configuration\ConfigurationManager;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function array_map;
use function file_get_contents;
use function file_put_contents;
use function function_exists;
use function hash_file;
use function is_string;
use function opcache_invalidate;
use function realpath;
use function str_starts_with;

/**
 * Applies MFA fix plans to real be_groups rows through the DataHandler and to
 * the settings.php of the test instance through the core ConfigurationManager.
 * The settings.php of the test instance is restored after each test; the test
 * refuses to run against any other file.
 */
#[CoversClass(MfaFixApplier::class)]
#[CoversClass(MfaFixPlanner::class)]
final class MfaFixApplierTest extends FunctionalTestCase
{
    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected array $configurationToUseInTestInstance = [
        'SYS' => [
            'caching' => [
                'cacheConfigurations' => [
                    'nr_passkeys_be_nonce'     => ['backend' => NullBackend::class],
                    'nr_passkeys_be_ratelimit' => ['backend' => NullBackend::class],
                ],
            ],
        ],
        'EXTENSIONS' => ['nr_passkeys_be' => ['skipMfaOnPasskeyAuth' => '0']],
    ];

    private string $settingsFile = '';

    private string $settingsBackup = '';

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_be_groups.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_be_users.csv');
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this->setUpBackendUser(5);

        // The DataHandler of TYPO3 v12 needs the language service for its log entries.
        $GLOBALS['LANG'] = $this
            ->get(LanguageServiceFactory::class)
            ->create('default');

        $file = realpath($this
            ->get(ConfigurationManager::class)
            ->getSystemConfigurationFileLocation());

        // Never touch a settings.php outside the test instance.
        if (!is_string($file) || !str_starts_with($file, realpath($this->instancePath) . '/')) {
            throw new RuntimeException('settings.php is not inside the test instance: ' . $file, 1766180101);
        }

        $backup = file_get_contents($file);
        self::assertIsString($backup);
        $this->settingsFile   = $file;
        $this->settingsBackup = $backup;
    }

    protected function tearDown(): void
    {
        if ($this->settingsFile !== '') {
            file_put_contents($this->settingsFile, $this->settingsBackup);

            if (function_exists('opcache_invalidate')) {
                opcache_invalidate($this->settingsFile, true);
            }
        }

        parent::tearDown();
    }

    #[Test]
    public function secondFactorWritesGroupsThroughTheDataHandlerAndSettingsIntoSettingsPhp(): void
    {
        $plan   = $this->plan(new MfaFixRequest(MfaFixGoal::SecondFactor));
        $result = $this
            ->applier()
            ->apply($plan, $plan->fingerprint(), $this->backendUser());

        self::assertFalse($result->stale);
        self::assertSame(
            [
                'systemSetting|0|BE/recommendedMfaProvider|written',
                'extensionSetting|0|EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth|written',
                'groupRecord|10|mfa_providers|written',
                'groupRecord|12|mfa_providers|skipped',
                // Group 12 disables the passkey in its TSconfig; the module never edits TSconfig.
                'tsConfig|12|auth.mfa.disableProviders|snippet',
            ],
            self::outcomes($result->outcomes),
        );

        self::assertSame('totp,passkey', $this->groupField(10, 'mfa_providers'));
        self::assertSame('', $this->groupField(12, 'mfa_providers'));
        self::assertGreaterThan(0, $this->historyCount(10));

        $stored = require $this->settingsFile;
        self::assertIsArray($stored);
        self::assertSame('passkey', $stored['BE']['recommendedMfaProvider'] ?? null);
        self::assertSame('1', $stored['EXTENSIONS']['nr_passkeys_be']['skipMfaOnPasskeyAuth'] ?? null);

        // The plan computed again has nothing left to write.
        self::assertSame([], $this
            ->plan(new MfaFixRequest(MfaFixGoal::SecondFactor))
            ->writableChanges());
    }

    #[Test]
    public function aGroupChangeThatDoesNotLandIsReportedAsNotWrittenWhileTheSettingsAreWritten(): void
    {
        $plan = $this->plan(new MfaFixRequest(MfaFixGoal::SecondFactor));

        // The group goes away between the preview and the write; the DataHandler refuses the change.
        $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_groups')
            ->delete('be_groups', ['uid' => 10]);

        $result = $this
            ->applier()
            ->apply($plan, $plan->fingerprint(), $this->backendUser());

        $byKey = [];

        foreach ($result->outcomes as $outcome) {
            $byKey[$outcome->change->target->value . '|' . $outcome->change->recordUid . '|' . $outcome->change->path] = $outcome;
        }

        $group = $byKey['groupRecord|10|mfa_providers'] ?? null;
        self::assertInstanceOf(MfaFixOutcome::class, $group);
        self::assertFalse($group->written);
        self::assertSame(MfaFixReason::WriteFailed, $group->reason);

        $setting = $byKey['systemSetting|0|BE/recommendedMfaProvider'] ?? null;
        self::assertInstanceOf(MfaFixOutcome::class, $setting);
        self::assertTrue($setting->written);
    }

    #[Test]
    public function aProviderListWithSpacesAndDuplicatesIsReportedAsWrittenOnceTheDataHandlerNormalisedIt(): void
    {
        // A list stored without the DataHandler, for example by SQL or an import script.
        $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_groups')
            ->update(
                'be_groups',
                ['mfa_providers' => 'totp, recovery-codes,totp'],
                ['uid' => 10],
            );

        $plan   = $this->plan(new MfaFixRequest(MfaFixGoal::SecondFactor));
        $result = $this
            ->applier()
            ->apply($plan, $plan->fingerprint(), $this->backendUser());

        self::assertContains('groupRecord|10|mfa_providers|written', self::outcomes($result->outcomes));
        self::assertSame('totp,recovery-codes,passkey', $this->groupField(10, 'mfa_providers'));
    }

    #[Test]
    public function enforcementWritesLevelAndGracePeriodThroughTheDataHandler(): void
    {
        $plan   = $this->plan(new MfaFixRequest(MfaFixGoal::Enforcement, 11, 'required', 30));
        $result = $this
            ->applier()
            ->apply($plan, $plan->fingerprint(), $this->backendUser());

        self::assertSame(
            ['groupRecord|11|passkey_enforcement|written', 'groupRecord|11|passkey_grace_period_days|written'],
            self::outcomes($result->outcomes),
        );
        self::assertSame('required', $this->groupField(11, 'passkey_enforcement'));
        self::assertSame('30', $this->groupField(11, 'passkey_grace_period_days'));
        self::assertGreaterThan(0, $this->historyCount(11));
    }

    #[Test]
    public function aValueChangedSinceThePreviewStopsEveryWrite(): void
    {
        $preview  = $this->plan(new MfaFixRequest(MfaFixGoal::SecondFactor));
        $settings = hash_file('sha256', $this->settingsFile);

        // Another administrator edits the group between preview and confirmation.
        $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_groups')
            ->update(
                'be_groups',
                ['mfa_providers' => 'totp,recovery-codes'],
                ['uid' => 10],
            );

        $current = $this->plan(new MfaFixRequest(MfaFixGoal::SecondFactor));
        $result  = $this
            ->applier()
            ->apply($current, $preview->fingerprint(), $this->backendUser());

        self::assertTrue($result->stale);
        self::assertSame([], $result->outcomes);
        self::assertSame('totp,recovery-codes', $this->groupField(10, 'mfa_providers'));
        self::assertSame($settings, hash_file('sha256', $this->settingsFile));
        self::assertSame(0, $this->historyCount(10));
    }

    #[Test]
    public function theConfirmationRouteIsPostOnlyAndAsksForSudoMode(): void
    {
        $router  = $this->get(Router::class);
        $apply   = $router->getRoute('admin_passkeys.mfaFixApply');
        $preview = $router->getRoute('admin_passkeys.mfaFix');

        self::assertNotNull($apply);
        self::assertNotNull($preview);
        self::assertSame(['POST'], $apply->getMethods());
        self::assertSame(
            ['group' => 'be.userManagement', 'lifetime' => AccessLifetime::veryShort],
            $apply->getOption('sudoMode'),
        );
        self::assertSame(['GET', 'POST'], $preview->getMethods());
        self::assertNull($preview->getOption('sudoMode'));
    }

    private function plan(MfaFixRequest $request): MfaFixPlan
    {
        return $this
            ->get(MfaFixPlanner::class)
            ->plan(
                $this
                    ->get(MfaDiagnosisService::class)
                    ->diagnose(),
                $request,
                new MfaFixContext(
                    isAdmin: true,
                    isSystemMaintainer: true,
                    settingsWritable: $this
                        ->applier()
                        ->isSettingsWritable(),
                ),
            );
    }

    private function applier(): MfaFixApplier
    {
        return $this->get(MfaFixApplier::class);
    }

    private function backendUser(): BackendUserAuthentication
    {
        $backendUser = $GLOBALS['BE_USER'] ?? null;
        self::assertInstanceOf(BackendUserAuthentication::class, $backendUser);

        return $backendUser;
    }

    private function groupField(int $uid, string $field): string
    {
        $row = $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_groups')
            ->select(
                [$field],
                'be_groups',
                ['uid' => $uid],
            )
            ->fetchAssociative();
        self::assertIsArray($row);

        return (string) $row[$field];
    }

    private function historyCount(int $uid): int
    {
        return (int) $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('sys_history')
            ->count(
                '*',
                'sys_history',
                ['tablename' => 'be_groups', 'recuid' => $uid],
            );
    }

    /**
     * @param list<MfaFixOutcome> $outcomes
     *
     * @return list<string>
     */
    private static function outcomes(array $outcomes): array
    {
        return array_map(
            static fn (
                MfaFixOutcome $outcome,
            ): string => $outcome->change->target->value . '|' . $outcome->change->recordUid . '|' . $outcome->change->path . '|' . ($outcome->written ? 'written' : $outcome->change->disposition->value),
            $outcomes,
        );
    }
}
