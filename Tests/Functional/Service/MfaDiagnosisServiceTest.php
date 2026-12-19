<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaAffectedUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUnreadableUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use Netresearch\NrPasskeysBe\Service\CredentialRepository;
use Netresearch\NrPasskeysBe\Service\EnforcementService;
use Netresearch\NrPasskeysBe\Service\MfaConflictDetector;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function array_column;
use function array_map;

/**
 * Runs the MFA diagnosis against real be_groups and be_users rows, the core
 * GroupResolver, the core MFA providers and the core TSconfig parser.
 */
#[CoversClass(MfaDiagnosisService::class)]
#[CoversClass(MfaConflictDetector::class)]
#[CoversClass(CredentialRepository::class)]
final class MfaDiagnosisServiceTest extends FunctionalTestCase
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
    ];

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_be_groups.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_be_users.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_tx_nrpasskeysbe_credential.csv');
    }

    #[Test]
    public function groupsAreReadWithTheirMfaFieldsAndDeletedGroupsAreLeftOut(): void
    {
        $diagnosis = $this->diagnose();

        self::assertSame(
            ['MFA editors', 'MFA parent', 'MFA passkey', 'MFA recommended'],
            array_map(static fn (MfaGroupSettings $group): string => $group->title, $diagnosis->groups),
        );
        $editors = $diagnosis->groups[0];
        self::assertSame('totp', $editors->mfaProviders);
        self::assertSame('1', $editors->tsConfig->required);
        self::assertSame('required', $editors->enforcement);
        self::assertSame(14, $editors->gracePeriodDays);
        self::assertSame('passkey', $diagnosis->groups[1]->tsConfig->disableProviders);
    }

    #[Test]
    public function onlyActiveUsersAreEvaluated(): void
    {
        self::assertSame(4, $this->diagnose()->evaluatedUsers);
    }

    #[Test]
    public function passkeyNotAllowedComesFromTheGroupFieldAndFromSubgroupTsConfig(): void
    {
        $finding = self::finding(MfaConflict::PasskeyNotAllowed, $this->diagnose());

        self::assertSame(['mfa_locked', 'mfa_union'], self::usernames($finding));
        self::assertSame(
            ['groupRecord|10|mfa_providers', 'groupTsConfig|12|auth.mfa.disableProviders'],
            self::originKeys($finding),
        );

        // The union of mfa_providers includes the subgroup, so only the TSconfig removes the passkey for mfa_union.
        $union = $finding->users[1];
        self::assertSame('totp,passkey,recovery-codes', $union->user->groupMfaProviders);
        self::assertSame(['totp', 'recovery-codes'], $union->allowedProviders);
        self::assertSame([10, 11, 12], $union->user->groupUids);
    }

    #[Test]
    public function lockedProvidersUseTheCoreProviderLogic(): void
    {
        $finding = self::finding(MfaConflict::LockedProvider, $this->diagnose());

        self::assertSame(['mfa_locked'], self::usernames($finding));
        self::assertSame(['totp', 'recovery-codes'], $finding->users[0]->user->lockedProviders);
        self::assertSame(['totp', 'recovery-codes'], $finding->users[0]->user->activeProviders);
    }

    #[Test]
    public function passkeyProviderStateAndOwnTsConfigAreRead(): void
    {
        $diagnosis = $this->diagnose();

        foreach ($diagnosis->conflicts as $finding) {
            self::assertNotContains('mfa_passkey_only', self::usernames($finding), $finding->conflict->value);
        }
    }

    #[Test]
    public function recommendedProviderNotPasskeyUsesTheCoreDefault(): void
    {
        $diagnosis = $this->diagnose();
        $finding   = self::finding(MfaConflict::RecommendedProviderNotPasskey, $diagnosis);

        self::assertSame(['mfa_recommended'], self::usernames($finding));
        self::assertSame('totp', $diagnosis->policy->recommendedMfaProvider->effectiveValue);
        self::assertFalse($diagnosis->policy->recommendedMfaProvider->overriddenAtRuntime);
        self::assertFalse($diagnosis->policy->requireMfa->overriddenAtRuntime);
        self::assertNull(self::findingOrNull(MfaConflict::RuntimeOverride, $diagnosis));
        self::assertNull(self::findingOrNull(MfaConflict::PasskeyLoginNotCredited, $diagnosis));
    }

    #[Test]
    public function aRuntimeValueOtherThanTheStoredOneIsReported(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider']                         = 'passkey';
        $GLOBALS['TYPO3_CONF_VARS']['EXTENSIONS']['nr_passkeys_be']['skipMfaOnPasskeyAuth'] = '0';

        $diagnosis = $this->diagnose();

        self::assertSame(
            ['runtime|0|BE/recommendedMfaProvider', 'runtime|0|EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth'],
            self::originKeys(self::finding(MfaConflict::RuntimeOverride, $diagnosis)),
        );
        self::assertSame(MfaSettingSource::Runtime, $diagnosis->policy->recommendedMfaProvider->source());

        // With the passkey recommended, conflict 2 is gone; with skip off, passkey users get the MFA challenge.
        self::assertNull(self::findingOrNull(MfaConflict::RecommendedProviderNotPasskey, $diagnosis));
        self::assertSame(
            ['mfa_passkey_only'],
            self::usernames(self::finding(MfaConflict::PasskeyLoginNotCredited, $diagnosis)),
        );
    }

    #[Test]
    public function theProviderTheMfaStepAsksFirstComesFromTheCoreRegistryAndTheUserConfiguration(): void
    {
        $diagnosis = $this->diagnoseWithExtraFixtures();
        $users     = self::usersByName($diagnosis);

        // Registry order is totp, passkey, recovery-codes; uc can name another default.
        self::assertSame('passkey', $users['mfa_default_passkey']->firstProvider);
        self::assertSame('totp', $users['mfa_no_default']->firstProvider);
        self::assertSame('totp', $users['mfa_broken_uc']->firstProvider);
        self::assertSame('', $users['mfa_subgroup_only']->firstProvider);

        // MFA is not required for mfa_default_passkey; the MFA step asks it for the disallowed passkey all the same.
        $affected = [];

        foreach (self::finding(MfaConflict::PasskeyNotAllowed, $diagnosis)->users as $user) {
            $affected[$user->user->username] = $user;
        }

        self::assertTrue($affected['mfa_default_passkey']->isPasskeyChallengedButNotAllowed());
        self::assertFalse($affected['mfa_no_default']->isPasskeyChallengedButNotAllowed());
    }

    #[Test]
    public function passkeyEnforcementAndPasskeysMatchTheEnforcementServiceAndAnInvalidValueIsUnknown(): void
    {
        $diagnosis          = $this->diagnoseWithExtraFixtures();
        $enforcementService = $this->get(EnforcementService::class);
        $rows               = [];

        foreach ($this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_users')
            ->select(
                ['uid', 'usergroup', 'passkey_grace_period_start'],
                'be_users',
            )
            ->fetchAllAssociative() as $row) {
            $rows[$row['uid']] = $row;
        }

        foreach ($diagnosis->users as $user) {
            if ($user->username === 'mfa_invalid_enforcement') {
                continue;
            }

            $status = $enforcementService->getStatus($rows[$user->uid]);
            self::assertSame($status->level, $user->enforcement, $user->username);
            self::assertSame($status->hasPasskeys, $user->hasPasskeys, $user->username);
        }

        $users = self::usersByName($diagnosis);
        self::assertNull($users['mfa_invalid_enforcement']->enforcement);
        self::assertSame(EnforcementLevel::Off, $users['mfa_hidden_suspended']->enforcement);
        self::assertSame(EnforcementLevel::Off, $users['mfa_subgroup_only']->enforcement);
        self::assertSame(EnforcementLevel::Encourage, $users['mfa_default_passkey']->enforcement);
        self::assertSame(EnforcementLevel::Enforced, $users['mfa_recommended']->enforcement);
        self::assertTrue($users['mfa_default_passkey']->hasPasskeys);
        self::assertFalse($users['mfa_no_default']->hasPasskeys, 'revoked credential');
        self::assertFalse($users['mfa_broken_uc']->hasPasskeys, 'deleted credential');

        $this->expectException(RuntimeException::class);
        $enforcementService->getStatus($rows[30]);
    }

    #[Test]
    public function aTsConfigFileIncludedByTheUserRecordOrAGroupDisablesThePasskey(): void
    {
        if ((new Typo3Version())->getMajorVersion() < 14) {
            self::markTestSkipped('The field tsconfig_includes of be_users and be_groups exists in TYPO3 v14 only.');
        }

        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_includes_be_groups.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_includes_be_users.csv');

        $diagnosis = $this->diagnose();
        $finding   = self::finding(MfaConflict::PasskeyNotAllowed, $diagnosis);
        $affected  = [];

        foreach ($finding->users as $user) {
            $affected[$user->user->username] = $user;
        }

        $file = 'EXT:nr_passkeys_be/Tests/Functional/Service/Fixtures/DisablePasskey.tsconfig';

        // Group "MFA passkey" allows the passkey; only the file the user record includes disables it.
        self::assertArrayHasKey('mfa_user_include', $affected);
        self::assertTrue($affected['mfa_user_include']->isPasskeyChallengedButNotAllowed());
        self::assertSame($file, $affected['mfa_user_include']->user->tsConfigIncludes);
        self::assertArrayHasKey('mfa_group_include', $affected);
        self::assertSame('', $affected['mfa_group_include']->user->tsConfigIncludes);
        self::assertContains('globalTsConfig|0|auth.mfa.disableProviders', self::originKeys($finding));

        $groups = [];

        foreach ($diagnosis->groups as $group) {
            $groups[$group->title] = $group;
        }

        self::assertSame($file, $groups['MFA included lockout']->tsConfigIncludes);
        self::assertNull($groups['MFA included lockout']->tsConfig->disableProviders, 'the included file is not parsed');
    }

    #[Test]
    public function usersBeforeTheirStarttimeOrAfterTheirEndtimeAreLeftOut(): void
    {
        $users = self::usersByName($this->diagnoseWithExtraFixtures());

        self::assertArrayHasKey('mfa_default_passkey', $users);
        self::assertArrayNotHasKey('mfa_expired', $users);
        self::assertArrayNotHasKey('mfa_not_started', $users);
    }

    #[Test]
    public function usersWithMfaDataThatIsNotAnObjectAreListedApart(): void
    {
        $diagnosis = $this->diagnoseWithExtraFixtures();

        self::assertSame(
            ['mfa_scalar', 'mfa_scalar_entry'],
            array_map(static fn (MfaUnreadableUser $user): string => $user->username, $diagnosis->unreadableUsers),
        );
        self::assertSame([38, 39], array_column($diagnosis->unreadableUsers, 'uid'));
        self::assertArrayNotHasKey('mfa_scalar', self::usersByName($diagnosis));
        self::assertCount($diagnosis->evaluatedUsers, $diagnosis->users);
    }

    private function diagnoseWithExtraFixtures(): MfaDiagnosis
    {
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_extra_be_groups.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_extra_be_users.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_extra_tx_nrpasskeysbe_credential.csv');

        return $this->diagnose();
    }

    /**
     * @return array<string, MfaUserFacts>
     */
    private static function usersByName(MfaDiagnosis $diagnosis): array
    {
        $users = [];

        foreach ($diagnosis->users as $user) {
            $users[$user->username] = $user;
        }

        return $users;
    }

    private function diagnose(): MfaDiagnosis
    {
        return $this
            ->get(MfaDiagnosisService::class)
            ->diagnose();
    }

    private static function finding(MfaConflict $conflict, MfaDiagnosis $diagnosis): MfaConflictFinding
    {
        $finding = self::findingOrNull($conflict, $diagnosis);
        self::assertNotNull($finding, 'Expected conflict ' . $conflict->value);

        return $finding;
    }

    private static function findingOrNull(MfaConflict $conflict, MfaDiagnosis $diagnosis): ?MfaConflictFinding
    {
        foreach ($diagnosis->conflicts as $finding) {
            if ($finding->conflict === $conflict) {
                return $finding;
            }
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private static function usernames(MfaConflictFinding $finding): array
    {
        return array_map(static fn (MfaAffectedUser $affected): string => $affected->user->username, $finding->users);
    }

    /**
     * @return list<string>
     */
    private static function originKeys(MfaConflictFinding $finding): array
    {
        return array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins);
    }
}
