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
use Netresearch\NrPasskeysBe\Service\MfaTsConfigParser;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use TYPO3\CMS\Core\Authentication\Event\AfterGroupsResolvedEvent;
use TYPO3\CMS\Core\Cache\Backend\NullBackend;
use TYPO3\CMS\Core\Configuration\ConfigurationManager;
use TYPO3\CMS\Core\Configuration\ExtensionConfiguration;
use TYPO3\CMS\Core\Core\ApplicationContext;
use TYPO3\CMS\Core\Core\Environment;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\EventDispatcher\ListenerProvider;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function array_column;
use function array_map;
use function array_slice;

/**
 * Runs the MFA diagnosis against real be_groups and be_users rows, the core
 * GroupResolver, the core MFA providers and the core TSconfig parser.
 */
#[CoversClass(MfaDiagnosisService::class)]
#[CoversClass(MfaConflictDetector::class)]
#[CoversClass(MfaTsConfigParser::class)]
#[CoversClass(CredentialRepository::class)]
final class MfaDiagnosisServiceTest extends FunctionalTestCase
{
    protected array $coreExtensionsToLoad = ['setup'];

    private const UNSET = 'unset';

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
    public function aGroupRowWithUidZeroIsLeftOut(): void
    {
        // An INSERT that names uid 0, as an SQL import can, stores the row with uid 0.
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_uid_zero_be_groups.csv');

        self::assertSame(
            ['MFA editors', 'MFA parent', 'MFA passkey', 'MFA recommended'],
            array_map(static fn (MfaGroupSettings $group): string => $group->title, $this->diagnose()->groups),
        );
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
    public function recommendedProviderNotPasskeyNamesOnlyTheGroupsThatDecideTheEnforcementLevel(): void
    {
        // The user's groups: 40 required (with the enforced subgroup 43), 41 enforced but hidden, 42 enforced but suspended.
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_enforcement_origins_be_groups.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_enforcement_origins_be_users.csv');

        $diagnosis = $this->diagnose();
        $finding   = self::finding(MfaConflict::RecommendedProviderNotPasskey, $diagnosis);

        self::assertSame(
            EnforcementLevel::Required,
            self::usersByName($diagnosis)['mfa_enforcement_origins']->enforcement,
        );
        self::assertSame(['mfa_enforcement_origins', 'mfa_recommended'], self::usernames($finding));
        self::assertSame(
            [
                'groupRecord|40|passkey_enforcement',
                'default|0|BE/recommendedMfaProvider',
                'groupRecord|14|passkey_enforcement',
            ],
            self::originKeys($finding),
        );
    }

    #[Test]
    public function aTsConfigValueSetInsideAConditionIsNotReadAsAValueOfTheRecord(): void
    {
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_conditional_be_groups.csv');

        $groups = [];

        foreach ($this->diagnose()->groups as $group) {
            $groups[$group->uid] = $group->tsConfig;
        }

        // Values set only inside a condition block, [ELSE] included, are no value of the record.
        self::assertNull($groups[60]->disableProviders);
        self::assertNull($groups[61]->required);
        self::assertSame('totp', $groups[60]->recommendedProvider);
        self::assertFalse($groups[60]->isConditional('recommendedProvider'));
        self::assertTrue($groups[60]->isConditional('disableProviders'));
        self::assertTrue($groups[61]->isConditional('required'));
        self::assertFalse($groups[61]->isConditional('disableProviders'));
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

    /**
     * @return iterable<string, array{string, list<int|string>|string|null, bool}>
     */
    public static function systemMaintainerProvider(): iterable
    {
        yield 'Development context, a list without the admin' => ['Development', [51], true];

        yield 'Production context, the admin listed' => ['Production', ['51', '50'], true];

        yield 'Production context, a list without the admin' => ['Production', [51], false];

        yield 'Production context, an empty list' => ['Production', [], false];

        yield 'Production context, the list unset' => ['Production', self::UNSET, true];

        yield 'Production context, the list null as in the core defaults' => ['Production', null, true];
    }

    /**
     * @param list<int|string>|string|null $maintainers
     */
    #[Test]
    #[DataProvider('systemMaintainerProvider')]
    public function anAdminIsASystemMaintainerWhereTheCoreSaysSo(
        string $context,
        array|string|null $maintainers,
        bool $expected,
    ): void {
        $this->importCSVDataSet(__DIR__ . '/Fixtures/mfa_admin_be_users.csv');
        $confVars    = $GLOBALS['TYPO3_CONF_VARS'];
        $backendUser = $GLOBALS['BE_USER'] ?? null;
        $environment = self::environment();

        try {
            if ($maintainers === self::UNSET) {
                unset($GLOBALS['TYPO3_CONF_VARS']['SYS']['systemMaintainers']);
            } else {
                $GLOBALS['TYPO3_CONF_VARS']['SYS']['systemMaintainers'] = $maintainers;
            }

            Environment::initialize(new ApplicationContext($context), ...array_slice($environment, 1));
            $core = $this
                ->setUpBackendUser(50)
                ->isSystemMaintainer();

            // requireMfa 4: MFA is required for system maintainers only.
            $GLOBALS['TYPO3_CONF_VARS']['BE']['requireMfa'] = 4;
            $diagnosis                                      = $this->diagnose();
        } finally {
            $GLOBALS['TYPO3_CONF_VARS'] = $confVars;
            $GLOBALS['BE_USER']         = $backendUser;
            Environment::initialize(...$environment);
        }

        $admin = self::usersByName($diagnosis)['mfa_admin'];

        self::assertSame($expected, $core, 'BackendUserAuthentication::isSystemMaintainer()');
        self::assertSame($expected, $admin->isSystemMaintainer);
        self::assertSame($expected, (new MfaConflictDetector())->isMfaRequired($admin, $diagnosis->policy));
    }

    #[Test]
    public function aBooleanExtensionSettingThatIsSetNowhereShowsAsTheDefault(): void
    {
        $path                 = MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'disablePasswordLogin';
        $configurationManager = GeneralUtility::makeInstance(ConfigurationManager::class);

        // As the extension setup does it: settings.php holds every setting of the extension.
        GeneralUtility::makeInstance(ExtensionConfiguration::class)->synchronizeExtConfTemplateWithLocalConfigurationOfAllExtensions();
        $stored   = $configurationManager->getLocalConfigurationValueByPath($path);
        $confVars = $GLOBALS['TYPO3_CONF_VARS'];

        try {
            // As after an update that brings a new setting, before settings.php is written.
            $configurationManager->removeLocalConfigurationKeysByPath([$path]);
            unset($GLOBALS['TYPO3_CONF_VARS']['EXTENSIONS']['nr_passkeys_be']['disablePasswordLogin']);
            $diagnosis = $this->diagnose();
        } finally {
            $configurationManager->setLocalConfigurationValueByPath($path, $stored);
            $GLOBALS['TYPO3_CONF_VARS'] = $confVars;
        }

        $settings = [];

        foreach ($diagnosis->policy->extensionSettings as $setting) {
            $settings[$setting->path] = $setting;
        }

        self::assertNull($settings[$path]->storedValue);
        self::assertFalse($settings[$path]->overriddenAtRuntime);
        self::assertSame(MfaSettingSource::Default, $settings[$path]->source());
        self::assertSame('0', $settings[$path]->effectiveValue);
        self::assertNull(self::findingOrNull(MfaConflict::RuntimeOverride, $diagnosis));
    }

    #[Test]
    public function usersWithoutProviderAndWithoutValidAddressAreListedWhenTheEmailConfirmationIsOn(): void
    {
        $connection = $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('be_users');
        $totp = '{"totp":{"active":true,"secret":"x","attempts":0}}';

        foreach ([
            [900, 'mfa_mail_none', '', ''],
            [901, 'mfa_mail_invalid', 'not an address', ''],
            [902, 'mfa_mail_valid', 'editor@example.test', ''],
            [903, 'mfa_mail_active', '', $totp],
        ] as [$uid, $username, $email, $mfa]) {
            $connection->insert(
                'be_users',
                [
                    'uid'      => $uid,
                    'pid'      => 0,
                    'username' => $username,
                    'password' => 'x',
                    'email'    => $email,
                    'mfa'      => $mfa,
                ],
            );
        }

        $confVars = $GLOBALS['TYPO3_CONF_VARS'];

        try {
            // The extension configuration is read when the service is created, so the value is set before the first diagnosis.
            $GLOBALS['TYPO3_CONF_VARS']['EXTENSIONS']['nr_passkeys_be']['mfaSetupEmailConfirmation'] = '1';
            $diagnosis                                                                               = $this->diagnose();
        } finally {
            $GLOBALS['TYPO3_CONF_VARS'] = $confVars;
        }

        $listed = self::usernames(self::finding(MfaConflict::EmailConfirmationWithoutAddress, $diagnosis));
        self::assertContains('mfa_mail_none', $listed);
        self::assertContains('mfa_mail_invalid', $listed);
        self::assertNotContains('mfa_mail_valid', $listed);
        self::assertNotContains('mfa_mail_active', $listed);
        self::assertNotContains('mfa_locked', $listed, 'a user with active providers has passed the setup');
    }

    #[Test]
    public function aBooleanRecommendedProviderSetAtRuntimeIsReadAsTheCoreCastsIt(): void
    {
        $confVars = $GLOBALS['TYPO3_CONF_VARS'];

        try {
            $GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider'] = false;
            $diagnosis                                                  = $this->diagnose();
        } finally {
            $GLOBALS['TYPO3_CONF_VARS'] = $confVars;
        }

        // AbstractMfaController reads the setting with a (string) cast, so false means "no recommended provider".
        self::assertSame('', $diagnosis->policy->recommendedMfaProvider->effectiveValue);
        self::assertTrue($diagnosis->policy->recommendedMfaProvider->overriddenAtRuntime);
        self::assertContains(
            'runtime|0|BE/recommendedMfaProvider',
            self::originKeys(self::finding(MfaConflict::RuntimeOverride, $diagnosis)),
        );
    }

    #[Test]
    public function aBooleanRequireMfaSetAtRuntimeIsReadAsTheCoreCastsIt(): void
    {
        $confVars = $GLOBALS['TYPO3_CONF_VARS'];

        try {
            $GLOBALS['TYPO3_CONF_VARS']['BE']['requireMfa'] = true;
            $diagnosis                                      = $this->diagnose();
        } finally {
            $GLOBALS['TYPO3_CONF_VARS'] = $confVars;
        }

        // BackendUserAuthentication::isMfaSetupRequired() reads the setting with an (int) cast, so true means 1.
        self::assertSame('1', $diagnosis->policy->requireMfa->effectiveValue);
        self::assertSame(1, $diagnosis->policy->requireMfaLevel());
    }

    #[Test]
    public function aResolvedGroupThatIsNoRecordIsLeftOut(): void
    {
        $container = $this->getContainer();
        $container->set(
            'nr-passkeys-be-test-groups-listener',
            static function (AfterGroupsResolvedEvent $event): void {
                $event->setGroups([...$event->getGroups(), 'not a group record']);
            },
        );
        $container
            ->get(ListenerProvider::class)
            ->addListener(
                AfterGroupsResolvedEvent::class,
                'nr-passkeys-be-test-groups-listener',
            );

        $diagnosis = $this->diagnose();
        $union     = self::usersByName($diagnosis)['mfa_union'];

        self::assertSame(4, $diagnosis->evaluatedUsers);
        self::assertSame([10, 11, 12], $union->groupUids);
        self::assertSame('totp,passkey,recovery-codes', $union->groupMfaProviders);
    }

    /**
     * The arguments of Environment::initialize() as they are now.
     *
     * @return array{ApplicationContext, bool, bool, string, string, string, string, string, string}
     */
    private static function environment(): array
    {
        return [
            Environment::getContext(),
            Environment::isCli(),
            Environment::isComposerMode(),
            Environment::getProjectPath(),
            Environment::getPublicPath(),
            Environment::getVarPath(),
            Environment::getConfigPath(),
            Environment::getCurrentScript(),
            Environment::isWindows() ? 'WINDOWS' : 'UNIX',
        ];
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
