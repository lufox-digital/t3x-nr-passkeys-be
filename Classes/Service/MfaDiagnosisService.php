<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaProviderInfo;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUnreadableUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\GroupResolver;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderManifestInterface;
use TYPO3\CMS\Core\Authentication\Mfa\MfaProviderRegistry;
use TYPO3\CMS\Core\Configuration\ConfigurationManager;
use TYPO3\CMS\Core\Core\Environment;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Restriction\EndTimeRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\StartTimeRestriction;
use TYPO3\CMS\Core\TypoScript\IncludeTree\IncludeNode\IncludeConditionInterface;
use TYPO3\CMS\Core\TypoScript\IncludeTree\IncludeNode\IncludeInterface;
use TYPO3\CMS\Core\TypoScript\IncludeTree\StringTreeBuilder;
use TYPO3\CMS\Core\TypoScript\IncludeTree\Traverser\ConditionVerdictAwareIncludeTreeTraverser;
use TYPO3\CMS\Core\TypoScript\IncludeTree\Visitor\IncludeTreeAstBuilderVisitor;
use TYPO3\CMS\Core\TypoScript\IncludeTree\Visitor\IncludeTreeVisitorInterface;
use TYPO3\CMS\Core\TypoScript\Tokenizer\TokenizerInterface;
use TYPO3\CMS\Core\TypoScript\TypoScriptStringFactory;
use TYPO3\CMS\Core\TypoScript\UserTsConfigFactory;
use TYPO3\CMS\Core\Utility\Exception\MissingArrayPathException;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\CMS\Core\Utility\StringUtility;

use function array_keys;
use function array_map;
use function array_values;
use function count;
use function implode;
use function in_array;
use function is_array;
use function is_numeric;
use function is_scalar;
use function is_string;
use function json_decode;
use function restore_error_handler;
use function set_error_handler;
use function strcmp;
use function strval;
use function time;
use function trim;
use function unserialize;
use function usort;

/**
 * Collects the MFA settings, the MFA-related fields of backend groups and the
 * MFA state of active backend users for the MFA view of the admin module, and
 * hands them to MfaConflictDetector. Reads only, writes nothing.
 *
 * TSconfig in effect: the core UserTsConfigFactory builds it for each user
 * from the same sources as at login (TSconfig of extensions and
 * BE.defaultUserTSconfig where the TYPO3 version reads them, the groups in
 * resolved order, the user record, and in TYPO3 v14 the files that the field
 * tsconfig_includes of a group or the user record names). The user and group
 * rows are read with all columns, as the core login reads them, so the
 * factory sees tsconfig_includes where the schema has it. Conditions are
 * evaluated by the core, in the context of the signed-in administrator, not
 * of the listed user. Each group and user TSconfig field is also parsed alone
 * to name where a value is set, once without its condition blocks and once
 * with all of them applied: a value that a condition block sets or changes is
 * marked conditional, not read as a value of the record. Included files are
 * named, not parsed.
 *
 * Queries: the groups and the users once each, the passkey credentials once
 * (counted per user), and the passkey enforcement level is computed from the
 * groups already loaded. What remains per user: the core GroupResolver
 * resolves the user's groups and subgroups (queries per user, and its
 * AfterGroupsResolvedEvent sees the user record), and the core
 * UserTsConfigFactory builds the user's TSconfig (no query; the core caches
 * the parsed TSconfig strings in cache.typoscript).
 */
final readonly class MfaDiagnosisService
{
    public const EXTENSION_KEY = 'nr_passkeys_be';

    public const EXTENSION_SETTINGS_PATH = 'EXTENSIONS/nr_passkeys_be/';

    public const REQUIRE_MFA_PATH = 'BE/requireMfa';

    public const RECOMMENDED_MFA_PROVIDER_PATH = 'BE/recommendedMfaProvider';

    /**
     * Defaults of ext_conf_template.txt for the settings the view shows. A unit
     * test compares them with the template.
     */
    public const EXTENSION_SETTING_DEFAULTS = [
        'skipMfaOnPasskeyAuth'      => '1',
        'disablePasswordLogin'      => '0',
        'userVerification'          => 'required',
        'mfaSetupEmailConfirmation' => '0',
    ];

    private const BOOLEAN_EXTENSION_SETTINGS = ['skipMfaOnPasskeyAuth', 'disablePasswordLogin', 'mfaSetupEmailConfirmation'];

    private const TSCONFIG_PARSER_NAME = 'nr-passkeys-be-mfa-diagnosis';

    public function __construct(
        private ConnectionPool $connectionPool,
        private ConfigurationManager $configurationManager,
        private MfaProviderRegistry $mfaProviderRegistry,
        private GroupResolver $groupResolver,
        private TypoScriptStringFactory $typoScriptStringFactory,
        private StringTreeBuilder $stringTreeBuilder,
        private TokenizerInterface $tokenizer,
        private UserTsConfigFactory $userTsConfigFactory,
        private CredentialRepository $credentialRepository,
        private ExtensionConfigurationService $extensionConfigurationService,
        private MfaConflictDetector $conflictDetector,
    ) {}

    public function diagnose(): MfaDiagnosis
    {
        $policy               = $this->buildPolicy();
        $groups               = $this->fetchGroups();
        [$users, $unreadable] = $this->collectUsers($groups);

        return new MfaDiagnosis(
            policy: $policy,
            groups: array_values($groups),
            conflicts: $this->conflictDetector->detect($policy, $groups, $users),
            evaluatedUsers: count($users),
            users: $users,
            unreadableUsers: $unreadable,
        );
    }

    private function buildPolicy(): MfaSystemPolicy
    {
        $confVars = is_array($GLOBALS['TYPO3_CONF_VARS'] ?? null) ? $GLOBALS['TYPO3_CONF_VARS'] : [];
        $be       = is_array($confVars['BE'] ?? null) ? $confVars['BE'] : [];

        $requireMfaRuntime = self::intString($be['requireMfa'] ?? 0);
        $requireMfa        = MfaSetting::fromValues(
            path: self::REQUIRE_MFA_PATH,
            effective: $requireMfaRuntime,
            default: self::intString($this->defaultValue(self::REQUIRE_MFA_PATH) ?? 0),
            values: self::setValues($requireMfaRuntime, self::nullableIntString($this->localValue(self::REQUIRE_MFA_PATH))),
        );

        $recommendedRuntime = self::scalarString($be['recommendedMfaProvider'] ?? '');
        $recommended        = MfaSetting::fromValues(
            path: self::RECOMMENDED_MFA_PROVIDER_PATH,
            effective: $recommendedRuntime,
            default: self::scalarString($this->defaultValue(self::RECOMMENDED_MFA_PROVIDER_PATH) ?? ''),
            values: self::setValues(
                $recommendedRuntime,
                self::nullableScalarString($this->localValue(self::RECOMMENDED_MFA_PROVIDER_PATH)),
            ),
        );

        $extensions = is_array($confVars['EXTENSIONS'] ?? null) ? $confVars['EXTENSIONS'] : [];
        $runtimeExt = is_array($extensions[self::EXTENSION_KEY] ?? null) ? $extensions[self::EXTENSION_KEY] : [];
        $config     = $this->extensionConfigurationService->getConfiguration();
        $effective  = [
            'skipMfaOnPasskeyAuth'      => $config->isSkipMfaOnPasskeyAuth() ? '1' : '0',
            'disablePasswordLogin'      => $config->isDisablePasswordLogin() ? '1' : '0',
            'userVerification'          => $config->getUserVerification(),
            'mfaSetupEmailConfirmation' => $config->isMfaSetupEmailConfirmation() ? '1' : '0',
        ];
        $extensionSettings = [];

        foreach (self::EXTENSION_SETTING_DEFAULTS as $key => $default) {
            $path                = self::EXTENSION_SETTINGS_PATH . $key;
            $extensionSettings[] = MfaSetting::fromValues(
                path: $path,
                effective: $effective[$key],
                default: $default,
                values: self::setValues(
                    $this->normaliseExtensionValue($key, $runtimeExt[$key] ?? null),
                    $this->normaliseExtensionValue($key, $this->localValue($path)),
                ),
                storedSource: MfaSettingSource::ExtensionConfiguration,
            );
        }

        $providers = [];

        foreach ($this->mfaProviderRegistry->getProviders() as $identifier => $provider) {
            if ($provider instanceof MfaProviderManifestInterface) {
                $providers[(string) $identifier] = new MfaProviderInfo((string) $identifier, $provider->getTitle(), $provider->isDefaultProviderAllowed());
            }
        }

        return new MfaSystemPolicy(
            requireMfa: $requireMfa,
            recommendedMfaProvider: $recommended,
            extensionSettings: $extensionSettings,
            skipMfaOnPasskeyAuth: $config->isSkipMfaOnPasskeyAuth(),
            providers: $providers,
        );
    }

    /**
     * All groups that are not deleted, hidden ones included (marked).
     *
     * @return array<int, MfaGroupSettings>
     */
    private function fetchGroups(): array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable('be_groups');
        $queryBuilder
            ->getRestrictions()
            ->removeAll();
        $rows = $queryBuilder
            ->select('*')
            ->from('be_groups')
            ->where($queryBuilder
                ->expr()
                ->eq('deleted', 0))
            ->orderBy('title')
            ->addOrderBy(
                'uid',
            )
            ->executeQuery()
            ->fetchAllAssociative();
        $groups = [];

        foreach ($rows as $row) {
            $uid = self::int($row['uid'] ?? 0);

            if ($uid <= 0) {
                continue;
            }

            $groups[$uid] = new MfaGroupSettings(
                uid: $uid,
                title: self::scalarString($row['title'] ?? ''),
                hidden: self::int($row['hidden'] ?? 0) !== 0,
                mfaProviders: self::scalarString($row['mfa_providers'] ?? ''),
                tsConfig: $this->parseTsConfig(self::scalarString($row['TSconfig'] ?? '')),
                enforcement: self::scalarString($row['passkey_enforcement'] ?? 'off'),
                gracePeriodDays: self::int($row['passkey_grace_period_days'] ?? 0),
                suspendedUntil: self::int($row['passkey_suspended_until'] ?? 0),
                tsConfigIncludes: self::scalarString($row['tsconfig_includes'] ?? ''),
            );
        }

        return $groups;
    }

    /**
     * Active backend users as the core login finds them: not deleted, not
     * disabled, starttime reached and endtime not passed, with all columns as
     * the core login reads them (the user TSconfig needs tsconfig_includes in
     * TYPO3 v14, a column v12 and v13 do not have). Sorted by username; users
     * whose MFA data cannot be read are returned apart.
     *
     * @param array<int, MfaGroupSettings> $groups
     *
     * @return array{list<MfaUserFacts>, list<MfaUnreadableUser>}
     */
    private function collectUsers(array $groups): array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable('be_users');
        $queryBuilder
            ->getRestrictions()
            ->removeAll()
            ->add(GeneralUtility::makeInstance(StartTimeRestriction::class))
            ->add(
                GeneralUtility::makeInstance(EndTimeRestriction::class),
            );
        $rows = $queryBuilder
            ->select('*')
            ->from('be_users')
            ->where(
                $queryBuilder
                    ->expr()
                    ->eq('deleted', 0),
                $queryBuilder
                    ->expr()
                    ->eq('disable', 0),
            )
            ->executeQuery()
            ->fetchAllAssociative();
        $passkeyCounts = $this->credentialRepository->countPerBeUser();
        $providerIds   = array_map(strval(...), array_keys($this->mfaProviderRegistry->getProviders()));
        $users         = [];
        $unreadable    = [];

        foreach ($rows as $row) {
            if (!self::isReadableMfa($row['mfa'] ?? null, $providerIds)) {
                $unreadable[] = new MfaUnreadableUser(self::int($row['uid'] ?? 0), self::scalarString($row['username'] ?? ''));

                continue;
            }

            $users[] = $this->collectUser($row, $groups, $passkeyCounts);
        }

        usort($users, static fn (MfaUserFacts $a, MfaUserFacts $b): int => strcmp($a->username, $b->username));
        usort(
            $unreadable,
            static fn (MfaUnreadableUser $a, MfaUnreadableUser $b): int => strcmp($a->username, $b->username),
        );

        return [$users, $unreadable];
    }

    /**
     * @param array<string, mixed>         $row
     * @param array<int, MfaGroupSettings> $groups
     * @param array<int, int>              $passkeyCounts
     */
    private function collectUser(array $row, array $groups, array $passkeyCounts): MfaUserFacts
    {
        $uid            = self::int($row['uid'] ?? 0);
        $isAdmin        = (self::int($row['admin'] ?? 0) & 1) === 1;
        $resolvedGroups = $this->groupResolver->resolveGroupsForUser($row, 'be_groups');
        $groupUids      = [];
        $groupRows      = [];
        $providerLists  = [];

        foreach ($resolvedGroups as $group) {
            if (!is_array($group)) {
                continue;
            }

            $groupUid             = self::int($group['uid'] ?? 0);
            $groupUids[]          = $groupUid;
            $groupRows[$groupUid] = $group;
            $providerLists[]      = self::scalarString($group['mfa_providers'] ?? '');
        }

        // A user object with the record, the resolved groups and the user
        // configuration, as fetchGroupData() and unpack_uc() fill them:
        // MfaProviderPropertyManager reads the column "mfa", the registry the
        // default provider in uc, the user TSconfig tree the groups and the record.
        $backendUser                = new BackendUserAuthentication();
        $backendUser->user          = $row;
        $backendUser->userGroupsUID = $groupUids;
        $backendUser->userGroups    = $groupRows;
        $backendUser->uc            = self::userConfiguration($row['uc'] ?? null);
        $enforcementGroups          = self::enforcementGroups($row, $groups);
        $enforcement                = self::enforcementLevel($enforcementGroups);

        $email = $row['email'] ?? null;

        return new MfaUserFacts(
            uid: $uid,
            username: self::scalarString($row['username'] ?? ''),
            isAdmin: $isAdmin,
            isSystemMaintainer: $isAdmin && $this->isSystemMaintainer($uid),
            groupUids: $groupUids,
            groupMfaProviders: StringUtility::uniqueList(implode(',', $providerLists)),
            mergedTsConfig: MfaTsConfig::fromTsConfigArray($this->userTsConfigFactory
                ->create($backendUser)
                ->getUserTsConfigArray()),
            ownTsConfig: $this->parseTsConfig(self::scalarString($row['TSconfig'] ?? '')),
            activeProviders: array_map(strval(...), array_keys($this->mfaProviderRegistry->getActiveProviders($backendUser))),
            lockedProviders: array_map(strval(...), array_keys($this->mfaProviderRegistry->getLockedProviders($backendUser))),
            enforcement: $enforcement ?? EnforcementLevel::Off,
            hasPasskeys: ($passkeyCounts[$uid] ?? 0) > 0,
            firstProvider: (string) $this->mfaProviderRegistry
                ->getFirstAuthenticationAwareProvider($backendUser)
                ?->getIdentifier(),
            tsConfigIncludes: self::scalarString($row['tsconfig_includes'] ?? ''),
            enforcementKnown: $enforcement instanceof EnforcementLevel,
            enforcementGroupUids: array_map(static fn (MfaGroupSettings $group): int => $group->uid, $enforcementGroups),
            hasValidEmail: is_string($email) && GeneralUtility::validEmail($email),
        );
    }

    /**
     * The groups whose level EnforcementService::getStatus() resolves, from the
     * groups already loaded: the groups of the user record itself (no
     * subgroups), hidden groups and groups suspended until a future time left
     * out.
     *
     * @param array<string, mixed>         $row
     * @param array<int, MfaGroupSettings> $groups
     *
     * @return list<MfaGroupSettings>
     */
    private static function enforcementGroups(array $row, array $groups): array
    {
        $result = [];
        $now    = time();

        foreach (GeneralUtility::intExplode(',', self::scalarString($row['usergroup'] ?? ''), true) as $groupUid) {
            $group = $groups[$groupUid] ?? null;

            if ($group instanceof MfaGroupSettings && !$group->hidden && $group->suspendedUntil <= $now) {
                $result[] = $group;
            }
        }

        return $result;
    }

    /**
     * The level EnforcementService::getStatus() resolves from the groups of
     * enforcementGroups(): the strictest level wins. Where getStatus() throws
     * for an invalid value, the level is unknown (null).
     *
     * @param list<MfaGroupSettings> $groups
     */
    private static function enforcementLevel(array $groups): ?EnforcementLevel
    {
        $level = EnforcementLevel::Off;

        foreach ($groups as $group) {
            $groupLevel = EnforcementLevel::tryFrom($group->enforcement);

            if (!$groupLevel instanceof EnforcementLevel) {
                return null;
            }

            $level = EnforcementLevel::strictest($level, $groupLevel);
        }

        return $level;
    }

    /**
     * Whether the core MfaProviderPropertyManager can read be_users.mfa: empty
     * or undecodable JSON counts as no MFA data, as in the core. A decoded value
     * must be an object, and its entries for the registered providers objects;
     * anything else raises a TypeError in the property manager.
     *
     * @param list<string> $providerIds
     */
    private static function isReadableMfa(mixed $value, array $providerIds): bool
    {
        $decoded = json_decode(self::scalarString($value), true);

        if ($decoded === null) {
            return true;
        }

        if (!is_array($decoded)) {
            return false;
        }

        foreach ($providerIds as $identifier) {
            if (isset($decoded[$identifier]) && !is_array($decoded[$identifier])) {
                return false;
            }
        }

        return true;
    }

    /**
     * be_users.uc as AbstractUserAuthentication::unpack_uc() reads it; a value
     * that does not unserialize to an array counts as no configuration. The
     * warning unserialize() raises for broken data is swallowed.
     *
     * @return array<mixed>
     */
    private static function userConfiguration(mixed $value): array
    {
        if (!is_string($value) || $value === '') {
            return [];
        }

        set_error_handler(static fn (): bool => true);

        try {
            // nosemgrep: unserialize-use -- no classes allowed, as in the core's @internal unpack_uc()
            $configuration = unserialize($value, ['allowed_classes' => false]);
        } finally {
            restore_error_handler();
        }

        return is_array($configuration) ? $configuration : [];
    }

    /**
     * BackendUserAuthentication::isSystemMaintainer() for an admin, without the
     * switch-user check that only applies to the signed-in user.
     */
    private function isSystemMaintainer(int $uid): bool
    {
        if (Environment::getContext()->isDevelopment()) {
            return true;
        }

        $confVars    = is_array($GLOBALS['TYPO3_CONF_VARS'] ?? null) ? $GLOBALS['TYPO3_CONF_VARS'] : [];
        $sys         = is_array($confVars['SYS'] ?? null) ? $confVars['SYS'] : [];
        $maintainers = is_array($sys['systemMaintainers'] ?? null) ? array_map(self::int(...), $sys['systemMaintainers']) : [];

        if ($maintainers !== []) {
            return in_array($uid, $maintainers, true);
        }

        // No maintainers configured: every admin counts, unless the key is set (empty).
        return !isset($sys['systemMaintainers']);
    }

    private function parseTsConfig(string $tsConfig): MfaTsConfig
    {
        if (trim($tsConfig) === '') {
            return new MfaTsConfig();
        }

        return MfaTsConfig::fromTsConfigArrays(
            $this->parseTsConfigWithoutConditions($tsConfig),
            $this->typoScriptStringFactory
                ->parseFromStringWithIncludes(self::TSCONFIG_PARSER_NAME, $tsConfig)
                ->toArray(),
        );
    }

    /**
     * The field parsed as parseFromStringWithIncludes() parses it, but with
     * every condition block, [ELSE] included, left out: the verdict of each
     * condition is set to false before the traverser reaches its body.
     *
     * @return array<array-key, mixed>
     */
    private function parseTsConfigWithoutConditions(string $tsConfig): array
    {
        $includeTree = $this->stringTreeBuilder->getTreeFromString(self::TSCONFIG_PARSER_NAME, $tsConfig, $this->tokenizer);
        $astBuilder  = GeneralUtility::makeInstance(IncludeTreeAstBuilderVisitor::class);
        $noCondition = new class implements IncludeTreeVisitorInterface {
            public function visitBeforeChildren(IncludeInterface $include, int $currentDepth): void
            {
                if ($include instanceof IncludeConditionInterface) {
                    $include->setConditionVerdict(false);
                }
            }

            public function visit(IncludeInterface $include, int $currentDepth): void {}
        };

        (new ConditionVerdictAwareIncludeTreeTraverser())->traverse($includeTree, [$noCondition, $astBuilder]);

        return $astBuilder
            ->getAst()
            ->toArray();
    }

    /**
     * The values of a setting that are set, for MfaSetting::fromValues(): null
     * means the key is absent there.
     *
     * @return array{runtime?: string, stored?: string}
     */
    private static function setValues(mixed $runtime, mixed $stored): array
    {
        $values = [];

        if (is_string($runtime)) {
            $values['runtime'] = $runtime;
        }

        if (is_string($stored)) {
            $values['stored'] = $stored;
        }

        return $values;
    }

    private function localValue(string $path): mixed
    {
        try {
            return $this->configurationManager->getLocalConfigurationValueByPath($path);
        } catch (MissingArrayPathException) {
            return null;
        }
    }

    private function defaultValue(string $path): mixed
    {
        try {
            return $this->configurationManager->getDefaultConfigurationValueByPath($path);
        } catch (MissingArrayPathException) {
            return null;
        }
    }

    private function normaliseExtensionValue(string $key, mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }

        if (in_array($key, self::BOOLEAN_EXTENSION_SETTINGS, true)) {
            return !empty($value) ? '1' : '0';
        }

        return self::nullableScalarString($value);
    }

    private static function int(mixed $value): int
    {
        return is_numeric($value) ? (int) $value : 0;
    }

    /**
     * An integer setting as the core reads it, with an (int) cast: true is "1".
     */
    private static function intString(mixed $value): string
    {
        return (string) (is_scalar($value) ? (int) $value : 0);
    }

    private static function nullableIntString(mixed $value): ?string
    {
        return $value === null ? null : self::intString($value);
    }

    private static function scalarString(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }

    private static function nullableScalarString(mixed $value): ?string
    {
        return $value === null ? null : self::scalarString($value);
    }
}
