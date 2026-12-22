<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Controller;

use Netresearch\NrPasskeysBe\Controller\MfaDiagnosisViewBuilder;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaAffectedUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaProviderInfo;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUnreadableUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Http\Uri;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;

use function http_build_query;

#[CoversClass(MfaDiagnosisViewBuilder::class)]
#[CoversClass(MfaUserFacts::class)]
#[CoversClass(MfaGroupSettings::class)]
#[CoversClass(MfaSystemPolicy::class)]
#[CoversClass(MfaUnreadableUser::class)]
#[CoversClass(MfaProviderInfo::class)]
#[CoversClass(MfaAffectedUser::class)]
#[CoversClass(MfaDiagnosis::class)]
#[CoversClass(MfaSettingOrigin::class)]
#[CoversClass(MfaConflictFinding::class)]
#[CoversClass(MfaSettingSource::class)]
final class MfaDiagnosisViewBuilderTest extends TestCase
{
    private const TOTP_TITLE_LABEL = 'LLL:EXT:core/Resources/Private/Language/locallang_mfa_provider.xlf:totp.title';

    private MfaDiagnosisViewBuilder $subject;

    protected function setUp(): void
    {
        parent::setUp();
        unset($GLOBALS['LANG']);
        $uriBuilder = $this->createStub(UriBuilder::class);
        $uriBuilder
            ->method('buildUriFromRoute')
            ->willReturnCallback(
                static fn (
                    string $route,
                    array $parameters = [],
                ): Uri => new Uri('/' . $route . ($parameters === [] ? '' : '?' . http_build_query($parameters))),
            );
        $this->subject = new MfaDiagnosisViewBuilder($uriBuilder);
    }

    /**
     * @return iterable<string, array{list<string>, ?string, ContextualFeedbackSeverity, string}>
     */
    public static function firstProviderProvider(): iterable
    {
        $cannotSignIn = 'The MFA step asks first for the passkey, which this user may not use: this user cannot sign in.';

        yield 'passkey and recovery codes, passkey first' => [['passkey', 'recovery-codes'], 'passkey', ContextualFeedbackSeverity::ERROR, $cannotSignIn];

        yield 'totp and passkey, default provider passkey' => [['totp', 'passkey'], 'passkey', ContextualFeedbackSeverity::ERROR, $cannotSignIn];

        yield 'totp and passkey, no default (totp first)' => [['totp', 'passkey'], 'totp', ContextualFeedbackSeverity::WARNING, ''];
    }

    /**
     * @param list<string> $active
     */
    #[Test]
    #[DataProvider('firstProviderProvider')]
    public function passkeyNotAllowedIsAnErrorWhenTheMfaStepAsksFirstForThePasskey(
        array $active,
        ?string $first,
        ContextualFeedbackSeverity $severity,
        string $note,
    ): void {
        $finding = self::finding(MfaConflict::PasskeyNotAllowed, self::user(active: $active, first: $first, hasPasskeys: false));

        $view = $this->subject->build(self::diagnosis([$finding]));

        self::assertSame($severity->value, $view['conflicts'][0]['state']);
        self::assertSame($note, $view['conflicts'][0]['users'][0]['note']);
    }

    #[Test]
    public function aCreditedPasskeyLoginIsTheOnlyWayInWhenTheMfaStepAsksForTheDisallowedPasskey(): void
    {
        $credited = self::finding(MfaConflict::PasskeyNotAllowed, self::user(active: ['passkey', 'totp'], first: 'passkey'));
        $locked   = self::finding(
            MfaConflict::PasskeyNotAllowed,
            self::user(active: ['passkey', 'totp'], locked: ['totp'], first: 'passkey'),
        );
        $notOffered = self::finding(
            MfaConflict::PasskeyNotAllowed,
            self::user(active: ['passkey', 'totp'], locked: ['recovery-codes'], first: 'passkey'),
        );
        $onlyPasskey = self::finding(MfaConflict::PasskeyNotAllowed, self::user(active: ['passkey'], first: 'passkey'));

        $view = $this->subject->build(self::diagnosis([$credited, $locked, $notOffered, $onlyPasskey]));

        self::assertSame(ContextualFeedbackSeverity::ERROR->value, $view['conflicts'][0]['state']);
        self::assertSame(
            'The MFA step asks first for the passkey, which this user may not use: the user can sign in only with a passkey login that counts as second factor.',
            $view['conflicts'][0]['users'][0]['note'],
        );
        self::assertSame(
            'The MFA step asks first for the passkey, which this user may not use: this user cannot sign in.',
            $view['conflicts'][1]['users'][0]['note'],
        );

        // A locked provider the core does not offer keeps no passkey login from counting.
        self::assertSame(
            'The MFA step asks first for the passkey, which this user may not use: the user can sign in only with a passkey login that counts as second factor.',
            $view['conflicts'][2]['users'][0]['note'],
        );

        // The only active provider is the passkey, which the core does not offer: nothing stands in for it.
        self::assertSame(
            'The MFA step asks first for the passkey, which this user may not use: this user cannot sign in.',
            $view['conflicts'][3]['users'][0]['note'],
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function userVerificationProvider(): iterable
    {
        yield 'required: every passkey login is user-verified' => [
            'required',
            'The MFA step asks first for the passkey, which this user may not use: the user can sign in only with a passkey login that counts as second factor.',
        ];

        yield 'preferred: a passkey login may lack user verification' => ['preferred', 'The MFA step asks first for the passkey, which this user may not use: this user cannot sign in.'];

        yield 'discouraged: a passkey login may lack user verification' => [
            'discouraged',
            'The MFA step asks first for the passkey, which this user may not use: this user cannot sign in.',
        ];
    }

    #[Test]
    #[DataProvider('userVerificationProvider')]
    public function aPasskeyLoginCountsAsSecondFactorOnlyWhenUserVerificationIsRequired(
        string $userVerification,
        string $note,
    ): void {
        $finding = self::finding(MfaConflict::PasskeyNotAllowed, self::user(active: ['passkey', 'totp'], first: 'passkey'));

        $view = $this->subject->build(new MfaDiagnosis(self::policy(userVerification: $userVerification), [], [$finding], 1));

        self::assertSame(ContextualFeedbackSeverity::ERROR->value, $view['conflicts'][0]['state']);
        self::assertSame($note, $view['conflicts'][0]['users'][0]['note']);
    }

    #[Test]
    public function withoutAUserVerificationSettingThePasskeyLoginIsNotCountedOn(): void
    {
        $finding = self::finding(MfaConflict::PasskeyNotAllowed, self::user(active: ['passkey', 'totp'], first: 'passkey'));

        $view = $this->subject->build(new MfaDiagnosis(self::policy(userVerification: null), [], [$finding], 1));

        self::assertSame(
            'The MFA step asks first for the passkey, which this user may not use: this user cannot sign in.',
            $view['conflicts'][0]['users'][0]['note'],
        );
    }

    #[Test]
    public function includedTsConfigFilesOfGroupsAndUsersAreNamed(): void
    {
        $group = new MfaGroupSettings(
            3,
            'Editors',
            false,
            'totp',
            new MfaTsConfig(),
            'off',
            0,
            tsConfigIncludes: 'EXT:site/a.tsconfig, EXT:site/b.tsconfig',
        );
        $plain   = new MfaGroupSettings(4, 'Plain', false, 'totp', new MfaTsConfig(), 'off', 0);
        $finding = self::finding(MfaConflict::PasskeyNotAllowed, self::user(tsConfigIncludes: 'EXT:site/user.tsconfig'));
        $view    = $this->subject->build(self::diagnosis([$finding], groups: [$group, $plain]));

        self::assertSame('EXT:site/a.tsconfig, EXT:site/b.tsconfig', $view['groups'][0]['tsConfigIncludes']);
        self::assertSame('', $view['groups'][1]['tsConfigIncludes']);
        self::assertSame('EXT:site/user.tsconfig', $view['conflicts'][0]['users'][0]['tsConfigIncludes']);
    }

    #[Test]
    public function unreadableUsersAndUsersWithAnUnknownEnforcementLevelAreListed(): void
    {
        $group   = new MfaGroupSettings(3, 'Editors', false, 'totp', new MfaTsConfig(), 'bogus', 0);
        $unknown = self::user(enforcement: null, groupUids: [3]);
        $known   = self::user();

        $view = $this->subject->build(
            new MfaDiagnosis(self::policy(), [$group], [], 2, [$unknown, $known], [new MfaUnreadableUser(8, 'broken')]),
        );

        self::assertSame('broken', $view['unreadableUsers'][0]['username']);
        self::assertStringContainsString('edit%5Bbe_users%5D%5B8%5D=edit', $view['unreadableUsers'][0]['editUrl']);
        self::assertCount(1, $view['unknownEnforcementUsers']);
        self::assertSame('Editors', $view['unknownEnforcementUsers'][0]['groups']);
        self::assertTrue($view['groups'][0]['enforcementInvalid']);
        self::assertSame('bogus', $view['groups'][0]['enforcement']);
    }

    #[Test]
    public function conflictsTheFixResolvesLinkToItsPreviewWithTheGoalSecondFactor(): void
    {
        $findings = [];

        foreach (MfaConflict::cases() as $conflict) {
            $findings[] = self::finding($conflict, self::user());
        }

        $view = $this->subject->build(self::diagnosis($findings));
        $urls = [];

        foreach ($view['conflicts'] as $conflict) {
            $urls[$conflict['identifier']] = $conflict['fixUrl'];
        }

        $preview = '/admin_passkeys.mfaFix?goal=secondFactor';
        self::assertSame(
            [
                'passkeyNotAllowed'                 => $preview,
                'recommendedProviderNotPasskey'     => $preview,
                'lockedProvider'                    => '',
                'passkeyLoginNotCredited'           => $preview,
                'passkeyLoginNeedsUserVerification' => '',
                'runtimeOverride'                   => '',
                'emailConfirmationWithoutAddress'   => '',
                'activeProviderNotOffered'          => '',
            ],
            $urls,
        );
        self::assertSame('/admin_passkeys.mfaFix', $view['mfaFixUrl']);
    }

    #[Test]
    public function eachConflictHasItsSeverity(): void
    {
        $user = self::user(active: ['totp'], locked: ['totp']);
        $view = $this->subject->build(
            self::diagnosis(
                [
                    self::finding(MfaConflict::RecommendedProviderNotPasskey, $user, 'totp'),
                    self::finding(MfaConflict::LockedProvider, $user),
                    self::finding(MfaConflict::PasskeyLoginNotCredited, $user),
                    new MfaConflictFinding(MfaConflict::RuntimeOverride, [], []),
                ],
            ),
        );

        self::assertSame(
            [
                ContextualFeedbackSeverity::INFO->value,
                ContextualFeedbackSeverity::WARNING->value,
                ContextualFeedbackSeverity::INFO->value,
                ContextualFeedbackSeverity::WARNING->value,
            ],
            array_column($view['conflicts'], 'state'),
        );
        self::assertSame('Recommended: Time-based one-time password', $view['conflicts'][0]['users'][0]['note']);
        self::assertSame('Locked: Time-based one-time password', $view['conflicts'][1]['users'][0]['note']);
    }

    #[Test]
    public function activeProviderNotOfferedIsAnErrorAndNamesTheFirstProviderAndTheOthersWithTheirReasons(): void
    {
        $user = self::user(
            active: ['totp', 'passkey'],
            first: 'totp',
            groupMfaProviders: 'recovery-codes',
            merged: new MfaTsConfig(['disableProviders' => 'passkey,recovery-codes']),
        );
        $finding = new MfaConflictFinding(
            MfaConflict::ActiveProviderNotOffered,
            [],
            [new MfaAffectedUser($user, ['recovery-codes'], '')],
        );

        $conflict = $this->subject->build(self::diagnosis([$finding]))['conflicts'][0];

        self::assertSame(ContextualFeedbackSeverity::ERROR->value, $conflict['state']);
        self::assertSame('', $conflict['fixUrl']);
        self::assertSame(
            "Asked first, not offered: Time-based one-time password (not in the MFA providers of the user's groups) Also not offered: Passkey (not in the MFA providers of the user's groups; disabled in auth.mfa.disableProviders)",
            $conflict['users'][0]['note'],
        );
    }

    #[Test]
    public function activeProviderNotOfferedNamesOnlyTsConfigForAnAdministrator(): void
    {
        $admin = self::user(
            active: ['totp'],
            first: 'totp',
            groupMfaProviders: '',
            merged: new MfaTsConfig(['disableProviders' => 'totp']),
            isAdmin: true,
        );
        $finding = new MfaConflictFinding(MfaConflict::ActiveProviderNotOffered, [], [new MfaAffectedUser($admin, [], '')]);

        $note = $this->subject->build(self::diagnosis([$finding]))['conflicts'][0]['users'][0]['note'];

        self::assertSame(
            'Asked first, not offered: Time-based one-time password (disabled in auth.mfa.disableProviders)',
            $note,
        );
    }

    #[Test]
    public function emailConfirmationWithoutAddressIsAnErrorWhenMfaIsRequiredForAUserAndOtherwiseAWarning(): void
    {
        $user     = self::user();
        $required = new MfaConflictFinding(
            MfaConflict::EmailConfirmationWithoutAddress,
            [],
            [new MfaAffectedUser($user, ['totp'], '', true)],
        );
        $optional = new MfaConflictFinding(
            MfaConflict::EmailConfirmationWithoutAddress,
            [],
            [new MfaAffectedUser($user, ['totp'], '', false)],
        );

        $blocking = $this->subject->build(self::diagnosis([$required]))['conflicts'][0];
        $warning  = $this->subject->build(self::diagnosis([$optional]))['conflicts'][0];

        self::assertSame(ContextualFeedbackSeverity::ERROR->value, $blocking['state']);
        self::assertSame(ContextualFeedbackSeverity::WARNING->value, $warning['state']);
        self::assertSame('', $blocking['fixUrl']);
        self::assertSame('', $blocking['users'][0]['note']);
        self::assertStringStartsWith('/record_edit?', $blocking['users'][0]['editUrl']);
    }

    #[Test]
    public function originsLinkToTheRecordOnlyWhenARecordSetsTheValue(): void
    {
        $finding = new MfaConflictFinding(
            MfaConflict::PasskeyNotAllowed,
            [
                new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'mfa_providers', 7, 'Editors'),
                new MfaSettingOrigin(MfaSettingSource::GlobalTsConfig, 'auth.mfa.disableProviders'),
                new MfaSettingOrigin(MfaSettingSource::Default, 'BE/recommendedMfaProvider'),
            ],
            [],
        );

        $origins = $this->subject->build(self::diagnosis([$finding]))['conflicts'][0]['origins'];

        self::assertStringStartsWith('/record_edit?', $origins[0]['url']);
        self::assertStringContainsString('edit%5Bbe_groups%5D%5B7%5D=edit', $origins[0]['url']);
        self::assertStringContainsString('returnUrl=%2Fadmin_passkeys.mfa', $origins[0]['url']);
        self::assertSame('Group record', $origins[0]['source']);
        self::assertSame('', $origins[1]['url']);
        self::assertSame(
            'Not set in the TSconfig field of a group or user record. Possible sources: user TSconfig of an extension, BE.defaultUserTSconfig (TYPO3 v12 and v13), a TSconfig file included by the user or a group record (TYPO3 v14)',
            $origins[1]['source'],
        );
        self::assertSame('', $origins[2]['url']);
        self::assertSame('Default', $origins[2]['source']);
    }

    #[Test]
    public function settingsShowReadableValuesAndTheOverride(): void
    {
        $view = $this->subject->build(
            self::diagnosis(
                [],
                requireMfa: MfaSetting::fromValues('BE/requireMfa', '2', '0', ['runtime' => '2', 'stored' => '0']),
            ),
        );

        self::assertSame('2: 2', $view['systemSettings'][0]['effective']);
        self::assertSame('0: 0', $view['systemSettings'][0]['stored']);
        self::assertTrue($view['systemSettings'][0]['overridden']);
        self::assertSame('Overridden at runtime', $view['systemSettings'][0]['source']);
        self::assertSame('Time-based one-time password', $view['systemSettings'][1]['effective']);
        self::assertFalse($view['systemSettings'][1]['isStored']);
        self::assertSame('on', $view['extensionSettings'][0]['effective']);
    }

    #[Test]
    public function settingsShowNoneOffAndTheRawValueOfAnUnlabelledSetting(): void
    {
        $policy = new MfaSystemPolicy(
            requireMfa: MfaSetting::fromValues('BE/requireMfa', '1', '0', ['runtime' => '1']),
            recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', '', '', ['runtime' => '']),
            extensionSettings: [
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth',
                    '0',
                    '1',
                    ['runtime' => '0'],
                    MfaSettingSource::ExtensionConfiguration,
                ),
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'userVerification',
                    'preferred',
                    'required',
                    ['runtime' => 'preferred'],
                    MfaSettingSource::ExtensionConfiguration,
                ),
            ],
            skipMfaOnPasskeyAuth: false,
            providers: [],
        );

        $view = $this->subject->build(new MfaDiagnosis($policy, [], [], 0));

        self::assertSame('none', $view['systemSettings'][1]['effective']);
        self::assertSame('off', $view['extensionSettings'][0]['effective']);
        self::assertSame('preferred', $view['extensionSettings'][1]['effective']);
    }

    #[Test]
    public function groupRowsShowProvidersTsConfigAndEnforcement(): void
    {
        $group = new MfaGroupSettings(
            3,
            'Editors',
            true,
            'totp,passkey',
            new MfaTsConfig(['required' => '1'], ['disableProviders']),
            'required',
            14,
        );

        $row = $this->subject->build(self::diagnosis([], groups: [$group]))['groups'][0];

        self::assertSame('Time-based one-time password, Passkey', $row['mfaProviders']);
        self::assertSame(['set' => true, 'value' => '1', 'conditional' => false], $row['tsRequired']);

        // Set only in a condition block: no value of the record, but marked.
        self::assertSame(['set' => false, 'value' => '', 'conditional' => true], $row['tsDisableProviders']);
        self::assertTrue($row['hidden']);
        self::assertTrue($row['enforcementIsActive']);
        self::assertFalse($row['enforcementInvalid']);
        self::assertSame(14, $row['gracePeriodDays']);
    }

    #[Test]
    public function aProviderTitleThatIsALabelReferenceIsShownTranslated(): void
    {
        $language = $this->createStub(LanguageService::class);
        $language
            ->method('sL')
            ->willReturnCallback(
                static fn (string $input): string => $input === self::TOTP_TITLE_LABEL ? 'Zeitbasiertes Einmalpasswort' : '',
            );
        $GLOBALS['LANG'] = $language;

        try {
            $row = $this->subject->build(self::labelledDiagnosis())['groups'][0];
        } finally {
            unset($GLOBALS['LANG']);
        }

        self::assertSame('Zeitbasiertes Einmalpasswort, Passkey', $row['mfaProviders']);
    }

    /**
     * @return iterable<string, array{?string}>
     */
    public static function untranslatedLabelProvider(): iterable
    {
        yield 'no language service' => [null];

        yield 'the label has no translation' => [''];
    }

    #[Test]
    #[DataProvider('untranslatedLabelProvider')]
    public function aProviderTitleThatIsALabelReferenceWithoutTranslationIsShownAsTheIdentifier(
        ?string $translation,
    ): void {
        if ($translation !== null) {
            $language = $this->createStub(LanguageService::class);
            $language
                ->method('sL')
                ->willReturn($translation);
            $GLOBALS['LANG'] = $language;
        }

        try {
            $row = $this->subject->build(self::labelledDiagnosis())['groups'][0];
        } finally {
            unset($GLOBALS['LANG']);
        }

        self::assertSame('totp, Passkey', $row['mfaProviders']);
    }

    /**
     * A diagnosis whose TOTP provider has a label reference as title, as the core registers it.
     */
    private static function labelledDiagnosis(): MfaDiagnosis
    {
        $policy = self::policy();
        $policy = new MfaSystemPolicy(
            requireMfa: $policy->requireMfa,
            recommendedMfaProvider: $policy->recommendedMfaProvider,
            extensionSettings: $policy->extensionSettings,
            skipMfaOnPasskeyAuth: $policy->skipMfaOnPasskeyAuth,
            providers: [
                'totp'    => new MfaProviderInfo('totp', self::TOTP_TITLE_LABEL, true),
                'passkey' => new MfaProviderInfo('passkey', 'Passkey', true),
            ],
        );
        $group = new MfaGroupSettings(3, 'Editors', false, 'totp,passkey', new MfaTsConfig(), 'off', 0);

        return new MfaDiagnosis($policy, [$group], [], 1);
    }

    /**
     * @param list<MfaConflictFinding> $conflicts
     * @param list<MfaGroupSettings>   $groups
     */
    private static function diagnosis(
        array $conflicts,
        ?MfaSetting $requireMfa = null,
        array $groups = [],
    ): MfaDiagnosis {
        return new MfaDiagnosis(self::policy($requireMfa), $groups, $conflicts, 1);
    }

    private static function policy(
        ?MfaSetting $requireMfa = null,
        ?string $userVerification = 'required',
    ): MfaSystemPolicy {
        $userVerificationSetting = $userVerification === null ? [] : [
            MfaSetting::fromValues(
                MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'userVerification',
                $userVerification,
                'required',
                ['runtime' => $userVerification, 'stored' => $userVerification],
                MfaSettingSource::ExtensionConfiguration,
            ),
        ];

        return new MfaSystemPolicy(
            requireMfa: $requireMfa ?? MfaSetting::fromValues('BE/requireMfa', '1', '0', ['runtime' => '1', 'stored' => '1']),
            recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', 'totp', 'totp', ['runtime' => 'totp']),
            extensionSettings: [
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth',
                    '1',
                    '1',
                    ['runtime' => '1', 'stored' => '1'],
                    MfaSettingSource::ExtensionConfiguration,
                ),
                ...$userVerificationSetting,
            ],
            skipMfaOnPasskeyAuth: true,
            providers: [
                'totp'    => new MfaProviderInfo('totp', 'Time-based one-time password', true),
                'passkey' => new MfaProviderInfo('passkey', 'Passkey', true),
            ],
        );
    }

    private static function finding(
        MfaConflict $conflict,
        MfaUserFacts $user,
        ?string $recommended = null,
    ): MfaConflictFinding {
        return new MfaConflictFinding($conflict, [], [new MfaAffectedUser($user, ['totp'], $recommended ?? '')]);
    }

    /**
     * @param list<string> $active
     * @param list<string> $locked
     * @param list<int>    $groupUids
     */
    private static function user(
        array $active = [],
        array $locked = [],
        ?string $first = null,
        bool $hasPasskeys = true,
        ?EnforcementLevel $enforcement = EnforcementLevel::Required,
        array $groupUids = [],
        string $tsConfigIncludes = '',
        string $groupMfaProviders = 'totp',
        ?MfaTsConfig $merged = null,
        bool $isAdmin = false,
    ): MfaUserFacts {
        return new MfaUserFacts(
            uid: 5,
            username: 'jane',
            isAdmin: $isAdmin,
            isSystemMaintainer: false,
            groupUids: $groupUids,
            groupMfaProviders: $groupMfaProviders,
            mergedTsConfig: $merged ?? new MfaTsConfig(),
            ownTsConfig: new MfaTsConfig(),
            activeProviders: $active,
            lockedProviders: $locked,
            enforcement: $enforcement ?? EnforcementLevel::Off,
            hasPasskeys: $hasPasskeys,
            firstProvider: $first ?? '',
            tsConfigIncludes: $tsConfigIncludes,
            enforcementKnown: $enforcement instanceof EnforcementLevel,
        );
    }
}
