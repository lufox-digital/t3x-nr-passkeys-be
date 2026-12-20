<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaAffectedUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixChange;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixContext;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixRequest;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixUncoveredUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaProviderInfo;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixGoal;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use Netresearch\NrPasskeysBe\Service\MfaFixPlanner;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

use function array_filter;
use function array_map;
use function array_values;
use function count;
use function implode;

#[CoversClass(MfaFixPlanner::class)]
#[CoversClass(MfaFixPlan::class)]
#[CoversClass(MfaFixChange::class)]
#[CoversClass(MfaFixRequest::class)]
#[CoversClass(MfaFixContext::class)]
#[CoversClass(MfaFixUncoveredUser::class)]
#[CoversClass(MfaFixGoal::class)]
#[CoversClass(MfaFixDisposition::class)]
#[CoversClass(MfaFixReason::class)]
#[CoversClass(MfaFixTarget::class)]
final class MfaFixPlannerTest extends TestCase
{
    private MfaFixPlanner $subject;

    protected function setUp(): void
    {
        parent::setUp();
        $this->subject = new MfaFixPlanner();
    }

    #[Test]
    public function secondFactorPreviewListsEveryChangeWithItsOldAndNewValue(): void
    {
        $plan = $this->subject->plan(self::diagnosis(), new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertSame(
            [
                'systemSetting|0|BE/recommendedMfaProvider|totp|passkey|write',
                'extensionSetting|0|EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth|0|1|write',
                'groupRecord|10|mfa_providers|totp|totp,passkey|write',
                'groupRecord|12|mfa_providers|||skipped',
            ],
            self::summary($plan),
        );
        self::assertSame('Editors', $plan->changes[2]->recordTitle);
        self::assertSame(MfaFixReason::EmptyProviderList, $plan->changes[3]->reason);
        self::assertTrue($plan->canApply());
        self::assertCount(3, $plan->writableChanges());
    }

    #[Test]
    public function aHiddenGroupIsChangedAndMarked(): void
    {
        $diagnosis = self::diagnosis(groups: [new MfaGroupSettings(20, 'Old editors', true, 'totp', new MfaTsConfig(), 'off', 14)]);
        $plan      = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertSame(
            ['groupRecord|20|mfa_providers|totp|totp,passkey|write'],
            self::summary($plan, MfaFixTarget::GroupRecord),
        );
        self::assertTrue($plan->changes[2]->recordHidden);
    }

    #[Test]
    public function anAdministratorWhoIsNotSystemMaintainerMayChangeGroupsButNotSettings(): void
    {
        $plan = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            new MfaFixContext(isAdmin: true, isSystemMaintainer: false, settingsWritable: true),
        );

        self::assertSame(
            [
                'systemSetting|0|BE/recommendedMfaProvider|totp|passkey|denied',
                'extensionSetting|0|EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth|0|1|denied',
                'groupRecord|10|mfa_providers|totp|totp,passkey|write',
                'groupRecord|12|mfa_providers|||skipped',
            ],
            self::summary($plan),
        );
        self::assertSame(MfaFixReason::NeedsSystemMaintainer, $plan->changes[0]->reason);
        self::assertSame(MfaFixReason::NeedsSystemMaintainer, $plan->changes[1]->reason);
        self::assertSame('', $plan->changes[0]->snippet);
    }

    #[Test]
    public function aUserWhoIsNotAdministratorMayChangeNothing(): void
    {
        $plan = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            new MfaFixContext(isAdmin: false, isSystemMaintainer: false, settingsWritable: true),
        );

        self::assertFalse($plan->canApply());
        self::assertSame(MfaFixDisposition::Denied, $plan->changes[2]->disposition);
        self::assertSame(MfaFixReason::NeedsAdministrator, $plan->changes[2]->reason);
    }

    #[Test]
    public function aValueOverriddenAtRuntimeGetsTheLineForAdditionalPhpInstead(): void
    {
        $diagnosis = self::diagnosis(
            recommended: MfaSetting::fromValues(
                'BE/recommendedMfaProvider',
                'totp',
                'totp',
                ['runtime' => 'totp', 'stored' => 'passkey'],
            ),
        );
        $plan = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertSame(MfaFixDisposition::Snippet, $plan->changes[0]->disposition);
        self::assertSame(MfaFixReason::RuntimeOverride, $plan->changes[0]->reason);
        self::assertSame(
            "\$GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider'] = 'passkey';",
            $plan->changes[0]->snippet,
        );

        // The extension setting is not overridden, so it is still written.
        self::assertSame(MfaFixDisposition::Write, $plan->changes[1]->disposition);
    }

    #[Test]
    public function anUnwritableSettingsFileGivesSnippetsForSettingsAndStillWritesGroups(): void
    {
        $plan = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            new MfaFixContext(isAdmin: true, isSystemMaintainer: true, settingsWritable: false),
        );

        self::assertSame(
            [
                'systemSetting|0|BE/recommendedMfaProvider|totp|passkey|snippet',
                'extensionSetting|0|EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth|0|1|snippet',
                'groupRecord|10|mfa_providers|totp|totp,passkey|write',
                'groupRecord|12|mfa_providers|||skipped',
            ],
            self::summary($plan),
        );
        self::assertSame(MfaFixReason::SettingsNotWritable, $plan->changes[1]->reason);
        self::assertSame(
            "\$GLOBALS['TYPO3_CONF_VARS']['EXTENSIONS']['nr_passkeys_be']['skipMfaOnPasskeyAuth'] = '1';",
            $plan->changes[1]->snippet,
        );
    }

    #[Test]
    public function settingsThatAlreadyReachTheGoalAreLeftOut(): void
    {
        $diagnosis = self::diagnosis(
            recommended: MfaSetting::fromValues('BE/recommendedMfaProvider', 'passkey', 'totp', ['stored' => 'passkey']),
            skipMfa: '1',
            groups: [new MfaGroupSettings(11, 'Passkey users', false, 'passkey,recovery-codes', new MfaTsConfig(), 'off', 14)],
        );
        $plan = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertSame([], $plan->changes);
        self::assertFalse($plan->canApply());
    }

    #[Test]
    public function tsConfigIsShownAsSnippetAndNeverWritten(): void
    {
        $user      = self::user(7, 'locked_out', [12], '', new MfaTsConfig(['disableProviders' => 'passkey']));
        $diagnosis = self::diagnosis(
            conflicts: [
                new MfaConflictFinding(
                    MfaConflict::PasskeyNotAllowed,
                    [
                        new MfaSettingOrigin(MfaSettingSource::GroupTsConfig, 'auth.mfa.disableProviders', 12, 'Parent'),
                        new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'mfa_providers', 12, 'Parent'),
                    ],
                    [new MfaAffectedUser($user, ['totp'], '')],
                ),
                new MfaConflictFinding(
                    MfaConflict::RecommendedProviderNotPasskey,
                    [
                        new MfaSettingOrigin(MfaSettingSource::GlobalTsConfig, 'auth.mfa.recommendedProvider'),
                        new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'passkey_enforcement', 10, 'Editors'),
                    ],
                    [
                        new MfaAffectedUser(
                            self::user(8, 'editor', [10], 'totp', new MfaTsConfig(['recommendedProvider' => 'totp'])),
                            ['totp', 'passkey'],
                            'totp',
                        ),
                    ],
                ),
            ],
        );
        $plan     = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());
        $tsConfig = self::summary($plan, MfaFixTarget::TsConfig);

        self::assertSame(
            [
                'tsConfig|12|auth.mfa.disableProviders|passkey||snippet',
                'tsConfig|0|auth.mfa.recommendedProvider|totp|passkey|snippet',
            ],
            $tsConfig,
        );
        $snippets = array_map(
            static fn (MfaFixChange $change): string => $change->snippet,
            array_values(
                array_filter(
                    $plan->changes,
                    static fn (MfaFixChange $change): bool => $change->target === MfaFixTarget::TsConfig,
                ),
            ),
        );
        self::assertSame(
            ['auth.mfa.disableProviders := removeFromList(passkey)', 'auth.mfa.recommendedProvider = passkey'],
            $snippets,
        );

        // The user whose TSconfig disables the passkey stays uncovered.
        self::assertEquals(
            [new MfaFixUncoveredUser(7, 'locked_out', MfaFixReason::TsConfigNotEdited)],
            $plan->uncoveredUsers,
        );
    }

    #[Test]
    public function aTsConfigOptionThatNamesMoreProvidersKeepsTheOthersInTheNewValue(): void
    {
        $diagnosis = self::diagnosis(
            groups: [
                new MfaGroupSettings(
                    12,
                    'Parent',
                    false,
                    '',
                    new MfaTsConfig(['disableProviders' => 'passkey,totp,,recovery-codes']),
                    'off',
                    14,
                ),
            ],
            conflicts: [
                new MfaConflictFinding(
                    MfaConflict::PasskeyNotAllowed,
                    [new MfaSettingOrigin(MfaSettingSource::GroupTsConfig, 'auth.mfa.disableProviders', 12, 'Parent')],
                    [new MfaAffectedUser(self::user(7, 'locked_out', [12], ''), [], '')],
                ),
            ],
        );

        $plan = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertSame(
            ['tsConfig|12|auth.mfa.disableProviders|passkey,totp,,recovery-codes|totp,recovery-codes|snippet'],
            self::summary($plan, MfaFixTarget::TsConfig),
        );
        self::assertSame('be_groups', $plan->changes[count($plan->changes) - 1]->recordTable);
    }

    #[Test]
    public function aUserTsConfigOriginShowsTheOwnValueOfThatUserAndNotTheMergedOne(): void
    {
        $other = self::user(
            8,
            'other',
            [10],
            'totp',
            new MfaTsConfig(['disableProviders' => 'passkey']),
            own: new MfaTsConfig(['disableProviders' => 'passkey']),
        );
        $locked = self::user(
            7,
            'locked_out',
            [10],
            'totp',
            new MfaTsConfig(['disableProviders' => 'passkey,totp,recovery-codes']),
            own: new MfaTsConfig(['disableProviders' => 'passkey,totp']),
        );
        $diagnosis = self::diagnosis(
            conflicts: [
                new MfaConflictFinding(
                    MfaConflict::PasskeyNotAllowed,
                    [new MfaSettingOrigin(MfaSettingSource::UserTsConfig, 'auth.mfa.disableProviders', 7, 'locked_out')],
                    [new MfaAffectedUser($other, ['totp'], ''), new MfaAffectedUser($locked, ['totp'], '')],
                ),
            ],
        );

        $plan = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertSame(
            ['tsConfig|7|auth.mfa.disableProviders|passkey,totp|totp|snippet'],
            self::summary($plan, MfaFixTarget::TsConfig),
        );
        $change = $plan->changes[count($plan->changes) - 1];
        self::assertSame('be_users', $change->recordTable);
        self::assertSame('locked_out', $change->recordTitle);
        self::assertSame(MfaFixReason::TsConfigNotEdited, $change->reason);
    }

    #[Test]
    public function aTsConfigOriginWithoutAMatchingRecordShowsAnEmptyOldValue(): void
    {
        $diagnosis = self::diagnosis(
            conflicts: [
                new MfaConflictFinding(
                    MfaConflict::PasskeyNotAllowed,
                    [
                        new MfaSettingOrigin(
                            MfaSettingSource::GroupTsConfig,
                            'auth.mfa.disableProviders',
                            99,
                            'Deleted group',
                        ),
                    ],
                    [new MfaAffectedUser(self::user(7, 'locked_out', [10], 'totp'), ['totp'], '')],
                ),
            ],
        );

        $plan = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertSame(
            ['tsConfig|99|auth.mfa.disableProviders|||snippet'],
            self::summary($plan, MfaFixTarget::TsConfig),
        );
    }

    #[Test]
    public function conflictsTheGoalDoesNotResolveAddNoTsConfigChange(): void
    {
        $origin    = new MfaSettingOrigin(MfaSettingSource::GroupTsConfig, 'auth.mfa.disableProviders', 12, 'Parent');
        $user      = new MfaAffectedUser(self::user(7, 'locked_out', [12], 'totp'), ['totp'], '');
        $diagnosis = self::diagnosis(
            conflicts: [
                new MfaConflictFinding(MfaConflict::LockedProvider, [$origin], [$user]),
                new MfaConflictFinding(MfaConflict::PasskeyLoginNotCredited, [$origin], [$user]),
            ],
        );

        $plan = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertSame([], self::summary($plan, MfaFixTarget::TsConfig));
    }

    #[Test]
    public function administratorsAndUsersWhoseGroupsListThePasskeyAreNotUncovered(): void
    {
        $diagnosis = self::diagnosis(
            conflicts: [
                new MfaConflictFinding(
                    MfaConflict::PasskeyNotAllowed,
                    [new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'mfa_providers', 12, 'Parent')],
                    [
                        new MfaAffectedUser(self::user(5, 'admin', [12], '', isAdmin: true), [], ''),
                        new MfaAffectedUser(self::user(6, 'lists_passkey', [12], 'totp,passkey'), ['totp'], ''),
                        new MfaAffectedUser(self::user(9, 'no_list', [12], ''), [], ''),
                    ],
                ),
            ],
        );

        $plan = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertEquals(
            [new MfaFixUncoveredUser(9, 'no_list', MfaFixReason::EmptyProviderList)],
            $plan->uncoveredUsers,
        );
    }

    #[Test]
    public function usersWhoseGroupsListNoProviderStayUncovered(): void
    {
        $diagnosis = self::diagnosis(
            conflicts: [
                new MfaConflictFinding(
                    MfaConflict::PasskeyNotAllowed,
                    [new MfaSettingOrigin(MfaSettingSource::GroupRecord, 'mfa_providers', 10, 'Editors')],
                    [
                        new MfaAffectedUser(self::user(8, 'editor', [10], 'totp'), ['totp'], ''),
                        new MfaAffectedUser(self::user(9, 'no_list', [12], ''), [], ''),
                    ],
                ),
            ],
        );
        $plan = $this->subject->plan($diagnosis, new MfaFixRequest(MfaFixGoal::SecondFactor), self::maintainer());

        self::assertEquals(
            [new MfaFixUncoveredUser(9, 'no_list', MfaFixReason::EmptyProviderList)],
            $plan->uncoveredUsers,
        );
    }

    #[Test]
    public function withoutThePasskeyProviderNothingIsPlanned(): void
    {
        $plan = $this->subject->plan(
            self::diagnosis(withPasskey: false),
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            self::maintainer(),
        );

        self::assertSame([], $plan->changes);
        self::assertSame(['mfaFix.error.providerNotRegistered'], $plan->errors);
    }

    #[Test]
    public function enforcementChangesLevelAndGracePeriodOfOneGroup(): void
    {
        $plan = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::Enforcement, 12, 'required', 30),
            self::adminOnly(),
        );

        self::assertSame(
            [
                'groupRecord|12|passkey_enforcement|off|required|write',
                'groupRecord|12|passkey_grace_period_days|14|30|write',
            ],
            self::summary($plan),
        );
        self::assertTrue($plan->canApply());
    }

    #[Test]
    public function theGracePeriodIsOnlyUsedForTheLevelRequired(): void
    {
        $plan = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::Enforcement, 12, 'enforced', 999),
            self::adminOnly(),
        );

        self::assertSame(['groupRecord|12|passkey_enforcement|off|enforced|write'], self::summary($plan));
        self::assertSame(0, $plan->request->graceDays);
    }

    #[Test]
    public function anUnchangedEnforcementPlansNothing(): void
    {
        $plan = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::Enforcement, 10, 'required', 14),
            self::adminOnly(),
        );

        self::assertSame([], $plan->changes);
        self::assertSame([], $plan->errors);
    }

    /**
     * @return array<string, array{MfaFixRequest, list<string>}>
     */
    public static function invalidEnforcementProvider(): array
    {
        return [
            'unknown group'       => [new MfaFixRequest(MfaFixGoal::Enforcement, 99, 'required', 14), ['mfaFix.error.groupNotFound']],
            'unknown level'       => [new MfaFixRequest(MfaFixGoal::Enforcement, 10, 'strict', 14), ['mfaFix.error.invalidLevel']],
            'grace period 0'      => [new MfaFixRequest(MfaFixGoal::Enforcement, 10, 'required', 0), ['mfaFix.error.invalidGraceDays']],
            'grace period 366'    => [new MfaFixRequest(MfaFixGoal::Enforcement, 10, 'required', 366), ['mfaFix.error.invalidGraceDays']],
            'everything is wrong' => [
                new MfaFixRequest(MfaFixGoal::Enforcement, 0, '', 0),
                ['mfaFix.error.groupNotFound', 'mfaFix.error.invalidLevel'],
            ],
        ];
    }

    /**
     * @param list<string> $errors
     */
    #[Test]
    #[DataProvider('invalidEnforcementProvider')]
    public function invalidFormValuesPlanNothing(MfaFixRequest $request, array $errors): void
    {
        $plan = $this->subject->plan(self::diagnosis(), $request, self::adminOnly());

        self::assertSame($errors, $plan->errors);
        self::assertSame([], $plan->changes);
        self::assertFalse($plan->canApply());
    }

    #[Test]
    public function theGracePeriodBoundsAreAccepted(): void
    {
        foreach ([1, 365] as $days) {
            $plan = $this->subject->plan(
                self::diagnosis(),
                new MfaFixRequest(MfaFixGoal::Enforcement, 12, 'required', $days),
                self::adminOnly(),
            );
            self::assertSame([], $plan->errors, (string) $days);
        }
    }

    #[Test]
    public function theFingerprintChangesWhenAValueChangedSinceThePreview(): void
    {
        $request = new MfaFixRequest(MfaFixGoal::SecondFactor);
        $preview = $this->subject->plan(self::diagnosis(), $request, self::maintainer());
        $again   = $this->subject->plan(self::diagnosis(), $request, self::maintainer());

        self::assertSame($preview->fingerprint(), $again->fingerprint());

        // Someone else added recovery codes to the group's list in the meantime.
        $changed = $this->subject->plan(
            self::diagnosis(
                groups: [new MfaGroupSettings(10, 'Editors', false, 'totp,recovery-codes', new MfaTsConfig(), 'required', 14)],
            ),
            $request,
            self::maintainer(),
        );
        self::assertNotSame($preview->fingerprint(), $changed->fingerprint());

        // A disposition counts too: the same values, with settings.php not writable.
        $unwritable = $this->subject->plan(self::diagnosis(), $request, new MfaFixContext(true, true, false));
        self::assertNotSame($preview->fingerprint(), $unwritable->fingerprint());
    }

    #[Test]
    public function theFingerprintCoversTheOldValueAndTheDispositionOfEachChange(): void
    {
        $request = new MfaFixRequest(MfaFixGoal::SecondFactor);
        $change  = static fn (string $old, MfaFixDisposition $disposition): MfaFixPlan => new MfaFixPlan(
            $request,
            [new MfaFixChange(MfaFixTarget::SystemSetting, 'BE/recommendedMfaProvider', $old, 'passkey', $disposition)],
        );
        $preview = $change('totp', MfaFixDisposition::Write)->fingerprint();

        // The same new value, but the value it replaces changed since the preview.
        self::assertNotSame($preview, $change('recovery-codes', MfaFixDisposition::Write)->fingerprint());

        // The same values, with a disposition that does not write.
        self::assertNotSame($preview, $change('totp', MfaFixDisposition::Snippet)->fingerprint());
        self::assertSame($preview, $change('totp', MfaFixDisposition::Write)->fingerprint());
    }

    #[Test]
    public function aUserWhoIsNotAdministratorMayNotChangeTheEnforcement(): void
    {
        $plan = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::Enforcement, 12, 'required', 30),
            new MfaFixContext(isAdmin: false, isSystemMaintainer: false, settingsWritable: true),
        );

        self::assertSame(
            [
                'groupRecord|12|passkey_enforcement|off|required|denied',
                'groupRecord|12|passkey_grace_period_days|14|30|denied',
            ],
            self::summary($plan),
        );
        self::assertSame(MfaFixReason::NeedsAdministrator, $plan->changes[0]->reason);
        self::assertFalse($plan->canApply());
    }

    #[Test]
    public function theFingerprintCoversTheFormValuesOfTheEnforcementGoal(): void
    {
        $a = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::Enforcement, 12, 'required', 30),
            self::adminOnly(),
        );
        $b = $this->subject->plan(
            self::diagnosis(),
            new MfaFixRequest(MfaFixGoal::Enforcement, 12, 'required', 31),
            self::adminOnly(),
        );

        self::assertNotSame($a->fingerprint(), $b->fingerprint());
    }

    #[Test]
    public function requestParametersAreReadDefensively(): void
    {
        self::assertEquals(
            new MfaFixRequest(MfaFixGoal::Enforcement, 12, 'required', 30),
            MfaFixRequest::fromParameters(
                ['goal' => 'enforcement', 'groupUid' => '12', 'level' => ' required ', 'graceDays' => '30'],
            ),
        );
        self::assertEquals(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            MfaFixRequest::fromParameters(['goal' => ['x'], 'groupUid' => 'abc', 'graceDays' => []]),
        );
    }

    #[Test]
    public function additionalConfigurationLinesQuoteEverySegment(): void
    {
        self::assertSame(
            "\$GLOBALS['TYPO3_CONF_VARS']['EXTENSIONS']['nr_passkeys_be']['skipMfaOnPasskeyAuth'] = '1';",
            MfaFixPlanner::additionalConfigurationLine(MfaFixPlanner::SKIP_MFA_PATH, '1'),
        );
        self::assertSame(
            "\$GLOBALS['TYPO3_CONF_VARS']['BE']['x'] = 'it\\'s';",
            MfaFixPlanner::additionalConfigurationLine('BE/x', "it's"),
        );
    }

    /**
     * @return list<string>
     */
    private static function summary(MfaFixPlan $plan, ?MfaFixTarget $only = null): array
    {
        $rows = [];

        foreach ($plan->changes as $change) {
            if (!$only instanceof MfaFixTarget || $change->target === $only) {
                $rows[] = implode(
                    '|',
                    [
                        $change->target->value,
                        $change->recordUid,
                        $change->path,
                        $change->oldValue,
                        $change->newValue,
                        $change->disposition->value,
                    ],
                );
            }
        }

        return $rows;
    }

    private static function maintainer(): MfaFixContext
    {
        return new MfaFixContext(isAdmin: true, isSystemMaintainer: true, settingsWritable: true);
    }

    private static function adminOnly(): MfaFixContext
    {
        return new MfaFixContext(isAdmin: true, isSystemMaintainer: false, settingsWritable: true);
    }

    /**
     * @param list<MfaGroupSettings>   $groups
     * @param list<MfaConflictFinding> $conflicts
     */
    private static function diagnosis(
        ?MfaSetting $recommended = null,
        string $skipMfa = '0',
        array $groups = [],
        array $conflicts = [],
        bool $withPasskey = true,
    ): MfaDiagnosis {
        $providers = ['totp' => new MfaProviderInfo('totp', 'TOTP', true)];

        if ($withPasskey) {
            $providers['passkey'] = new MfaProviderInfo('passkey', 'Passkey', true);
        }

        return new MfaDiagnosis(
            new MfaSystemPolicy(
                requireMfa: MfaSetting::fromValues('BE/requireMfa', '1', '0', ['stored' => '1']),
                recommendedMfaProvider: $recommended ?? MfaSetting::fromValues('BE/recommendedMfaProvider', 'totp', 'totp'),
                extensionSettings: [
                    MfaSetting::fromValues(
                        MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth',
                        $skipMfa,
                        '1',
                        ['stored' => $skipMfa],
                        MfaSettingSource::ExtensionConfiguration,
                    ),
                ],
                skipMfaOnPasskeyAuth: $skipMfa === '1',
                providers: $providers,
            ),
            $groups !== [] ? $groups : [
                new MfaGroupSettings(10, 'Editors', false, 'totp', new MfaTsConfig(['required' => '1']), 'required', 14),
                new MfaGroupSettings(11, 'Passkey users', false, 'passkey,recovery-codes', new MfaTsConfig(), 'off', 14),
                new MfaGroupSettings(
                    12,
                    'Parent',
                    false,
                    '',
                    new MfaTsConfig(['disableProviders' => 'passkey']),
                    'off',
                    14,
                ),
            ],
            $conflicts,
            2,
        );
    }

    /**
     * @param list<int> $groupUids
     */
    private static function user(
        int $uid,
        string $username,
        array $groupUids,
        string $providers,
        ?MfaTsConfig $merged = null,
        bool $isAdmin = false,
        ?MfaTsConfig $own = null,
    ): MfaUserFacts {
        return new MfaUserFacts(
            uid: $uid,
            username: $username,
            isAdmin: $isAdmin,
            isSystemMaintainer: false,
            groupUids: $groupUids,
            groupMfaProviders: $providers,
            mergedTsConfig: $merged ?? new MfaTsConfig(),
            ownTsConfig: $own ?? new MfaTsConfig(),
            activeProviders: [],
            lockedProviders: [],
            enforcement: EnforcementLevel::Required,
            hasPasskeys: true,
        );
    }
}
