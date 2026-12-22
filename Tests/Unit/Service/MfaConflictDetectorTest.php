<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Service;

use Netresearch\NrPasskeysBe\Domain\Dto\MfaAffectedUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaProviderInfo;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSettingOrigin;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaUserFacts;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaConflict;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaSettingSource;
use Netresearch\NrPasskeysBe\Service\MfaConflictDetector;
use Netresearch\NrPasskeysBe\Service\MfaDiagnosisService;
use Netresearch\NrPasskeysBe\Service\MfaSettingOriginResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

use function array_map;

#[CoversClass(MfaConflictDetector::class)]
#[CoversClass(MfaSettingOriginResolver::class)]
#[CoversClass(MfaSettingOrigin::class)]
#[CoversClass(MfaSystemPolicy::class)]
#[CoversClass(MfaAffectedUser::class)]
final class MfaConflictDetectorTest extends TestCase
{
    private MfaConflictDetector $subject;

    protected function setUp(): void
    {
        parent::setUp();
        $this->subject = new MfaConflictDetector();
    }

    /**
     * @return iterable<string, array{int, bool, bool, bool}>
     */
    public static function requireMfaProvider(): iterable
    {
        yield '0 nobody, editor' => [0, false, false, false];

        yield '0 nobody, admin' => [0, true, true, false];

        yield '1 everybody, editor' => [1, false, false, true];

        yield '1 everybody, admin' => [1, true, true, true];

        yield '2 non-admins, editor' => [2, false, false, true];

        yield '2 non-admins, admin' => [2, true, true, false];

        yield '3 admins, editor' => [3, false, false, false];

        yield '3 admins, admin' => [3, true, false, true];

        yield '4 maintainers, admin' => [4, true, false, false];

        yield '4 maintainers, maintainer' => [4, true, true, true];

        yield 'unknown level 5, editor' => [5, false, false, false];
    }

    #[Test]
    #[DataProvider('requireMfaProvider')]
    public function isMfaRequiredMirrorsTheCoreRequireMfaLevels(
        int $level,
        bool $admin,
        bool $maintainer,
        bool $expected,
    ): void {
        $user = self::user(isAdmin: $admin, isSystemMaintainer: $maintainer);

        self::assertSame($expected, $this->subject->isMfaRequired($user, self::policy(requireMfa: (string) $level)));
    }

    #[Test]
    public function tsConfigRequiredOverrulesTheGlobalSettingInBothDirections(): void
    {
        $on  = self::user(merged: new MfaTsConfig(['required' => '1']));
        $off = self::user(merged: new MfaTsConfig(['required' => '0']));

        self::assertTrue($this->subject->isMfaRequired($on, self::policy(requireMfa: '0')));
        self::assertFalse($this->subject->isMfaRequired($off, self::policy(requireMfa: '1')));
    }

    #[Test]
    public function allowedProvidersNeedTheGroupUnionForEditorsButNotForAdmins(): void
    {
        $policy = self::policy();

        self::assertSame(['totp'], $this->subject->allowedProviders(self::user(groupProviders: 'totp'), $policy));
        self::assertSame([], $this->subject->allowedProviders(self::user(groupProviders: ''), $policy));
        self::assertSame(
            ['totp', 'recovery-codes', 'passkey'],
            $this->subject->allowedProviders(self::user(isAdmin: true, groupProviders: ''), $policy),
        );
    }

    #[Test]
    public function disableProvidersAppliesToAdminsToo(): void
    {
        $admin = self::user(isAdmin: true, merged: new MfaTsConfig(['disableProviders' => 'passkey']));

        self::assertSame(['totp', 'recovery-codes'], $this->subject->allowedProviders($admin, self::policy()));
    }

    #[Test]
    public function recommendedProviderPrefersAValidTsConfigValueAndFallsBackToTheGlobalOne(): void
    {
        $policy  = self::policy(recommended: 'totp');
        $allowed = ['totp', 'passkey', 'recovery-codes'];

        self::assertSame(
            'passkey',
            $this->subject->recommendedProvider(
                self::user(merged: new MfaTsConfig(['recommendedProvider' => 'passkey'])),
                $policy,
                $allowed,
            ),
        );
        self::assertSame(
            'totp',
            $this->subject->recommendedProvider(
                self::user(merged: new MfaTsConfig(['recommendedProvider' => 'unknown'])),
                $policy,
                $allowed,
            ),
        );

        // recovery-codes is not accepted as default provider by the core.
        self::assertSame(
            'totp',
            $this->subject->recommendedProvider(
                self::user(merged: new MfaTsConfig(['recommendedProvider' => 'recovery-codes'])),
                $policy,
                $allowed,
            ),
        );
        self::assertNull($this->subject->recommendedProvider(self::user(), $policy, ['passkey']));
    }

    #[Test]
    public function noConflictForAConsistentSetup(): void
    {
        $groups = [1 => self::group(1, providers: 'totp,passkey', enforcement: 'required')];
        $users  = [
            self::user(
                groupUids: [1],
                groupProviders: 'totp,passkey',
                active: ['passkey'],
                enforcement: EnforcementLevel::Required,
                hasPasskeys: true,
            ),
        ];

        self::assertSame(
            [],
            $this->subject->detect(self::policy(requireMfa: '1', recommended: 'passkey'), $groups, $users),
        );
    }

    #[Test]
    public function noConflictWithoutUsers(): void
    {
        $groups = [
            1 => self::group(1, providers: 'totp', tsConfig: new MfaTsConfig(['required' => '1']), enforcement: 'enforced'),
        ];

        self::assertSame([], $this->subject->detect(self::policy(requireMfa: '1', skip: false), $groups, []));
    }

    #[Test]
    public function passkeyNotAllowedWhenMfaIsRequiredAndGroupsDoNotGrantIt(): void
    {
        $groups = [1 => self::group(1, 'Editors', providers: 'totp'), 2 => self::group(2, 'Authors', providers: '')];
        $user   = self::user(
            uid: 7,
            groupUids: [1, 2],
            groupProviders: 'totp',
            merged: new MfaTsConfig(['required' => '1']),
            active: ['passkey'],
            first: 'passkey',
        );

        $finding = self::findingFor(MfaConflict::PasskeyNotAllowed, $this->subject->detect(self::policy(), $groups, [$user]));

        self::assertSame(
            ['groupRecord|1|mfa_providers', 'groupRecord|2|mfa_providers'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
        self::assertCount(1, $finding->users);
        self::assertSame(['totp'], $finding->users[0]->allowedProviders);
        self::assertTrue($finding->users[0]->isPasskeyChallengedButNotAllowed());
    }

    #[Test]
    public function passkeyNotAllowedNamesTheTsConfigOfAllUsersWhenNoRecordSetsIt(): void
    {
        $groups = [1 => self::group(1, providers: 'totp,passkey')];
        $user   = self::user(
            groupUids: [1],
            groupProviders: 'totp,passkey',
            merged: new MfaTsConfig(['disableProviders' => 'passkey']),
            active: ['totp'],
        );

        $finding = self::findingFor(
            MfaConflict::PasskeyNotAllowed,
            $this->subject->detect(self::policy(requireMfa: '1'), $groups, [$user]),
        );

        self::assertSame(
            [MfaSettingSource::GlobalTsConfig],
            array_map(static fn (MfaSettingOrigin $origin): MfaSettingSource => $origin->source, $finding->origins),
        );
        self::assertSame('auth.mfa.disableProviders', $finding->origins[0]->detail);
    }

    #[Test]
    public function recommendedProviderNamesTheTsConfigOfAllUsersWhenNoRecordSetsIt(): void
    {
        $groups = [1 => self::group(1, providers: 'totp,passkey', enforcement: 'required')];
        $user   = self::user(
            groupUids: [1],
            groupProviders: 'totp,passkey',
            merged: new MfaTsConfig(['recommendedProvider' => 'totp']),
            enforcement: EnforcementLevel::Required,
        );

        $finding = self::findingFor(
            MfaConflict::RecommendedProviderNotPasskey,
            $this->subject->detect(self::policy(requireMfa: '1', recommended: 'passkey'), $groups, [$user]),
        );

        self::assertContains(
            MfaSettingSource::GlobalTsConfig,
            array_map(static fn (MfaSettingOrigin $origin): MfaSettingSource => $origin->source, $finding->origins),
        );
    }

    #[Test]
    public function recommendedProviderNamesTheTsConfigOfTheUserRecordThatSetsIt(): void
    {
        $groups = [1 => self::group(1, 'Editors', providers: 'totp,passkey', enforcement: 'required')];
        $user   = self::user(
            uid: 7,
            username: 'jane',
            groupUids: [1],
            groupProviders: 'totp,passkey',
            merged: new MfaTsConfig(['recommendedProvider' => 'totp']),
            own: new MfaTsConfig(['recommendedProvider' => 'totp']),
            enforcement: EnforcementLevel::Required,
            enforcementGroupUids: [1],
        );

        $finding = self::findingFor(
            MfaConflict::RecommendedProviderNotPasskey,
            $this->subject->detect(self::policy(requireMfa: '1', recommended: 'passkey'), $groups, [$user]),
        );

        // The user record sets the value, so the TSconfig of all users is not named.
        self::assertSame(
            ['groupRecord|1|passkey_enforcement', 'userTsConfig|7|auth.mfa.recommendedProvider'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
        self::assertSame('jane', $finding->origins[1]->recordTitle);
        self::assertSame('totp', $finding->users[0]->recommendedProvider);
    }

    #[Test]
    public function passkeyNotAllowedNamesTheTsConfigThatDisablesIt(): void
    {
        $groups = [
            1 => self::group(1, providers: 'totp,passkey', tsConfig: new MfaTsConfig(['disableProviders' => 'passkey'])),
            2 => self::group(2, providers: 'totp,passkey'),
        ];
        $user = self::user(
            uid: 9,
            username: 'jane',
            groupUids: [1, 2],
            groupProviders: 'totp,passkey',
            merged: new MfaTsConfig(['disableProviders' => 'passkey']),
            own: new MfaTsConfig(['disableProviders' => 'passkey']),
            active: ['totp'],
            first: 'totp',
        );

        $finding = self::findingFor(
            MfaConflict::PasskeyNotAllowed,
            $this->subject->detect(self::policy(requireMfa: '1'), $groups, [$user]),
        );

        self::assertSame(
            ['groupTsConfig|1|auth.mfa.disableProviders', 'userTsConfig|9|auth.mfa.disableProviders'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
        self::assertFalse($finding->users[0]->isPasskeyChallengedButNotAllowed());
    }

    #[Test]
    public function passkeyNotAllowedNamesAnOriginOnceForSeveralUsers(): void
    {
        $groups = [1 => self::group(1, providers: 'totp,passkey', tsConfig: new MfaTsConfig(['disableProviders' => 'passkey']))];
        $users  = [
            self::user(
                uid: 3,
                username: 'ann',
                groupUids: [1],
                merged: new MfaTsConfig(['disableProviders' => 'passkey']),
            ),
            self::user(
                uid: 4,
                username: 'bob',
                groupUids: [1],
                merged: new MfaTsConfig(['disableProviders' => 'passkey']),
            ),
        ];

        $finding = self::findingFor(
            MfaConflict::PasskeyNotAllowed,
            $this->subject->detect(self::policy(requireMfa: '1'), $groups, $users),
        );

        self::assertCount(2, $finding->users);
        self::assertSame(
            ['groupTsConfig|1|auth.mfa.disableProviders'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
    }

    #[Test]
    public function passkeyNotAllowedForAnAdminNamesNoGroupRecord(): void
    {
        $groups = [1 => self::group(1, providers: 'totp')];
        $admin  = self::user(
            uid: 7,
            username: 'root',
            isAdmin: true,
            groupUids: [1],
            groupProviders: 'totp',
            merged: new MfaTsConfig(['disableProviders' => 'passkey']),
            own: new MfaTsConfig(['disableProviders' => 'passkey']),
        );

        $finding = self::findingFor(
            MfaConflict::PasskeyNotAllowed,
            $this->subject->detect(self::policy(requireMfa: '1'), $groups, [$admin]),
        );

        // An admin is allowed every provider, so the groups' mfa_providers do not apply.
        self::assertSame(
            ['userTsConfig|7|auth.mfa.disableProviders'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
    }

    #[Test]
    public function aTsConfigValueSetInsideAConditionIsNamedAsConditionalOrigin(): void
    {
        $conditional = new MfaTsConfig([], ['disableProviders', 'recommendedProvider']);
        $groups      = [1 => self::group(1, providers: 'totp,passkey', tsConfig: $conditional, enforcement: 'required')];
        $disabled    = self::user(
            uid: 3,
            groupUids: [1],
            groupProviders: 'totp,passkey',
            merged: new MfaTsConfig(['disableProviders' => 'passkey']),
            own: $conditional,
        );
        $recommended = self::user(
            uid: 4,
            groupUids: [1],
            groupProviders: 'totp,passkey',
            merged: new MfaTsConfig(['recommendedProvider' => 'totp']),
            enforcement: EnforcementLevel::Required,
            enforcementGroupUids: [1],
        );

        $findings = $this->subject->detect(
            self::policy(requireMfa: '1', recommended: 'passkey'),
            $groups,
            [$disabled, $recommended],
        );

        // The condition may not match, so the TSconfig outside the records stays a possible source.
        self::assertSame(
            [
                'groupTsConfig|1|auth.mfa.disableProviders|conditional',
                'userTsConfig|3|auth.mfa.disableProviders|conditional',
                'globalTsConfig|0|auth.mfa.disableProviders',
            ],
            array_map(
                static fn (MfaSettingOrigin $origin): string => $origin->key(),
                self::findingFor(MfaConflict::PasskeyNotAllowed, $findings)->origins,
            ),
        );
        self::assertSame(
            [
                'groupRecord|1|passkey_enforcement',
                'groupTsConfig|1|auth.mfa.recommendedProvider|conditional',
                'globalTsConfig|0|auth.mfa.recommendedProvider',
            ],
            array_map(
                static fn (MfaSettingOrigin $origin): string => $origin->key(),
                self::findingFor(MfaConflict::RecommendedProviderNotPasskey, $findings)->origins,
            ),
        );
    }

    #[Test]
    public function passkeyNotAllowedIsReportedWithoutRequiredMfaWhenTheMfaStepAsksForThePasskey(): void
    {
        $user = self::user(groupProviders: 'totp', active: ['passkey'], first: 'passkey');

        $finding = self::findingFor(
            MfaConflict::PasskeyNotAllowed,
            $this->subject->detect(self::policy(requireMfa: '0'), [], [$user]),
        );

        self::assertCount(1, $finding->users);
        self::assertTrue($finding->users[0]->isPasskeyChallengedButNotAllowed());
    }

    #[Test]
    public function passkeyNotAllowedIsNoConflictWithoutRequiredMfaWhenTheMfaStepAsksForAnotherProvider(): void
    {
        $user = self::user(groupProviders: 'totp', active: ['totp', 'passkey'], first: 'totp');

        self::assertNull(
            self::findingOrNull(
                MfaConflict::PasskeyNotAllowed,
                $this->subject->detect(self::policy(requireMfa: '0'), [], [$user]),
            ),
        );
    }

    /**
     * @return iterable<string, array{list<string>, ?string, bool}>
     */
    public static function firstProviderProvider(): iterable
    {
        yield 'passkey and recovery codes, passkey first' => [['passkey', 'recovery-codes'], 'passkey', true];

        yield 'totp and passkey, default provider passkey' => [['totp', 'passkey'], 'passkey', true];

        yield 'totp and passkey, no default (totp first)' => [['totp', 'passkey'], 'totp', false];
    }

    /**
     * @param list<string> $active
     */
    #[Test]
    #[DataProvider('firstProviderProvider')]
    public function theMfaStepFailsWhenItAsksFirstForTheDisallowedPasskey(
        array $active,
        ?string $first,
        bool $expected,
    ): void {
        $user = self::user(
            groupProviders: 'totp,recovery-codes',
            merged: new MfaTsConfig(['required' => '1']),
            active: $active,
            first: $first,
        );

        $finding = self::findingFor(MfaConflict::PasskeyNotAllowed, $this->subject->detect(self::policy(), [], [$user]));

        self::assertSame($expected, $finding->users[0]->isPasskeyChallengedButNotAllowed());
    }

    #[Test]
    public function recommendedProviderNotPasskeyIsNotCheckedForAnUnknownEnforcementLevel(): void
    {
        $user = self::user(groupProviders: 'totp,passkey', enforcement: null);

        self::assertNull(
            self::findingOrNull(
                MfaConflict::RecommendedProviderNotPasskey,
                $this->subject->detect(self::policy(requireMfa: '1'), [], [$user]),
            ),
        );
    }

    #[Test]
    public function passkeyNotAllowedIsNoConflictForAnAdminWithoutGroupProviders(): void
    {
        $admin = self::user(isAdmin: true, groupProviders: '');

        self::assertNull(
            self::findingOrNull(
                MfaConflict::PasskeyNotAllowed,
                $this->subject->detect(self::policy(requireMfa: '1'), [], [$admin]),
            ),
        );
    }

    #[Test]
    public function passkeyConflictsAreNotCheckedWithoutThePasskeyProvider(): void
    {
        $policy = self::policy(requireMfa: '1', providers: ['totp']);
        $user   = self::user(groupProviders: 'totp', enforcement: EnforcementLevel::Enforced);

        self::assertSame([], $this->subject->detect($policy, [], [$user]));
    }

    #[Test]
    public function recommendedProviderNotPasskeyWhenEnforcedGroupsGetTotpRecommended(): void
    {
        $groups = [
            1 => self::group(1, providers: 'totp,passkey', enforcement: 'required'),
            2 => self::group(2, providers: 'totp', enforcement: 'off'),
        ];
        $user = self::user(
            groupUids: [1, 2],
            groupProviders: 'totp,passkey',
            enforcement: EnforcementLevel::Required,
            enforcementGroupUids: [1, 2],
        );

        $finding = self::findingFor(
            MfaConflict::RecommendedProviderNotPasskey,
            $this->subject->detect(self::policy(requireMfa: '1', recommended: 'totp'), $groups, [$user]),
        );

        self::assertSame(
            ['groupRecord|1|passkey_enforcement', 'default|0|BE/recommendedMfaProvider'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
        self::assertSame('totp', $finding->users[0]->recommendedProvider);
    }

    #[Test]
    public function recommendedProviderNotPasskeyNamesOnlyTheGroupsThatDecideTheLevel(): void
    {
        $groups = [
            1 => self::group(1, providers: 'totp,passkey', enforcement: 'required'),
            2 => self::group(2, providers: 'totp,passkey', enforcement: 'enforced'),
        ];

        // Group 2 is a subgroup, or hidden or suspended: it is resolved but does not decide the level.
        $user = self::user(
            groupUids: [1, 2],
            groupProviders: 'totp,passkey',
            enforcement: EnforcementLevel::Required,
            enforcementGroupUids: [1],
        );

        $finding = self::findingFor(
            MfaConflict::RecommendedProviderNotPasskey,
            $this->subject->detect(self::policy(requireMfa: '1', recommended: 'totp'), $groups, [$user]),
        );

        self::assertSame(
            ['groupRecord|1|passkey_enforcement', 'default|0|BE/recommendedMfaProvider'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
    }

    #[Test]
    public function recommendedProviderNotPasskeyNamesTheTsConfigRecommendation(): void
    {
        $groups = [
            1 => self::group(
                1,
                providers: 'totp,passkey',
                tsConfig: new MfaTsConfig(['recommendedProvider' => 'totp']),
                enforcement: 'enforced',
            ),
        ];
        $user = self::user(
            groupUids: [1],
            groupProviders: 'totp,passkey',
            merged: new MfaTsConfig(['recommendedProvider' => 'totp']),
            enforcement: EnforcementLevel::Enforced,
            enforcementGroupUids: [1],
        );

        $finding = self::findingFor(
            MfaConflict::RecommendedProviderNotPasskey,
            $this->subject->detect(self::policy(requireMfa: '1', recommended: 'passkey'), $groups, [$user]),
        );

        self::assertSame(
            ['groupRecord|1|passkey_enforcement', 'groupTsConfig|1|auth.mfa.recommendedProvider'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
    }

    /**
     * @return iterable<string, array{EnforcementLevel, string, string}>
     */
    public static function noRecommendationConflictProvider(): iterable
    {
        yield 'enforcement only encouraged' => [EnforcementLevel::Encourage, '1', 'totp'];

        yield 'MFA not required' => [EnforcementLevel::Required, '0', 'totp'];

        yield 'passkey recommended' => [EnforcementLevel::Required, '1', 'passkey'];

        yield 'no recommendation' => [EnforcementLevel::Required, '1', ''];
    }

    #[Test]
    #[DataProvider('noRecommendationConflictProvider')]
    public function recommendedProviderNotPasskeyIsNoConflict(
        EnforcementLevel $level,
        string $requireMfa,
        string $recommended,
    ): void {
        $user = self::user(groupProviders: 'totp,passkey', enforcement: $level);

        self::assertNull(
            self::findingOrNull(
                MfaConflict::RecommendedProviderNotPasskey,
                $this->subject->detect(self::policy(requireMfa: $requireMfa, recommended: $recommended), [], [$user]),
            ),
        );
    }

    #[Test]
    public function recommendedProviderNotPasskeyLeavesOutUsersWithAnActiveProvider(): void
    {
        // MfaSetupController refuses the setup once the user has an active provider.
        $withTotp = self::user(uid: 7, groupProviders: 'totp,passkey', active: ['totp'], enforcement: EnforcementLevel::Required);
        $without  = self::user(uid: 8, groupProviders: 'totp,passkey', enforcement: EnforcementLevel::Required);

        $finding = self::findingFor(
            MfaConflict::RecommendedProviderNotPasskey,
            $this->subject->detect(self::policy(requireMfa: '1', recommended: 'totp'), [], [$withTotp, $without]),
        );

        self::assertSame(
            [8],
            array_map(static fn (MfaAffectedUser $affected): int => $affected->user->uid, $finding->users),
        );
    }

    #[Test]
    public function recommendedProviderNotPasskeyIsLeftToPasskeyNotAllowedWhenThePasskeyIsNotAllowed(): void
    {
        $user     = self::user(groupProviders: 'totp', enforcement: EnforcementLevel::Enforced);
        $findings = $this->subject->detect(self::policy(requireMfa: '1', recommended: 'totp'), [], [$user]);

        self::assertNull(self::findingOrNull(MfaConflict::RecommendedProviderNotPasskey, $findings));
        self::assertNotNull(self::findingOrNull(MfaConflict::PasskeyNotAllowed, $findings));
    }

    #[Test]
    public function lockedProviderListsUsersWithALockedProvider(): void
    {
        $locked = self::user(uid: 3, active: ['totp', 'passkey'], locked: ['totp']);
        $fine   = self::user(uid: 4, active: ['totp']);

        $finding = self::findingFor(MfaConflict::LockedProvider, $this->subject->detect(self::policy(), [], [$locked, $fine]));

        self::assertSame(
            [3],
            array_map(static fn (MfaAffectedUser $affected): int => $affected->user->uid, $finding->users),
        );
        self::assertSame([], $finding->origins);
    }

    /**
     * @return iterable<string, array{string, ?MfaTsConfig}>
     */
    public static function lockedProviderNotOfferedProvider(): iterable
    {
        yield 'not in the groups mfa_providers' => ['recovery-codes,passkey', null];

        yield 'disabled by TSconfig' => ['totp,recovery-codes,passkey', new MfaTsConfig(['disableProviders' => 'totp'])];
    }

    #[Test]
    #[DataProvider('lockedProviderNotOfferedProvider')]
    public function lockedProviderTheCoreDoesNotOfferIsNoConflict(
        string $groupProviders,
        ?MfaTsConfig $merged,
    ): void {
        $user = self::user(groupProviders: $groupProviders, merged: $merged, active: ['totp', 'passkey'], locked: ['totp']);

        self::assertNull(
            self::findingOrNull(MfaConflict::LockedProvider, $this->subject->detect(self::policy(), [], [$user])),
        );
    }

    #[Test]
    public function lockedProviderIsNoConflictWithoutLockedProviders(): void
    {
        self::assertNull(
            self::findingOrNull(
                MfaConflict::LockedProvider,
                $this->subject->detect(self::policy(), [], [self::user(active: ['totp'])]),
            ),
        );
    }

    /**
     * @return iterable<string, array{string, ?MfaTsConfig}>
     */
    public static function activeProviderNotOfferedProvider(): iterable
    {
        yield 'not in the groups mfa_providers' => ['recovery-codes,passkey', null];

        yield 'disabled by TSconfig' => ['totp,recovery-codes,passkey', new MfaTsConfig(['disableProviders' => 'totp'])];
    }

    #[Test]
    #[DataProvider('activeProviderNotOfferedProvider')]
    public function activeProviderNotOfferedListsAUserWhoseOnlyActiveProviderIsNotOffered(
        string $groupProviders,
        ?MfaTsConfig $merged,
    ): void {
        $user  = self::user(uid: 3, groupProviders: $groupProviders, merged: $merged, active: ['totp'], first: 'totp');
        $fine  = self::user(uid: 4, active: ['totp'], first: 'totp');
        $plain = self::user(uid: 5);

        $finding = self::findingFor(
            MfaConflict::ActiveProviderNotOffered,
            $this->subject->detect(self::policy(), [], [$user, $fine, $plain]),
        );

        self::assertSame(
            [3],
            array_map(static fn (MfaAffectedUser $affected): int => $affected->user->uid, $finding->users),
        );
        self::assertSame(['totp'], $finding->users[0]->unofferedActiveProviders());
        self::assertSame([], $finding->origins);
    }

    #[Test]
    public function activeProviderNotOfferedListsEveryActiveProviderTheUserIsNotOffered(): void
    {
        $user = self::user(
            groupProviders: 'recovery-codes',
            merged: new MfaTsConfig(['disableProviders' => 'passkey']),
            active: ['totp', 'passkey'],
            first: 'totp',
        );

        $finding = self::findingFor(MfaConflict::ActiveProviderNotOffered, $this->subject->detect(self::policy(), [], [$user]));

        self::assertSame(['totp', 'passkey'], $finding->users[0]->unofferedActiveProviders());
        self::assertTrue($finding->users[0]->isMissingFromGroups('totp'));
        self::assertTrue($finding->users[0]->isDisabledByTsConfig('passkey'));
    }

    #[Test]
    public function activeProviderNotOfferedListsAUserWhoseFirstProviderIsNotOfferedWhileAnotherIsOffered(): void
    {
        $user = self::user(groupProviders: 'recovery-codes', active: ['totp', 'recovery-codes'], first: 'totp');

        $finding = self::findingFor(MfaConflict::ActiveProviderNotOffered, $this->subject->detect(self::policy(), [], [$user]));

        self::assertSame(['totp'], $finding->users[0]->unofferedActiveProviders());
        self::assertTrue($finding->users[0]->isFirstProviderNotOffered());
    }

    #[Test]
    public function activeProviderNotOfferedIsNoConflictWhenTheFirstProviderIsOfferedAndAnotherIsNot(): void
    {
        $user = self::user(groupProviders: 'recovery-codes', active: ['totp', 'recovery-codes'], first: 'recovery-codes');

        self::assertNull(
            self::findingOrNull(
                MfaConflict::ActiveProviderNotOffered,
                $this->subject->detect(self::policy(), [], [$user]),
            ),
        );
    }

    #[Test]
    public function activeProviderNotOfferedIsNoConflictWhenAnActiveProviderIsOffered(): void
    {
        $user = self::user(groupProviders: 'totp', active: ['totp', 'recovery-codes'], first: 'totp');

        self::assertNull(
            self::findingOrNull(
                MfaConflict::ActiveProviderNotOffered,
                $this->subject->detect(self::policy(), [], [$user]),
            ),
        );
    }

    #[Test]
    public function activeProviderNotOfferedIgnoresTheGroupFieldForAnAdministrator(): void
    {
        $admin = self::user(isAdmin: true, groupProviders: '', active: ['totp'], first: 'totp');

        self::assertNull(
            self::findingOrNull(
                MfaConflict::ActiveProviderNotOffered,
                $this->subject->detect(self::policy(), [], [$admin]),
            ),
        );
    }

    #[Test]
    public function activeProviderNotOfferedAppliesTsConfigToAnAdministrator(): void
    {
        $admin = self::user(
            isAdmin: true,
            groupProviders: '',
            merged: new MfaTsConfig(['disableProviders' => 'totp']),
            active: ['totp'],
            first: 'totp',
        );

        $finding = self::findingFor(MfaConflict::ActiveProviderNotOffered, $this->subject->detect(self::policy(), [], [$admin]));

        self::assertFalse($finding->users[0]->isMissingFromGroups('totp'));
        self::assertTrue($finding->users[0]->isDisabledByTsConfig('totp'));
    }

    #[Test]
    public function activeProviderNotOfferedLeavesAUserWhoseMfaStepAsksForTheDisallowedPasskeyToPasskeyNotAllowed(): void
    {
        $user     = self::user(groupProviders: 'totp', active: ['passkey'], first: 'passkey');
        $findings = $this->subject->detect(self::policy(), [], [$user]);

        self::assertNull(self::findingOrNull(MfaConflict::ActiveProviderNotOffered, $findings));
        self::assertNotNull(self::findingOrNull(MfaConflict::PasskeyNotAllowed, $findings));
    }

    #[Test]
    public function passkeyLoginNotCreditedWhenSkipIsOffForPasskeyUsersWithMfaRequired(): void
    {
        $passkeyUser = self::user(uid: 5, hasPasskeys: true);
        $other       = self::user(uid: 6, hasPasskeys: false);

        $finding = self::findingFor(
            MfaConflict::PasskeyLoginNotCredited,
            $this->subject->detect(self::policy(requireMfa: '1', skip: false), [], [$passkeyUser, $other]),
        );

        self::assertSame(
            [5],
            array_map(static fn (MfaAffectedUser $affected): int => $affected->user->uid, $finding->users),
        );
        self::assertSame(
            ['extensionConfiguration|0|EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
    }

    /**
     * @return iterable<string, array{bool, string}>
     */
    public static function notCreditedNoConflictProvider(): iterable
    {
        yield 'skip on' => [true, '1'];

        yield 'MFA not required' => [false, '0'];
    }

    #[Test]
    #[DataProvider('notCreditedNoConflictProvider')]
    public function passkeyLoginNotCreditedIsNoConflict(bool $skip, string $requireMfa): void
    {
        $user = self::user(hasPasskeys: true);

        self::assertNull(
            self::findingOrNull(
                MfaConflict::PasskeyLoginNotCredited,
                $this->subject->detect(self::policy(requireMfa: $requireMfa, skip: $skip), [], [$user]),
            ),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function userVerificationWithoutGuaranteeProvider(): iterable
    {
        yield 'preferred' => ['preferred'];

        yield 'discouraged' => ['discouraged'];
    }

    #[Test]
    #[DataProvider('userVerificationWithoutGuaranteeProvider')]
    public function aPasskeyLoginWithoutRequiredUserVerificationMayNotCountAsSecondFactor(
        string $userVerification,
    ): void {
        $passkeyUser = self::user(uid: 5, hasPasskeys: true);
        $other       = self::user(uid: 6, hasPasskeys: false);

        $findings = $this->subject->detect(
            self::policy(requireMfa: '1', userVerification: $userVerification),
            [],
            [$passkeyUser, $other],
        );
        $reported = [];

        foreach ($findings as $finding) {
            $reported[$finding->conflict->value] = [
                array_map(static fn (MfaAffectedUser $affected): int => $affected->user->uid, $finding->users),
                array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
            ];
        }

        // PasskeyAuthenticationService::shouldCreditMfa() credits only a user-verified assertion.
        self::assertSame(
            [
                'passkeyLoginNeedsUserVerification' => [[5], ['extensionConfiguration|0|EXTENSIONS/nr_passkeys_be/userVerification']],
            ],
            $reported,
        );
    }

    /**
     * @return iterable<string, array{bool, string, string}>
     */
    public static function userVerificationNoConflictProvider(): iterable
    {
        yield 'user verification required' => [true, '1', 'required'];

        yield 'skip off: a passkey login never counts' => [false, '1', 'discouraged'];

        yield 'MFA not required' => [true, '0', 'discouraged'];
    }

    #[Test]
    #[DataProvider('userVerificationNoConflictProvider')]
    public function aPasskeyLoginThatNeedsUserVerificationIsNoConflict(
        bool $skip,
        string $requireMfa,
        string $userVerification,
    ): void {
        $findings = $this->subject->detect(
            self::policy(requireMfa: $requireMfa, skip: $skip, userVerification: $userVerification),
            [],
            [self::user(hasPasskeys: true)],
        );

        self::assertNotContains(
            'passkeyLoginNeedsUserVerification',
            array_map(static fn (MfaConflictFinding $finding): string => $finding->conflict->value, $findings),
        );
    }

    #[Test]
    public function emailConfirmationListsUsersWithoutActiveProviderAndWithoutValidAddress(): void
    {
        $noAddress  = self::user(uid: 5, validEmail: false);
        $withMail   = self::user(uid: 6);
        $configured = self::user(uid: 7, active: ['totp'], validEmail: false);

        $finding = self::findingFor(
            MfaConflict::EmailConfirmationWithoutAddress,
            $this->subject->detect(
                self::policy(requireMfa: '1', emailConfirmation: true),
                [],
                [$noAddress, $withMail, $configured],
            ),
        );

        self::assertSame(
            [5],
            array_map(static fn (MfaAffectedUser $affected): int => $affected->user->uid, $finding->users),
        );
        self::assertTrue($finding->users[0]->mfaRequired);
        self::assertSame([], $finding->origins);
    }

    #[Test]
    public function emailConfirmationWithoutAddressIsNoConflictWhenTheOptionIsOff(): void
    {
        self::assertNull(
            self::findingOrNull(
                MfaConflict::EmailConfirmationWithoutAddress,
                $this->subject->detect(
                    self::policy(requireMfa: '1', emailConfirmation: false),
                    [],
                    [self::user(validEmail: false)],
                ),
            ),
        );
    }

    #[Test]
    public function emailConfirmationWithoutAddressMarksUsersForWhomMfaIsRequired(): void
    {
        $admin  = self::user(uid: 5, isAdmin: true, validEmail: false);
        $editor = self::user(uid: 6, validEmail: false);

        $finding = self::findingFor(
            MfaConflict::EmailConfirmationWithoutAddress,
            $this->subject->detect(self::policy(requireMfa: '2', emailConfirmation: true), [], [$admin, $editor]),
        );

        self::assertSame(
            [5 => false, 6 => true],
            array_column(
                array_map(
                    static fn (MfaAffectedUser $affected): array => [$affected->user->uid, $affected->mfaRequired],
                    $finding->users,
                ),
                1,
                0,
            ),
        );
    }

    #[Test]
    public function emailConfirmationWithoutAddressIsReportedWithoutRequiredMfaToo(): void
    {
        $finding = self::findingFor(
            MfaConflict::EmailConfirmationWithoutAddress,
            $this->subject->detect(
                self::policy(requireMfa: '0', emailConfirmation: true),
                [],
                [self::user(validEmail: false)],
            ),
        );

        self::assertFalse($finding->users[0]->mfaRequired);
    }

    #[Test]
    public function runtimeOverrideNamesEveryOverriddenSettingExceptRequireMfa(): void
    {
        $policy = new MfaSystemPolicy(
            requireMfa: MfaSetting::fromValues('BE/requireMfa', '1', '0', ['runtime' => '1', 'stored' => '0']),
            recommendedMfaProvider: MfaSetting::fromValues(
                'BE/recommendedMfaProvider',
                'passkey',
                'totp',
                ['runtime' => 'passkey', 'stored' => 'totp'],
            ),
            extensionSettings: [
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth',
                    '1',
                    '1',
                    ['runtime' => '1', 'stored' => '1'],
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
            skipMfaOnPasskeyAuth: true,
            providers: self::providers(['totp', 'passkey']),
        );

        $finding = self::findingFor(MfaConflict::RuntimeOverride, $this->subject->detect($policy, [], []));

        self::assertSame(
            ['runtime|0|BE/recommendedMfaProvider', 'runtime|0|EXTENSIONS/nr_passkeys_be/userVerification'],
            array_map(static fn (MfaSettingOrigin $origin): string => $origin->key(), $finding->origins),
        );
    }

    #[Test]
    public function runtimeOverrideIsNoConflictWhenRuntimeAndStoredValuesMatch(): void
    {
        self::assertNull(
            self::findingOrNull(
                MfaConflict::RuntimeOverride,
                $this->subject->detect(self::policy(requireMfa: '1'), [], []),
            ),
        );
    }

    /**
     * @param list<MfaConflictFinding> $findings
     */
    private static function findingFor(MfaConflict $conflict, array $findings): MfaConflictFinding
    {
        $finding = self::findingOrNull($conflict, $findings);
        self::assertNotNull($finding, 'Expected conflict ' . $conflict->value);

        return $finding;
    }

    /**
     * @param list<MfaConflictFinding> $findings
     */
    private static function findingOrNull(MfaConflict $conflict, array $findings): ?MfaConflictFinding
    {
        foreach ($findings as $finding) {
            if ($finding->conflict === $conflict) {
                return $finding;
            }
        }

        return null;
    }

    /**
     * @param list<string> $providers
     */
    private static function policy(
        string $requireMfa = '0',
        string $recommended = 'totp',
        bool $skip = true,
        array $providers = ['totp', 'recovery-codes', 'passkey'],
        string $userVerification = 'required',
        bool $emailConfirmation = false,
    ): MfaSystemPolicy {
        $skipValue  = $skip ? '1' : '0';
        $emailValue = $emailConfirmation ? '1' : '0';

        return new MfaSystemPolicy(
            requireMfa: MfaSetting::fromValues('BE/requireMfa', $requireMfa, $requireMfa, ['runtime' => $requireMfa]),
            recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', $recommended, $recommended, ['runtime' => $recommended]),
            extensionSettings: [
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth',
                    $skipValue,
                    '1',
                    ['runtime' => $skipValue, 'stored' => $skipValue],
                    MfaSettingSource::ExtensionConfiguration,
                ),
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'userVerification',
                    $userVerification,
                    'required',
                    ['runtime' => $userVerification, 'stored' => $userVerification],
                    MfaSettingSource::ExtensionConfiguration,
                ),
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'mfaSetupEmailConfirmation',
                    $emailValue,
                    '0',
                    ['runtime' => $emailValue, 'stored' => $emailValue],
                    MfaSettingSource::ExtensionConfiguration,
                ),
            ],
            skipMfaOnPasskeyAuth: $skip,
            providers: self::providers($providers),
        );
    }

    /**
     * @param list<string> $identifiers
     *
     * @return array<string, MfaProviderInfo>
     */
    private static function providers(array $identifiers): array
    {
        $providers = [];

        foreach ($identifiers as $identifier) {
            $providers[$identifier] = new MfaProviderInfo($identifier, $identifier, $identifier !== 'recovery-codes');
        }

        return $providers;
    }

    private static function group(
        int $uid,
        string $title = 'Group',
        string $providers = '',
        ?MfaTsConfig $tsConfig = null,
        string $enforcement = 'off',
    ): MfaGroupSettings {
        return new MfaGroupSettings($uid, $title, false, $providers, $tsConfig ?? new MfaTsConfig(), $enforcement, 0);
    }

    /**
     * @param list<int>    $groupUids
     * @param list<string> $active
     * @param list<string> $locked
     * @param list<int>    $enforcementGroupUids
     */
    private static function user(
        int $uid = 1,
        string $username = 'editor',
        bool $isAdmin = false,
        bool $isSystemMaintainer = false,
        array $groupUids = [],
        string $groupProviders = 'totp,recovery-codes,passkey',
        ?MfaTsConfig $merged = null,
        ?MfaTsConfig $own = null,
        array $active = [],
        array $locked = [],
        ?EnforcementLevel $enforcement = EnforcementLevel::Off,
        bool $hasPasskeys = false,
        ?string $first = null,
        array $enforcementGroupUids = [],
        bool $validEmail = true,
    ): MfaUserFacts {
        return new MfaUserFacts(
            uid: $uid,
            username: $username,
            isAdmin: $isAdmin,
            isSystemMaintainer: $isSystemMaintainer,
            groupUids: $groupUids,
            groupMfaProviders: $groupProviders,
            mergedTsConfig: $merged ?? new MfaTsConfig(),
            ownTsConfig: $own ?? new MfaTsConfig(),
            activeProviders: $active,
            lockedProviders: $locked,
            enforcement: $enforcement ?? EnforcementLevel::Off,
            hasPasskeys: $hasPasskeys,
            firstProvider: $first ?? '',
            enforcementKnown: $enforcement instanceof EnforcementLevel,
            enforcementGroupUids: $enforcementGroupUids,
            hasValidEmail: $validEmail,
        );
    }
}
