<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Unit\Controller;

use Netresearch\NrPasskeysBe\Controller\MfaFixViewBuilder;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixChange;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixOutcome;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixRequest;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixResult;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixUncoveredUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaGroupSettings;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSetting;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaSystemPolicy;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaTsConfig;
use Netresearch\NrPasskeysBe\Domain\Enum\EnforcementLevel;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixDisposition;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixGoal;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixReason;
use Netresearch\NrPasskeysBe\Domain\Enum\MfaFixTarget;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Core\Http\Uri;
use TYPO3\CMS\Core\Localization\LanguageService;

use function array_column;
use function array_filter;
use function http_build_query;
use function parse_str;
use function parse_url;
use function str_contains;
use function strrpos;
use function substr;

use const PHP_URL_QUERY;

#[CoversClass(MfaFixViewBuilder::class)]
#[CoversClass(MfaFixOutcome::class)]
#[CoversClass(MfaFixUncoveredUser::class)]
#[CoversClass(MfaFixResult::class)]
#[CoversClass(MfaFixPlan::class)]
#[CoversClass(MfaFixChange::class)]
#[CoversClass(MfaFixRequest::class)]
#[CoversClass(MfaFixGoal::class)]
#[CoversClass(MfaFixDisposition::class)]
#[CoversClass(MfaFixReason::class)]
#[CoversClass(MfaFixTarget::class)]
final class MfaFixViewBuilderTest extends TestCase
{
    private MfaFixViewBuilder $subject;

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
        $this->subject = new MfaFixViewBuilder($uriBuilder);
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['LANG']);
        parent::tearDown();
    }

    #[Test]
    public function thePreviewCarriesTheRequestTheFormOptionsAndTheUrlsOfTheModule(): void
    {
        $plan = new MfaFixPlan(new MfaFixRequest(MfaFixGoal::Enforcement, 10, 'required', 30), []);

        $view = $this->subject->preview(self::diagnosis(), $plan, 'form-token', true);

        self::assertSame('enforcement', $view['goal']);
        self::assertSame(
            ['goal' => 'enforcement', 'groupUid' => 10, 'level' => 'required', 'graceDays' => 30],
            $view['request'],
        );
        self::assertSame(
            [
                ['value' => 10, 'label' => 'Editors [10]', 'selected' => true],
                ['value' => 20, 'label' => 'Old editors [20] (hidden)', 'selected' => false],
            ],
            $view['groupOptions'],
        );
        self::assertSame(30, $view['graceDaysValue']);
        self::assertSame(1, $view['graceDaysMin']);
        self::assertSame(365, $view['graceDaysMax']);
        self::assertSame('form-token', $view['formToken']);
        self::assertTrue($view['stale']);
        self::assertSame('/admin_passkeys.mfaFix', $view['previewUrl']);
        self::assertSame('/admin_passkeys.mfaFixApply', $view['applyUrl']);
        self::assertSame('/admin_passkeys.mfa', $view['mfaUrl']);
    }

    #[Test]
    public function theLevelOptionsListEveryLevelAndSelectTheRequestedOne(): void
    {
        $plan = new MfaFixPlan(new MfaFixRequest(MfaFixGoal::Enforcement, 10, 'required', 30), []);

        $view = $this->subject->preview(self::diagnosis(), $plan, '', false);

        self::assertFalse($view['stale']);
        self::assertSame(array_column(EnforcementLevel::cases(), 'value'), array_column($view['levelOptions'], 'value'));
        self::assertSame(array_column(EnforcementLevel::cases(), 'name'), array_column($view['levelOptions'], 'label'));
        self::assertSame(
            ['required'],
            array_column(
                array_filter($view['levelOptions'], static fn (array $option): bool => $option['selected']),
                'value',
            ),
        );
    }

    #[Test]
    public function theGracePeriodFieldFallsBackToTheDefaultOfTheGroupField(): void
    {
        $plan = new MfaFixPlan(new MfaFixRequest(MfaFixGoal::Enforcement, 10, 'off', 0), []);

        $view = $this->subject->preview(self::diagnosis(), $plan, '', false);

        self::assertSame(14, $view['graceDaysValue']);
    }

    #[Test]
    public function thePreviewListsErrorsChangesAndUncoveredUsersAsRows(): void
    {
        $changes = [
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
                MfaFixDisposition::Skipped,
                MfaFixReason::EmptyProviderList,
                recordUid: 10,
                recordTitle: 'Editors',
                recordTable: 'be_groups',
                recordHidden: true,
            ),
        ];
        $plan = new MfaFixPlan(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            $changes,
            ['mfaFix.error.groupNotFound'],
            [new MfaFixUncoveredUser(9, 'no_list', MfaFixReason::EmptyProviderList)],
        );

        $view = $this->subject->preview(self::diagnosis(), $plan, '', false);

        self::assertSame(['mfaFix.error.groupNotFound'], $view['errors']);
        self::assertSame(1, $view['writableCount']);
        self::assertFalse($view['canApply']);
        self::assertSame($plan->fingerprint(), $view['fingerprint']);
        self::assertCount(2, $view['changes']);
        $setting = $view['changes'][0];
        self::assertSame('systemSetting', $setting['target']);
        self::assertSame('BE/recommendedMfaProvider', $setting['setting']);
        self::assertSame('totp', $setting['oldValue']);
        self::assertSame('passkey', $setting['newValue']);
        self::assertSame('write', $setting['disposition']);
        self::assertSame('', $setting['reason']);
        self::assertSame('', $setting['recordEditUrl']);
        $group = $view['changes'][1];
        self::assertSame(10, $group['recordUid']);
        self::assertSame('Editors', $group['recordTitle']);
        self::assertTrue($group['recordHidden']);
        self::assertSame('emptyProviderList', $group['reason']);
        self::assertSame(
            [
                'edit'      => ['be_groups' => [10 => 'edit']],
                'returnUrl' => '/admin_passkeys.mfaFix?goal=secondFactor&groupUid=0&level=&graceDays=0',
            ],
            self::query($group['recordEditUrl']),
        );
        self::assertCount(1, $view['uncoveredUsers']);
        self::assertSame(9, $view['uncoveredUsers'][0]['uid']);
        self::assertSame('no_list', $view['uncoveredUsers'][0]['username']);
        self::assertSame('emptyProviderList', $view['uncoveredUsers'][0]['reason']);
        self::assertSame(
            [
                'edit'      => ['be_users' => [9 => 'edit']],
                'returnUrl' => '/admin_passkeys.mfaFix?goal=secondFactor&groupUid=0&level=&graceDays=0',
            ],
            self::query($view['uncoveredUsers'][0]['editUrl']),
        );
    }

    #[Test]
    public function aPlanWithAWritableChangeAndNoErrorCanBeApplied(): void
    {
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

        $view = $this->subject->preview(self::diagnosis(), $plan, '', false);

        self::assertTrue($view['canApply']);
        self::assertSame(1, $view['writableCount']);
    }

    #[Test]
    public function labelsComeFromTheLanguageFileWhenALanguageServiceIsAvailable(): void
    {
        $language = $this->createStub(LanguageService::class);
        $language
            ->method('sL')
            ->willReturnCallback(
                static fn (string $label): string => 'translated(' . substr($label, (int) strrpos($label, ':') + 1) . ')',
            );
        $GLOBALS['LANG'] = $language;
        $plan            = new MfaFixPlan(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            [
                new MfaFixChange(
                    MfaFixTarget::GroupRecord,
                    'mfa_providers',
                    'totp',
                    'totp,passkey',
                    MfaFixDisposition::Skipped,
                    MfaFixReason::EmptyProviderList,
                    recordUid: 20,
                    recordTitle: 'Old editors',
                    recordTable: 'be_groups',
                ),
            ],
            ['mfaFix.error.groupNotFound'],
        );

        $view = $this->subject->preview(self::diagnosis(), $plan, '', false);

        self::assertSame(['translated(mfaFix.error.groupNotFound)'], $view['errors']);
        self::assertSame('translated(mfaFix.target.groupRecord)', $view['changes'][0]['targetLabel']);
        self::assertSame('translated(mfaFix.disposition.skipped)', $view['changes'][0]['dispositionLabel']);
        self::assertSame('translated(mfaFix.reason.emptyProviderList)', $view['changes'][0]['reason']);
        self::assertSame('Old editors [20] (translated(mfaFix.group.hidden))', $view['groupOptions'][1]['label']);
        self::assertSame('translated(enforcement.level.off)', $view['levelOptions'][0]['label']);
    }

    /**
     * @return iterable<string, array{MfaFixTarget, string}>
     */
    public static function snippetFileProvider(): iterable
    {
        yield 'system setting' => [MfaFixTarget::SystemSetting, 'config/system/additional.php'];

        yield 'extension setting' => [MfaFixTarget::ExtensionSetting, 'config/system/additional.php'];

        yield 'TSconfig' => [MfaFixTarget::TsConfig, 'TSconfig'];

        yield 'group record' => [MfaFixTarget::GroupRecord, ''];
    }

    #[Test]
    #[DataProvider('snippetFileProvider')]
    public function theSnippetIsAssignedToTheFileWhereItBelongs(MfaFixTarget $target, string $file): void
    {
        $plan = new MfaFixPlan(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            [new MfaFixChange($target, 'x', 'a', 'b', MfaFixDisposition::Snippet, snippet: 'the snippet')],
        );

        $row = $this->subject->preview(self::diagnosis(), $plan, '', false)['changes'][0];

        self::assertSame($file, $row['snippetFile']);
        self::assertSame('the snippet', $row['snippet']);
        self::assertSame($target->value, $row['target']);
        self::assertSame($target->value, $row['targetLabel']);
    }

    /**
     * @return iterable<string, array{MfaFixDisposition, string}>
     */
    public static function dispositionClassProvider(): iterable
    {
        yield 'write' => [MfaFixDisposition::Write, 'badge-success'];

        yield 'snippet' => [MfaFixDisposition::Snippet, 'badge-warning'];

        yield 'denied' => [MfaFixDisposition::Denied, 'badge-danger'];

        yield 'skipped' => [MfaFixDisposition::Skipped, 'badge-default'];
    }

    #[Test]
    #[DataProvider('dispositionClassProvider')]
    public function theBadgeOfAChangeFollowsItsDisposition(MfaFixDisposition $disposition, string $badge): void
    {
        $plan = new MfaFixPlan(
            new MfaFixRequest(MfaFixGoal::SecondFactor),
            [new MfaFixChange(MfaFixTarget::SystemSetting, 'x', 'a', 'b', $disposition)],
        );

        $row = $this->subject->preview(self::diagnosis(), $plan, '', false)['changes'][0];

        self::assertSame($badge, $row['dispositionClass']);
        self::assertSame($disposition->value, $row['disposition']);
        self::assertSame($disposition->value, $row['dispositionLabel']);
    }

    #[Test]
    public function theResultRowsTellWhatWasWrittenAndWhatWasNotAndWhy(): void
    {
        $written = new MfaFixChange(
            MfaFixTarget::SystemSetting,
            'BE/recommendedMfaProvider',
            'totp',
            'passkey',
            MfaFixDisposition::Write,
        );
        $snippet = new MfaFixChange(
            MfaFixTarget::TsConfig,
            'auth.mfa.disableProviders',
            'passkey',
            '',
            MfaFixDisposition::Snippet,
            MfaFixReason::TsConfigNotEdited,
            recordUid: 12,
            recordTitle: 'Parent',
            recordTable: 'be_groups',
        );
        $failed = new MfaFixChange(
            MfaFixTarget::GroupRecord,
            'mfa_providers',
            'totp',
            'totp,passkey',
            MfaFixDisposition::Write,
            recordUid: 10,
            recordTitle: 'Editors',
            recordTable: 'be_groups',
        );
        $plan   = new MfaFixPlan(new MfaFixRequest(MfaFixGoal::SecondFactor), [$written, $snippet, $failed]);
        $result = MfaFixResult::applied(
            $plan,
            [
                new MfaFixOutcome($written, true),
                new MfaFixOutcome($snippet, false, MfaFixReason::TsConfigNotEdited),
                new MfaFixOutcome($failed, false, MfaFixReason::WriteFailed, 'The record is locked'),
            ],
        );

        $rows = $this->subject->resultRows($result);

        self::assertCount(3, $rows);
        self::assertSame(
            [true, '1', 'Written', 'badge-success', '', ''],
            [
                $rows[0]['written'],
                $rows[0]['writtenFlag'],
                $rows[0]['status'],
                $rows[0]['badgeClass'],
                $rows[0]['reason'],
                $rows[0]['message'],
            ],
        );
        self::assertSame(
            [false, '0', 'Not written', 'badge-warning', 'tsConfigNotEdited', ''],
            [
                $rows[1]['written'],
                $rows[1]['writtenFlag'],
                $rows[1]['status'],
                $rows[1]['badgeClass'],
                $rows[1]['reason'],
                $rows[1]['message'],
            ],
        );
        self::assertSame(
            [false, '0', 'Not written', 'badge-danger', 'writeFailed', 'The record is locked'],
            [
                $rows[2]['written'],
                $rows[2]['writtenFlag'],
                $rows[2]['status'],
                $rows[2]['badgeClass'],
                $rows[2]['reason'],
                $rows[2]['message'],
            ],
        );

        // The change columns come along, and the edit link returns to the MFA page.
        self::assertSame('BE/recommendedMfaProvider', $rows[0]['setting']);
        self::assertSame('Editors', $rows[2]['recordTitle']);
        self::assertSame(
            ['edit' => ['be_groups' => [10 => 'edit']], 'returnUrl' => '/admin_passkeys.mfa'],
            self::query($rows[2]['recordEditUrl']),
        );
    }

    #[Test]
    public function aWrittenSettingThatALaterFileSetsBackIsReportedWithThatCause(): void
    {
        $recommended = new MfaFixChange(
            MfaFixTarget::SystemSetting,
            'BE/recommendedMfaProvider',
            'totp',
            'passkey',
            MfaFixDisposition::Write,
        );
        $skipMfa = new MfaFixChange(
            MfaFixTarget::ExtensionSetting,
            'EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth',
            '0',
            '1',
            MfaFixDisposition::Write,
        );
        $group = new MfaFixChange(
            MfaFixTarget::GroupRecord,
            'mfa_providers',
            'totp',
            'totp,passkey',
            MfaFixDisposition::Write,
            recordUid: 10,
            recordTitle: 'Editors',
            recordTable: 'be_groups',
        );
        $rows = $this->subject->resultRows(
            MfaFixResult::applied(
                new MfaFixPlan(new MfaFixRequest(MfaFixGoal::SecondFactor), [$recommended, $skipMfa, $group]),
                [
                    new MfaFixOutcome($recommended, true),
                    new MfaFixOutcome($skipMfa, true),
                    new MfaFixOutcome($group, true),
                ],
            ),
        );

        // The request after the redirect: additional.php still sets the old provider, nothing sets skipMfaOnPasskeyAuth.
        $diagnosis = new MfaDiagnosis(
            new MfaSystemPolicy(
                requireMfa: MfaSetting::fromValues('BE/requireMfa', '0', '0'),
                recommendedMfaProvider: MfaSetting::fromValues(
                    'BE/recommendedMfaProvider',
                    'totp',
                    'totp',
                    ['runtime' => 'totp', 'stored' => 'passkey'],
                ),
                extensionSettings: [
                    MfaSetting::fromValues(
                        'EXTENSIONS/nr_passkeys_be/skipMfaOnPasskeyAuth',
                        '1',
                        '0',
                        ['runtime' => '1', 'stored' => '1'],
                    ),
                ],
                skipMfaOnPasskeyAuth: true,
                providers: [],
            ),
            [],
            [],
            0,
        );

        $checked = $this->subject->withEffectiveValues($rows, $diagnosis);

        self::assertCount(3, $checked);
        self::assertIsArray($checked[0]);
        self::assertSame(
            [true, '1', 'Written, not in effect', 'badge-warning', 'overriddenAfterWrite'],
            [
                $checked[0]['written'] ?? null,
                $checked[0]['writtenFlag'] ?? null,
                $checked[0]['status'] ?? null,
                $checked[0]['badgeClass'] ?? null,
                $checked[0]['reason'] ?? null,
            ],
        );
        self::assertSame(
            "\$GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider'] = 'passkey';",
            $checked[0]['snippet'] ?? null,
        );
        self::assertSame('config/system/additional.php', $checked[0]['snippetFile'] ?? null);

        // A setting in effect and a group record keep their rows.
        self::assertSame($rows[1], $checked[1]);
        self::assertSame($rows[2], $checked[2]);
    }

    #[Test]
    public function theCauseOfAnOverriddenSettingNamesTheValueInEffect(): void
    {
        $language = $this->createStub(LanguageService::class);
        $language
            ->method('sL')
            ->willReturnCallback(
                static fn (
                    string $label,
                ): string => str_contains($label, 'overriddenAfterWrite') ? 'Later file sets "%s".' : '',
            );
        $GLOBALS['LANG'] = $language;
        $change          = new MfaFixChange(
            MfaFixTarget::SystemSetting,
            'BE/recommendedMfaProvider',
            'totp',
            'passkey',
            MfaFixDisposition::Write,
        );
        $rows = $this->subject->resultRows(
            MfaFixResult::applied(
                new MfaFixPlan(new MfaFixRequest(MfaFixGoal::SecondFactor), [$change]),
                [new MfaFixOutcome($change, true)],
            ),
        );

        $checked = $this->subject->withEffectiveValues($rows, self::diagnosis());

        self::assertIsArray($checked[0]);
        self::assertSame('Later file sets "totp".', $checked[0]['reason'] ?? null);
    }

    #[Test]
    public function theResultRowsOfAStaleResultAreEmpty(): void
    {
        $plan = new MfaFixPlan(new MfaFixRequest(MfaFixGoal::SecondFactor), []);

        self::assertSame([], $this->subject->resultRows(MfaFixResult::stale($plan)));
    }

    /**
     * @return array<string, mixed>
     */
    private static function query(mixed $url): array
    {
        self::assertIsString($url);
        self::assertTrue(str_contains($url, '?'), $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    private static function diagnosis(): MfaDiagnosis
    {
        return new MfaDiagnosis(
            new MfaSystemPolicy(
                requireMfa: MfaSetting::fromValues('BE/requireMfa', '0', '0', ['stored' => '0']),
                recommendedMfaProvider: MfaSetting::fromValues('BE/recommendedMfaProvider', 'totp', 'totp'),
                extensionSettings: [],
                skipMfaOnPasskeyAuth: true,
                providers: [],
            ),
            [
                new MfaGroupSettings(10, 'Editors', false, 'totp', new MfaTsConfig(), 'off', 14),
                new MfaGroupSettings(20, 'Old editors', true, '', new MfaTsConfig(), 'off', 14),
            ],
            [],
            0,
        );
    }
}
