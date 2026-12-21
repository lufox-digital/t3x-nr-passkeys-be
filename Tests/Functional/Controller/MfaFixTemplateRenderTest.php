<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrPasskeysBe\Tests\Functional\Controller;

use Netresearch\NrPasskeysBe\Controller\MfaDiagnosisViewBuilder;
use Netresearch\NrPasskeysBe\Controller\MfaFixViewBuilder;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaAffectedUser;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaConflictFinding;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaDiagnosis;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixChange;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixContext;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixOutcome;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixPlan;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixRequest;
use Netresearch\NrPasskeysBe\Domain\Dto\MfaFixResult;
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
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Core\SystemEnvironmentBuilder;
use TYPO3\CMS\Core\Http\NormalizedParams;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\View\ViewFactoryData;
use TYPO3\CMS\Core\View\ViewFactoryInterface;
use TYPO3\CMS\Fluid\View\StandaloneView;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

use function htmlspecialchars;
use function interface_exists;
use function preg_match;
use function preg_match_all;
use function substr_count;

/**
 * Renders the preview and the result page of the MFA fix with every kind of
 * change, so that a Fluid error or an unresolved expression shows up without
 * a browser. The layout is a fixture that renders only the section "Content".
 */
#[CoversNothing]
final class MfaFixTemplateRenderTest extends FunctionalTestCase
{
    private const PREVIEW_TEMPLATE = 'AdminModule/MfaFix';

    private const UNRESOLVED_FLUID = '/\{[a-zA-Z_.]+\}|<f:/';

    private const RECOMMENDED_PROVIDER_PATH = 'BE/recommendedMfaProvider';

    protected array $coreExtensionsToLoad = ['setup'];

    protected array $testExtensionsToLoad = ['netresearch/nr-passkeys-be'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->importCSVDataSet(__DIR__ . '/../../Fixtures/be_users.csv');
        $this->setUpBackendUser(1);
        $GLOBALS['LANG'] = $this
            ->get(LanguageServiceFactory::class)
            ->create('default');
    }

    #[Test]
    public function thePreviewShowsEveryChangeTheSnippetsAndTheConfirmation(): void
    {
        $diagnosis = self::diagnosis();
        $plan      = $this
            ->get(MfaFixPlanner::class)
            ->plan(
                $diagnosis,
                new MfaFixRequest(MfaFixGoal::SecondFactor),
                new MfaFixContext(isAdmin: true, isSystemMaintainer: true, settingsWritable: true),
            );
        $html = $this->render(
            self::PREVIEW_TEMPLATE,
            $this
                ->get(MfaFixViewBuilder::class)
                ->preview($diagnosis, $plan, 'test-form-token', false) + ['invalidToken' => false],
        );

        self::assertSame(5, substr_count($html, '<tr data-target='));
        self::assertStringContainsString(
            'data-target="systemSetting" data-setting="BE/recommendedMfaProvider" data-record="0" data-disposition="snippet"',
            $html,
        );
        self::assertStringContainsString(
            'data-target="groupRecord" data-setting="mfa_providers" data-record="10" data-disposition="write"',
            $html,
        );
        self::assertStringContainsString(
            'data-target="groupRecord" data-setting="mfa_providers" data-record="12" data-disposition="skipped"',
            $html,
        );
        self::assertStringContainsString('<code>totp,passkey</code>', $html);

        // Fluid escapes the quotes; the browser shows the line as it is.
        self::assertStringContainsString(
            '<code>' . htmlspecialchars("\$GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider'] = 'passkey';") . '</code>',
            $html,
        );
        self::assertStringContainsString('<code>auth.mfa.disableProviders := removeFromList(passkey)</code>', $html);
        self::assertStringContainsString('Add to config/system/additional.php:', $html);
        self::assertStringContainsString('<span class="badge badge-default">hidden</span>', $html);
        self::assertStringContainsString('id="passkey-mfa-fix-uncovered"', $html);

        // The confirmation carries the goal, the fingerprint and the CSRF token, and no field named "token".
        self::assertStringContainsString('id="passkey-mfa-fix-confirm"', $html);
        self::assertStringContainsString('name="fingerprint" value="' . $plan->fingerprint() . '"', $html);
        self::assertStringContainsString('name="formToken" value="test-form-token"', $html);
        self::assertSame(0, preg_match_all('/name="token"/', $html));
        self::assertStringContainsString('Apply 2 changes', $html);
        self::assertStringNotContainsString('id="passkey-mfa-fix-stale"', $html);

        // Form fields: the hidden group is marked, the level of the request is not preselected without one.
        self::assertStringContainsString('<option value="12">Parent [12] (hidden)</option>', $html);
        self::assertStringContainsString('data-grace-days-min="1" data-grace-days-max="365"', $html);
        self::assertDoesNotMatchRegularExpression(self::UNRESOLVED_FLUID, $html);
    }

    #[Test]
    public function eachGoalFormNamesItsGroupWithALegendAsFirstChildOfTheFieldset(): void
    {
        $diagnosis = self::diagnosis();
        $plan      = $this
            ->get(MfaFixPlanner::class)
            ->plan(
                $diagnosis,
                new MfaFixRequest(MfaFixGoal::SecondFactor),
                new MfaFixContext(isAdmin: true, isSystemMaintainer: true, settingsWritable: true),
            );
        $html = $this->render(
            self::PREVIEW_TEMPLATE,
            $this
                ->get(MfaFixViewBuilder::class)
                ->preview($diagnosis, $plan, 'test-form-token', false) + ['invalidToken' => false],
        );

        // Every fieldset opens with its legend, and no legend stands anywhere else.
        $fieldsets = substr_count($html, '<fieldset');
        self::assertGreaterThan(0, $fieldsets);
        self::assertSame($fieldsets, preg_match_all('#<fieldset\b[^>]*>\s*<legend\b#', $html));
        self::assertSame($fieldsets, substr_count($html, '<legend'));

        // The goal with form controls groups them; the goal without controls has no fieldset.
        self::assertMatchesRegularExpression(
            '#<fieldset\b[^>]*>\s*<legend\b[^>]*>\s*<h3 class="card-title" id="passkey-mfa-fix-goal-enforcement-title">#',
            $html,
        );
        self::assertSame(
            1,
            preg_match('#<form\b[^>]*id="passkey-mfa-fix-goal-secondFactor"[^>]*>(.*?)</form>#s', $html, $form),
        );
        self::assertStringNotContainsString('<fieldset', $form[1]);
        self::assertStringContainsString(
            '<h3 class="card-title" id="passkey-mfa-fix-goal-secondFactor-title">',
            $form[1],
        );

        // The grace period counts only for the level "Required". The template carries the bounds as data, and
        // MfaFix.js sets min and max only while that level is selected, so that the browser does not refuse the
        // preview of another level for a grace period it does not use.
        self::assertSame(1, preg_match('#<input\b[^>]*id="passkey-mfa-fix-grace-days"[^>]*>#', $html, $graceInput));
        self::assertStringContainsString('data-grace-days-min="1"', $graceInput[0]);
        self::assertStringContainsString('data-grace-days-max="365"', $graceInput[0]);
        self::assertDoesNotMatchRegularExpression('#\s(min|max)=#', $graceInput[0]);

        // Each form takes its name from the goal's title, so the button in the card footer keeps its context.
        foreach (['secondFactor', 'enforcement'] as $goal) {
            self::assertMatchesRegularExpression(
                '#<form\b[^>]*id="passkey-mfa-fix-goal-' . $goal . '"[^>]*aria-labelledby="passkey-mfa-fix-goal-' . $goal . '-title"#',
                $html,
            );
        }
    }

    #[Test]
    public function aStalePreviewWithErrorsHasNoConfirmation(): void
    {
        $diagnosis = self::diagnosis();
        $plan      = $this
            ->get(MfaFixPlanner::class)
            ->plan(
                $diagnosis,
                new MfaFixRequest(MfaFixGoal::Enforcement, 99, 'required', 0),
                new MfaFixContext(isAdmin: true, isSystemMaintainer: true, settingsWritable: true),
            );
        $html = $this->render(
            self::PREVIEW_TEMPLATE,
            $this
                ->get(MfaFixViewBuilder::class)
                ->preview($diagnosis, $plan, 'test-form-token', true) + ['invalidToken' => false],
        );

        self::assertStringContainsString('id="passkey-mfa-fix-stale"', $html);
        self::assertStringContainsString('Choose an existing backend group.', $html);
        self::assertStringContainsString('Enter a grace period from 1 to 365 days.', $html);
        self::assertStringNotContainsString('id="passkey-mfa-fix-confirm"', $html);
        self::assertStringContainsString('<option value="required" selected="selected">', $html);
        self::assertDoesNotMatchRegularExpression(self::UNRESOLVED_FLUID, $html);
    }

    #[Test]
    public function theResultPageListsWhatWasWrittenAndWhatNot(): void
    {
        $written = new MfaFixChange(
            MfaFixTarget::GroupRecord,
            'mfa_providers',
            'totp',
            'totp,passkey',
            MfaFixDisposition::Write,
            recordUid: 10,
            recordTitle: 'Editors',
            recordTable: 'be_groups',
        );
        $failed = new MfaFixChange(
            MfaFixTarget::SystemSetting,
            self::RECOMMENDED_PROVIDER_PATH,
            'totp',
            'passkey',
            MfaFixDisposition::Write,
        );
        $result = MfaFixResult::applied(
            new MfaFixPlan(new MfaFixRequest(MfaFixGoal::SecondFactor), [$written, $failed]),
            [
                new MfaFixOutcome($written, true),
                new MfaFixOutcome(
                    $failed,
                    false,
                    MfaFixReason::WriteFailed,
                    'config/system/settings.php is not writable.',
                ),
            ],
        );
        $html = $this->render(
            'AdminModule/MfaFixResult',
            [
                'rows' => $this
                    ->get(MfaFixViewBuilder::class)
                    ->resultRows($result),
                'mfaUrl' => '/typo3/module/admin/passkeys/mfa',
            ],
        );

        self::assertStringContainsString('data-record="10" data-disposition="write" data-written="1"', $html);
        self::assertStringContainsString('data-record="0" data-disposition="write" data-written="0"', $html);
        self::assertStringContainsString('<span class="badge badge-success">Written</span>', $html);
        self::assertStringContainsString('<span class="badge badge-danger">Not written</span>', $html);
        self::assertStringContainsString('The value could not be written.', $html);
        self::assertStringContainsString('config/system/settings.php is not writable.', $html);
        self::assertStringNotContainsString('Will be written', $html);
        self::assertDoesNotMatchRegularExpression(self::UNRESOLVED_FLUID, $html);
    }

    #[Test]
    public function theResultPageNamesALaterFileThatSetsAWrittenSettingBack(): void
    {
        $change = new MfaFixChange(
            MfaFixTarget::SystemSetting,
            self::RECOMMENDED_PROVIDER_PATH,
            'totp',
            'passkey',
            MfaFixDisposition::Write,
        );
        $builder = $this->get(MfaFixViewBuilder::class);
        $rows    = $builder->resultRows(
            MfaFixResult::applied(
                new MfaFixPlan(new MfaFixRequest(MfaFixGoal::SecondFactor), [$change]),
                [new MfaFixOutcome($change, true)],
            ),
        );

        // The policy of the request after the redirect: TOTP in effect, the passkey in settings.php.
        $html = $this->render(
            'AdminModule/MfaFixResult',
            [
                'rows'   => $builder->withEffectiveValues($rows, new MfaDiagnosis(self::policy(), [], [], 0)),
                'mfaUrl' => '/typo3/module/admin/passkeys/mfa',
            ],
        );

        self::assertStringContainsString('<span class="badge badge-warning">Written, not in effect</span>', $html);
        self::assertStringContainsString(
            'a file loaded later, for example config/system/additional.php, sets this setting to ' . htmlspecialchars('"totp"'),
            $html,
        );
        self::assertStringContainsString(
            htmlspecialchars("\$GLOBALS['TYPO3_CONF_VARS']['BE']['recommendedMfaProvider'] = 'passkey';"),
            $html,
        );
        self::assertDoesNotMatchRegularExpression(self::UNRESOLVED_FLUID, $html);
    }

    #[Test]
    public function theMfaViewLinksEachResolvableConflictToThePreview(): void
    {
        $user      = self::user();
        $diagnosis = new MfaDiagnosis(
            self::policy(),
            [],
            [
                new MfaConflictFinding(MfaConflict::PasskeyNotAllowed, [], [new MfaAffectedUser($user, ['totp'], '')]),
                new MfaConflictFinding(MfaConflict::LockedProvider, [], [new MfaAffectedUser($user, ['totp'], '')]),
            ],
            1,
            [$user],
        );
        $html = $this->render('AdminModule/Mfa', $this
            ->get(MfaDiagnosisViewBuilder::class)
            ->build($diagnosis));

        self::assertSame(1, substr_count($html, 'class="btn btn-default btn-sm passkey-mfa-fix-link"'));
        self::assertMatchesRegularExpression(
            '#<a class="btn btn-default btn-sm passkey-mfa-fix-link" href="[^"]*passkeys/mfaFix[^"]*goal=secondFactor[^"]*">Preview the fix</a>#',
            $html,
        );
        self::assertStringContainsString('id="passkey-mfa-fix-open"', $html);
    }

    /**
     * @param array<string, mixed> $variables
     */
    private function render(string $template, array $variables): string
    {
        $request = (new ServerRequest('https://example.com/typo3/'))->withAttribute(
            'applicationType',
            SystemEnvironmentBuilder::REQUESTTYPE_BE,
        );
        $request                  = $request->withAttribute('normalizedParams', NormalizedParams::createFromRequest($request));
        $GLOBALS['TYPO3_REQUEST'] = $request;
        $extensionPath            = __DIR__ . '/../../../Resources/Private/';

        // TYPO3 v12 has no ViewFactoryInterface; it renders through the StandaloneView.
        if (!interface_exists(ViewFactoryInterface::class)) {
            $view = new StandaloneView();
            $view->setRequest($request);
            $view->setTemplateRootPaths([$extensionPath . 'Templates/']);
            $view->setPartialRootPaths([$extensionPath . 'Partials/']);
            $view->setLayoutRootPaths([__DIR__ . '/Fixtures/Layouts/']);
            $view->setTemplate($template);
            $view->assignMultiple($variables);

            return $view->render();
        }

        $view = $this
            ->get(ViewFactoryInterface::class)
            ->create(
                new ViewFactoryData(
                    templateRootPaths: [$extensionPath . 'Templates/'],
                    partialRootPaths: [$extensionPath . 'Partials/'],
                    layoutRootPaths: [__DIR__ . '/Fixtures/Layouts/'],
                    request: $request,
                ),
            );
        $view->assignMultiple($variables);

        return $view->render($template);
    }

    private static function diagnosis(): MfaDiagnosis
    {
        $user = self::user();

        return new MfaDiagnosis(
            self::policy(),
            [
                new MfaGroupSettings(10, 'Editors', false, 'totp', new MfaTsConfig(['required' => '1']), 'required', 14),
                new MfaGroupSettings(
                    12,
                    'Parent',
                    true,
                    '',
                    new MfaTsConfig(['disableProviders' => 'passkey']),
                    'off',
                    14,
                ),
            ],
            [
                new MfaConflictFinding(
                    MfaConflict::PasskeyNotAllowed,
                    [new MfaSettingOrigin(MfaSettingSource::GroupTsConfig, 'auth.mfa.disableProviders', 12, 'Parent')],
                    [new MfaAffectedUser($user, ['totp'], '')],
                ),
            ],
            1,
            [$user],
        );
    }

    private static function policy(): MfaSystemPolicy
    {
        return new MfaSystemPolicy(
            requireMfa: MfaSetting::fromValues('BE/requireMfa', '1', '0', ['stored' => '1']),
            recommendedMfaProvider: MfaSetting::fromValues(
                self::RECOMMENDED_PROVIDER_PATH,
                'totp',
                'totp',
                ['runtime' => 'totp', 'stored' => 'passkey'],
            ),
            extensionSettings: [
                MfaSetting::fromValues(
                    MfaDiagnosisService::EXTENSION_SETTINGS_PATH . 'skipMfaOnPasskeyAuth',
                    '0',
                    '1',
                    ['stored' => '0'],
                    MfaSettingSource::ExtensionConfiguration,
                ),
            ],
            skipMfaOnPasskeyAuth: false,
            providers: [
                'totp'    => new MfaProviderInfo('totp', 'Time-based one-time password', true),
                'passkey' => new MfaProviderInfo('passkey', 'Passkey', true),
            ],
        );
    }

    private static function user(): MfaUserFacts
    {
        return new MfaUserFacts(
            uid: 1,
            username: 'editor',
            isAdmin: false,
            isSystemMaintainer: false,
            groupUids: [12],
            groupMfaProviders: '',
            mergedTsConfig: new MfaTsConfig(['disableProviders' => 'passkey']),
            ownTsConfig: new MfaTsConfig(),
            activeProviders: ['totp'],
            lockedProviders: [],
            enforcement: EnforcementLevel::Required,
            hasPasskeys: true,
            firstProvider: 'totp',
        );
    }
}
